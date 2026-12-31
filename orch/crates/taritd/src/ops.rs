//! Node-local VM operations shared by the public API (this node owns/places the
//! VM) and the internal peer API (a peer forwarded a request to this owner).
//!
//! Everything that actually touches the local supervisor + store lives here, so
//! the public router and the internal router never duplicate "do the work"
//! logic (DRY). Placement/routing decisions live in `cluster`; the public
//! handlers combine the two.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use tarit_types::Timestamp;
use tarit_types::{
    ArtifactBootMetadata, ArtifactKind, ArtifactRecord, ArtifactReplicationState, ArtifactStatus,
    CreateVmRequest, EgressPolicyRecord, EgressUpdateRequest, OrchError, VmRecord, VmStartupPath,
    VmStatus, VmVolumeAttachmentRecord, VolumeAttachmentMode,
};
use uuid::Uuid;

use crate::api::{
    running_record, AppState, CreatingPhase, LifecycleState, PublicationPhase, StoreWrite,
    TerminalPhase,
};
#[cfg(test)]
use crate::api::{LifecycleFault, LifecyclePause, LifecyclePauseControl};
use crate::cluster;
use crate::handover::Handover;
use crate::image;
use crate::labels::{LabelledVm, Labels};
use crate::net::CommittedEgress;
use crate::supervisor::{
    OwnedTaskControl, PublicationFailure, ShutdownSummary, SpawnPurpose, VmDataVolumeConfig,
    VmSpawnConfig, VmmSupervisor, WarmClaimOutcome,
};

const LIVE_CONTROL_STATUSES: &[VmStatus] =
    &[VmStatus::Running, VmStatus::Paused, VmStatus::Suspended];

fn vm_get(state: &AppState, id: Uuid) -> Result<VmRecord, OrchError> {
    state
        .vm_cache
        .read()
        .ok()
        .and_then(|c| c.get(&id).cloned())
        .ok_or_else(|| OrchError::NotFound(format!("vm {id} not found")))
}

async fn vm_set_status(
    state: &AppState,
    id: Uuid,
    status: VmStatus,
) -> Result<VmRecord, OrchError> {
    let rec = {
        let c = state
            .vm_cache
            .read()
            .map_err(|_| OrchError::Internal("vm cache".into()))?;
        let mut r = c
            .get(&id)
            .cloned()
            .ok_or_else(|| OrchError::NotFound(format!("vm {id} not found")))?;
        r.status = status;
        r.revision = r
            .revision
            .checked_add(1)
            .ok_or_else(|| OrchError::Internal(format!("VM {id} revision exhausted")))?;
        r.updated_at = Timestamp::now();
        r
    };
    // Match boot publication ordering: global ownership first, then durable
    // local state, and only then the read cache. A retry at the same revision
    // is idempotent in both stores; stale queued records cannot overwrite it.
    claim_lifecycle_ownership(state, &rec).await?;
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::SQLite) {
        return Err(OrchError::Internal("injected SQLite failure".into()));
    }
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .insert_vm(&rec)
        .map_err(crate::api::store_err)?;
    commit_vm_record(state, rec.clone())?;
    refresh_running_lifecycle(state, &rec)?;
    Ok(rec)
}

/// Keep the `Running` lifecycle record aligned with the newest committed
/// revision so terminal transitions never derive from a stale record. Other
/// lifecycle phases own their records and are left untouched.
fn refresh_running_lifecycle(state: &AppState, record: &VmRecord) -> Result<(), OrchError> {
    let mut lifecycle = state
        .lifecycle
        .lock()
        .map_err(|_| OrchError::Internal("lifecycle state lock poisoned".into()))?;
    if let Some(current @ LifecycleState::Running { .. }) = lifecycle.get_mut(&record.id) {
        *current = LifecycleState::Running {
            record: record.clone(),
        };
    }
    Ok(())
}

/// Fence a failed live transition with a newer record for the state restored in
/// the VMM. Revision N+2 supersedes both the prior N record and any partially
/// published target at N+1, so a later retry cannot be rejected by fleet
/// fencing after the VMM rollback succeeded.
async fn compensate_vm_status(
    state: &AppState,
    prior: &VmRecord,
    observed_status: VmStatus,
) -> Result<VmRecord, OrchError> {
    let mut compensation = prior.clone();
    compensation.status = observed_status;
    compensation.revision = prior
        .revision
        .checked_add(2)
        .ok_or_else(|| OrchError::Internal(format!("VM {} revision exhausted", prior.id)))?;
    compensation.updated_at = Timestamp::now();
    claim_lifecycle_ownership(state, &compensation).await?;
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .insert_vm(&compensation)
        .map_err(crate::api::store_err)?;
    commit_vm_record(state, compensation.clone())?;
    refresh_running_lifecycle(state, &compensation)?;
    Ok(compensation)
}

fn control_status(status: tarit_vmm_client::VmState) -> Result<VmStatus, OrchError> {
    match status {
        tarit_vmm_client::VmState::Running => Ok(VmStatus::Running),
        tarit_vmm_client::VmState::Paused => Ok(VmStatus::Paused),
        tarit_vmm_client::VmState::Suspended => Ok(VmStatus::Suspended),
        tarit_vmm_client::VmState::Created | tarit_vmm_client::VmState::Stopped => {
            Err(OrchError::Internal(format!(
                "VMM reported non-live state {status:?} during lifecycle reconciliation"
            )))
        }
    }
}

async fn observe_vm_control_state(
    state: &AppState,
    id: Uuid,
) -> Result<tarit_vmm_client::VmState, OrchError> {
    Ok(read_live_status(state, id).await?.state)
}

async fn read_live_status(
    state: &AppState,
    id: Uuid,
) -> Result<tarit_vmm_client::VmStatus, OrchError> {
    let supervisor = Arc::clone(&state.supervisor);
    tokio::task::spawn_blocking(move || supervisor.status_vm(id))
        .await
        .map_err(|error| OrchError::Internal(format!("status reconciliation join: {error}")))?
}

fn retain_confirmed_guest_stop(
    state: &AppState,
    record: VmRecord,
    stopped_at: Timestamp,
) -> Result<(), OrchError> {
    let id = record.id;
    // Serialize the observation with periodic metering. Keep the in-memory
    // fence even if persisting it fails so reconciliation can retry.
    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Reconciling {
            record,
            stopped_at: Some(stopped_at),
        },
    )?;
    store
        .freeze_billing_end(id, stopped_at)
        .map_err(crate::api::store_err)?;
    Ok(())
}

async fn observe_and_compensate_vm_status(
    state: &AppState,
    prior: &VmRecord,
) -> Result<Option<VmRecord>, OrchError> {
    let observed = observe_vm_control_state(state, prior.id).await?;
    if observed == tarit_vmm_client::VmState::Stopped {
        retain_confirmed_guest_stop(state, prior.clone(), Timestamp::now())?;
        return Ok(None);
    }
    compensate_vm_status(state, prior, control_status(observed)?)
        .await
        .map(Some)
}

async fn reconcile_failed_live_operation(
    state: &AppState,
    prior: &VmRecord,
    primary: OrchError,
) -> OrchError {
    if !matches!(
        prior.status,
        VmStatus::Running | VmStatus::Paused | VmStatus::Suspended
    ) {
        return primary;
    }
    let observed = match observe_vm_control_state(state, prior.id).await {
        Ok(tarit_vmm_client::VmState::Stopped) => {
            return match retain_confirmed_guest_stop(state, prior.clone(), Timestamp::now()) {
                Ok(()) => {
                    OrchError::Internal(format!("{primary}; VMM stopped and teardown is pending"))
                }
                Err(error) => OrchError::Internal(format!(
                    "{primary}; retaining stopped VMM for teardown failed: {error}"
                )),
            };
        }
        Ok(status) => match control_status(status) {
            Ok(status) => status,
            Err(error) => {
                return retain_live_operation_reconciliation(
                    state,
                    prior,
                    primary,
                    format!("live-operation reconciliation rejected VMM state: {error}"),
                );
            }
        },
        Err(error) => {
            return retain_live_operation_reconciliation(
                state,
                prior,
                primary,
                format!("VMM state could not be observed: {error}"),
            );
        }
    };
    if observed == prior.status {
        return primary;
    }
    match compensate_vm_status(state, prior, observed).await {
        Ok(record) => {
            if let Err(error) = set_lifecycle_state(
                state,
                prior.id,
                LifecycleState::Running {
                    record: record.clone(),
                },
            ) {
                return OrchError::Internal(format!(
                    "{primary}; VM was fenced {} at revision {} but stable lifecycle publication failed: {error}",
                    observed.as_str(),
                    record.revision
                ));
            }
            OrchError::Internal(format!(
                "{primary}; VM was fenced {} after live-operation compensation",
                observed.as_str()
            ))
        }
        Err(compensation) => retain_live_operation_reconciliation(
            state,
            prior,
            primary,
            format!(
                "observed VM state {} but durable fencing failed: {compensation}",
                observed.as_str()
            ),
        ),
    }
}

fn retain_live_operation_reconciliation(
    state: &AppState,
    prior: &VmRecord,
    primary: OrchError,
    detail: String,
) -> OrchError {
    let retained = set_lifecycle_state(
        state,
        prior.id,
        LifecycleState::Reconciling {
            record: prior.clone(),
            stopped_at: None,
        },
    )
    .err()
    .map(|error| format!("; retaining reconciliation failed: {error}"))
    .unwrap_or_default();
    OrchError::Internal(format!(
        "{primary}; {detail}; VMM state remains unknown and retryable{retained}"
    ))
}

fn commit_vm_record(state: &AppState, record: VmRecord) -> Result<(), OrchError> {
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::CacheCommit) {
        return Err(OrchError::Internal("injected cache commit failure".into()));
    }
    let mut cache = state
        .vm_cache
        .write()
        .map_err(|_| OrchError::Internal("vm cache".into()))?;
    if cache
        .get(&record.id)
        .is_some_and(|current| current.revision > record.revision)
    {
        return Ok(());
    }
    cache.insert(record.id, record);
    Ok(())
}

/// Commit a VM record through the store writer. The writer stops at the
/// shutdown signal, but publications and terminal transitions in the
/// drain/sweep window must still land durably, so a record the writer can no
/// longer take is written directly.
async fn persist_vm_record(state: &AppState, record: VmRecord) -> Result<(), OrchError> {
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::SQLite) {
        return Err(OrchError::Internal("injected SQLite failure".into()));
    }
    let (completion, persisted) = tokio::sync::oneshot::channel();
    let fallback = record.clone();
    let direct_insert = |record: &VmRecord| {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .insert_vm(record)
            .map_err(crate::api::store_err)
    };
    match state
        .store_tx
        .send(StoreWrite::VmDurable(record, completion))
        .await
    {
        // The writer can accept the send and still exit on the shutdown signal
        // before draining it. A dropped confirmation therefore falls back to
        // the direct durable write, which is idempotent if the writer already
        // committed the record.
        Ok(()) => match persisted.await {
            Ok(result) => result,
            Err(_) => direct_insert(&fallback),
        },
        Err(error) => {
            let StoreWrite::VmDurable(record, _) = error.0 else {
                unreachable!("only durable VM writes are sent here");
            };
            direct_insert(&record)
        }
    }
}

async fn claim_lifecycle_ownership(state: &AppState, record: &VmRecord) -> Result<(), OrchError> {
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::FleetClaim) {
        return Err(OrchError::Internal("injected fleet claim failure".into()));
    }
    cluster::record_ownership_required(state, record).await
}

async fn unbind_failed_vm_volumes(
    state: &AppState,
    fleet: &tarit_fleet::PostgresFleet,
    owner_key: &str,
    id: Uuid,
) -> Result<(), tarit_fleet::FleetError> {
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::FleetVolumeUnbind) {
        return Err(tarit_fleet::FleetError::Config(
            "injected fleet volume unbind failure".into(),
        ));
    }
    #[cfg(not(test))]
    let _ = state;
    fleet.unbind_vm_volumes(owner_key, id).await
}

async fn clear_lifecycle_ownership(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::FleetClear) {
        return Err(OrchError::Internal("injected fleet clear failure".into()));
    }
    cluster::clear_ownership(state, id).await
}

fn is_shutdown_rejection(cause: &OrchError) -> bool {
    matches!(
        cause,
        OrchError::Overloaded { message, .. } if message == "taritd is shutting down"
    )
}

/// An in-flight create/restore rejected because taritd is shutting down was
/// never acknowledged to the client, so it must leave no trace and surface the
/// original 429 shutdown cause. Tear down any VMM the boot started, then drive
/// the phased terminal transition (which releases the boot reservation, clears
/// fleet ownership, and is retried by the shutdown sweep on failure), and
/// finally erase the terminal tombstone the transition would otherwise leave.
async fn rollback_shutdown_rejected_lifecycle(
    state: &AppState,
    id: Uuid,
    task: Option<&OwnedTaskControl>,
    cause: OrchError,
) -> Result<(), OrchError> {
    let sup = Arc::clone(&state.supervisor);
    if let Err(teardown) = tokio::task::spawn_blocking(move || sup.stop_vm(id))
        .await
        .map_err(|error| OrchError::Internal(format!("shutdown rollback teardown join: {error}")))?
    {
        return Err(OrchError::Internal(format!(
            "{cause}; shutdown rollback retained VMM resources: {teardown}"
        )));
    }

    if let Err(cleanup) = finish_failed_boot(state, id, None).await {
        return Err(OrchError::Internal(format!(
            "{cause}; shutdown rollback retained lifecycle for terminal retry: {cleanup}"
        )));
    }

    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .delete_vm(id)
        .map_err(crate::api::store_err)?;
    state
        .vm_cache
        .write()
        .map_err(|_| OrchError::Internal("vm cache".into()))?
        .remove(&id);
    if let Some(task) = task {
        task.mark_terminal_converged();
    }
    Err(cause)
}

fn lifecycle_state(state: &AppState, id: Uuid) -> Result<Option<LifecycleState>, OrchError> {
    state
        .lifecycle
        .lock()
        .map_err(|_| OrchError::Internal("lifecycle state lock poisoned".into()))
        .map(|lifecycle| lifecycle.get(&id).cloned())
}

fn set_lifecycle_state(
    state: &AppState,
    id: Uuid,
    lifecycle_state: LifecycleState,
) -> Result<(), OrchError> {
    state
        .lifecycle
        .lock()
        .map_err(|_| OrchError::Internal("lifecycle state lock poisoned".into()))?
        .insert(id, lifecycle_state);
    Ok(())
}

fn terminal_record(state: &AppState, id: Uuid, status: VmStatus) -> Result<VmRecord, OrchError> {
    // Base the terminal write on the newest committed record. The lifecycle
    // record can trail the cache when live transitions or partially failed
    // creations advanced the durable revision, and reusing that stale revision
    // would collide with the already-committed record in SQLite.
    let lifecycle = lifecycle_state(state, id)?.map(|lifecycle| lifecycle.record().clone());
    let cached = state.vm_cache.read().ok().and_then(|c| c.get(&id).cloned());
    let mut record = match (lifecycle, cached) {
        // Only a newer record of the same incarnation; a cached record of
        // another VM that took the id must never be terminated in its place.
        (Some(lifecycle), Some(cached))
            if cached.revision > lifecycle.revision
                && cached.created_at == lifecycle.created_at =>
        {
            cached
        }
        (Some(lifecycle), _) => lifecycle,
        (None, Some(cached)) => cached,
        (None, None) => return Err(OrchError::NotFound(format!("vm {id} not found"))),
    };
    record.status = status;
    record.revision = record
        .revision
        .checked_add(1)
        .ok_or_else(|| OrchError::Internal(format!("VM {id} revision exhausted")))?;
    // Every caller reaches the terminal transition only after the supervisor
    // has contained the runtime. Do not durably advertise ownership of a dead
    // PID or paths that have already been removed; restart reconciliation must
    // never try to re-adopt terminal process metadata.
    record.runtime_layout = None;
    record.socket_path = None;
    record.pid = None;
    record.updated_at = Timestamp::now();
    Ok(record)
}

/// Claim the id of a VM being created or restored. Insert-only: an id that
/// already has a record or a lifecycle (another VM's, possibly another
/// tenant's) is refused before anything is written, so the failed attempt's
/// cleanup finds nothing of that VM to undo.
fn claim_new_vm_id(state: &AppState, record: &VmRecord) -> Result<(), OrchError> {
    let cached = state
        .vm_cache
        .read()
        .map_err(|_| OrchError::Internal("vm cache".into()))?
        .contains_key(&record.id);
    // A deleted VM leaves the cache before its durable record is pruned.
    let stored = match state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm(record.id)
    {
        Ok(_) => true,
        Err(tarit_store::StoreError::NotFound) => false,
        Err(error) => return Err(crate::api::store_err(error)),
    };
    let mut lifecycle = state
        .lifecycle
        .lock()
        .map_err(|_| OrchError::Internal("lifecycle state lock poisoned".into()))?;
    if cached || stored || lifecycle.contains_key(&record.id) {
        return Err(OrchError::Conflict(format!(
            "VM {} already exists",
            record.id
        )));
    }
    lifecycle.insert(
        record.id,
        LifecycleState::Creating {
            record: record.clone(),
            phase: CreatingPhase::CacheVisible,
        },
    );
    Ok(())
}

async fn register_creating_record(state: &AppState, record: VmRecord) -> Result<(), OrchError> {
    claim_new_vm_id(state, &record)?;
    register_claimed_creating_record(state, record).await
}

async fn register_claimed_creating_record(
    state: &AppState,
    record: VmRecord,
) -> Result<(), OrchError> {
    let id = record.id;
    commit_vm_record(state, record.clone())?;
    persist_vm_record(state, record.clone()).await?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Creating {
            record: record.clone(),
            phase: CreatingPhase::SQLitePersisted,
        },
    )?;
    claim_lifecycle_ownership(state, &record).await?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Creating {
            record,
            phase: CreatingPhase::FleetClaimed,
        },
    )
}

/// `egress` is the list the create asked for, if the VM has it in force.
async fn register_warm_creating_record(
    state: &AppState,
    record: VmRecord,
    egress: Option<&[String]>,
) -> Result<(), OrchError> {
    let id = record.id;
    let owner = record.owner_key.clone();
    // A refused claim wrote nothing, so there is nothing to roll back.
    claim_new_vm_id(state, &record)?;
    let registered = async {
        register_claimed_creating_record(state, record).await?;
        // Written before the VM is published, so a VM that anyone can use
        // never reaches more than its policy says. A taritd killed before this
        // left the VM without a policy, which its next start enforces as deny
        // all, and in the create journal, by which it then removes the VM.
        if let (Some(allowlist), Some(owner)) = (egress, owner) {
            #[cfg(test)]
            if take_lifecycle_fault(state, LifecycleFault::EgressPolicy) {
                return Err(OrchError::Internal("injected policy write failure".into()));
            }
            state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                .update_egress_policy(&owner, id, 1, allowlist, false, Timestamp::now())
                .map_err(crate::api::store_err)?;
        }
        Ok(())
    };
    let Err(error) = registered.await else {
        return Ok(());
    };

    // A warm VM remains parked until all Creating ownership is durable and
    // routable. Undo every partial user-visible registration on failure without
    // releasing the warm reservation, so the exact warm VM remains reusable.
    let rollback = async {
        clear_lifecycle_ownership(state, id).await?;
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .delete_vm(id)
            .map_err(crate::api::store_err)?;
        state
            .vm_cache
            .write()
            .map_err(|_| OrchError::Internal("vm cache".into()))?
            .remove(&id);
        state
            .lifecycle
            .lock()
            .map_err(|_| OrchError::Internal("lifecycle state lock poisoned".into()))?
            .remove(&id);
        Ok::<(), OrchError>(())
    }
    .await;
    match rollback {
        Ok(()) => Err(error),
        Err(rollback_error) => {
            // The registry must retain the warm VM for terminal cleanup when an
            // externally visible partial claim cannot be withdrawn.
            if let Ok(mut lifecycle) = state.lifecycle.lock() {
                if let Some(current) = lifecycle.get(&id).cloned() {
                    lifecycle.insert(
                        id,
                        LifecycleState::Abandoned {
                            record: current.record().clone(),
                        },
                    );
                }
            }
            state.supervisor.abandon_lifecycle(id);
            Err(OrchError::Internal(format!(
                "{error}; warm Creating registration rollback retained lifecycle: {rollback_error}"
            )))
        }
    }
}

async fn update_creating_record(state: &AppState, mut record: VmRecord) -> Result<(), OrchError> {
    let id = record.id;
    if let Some(current) = state
        .vm_cache
        .read()
        .map_err(|_| OrchError::Internal("vm cache".into()))?
        .get(&id)
    {
        record.revision = current
            .revision
            .checked_add(1)
            .ok_or_else(|| OrchError::Internal(format!("VM {id} revision exhausted")))?;
    }
    commit_vm_record(state, record.clone())?;
    persist_vm_record(state, record.clone()).await?;
    claim_lifecycle_ownership(state, &record).await?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Creating {
            record,
            phase: CreatingPhase::FleetClaimed,
        },
    )
}

async fn publish_running_record(
    state: &AppState,
    mut record: VmRecord,
) -> Result<(), PublicationFailure> {
    let id = record.id;
    if let Some(current) = state
        .vm_cache
        .read()
        .map_err(|_| PublicationFailure(OrchError::Internal("vm cache".into())))?
        .get(&id)
    {
        record.revision = current.revision.checked_add(1).ok_or_else(|| {
            PublicationFailure(OrchError::Internal(format!("VM {id} revision exhausted")))
        })?;
    }
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Publishing {
            record: record.clone(),
            phase: PublicationPhase::NeedFleetUpdate,
        },
    )
    .map_err(PublicationFailure)?;
    #[cfg(test)]
    wait_lifecycle_pause(state, LifecyclePause::Fleet).await;
    claim_lifecycle_ownership(state, &record)
        .await
        .map_err(PublicationFailure)?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Publishing {
            record: record.clone(),
            phase: PublicationPhase::FleetUpdated,
        },
    )
    .map_err(PublicationFailure)?;
    #[cfg(test)]
    wait_lifecycle_pause(state, LifecyclePause::SQLite).await;
    persist_vm_record(state, record.clone())
        .await
        .map_err(PublicationFailure)?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Publishing {
            record: record.clone(),
            phase: PublicationPhase::SQLitePersisted,
        },
    )
    .map_err(PublicationFailure)?;
    #[cfg(test)]
    wait_lifecycle_pause(state, LifecyclePause::Cache).await;
    commit_vm_record(state, record.clone()).map_err(PublicationFailure)?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Publishing {
            record,
            phase: PublicationPhase::CacheVisible,
        },
    )
    .map_err(PublicationFailure)
}

async fn finish_publication(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    loop {
        let LifecycleState::Publishing { record, phase } = lifecycle_state(state, id)?
            .ok_or_else(|| OrchError::NotFound(format!("vm {id} has no lifecycle state")))?
        else {
            return Ok(());
        };
        match phase {
            PublicationPhase::NeedFleetUpdate => {
                claim_lifecycle_ownership(state, &record).await?;
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Publishing {
                        record,
                        phase: PublicationPhase::FleetUpdated,
                    },
                )?;
            }
            PublicationPhase::FleetUpdated => {
                persist_vm_record(state, record.clone()).await?;
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Publishing {
                        record,
                        phase: PublicationPhase::SQLitePersisted,
                    },
                )?;
            }
            PublicationPhase::SQLitePersisted => {
                commit_vm_record(state, record.clone())?;
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Publishing {
                        record,
                        phase: PublicationPhase::CacheVisible,
                    },
                )?;
            }
            PublicationPhase::CacheVisible => {
                return set_lifecycle_state(state, id, LifecycleState::Running { record });
            }
        }
    }
}

fn mark_running(state: &AppState, record: VmRecord) -> Result<(), OrchError> {
    set_lifecycle_state(state, record.id, LifecycleState::Running { record })
}

fn start_terminal_transition(
    state: &AppState,
    id: Uuid,
    status: VmStatus,
    release_reservation: bool,
) -> Result<(), OrchError> {
    let record = terminal_record(state, id, status)?;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Terminal {
            record,
            phase: if release_reservation {
                TerminalPhase::PersistRecordAndRelease
            } else {
                TerminalPhase::PersistRecordOnly
            },
        },
    )
}

async fn finish_terminal_transition(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    loop {
        let LifecycleState::Terminal { record, phase } = lifecycle_state(state, id)?
            .ok_or_else(|| OrchError::NotFound(format!("vm {id} has no terminal lifecycle")))?
        else {
            return Ok(());
        };
        match phase {
            TerminalPhase::PersistRecordAndRelease | TerminalPhase::PersistRecordOnly => {
                // The terminal lifecycle remains retryable if the outbox write
                // fails; never publish inactive state before closing its usage.
                crate::usage::meter_vm_final_at(state, id, record.updated_at)?;
                persist_vm_record(state, record.clone()).await?;
                // An unexpected VMM exit (Error without a reservation to
                // release) leaves a failed VM the client still owns. A failed
                // create, which releases its reservation, and DELETE withdraw
                // fleet ownership instead.
                let next = if phase == TerminalPhase::PersistRecordAndRelease {
                    TerminalPhase::ClearFleetOwnershipAndRelease
                } else if record.status == VmStatus::Error {
                    TerminalPhase::PublishFailedOwnership
                } else {
                    TerminalPhase::ClearFleetOwnershipOnly
                };
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Terminal {
                        record,
                        phase: next,
                    },
                )?;
            }
            TerminalPhase::PublishFailedOwnership => {
                // Withdrawing ownership here made GET and DELETE answer 404
                // everywhere while the owner still held the failed record.
                claim_lifecycle_ownership(state, &record).await?;
                // The launcher may die before the VMM child that holds the
                // disks, and a cgroup removal can time out: release them only
                // once no process can still write them, else leave them to DELETE.
                let keep_disks = !state.supervisor.disk_writers_exited(id);
                // The dead VMM no longer reads its backing artifact. Release
                // that reference (once: the binding row goes with it) so the
                // cleanup below can retire the child's fork artifact.
                if let Some(fleet) = state.fleet.as_ref() {
                    // The store releases a binding only when its tenant and
                    // creation timestamp are this record's. A binding an
                    // earlier VM with this id left (its worker died between
                    // the reference and publication) is reported and stays:
                    // only a release carrying that earlier record frees it,
                    // and nothing holds one once the worker that took it is
                    // gone. Any error keeps the phase retryable: nothing
                    // later releases the reference before `Complete` must
                    // retire a fork child's snapshot.
                    let released =
                        fleet
                            .release_own_vm_artifact_ref(&record)
                            .await
                            .map_err(|error| {
                                cluster::fleet_error("release failed VM artifact reference", error)
                            })?;
                    if released == tarit_fleet::VmArtifactRefRelease::OtherIncarnation {
                        tracing::warn!(vm = %id, "left an artifact reference an earlier VM with this id holds");
                    }
                    // Its disks too, as a stopped VM's are. The claim above
                    // proved this incarnation holds the row the bindings
                    // hang off, and the row is kept, so this id has no other
                    // VM's bindings. `Complete` drops the SQLite copies. A
                    // failure keeps the phase for the reconciler's retry.
                    if let (Some(owner_key), false) = (record.owner_key.as_deref(), keep_disks) {
                        unbind_failed_vm_volumes(state, fleet, owner_key, id)
                            .await
                            .map_err(|error| {
                                cluster::fleet_error("release failed VM volume attachments", error)
                            })?;
                    }
                }
                if keep_disks {
                    tracing::warn!(vm = %id, "left a crashed VM's volume attachments for DELETE: a process may still write them");
                }
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Terminal {
                        record,
                        phase: if keep_disks {
                            TerminalPhase::CommitCacheKeepingDisks
                        } else {
                            TerminalPhase::CommitCacheOnly
                        },
                    },
                )?;
            }
            TerminalPhase::ClearFleetOwnershipAndRelease
            | TerminalPhase::ClearFleetOwnershipOnly => {
                clear_lifecycle_ownership(state, id).await?;
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Terminal {
                        record,
                        phase: if phase == TerminalPhase::ClearFleetOwnershipAndRelease {
                            TerminalPhase::CommitCacheAndRelease
                        } else {
                            TerminalPhase::CommitCacheOnly
                        },
                    },
                )?;
            }
            TerminalPhase::CommitCacheAndRelease
            | TerminalPhase::CommitCacheOnly
            | TerminalPhase::CommitCacheKeepingDisks => {
                commit_vm_record(state, record.clone())?;
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Terminal {
                        record,
                        phase: match phase {
                            TerminalPhase::CommitCacheAndRelease => {
                                TerminalPhase::ReleaseReservation
                            }
                            TerminalPhase::CommitCacheKeepingDisks => {
                                TerminalPhase::CompleteKeepingDisks
                            }
                            _ => TerminalPhase::Complete,
                        },
                    },
                )?;
            }
            TerminalPhase::ReleaseReservation => {
                state.supervisor.release_reservation_after_terminal(id)?;
                set_lifecycle_state(
                    state,
                    id,
                    LifecycleState::Terminal {
                        record,
                        phase: TerminalPhase::Complete,
                    },
                )?;
            }
            TerminalPhase::Complete | TerminalPhase::CompleteKeepingDisks => {
                // Every way a VM ends comes here, under the gates its path
                // holds: its id may be used again, and the next VM with it
                // must not start on this one's exit.
                state.supervisor.forget_exit(id);
                if let Some(owner_key) = record.owner_key.as_deref() {
                    let store = state
                        .store
                        .lock()
                        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
                    store
                        .delete_egress_policy(owner_key, id)
                        .map_err(crate::api::store_err)?;
                    store
                        .set_idle_timeout(owner_key, id, None, Timestamp::now())
                        .map_err(crate::api::store_err)?;
                    store
                        .set_snapshot_head(owner_key, id, None, Timestamp::now())
                        .map_err(crate::api::store_err)?;
                    // A scale-to-zero VM has no supervisor runtime to clean,
                    // but its durable hibernation relation still owns the
                    // snapshot binding. Remove it as part of the retryable
                    // terminal phase so DELETE cannot leave a stale wake path.
                    match store.delete_hibernation(owner_key, id) {
                        Ok(_) | Err(tarit_store::StoreError::NotFound) => {}
                        Err(error) => return Err(crate::api::store_err(error)),
                    }
                    if phase == TerminalPhase::Complete {
                        store
                            .unbind_vm_volumes(owner_key, id)
                            .map_err(crate::api::store_err)?;
                    }
                }
                cleanup_ephemeral_snapshots_for_vm(state, id).await?;
                state.supervisor.clear_runtime_stopped(id)?;
                state
                    .lifecycle
                    .lock()
                    .map_err(|_| OrchError::Internal("lifecycle state lock poisoned".into()))?
                    .remove(&id);
                return Ok(());
            }
        }
    }
}

/// Retire only private lifecycle snapshots explicitly leased to this VM. Fleet metadata
/// is withdrawn before local bytes, while local metadata remains until all
/// exact private files are gone so an interrupted deletion is safely retryable.
pub async fn cleanup_ephemeral_snapshots_for_vm(
    state: &AppState,
    vm_id: Uuid,
) -> Result<u64, OrchError> {
    let snapshots = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_ephemeral_snapshots_for_vm(vm_id)
        .map_err(crate::api::store_err)?;
    cleanup_ephemeral_snapshots(state, snapshots).await
}

/// Retry cleanup left after a successful hibernation activation. A
/// hibernation lease names the same VM as both snapshot source and owner;
/// live-fork leases name distinct source and child VMs and are retained until
/// child deletion.
async fn cleanup_hibernation_snapshots_for_vm(
    state: &AppState,
    vm_id: Uuid,
) -> Result<u64, OrchError> {
    let snapshots = {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        store
            .list_unbound_hibernation_snapshots_for_vm(vm_id)
            .map_err(crate::api::store_err)?
    };
    if snapshots.is_empty() {
        return Ok(0);
    }
    // Until the wake is on disk, a host reset brings the VM back asleep, and
    // then it needs these files. The VM runs either way.
    if let Err(error) = sync_commits(state).await {
        tracing::warn!(vm = %vm_id, %error, "kept the wake image of a VM that woke; its next use removes it");
        return Ok(0);
    }
    cleanup_ephemeral_snapshots(state, snapshots).await
}

/// User snapshots on this node visible to `tenant` (`None` for an admin key).
/// Fork and hibernation snapshots are managed by their VM and not listed.
pub fn list_snapshots_local(
    state: &AppState,
    tenant: Option<&str>,
) -> Result<Vec<tarit_store::SnapshotRecord>, OrchError> {
    let snapshots = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_snapshots()
        .map_err(crate::api::store_err)?;
    Ok(snapshots
        .into_iter()
        .filter(|snapshot| snapshot.ephemeral_owner_vm_id.is_none())
        .filter(|snapshot| snapshot.host_id == state.config.host_id)
        .filter(|snapshot| tenant.is_none() || snapshot.owner_key.as_deref() == tenant)
        .collect())
}

/// Delete a user snapshot that nothing still needs.
///
/// A snapshot is refused (409) while a branch head references its artifact,
/// a hibernated VM would wake from it, or a fork owns it. Metadata is retired
/// first and atomically, so a concurrent branch or wake either wins and keeps
/// the snapshot or loses and finds it gone; the files are removed only after
/// that, and a crash in between leaves unreferenced files for the
/// owned-artifact sweep rather than metadata pointing at missing files.
pub async fn delete_snapshot_local(
    state: &AppState,
    tenant: Option<&str>,
    snapshot_id: Uuid,
) -> Result<(), OrchError> {
    let snapshot = retire_snapshot_local(state, tenant, snapshot_id).await?;
    sync_commits(state).await?;
    crate::disk::delete_owned_snapshot_components(&state.config.socket_dir, &snapshot)?;
    Ok(())
}

/// Delete a snapshot no caller was given: one a batch fork took for itself, or
/// one that could not be kept. Nobody minds if a host reset brings it back.
pub(crate) async fn discard_snapshot_local(
    state: &AppState,
    owner_key: &str,
    snapshot_id: Uuid,
) -> Result<(), OrchError> {
    let snapshot = retire_snapshot_local(state, Some(owner_key), snapshot_id).await?;
    crate::disk::delete_owned_snapshot_components(&state.config.socket_dir, &snapshot)?;
    Ok(())
}

/// The first half of deleting a snapshot: every check, and its records.
async fn retire_snapshot_local(
    state: &AppState,
    tenant: Option<&str>,
    snapshot_id: Uuid,
) -> Result<tarit_store::SnapshotRecord, OrchError> {
    let not_found = || OrchError::NotFound(format!("snapshot {snapshot_id} not found"));
    let snapshot = {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        let snapshot = store
            .get_snapshot_by_id(snapshot_id)
            .map_err(crate::api::store_err)?
            .ok_or_else(not_found)?;
        if tenant.is_some() && snapshot.owner_key.as_deref() != tenant {
            return Err(not_found());
        }
        if snapshot.host_id != state.config.host_id {
            return Err(OrchError::Unprocessable(
                "snapshot is stored on another node; delete it through that node".into(),
            ));
        }
        if snapshot.ephemeral_owner_vm_id.is_some() {
            return Err(OrchError::Conflict(format!(
                "snapshot {snapshot_id} is managed by a fork or hibernated VM"
            )));
        }
        let hibernations = store.list_hibernations().map_err(crate::api::store_err)?;
        if let Some(hibernation) = hibernations
            .iter()
            .find(|hibernation| hibernation.snapshot_path == snapshot.path)
        {
            return Err(OrchError::Conflict(format!(
                "snapshot {snapshot_id} is the wake image of hibernated VM {}",
                hibernation.vm_id
            )));
        }
        snapshot
    };
    let owner_key = snapshot.owner_key.clone();
    let has_artifact = match owner_key.as_deref() {
        Some(owner_key) => match state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_artifact(owner_key, snapshot_id)
        {
            Ok(artifact) if artifact.reference_count != 0 => {
                return Err(OrchError::Conflict(format!(
                    "snapshot {snapshot_id} is referenced by {} branch head(s)",
                    artifact.reference_count
                )));
            }
            Ok(_) => true,
            Err(tarit_store::StoreError::NotFound) => false,
            Err(error) => return Err(crate::api::store_err(error)),
        },
        None => false,
    };
    if let (Some(fleet), Some(owner_key)) = (state.fleet.as_ref(), owner_key.as_deref()) {
        if has_artifact {
            match fleet
                .delete_artifact_if_unreferenced(owner_key, snapshot_id)
                .await
            {
                Ok(_) | Err(tarit_fleet::FleetError::NotFound) => {}
                Err(tarit_fleet::FleetError::ArtifactReferenced(count)) => {
                    return Err(OrchError::SnapshotReferenced(format!(
                        "snapshot {snapshot_id} is still referenced: artifact has {count} references"
                    )));
                }
                Err(tarit_fleet::FleetError::Conflict(message)) => {
                    return Err(OrchError::Conflict(format!(
                        "snapshot {snapshot_id} is still referenced: {message}"
                    )));
                }
                Err(error) => {
                    return Err(OrchError::Unavailable(format!(
                        "retire snapshot artifact from fleet: {error}"
                    )));
                }
            }
        }
        fleet
            .delete_snapshot_by_id(owner_key, snapshot_id)
            .await
            .map_err(|error| {
                OrchError::Unavailable(format!("retire snapshot from fleet: {error}"))
            })?;
    }
    {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        // Re-check under the same lock a hibernation must take to bind it.
        if store
            .list_hibernations()
            .map_err(crate::api::store_err)?
            .iter()
            .any(|hibernation| hibernation.snapshot_path == snapshot.path)
        {
            return Err(OrchError::Conflict(format!(
                "snapshot {snapshot_id} became the wake image of a hibernated VM"
            )));
        }
        let retired = match (has_artifact, owner_key.as_deref()) {
            (true, Some(owner_key)) => store
                .delete_local_replica_metadata_if_unreferenced(
                    owner_key,
                    snapshot_id,
                    &snapshot.path,
                )
                .map(drop),
            _ => store.delete_snapshot(&snapshot.path),
        };
        match retired {
            Ok(()) => {}
            Err(tarit_store::StoreError::NotFound) => return Err(not_found()),
            Err(tarit_store::StoreError::Conflict(message)) => {
                return Err(OrchError::Conflict(format!(
                    "snapshot {snapshot_id} is still referenced: {message}"
                )));
            }
            Err(error) => return Err(crate::api::store_err(error)),
        }
        // The snapshot is gone; close the tree over it. Left behind, the node
        // is skipped by every reader, so a failure here costs nothing durable.
        if let Err(error) = store.delete_snapshot_lineage(snapshot_id) {
            tracing::warn!(%snapshot_id, %error, "deleted snapshot kept its lineage node");
        }
    }
    Ok(snapshot)
}

/// A user snapshot with its place in the tenant's snapshot tree.
#[derive(Debug, Clone)]
pub(crate) struct SnapshotNode {
    pub(crate) snapshot: tarit_store::SnapshotRecord,
    /// Nearest ancestor that still exists.
    pub(crate) parent_snapshot_id: Option<Uuid>,
    pub(crate) name: Option<String>,
}

/// A snapshot name as stored: non-empty, bounded, and printable.
pub(crate) fn validate_snapshot_name(name: Option<String>) -> Result<Option<String>, OrchError> {
    let Some(name) = name else {
        return Ok(None);
    };
    if name.is_empty() || name.len() > tarit_types::MAX_SNAPSHOT_NAME_BYTES {
        return Err(OrchError::BadRequest(format!(
            "snapshot name must be 1 to {} bytes",
            tarit_types::MAX_SNAPSHOT_NAME_BYTES
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(OrchError::BadRequest(
            "snapshot name must not contain control characters".into(),
        ));
    }
    Ok(Some(name))
}

/// User snapshots on this node visible to `tenant`, each with its parent.
/// A parent that has since been deleted, or lives on another node, is
/// replaced by the nearest ancestor that is listed.
pub(crate) fn snapshot_tree_local(
    state: &AppState,
    tenant: Option<&str>,
) -> Result<Vec<SnapshotNode>, OrchError> {
    let snapshots = list_snapshots_local(state, tenant)?;
    let lineage = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_snapshot_lineage(tenant)
        .map_err(crate::api::store_err)?
        .into_iter()
        .map(|node| (node.snapshot_id, node))
        .collect::<HashMap<_, _>>();
    let listed = snapshots
        .iter()
        .map(|snapshot| snapshot.snapshot_id)
        .collect::<HashSet<_>>();
    Ok(snapshots
        .into_iter()
        .map(|snapshot| {
            let node = lineage.get(&snapshot.snapshot_id);
            let mut parent = node.and_then(|node| node.parent_snapshot_id);
            // Bounded by the tree's size, so a corrupt cycle cannot spin.
            for _ in 0..lineage.len() {
                match parent {
                    Some(id) if !listed.contains(&id) => {
                        parent = lineage.get(&id).and_then(|node| node.parent_snapshot_id);
                    }
                    _ => break,
                }
            }
            SnapshotNode {
                parent_snapshot_id: parent.filter(|id| listed.contains(id)),
                name: node.and_then(|node| node.name.clone()),
                snapshot,
            }
        })
        .collect())
}

/// The snapshot a VM currently descends from, if it still exists here.
pub(crate) fn snapshot_head_local(
    state: &AppState,
    vm: &VmRecord,
) -> Result<Option<Uuid>, OrchError> {
    let Some(owner_key) = vm.owner_key.as_deref() else {
        return Ok(None);
    };
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_snapshot_head(owner_key, vm.id)
        .map_err(crate::api::store_err)
}

/// Record which snapshot a VM now descends from. The tree is bookkeeping
/// beside the VM, so failing to write it never fails the operation that
/// produced the VM.
pub(crate) fn set_snapshot_head_local(
    state: &AppState,
    vm_id: Uuid,
    owner_key: &str,
    snapshot_id: Option<Uuid>,
) {
    let result = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))
        .and_then(|store| {
            store
                .set_snapshot_head(owner_key, vm_id, snapshot_id, Timestamp::now())
                .map_err(crate::api::store_err)
        });
    if let Err(error) = result {
        tracing::warn!(vm = %vm_id, %error, "snapshot head was not recorded");
    }
}

/// The snapshots a VM can be rolled back to, newest first, and its head:
/// every snapshot taken of this VM, plus the chain of snapshots it descends
/// from (the one it was restored or forked from, and that one's ancestors).
pub(crate) fn vm_snapshots_local(
    state: &AppState,
    vm: &VmRecord,
) -> Result<(Option<Uuid>, Vec<SnapshotNode>), OrchError> {
    let Some(owner_key) = vm.owner_key.as_deref() else {
        return Ok((None, Vec::new()));
    };
    let tree = snapshot_tree_local(state, Some(owner_key))?;
    let head = snapshot_head_local(state, vm)?
        .filter(|head| tree.iter().any(|node| node.snapshot.snapshot_id == *head));
    let parents = tree
        .iter()
        .map(|node| (node.snapshot.snapshot_id, node.parent_snapshot_id))
        .collect::<HashMap<_, _>>();
    let mut ancestors = HashSet::new();
    let mut cursor = head;
    while let Some(id) = cursor {
        if !ancestors.insert(id) {
            break;
        }
        cursor = parents.get(&id).copied().flatten();
    }
    let mut snapshots = tree
        .into_iter()
        .filter(|node| {
            node.snapshot.vm_id == vm.id || ancestors.contains(&node.snapshot.snapshot_id)
        })
        .collect::<Vec<_>>();
    snapshots.sort_by(|a, b| {
        b.snapshot
            .created_at
            .cmp(&a.snapshot.created_at)
            .then_with(|| b.snapshot.snapshot_id.cmp(&a.snapshot.snapshot_id))
    });
    Ok((head, snapshots))
}

async fn cleanup_ephemeral_snapshots(
    state: &AppState,
    snapshots: Vec<tarit_store::SnapshotRecord>,
) -> Result<u64, OrchError> {
    let mut removed_files = 0u64;
    for snapshot in snapshots {
        let artifact = if let Some(owner_key) = snapshot.owner_key.as_deref() {
            let store = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
            match store.get_artifact(owner_key, snapshot.snapshot_id) {
                Ok(artifact) => Some(artifact),
                Err(tarit_store::StoreError::NotFound) => None,
                Err(error) => return Err(crate::api::store_err(error)),
            }
        } else {
            None
        };
        if let (Some(fleet), Some(owner_key)) =
            (state.fleet.as_ref(), snapshot.owner_key.as_deref())
        {
            if artifact.is_some() {
                match fleet
                    .delete_artifact_if_unreferenced(owner_key, snapshot.snapshot_id)
                    .await
                {
                    Ok(_) | Err(tarit_fleet::FleetError::NotFound) => {}
                    Err(error) => {
                        return Err(crate::cluster::fleet_error(
                            "retire fork artifact from fleet",
                            error,
                        ))
                    }
                }
            }
            fleet
                .delete_snapshot_by_id(owner_key, snapshot.snapshot_id)
                .await
                .map_err(|error| {
                    crate::cluster::fleet_error("retire fork snapshot from fleet", error)
                })?;
        }
        removed_files = removed_files.saturating_add(
            crate::disk::delete_owned_snapshot_components(&state.config.socket_dir, &snapshot)?,
        );
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        if let (Some(artifact), Some(owner_key)) =
            (artifact.as_ref(), snapshot.owner_key.as_deref())
        {
            store
                .delete_local_replica_metadata_if_unreferenced(
                    owner_key,
                    artifact.artifact_id,
                    &snapshot.path,
                )
                .map_err(crate::api::store_err)?;
        } else {
            match store.delete_snapshot(&snapshot.path) {
                Ok(()) | Err(tarit_store::StoreError::NotFound) => {}
                Err(error) => return Err(crate::api::store_err(error)),
            }
        }
    }
    Ok(removed_files)
}

/// `attempt` is the failed attempt's `created_at`, when the caller has one.
/// It is checked again under the terminal gate: if another VM has taken the
/// id meanwhile (recovery), or already holds its durable record, this attempt
/// never became durable and removes only what it published.
async fn finish_failed_boot(
    state: &AppState,
    id: Uuid,
    attempt: Option<Timestamp>,
) -> Result<(), OrchError> {
    let _terminal_gate = state.terminal_transition_gate.lock().await;
    if let Some(attempt) = attempt {
        let durable_elsewhere = match state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_vm(id)
        {
            Ok(durable) => durable.created_at != attempt,
            Err(tarit_store::StoreError::NotFound) => false,
            Err(error) => return Err(crate::api::store_err(error)),
        };
        let mut lifecycle = state
            .lifecycle
            .lock()
            .map_err(|_| OrchError::Internal("lifecycle state lock poisoned".into()))?;
        if lifecycle.get(&id).map(|l| l.record().created_at) != Some(attempt) {
            return Ok(());
        }
        if durable_elsewhere {
            lifecycle.remove(&id);
            drop(lifecycle);
            let mut cache = state
                .vm_cache
                .write()
                .map_err(|_| OrchError::Internal("vm cache".into()))?;
            if cache.get(&id).is_some_and(|vm| vm.created_at == attempt) {
                cache.remove(&id);
            }
            return Ok(());
        }
    }
    if let Some(LifecycleState::Creating { phase, .. }) = lifecycle_state(state, id)? {
        tracing::debug!(?phase, %id, "finishing failed Creating lifecycle");
    }
    start_terminal_transition(state, id, VmStatus::Error, true)?;
    finish_terminal_transition(state, id).await
}

/// Finish VM publications that are still half-done, for a shutdown that
/// leaves VMMs running. The periodic lifecycle retry has stopped by then, and
/// a VMM still running while SQLite records the VM otherwise is treated as
/// unpersisted on the next start. This only moves a publication forward to
/// `Running`, through the same steps as that retry: a step that fails stops
/// it there and is reported, and nothing is rolled back or stopped.
///
/// A publication that still needs its fleet write is left alone when a fleet
/// is configured: if the fleet write then landed and SQLite's did not, the
/// fleet would hold a revision the next start cannot reconcile. It holds the
/// terminal-transition gate, as DELETE does, so a DELETE still running
/// cannot interleave with it, and it starts no publication after `deadline`
/// (one already started may finish after it).
pub(crate) async fn finish_pending_publications(
    state: &AppState,
    deadline: tokio::time::Instant,
) -> Vec<String> {
    let _terminal_gate = state.terminal_transition_gate.lock().await;
    let pending = match state.lifecycle.lock() {
        Ok(lifecycle) => lifecycle
            .iter()
            .filter(|(_, lifecycle)| match lifecycle {
                LifecycleState::Publishing { phase, .. } => {
                    state.fleet.is_none() || !matches!(phase, PublicationPhase::NeedFleetUpdate)
                }
                _ => false,
            })
            .map(|(id, _)| *id)
            .collect::<Vec<_>>(),
        Err(_) => return vec!["lifecycle state lock poisoned".into()],
    };
    let mut failures = Vec::new();
    for id in pending {
        if tokio::time::Instant::now() >= deadline {
            failures.push(format!("VM {id} publication not started: out of time"));
            continue;
        }
        if let Err(error) = finish_publication(state, id).await {
            failures.push(format!("VM {id} publication not finished: {error}"));
        }
    }
    failures
}

/// Drive lifecycles a failed operation left part-way. `terminal_gate_held`
/// says the caller already holds `terminal_transition_gate` (shutdown does);
/// otherwise each terminal transition takes the VM's operation gate and then
/// that gate, the order DELETE takes them in, so a transition a DELETE is
/// still driving is never run twice at once.
async fn retry_pending_lifecycle(state: &AppState, terminal_gate_held: bool) -> Vec<String> {
    let states = match state.lifecycle.lock() {
        Ok(lifecycle) => lifecycle
            .iter()
            .map(|(id, lifecycle)| (*id, lifecycle.clone()))
            .collect::<Vec<_>>(),
        Err(_) => return vec!["lifecycle state lock poisoned".into()],
    };
    let mut failures = Vec::new();
    for (id, lifecycle) in states {
        let result = match lifecycle {
            LifecycleState::Publishing { .. } => finish_publication(state, id).await,
            LifecycleState::Hibernating { .. } if terminal_gate_held => {
                finish_hibernation(state, id).await
            }
            LifecycleState::Hibernating { .. } => {
                let _operation = match state.supervisor.operation_gate(id) {
                    Ok(gate) => Some(gate.lock_owned().await),
                    Err(OrchError::NotFound(_)) => None,
                    Err(error) => {
                        failures.push(format!("VM {id} hibernation gate: {error}"));
                        continue;
                    }
                };
                let _terminal_gate = state.terminal_transition_gate.lock().await;
                finish_hibernation(state, id).await
            }
            LifecycleState::Terminal { .. } if terminal_gate_held => {
                finish_terminal_transition(state, id).await
            }
            LifecycleState::Terminal { .. } => {
                let _operation = match state.supervisor.operation_gate(id) {
                    Ok(gate) => Some(gate.lock_owned().await),
                    Err(_) => None,
                };
                let _terminal_gate = state.terminal_transition_gate.lock().await;
                match lifecycle_state(state, id) {
                    Ok(Some(LifecycleState::Terminal { .. })) => {
                        finish_terminal_transition(state, id).await
                    }
                    // Whoever held the gates finished it.
                    Ok(_) => continue,
                    Err(error) => Err(error),
                }
            }
            // The shutdown sweep already holds the terminal gate and will
            // contain every runtime. Freeze an observed stop first, without
            // taking the operation gate in reverse order.
            LifecycleState::Reconciling { stopped_at, .. } if terminal_gate_held => {
                let Some(stopped_at) = stopped_at else {
                    continue;
                };
                crate::usage::meter_vm_final_at(state, id, stopped_at)
            }
            LifecycleState::Reconciling { record, .. } => {
                retry_live_reconciliation(state, &record).await
            }
            LifecycleState::Creating { .. }
            | LifecycleState::Running { .. }
            | LifecycleState::Abandoned { .. } => continue,
        };
        if let Err(error) = result {
            failures.push(format!(
                "VM {id} retained lifecycle state for retry: {error}"
            ));
        }
    }
    failures
}

async fn retry_live_reconciliation(state: &AppState, expected: &VmRecord) -> Result<(), OrchError> {
    let id = expected.id;
    // DELETE keeps this lease even after the supervisor withdraws the runtime.
    // A busy VM will be revisited on the next sweep.
    let Some(activation) = activation_gate(state, id)?.try_lock_owned() else {
        return Ok(());
    };
    let operation = match state.supervisor.operation_gate(id) {
        Ok(gate) => Some(gate.lock_owned().await),
        Err(OrchError::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    let Some(LifecycleState::Reconciling { record, stopped_at }) = lifecycle_state(state, id)?
    else {
        return Ok(());
    };
    if record.created_at != expected.created_at || record.pid != expected.pid {
        return Ok(());
    }
    let stopped_at = match (stopped_at, &operation) {
        (Some(stopped_at), _) => stopped_at,
        (None, Some(_)) => {
            if let Some(record) = observe_and_compensate_vm_status(state, &record).await? {
                return set_lifecycle_state(state, id, LifecycleState::Running { record });
            }
            let Some(LifecycleState::Reconciling {
                stopped_at: Some(stopped_at),
                ..
            }) = lifecycle_state(state, id)?
            else {
                return Err(OrchError::Internal(format!(
                    "VM {id} lost its stop observation"
                )));
            };
            stopped_at
        }
        (None, None) => {
            return Err(OrchError::NotFound(format!(
                "VM {id} has no runtime to observe"
            )))
        }
    };

    // Freeze the usage cutoff before the VMM process is killed. If the store
    // is unavailable the confirmed-stop fence remains and the next sweep
    // retries; it cannot fall back to "running" because the UDS vanished.
    crate::usage::meter_vm_final_at(state, id, stopped_at)?;
    let (_activation, _operation) = stop_under_vm_gates(state, id, activation, operation).await?;
    state.pty_registry.close_vm_sessions(id);
    let _terminal_gate = state.terminal_transition_gate.lock().await;
    start_terminal_transition(state, id, VmStatus::Stopped, true)?;
    finish_terminal_transition(state, id).await
}

fn creating_record(
    state: &AppState,
    spawn_cfg: &VmSpawnConfig,
    id: Uuid,
    owner_key: Option<String>,
    api_key_id: Option<String>,
    now: tarit_types::Timestamp,
) -> VmRecord {
    VmRecord {
        id,
        host_id: state.config.host_id.clone(),
        owner_key,
        api_key_id,
        status: VmStatus::Creating,
        revision: 1,
        startup_path: None,
        memory_mib: spawn_cfg.memory_mib,
        vcpus: spawn_cfg.vcpus,
        kernel_path: spawn_cfg.kernel_path.display().to_string(),
        rootfs_path: spawn_cfg
            .rootfs_path
            .as_ref()
            .map(|path| path.display().to_string()),
        rootfs_read_only: spawn_cfg.read_only,
        cmdline: spawn_cfg.cmdline.clone(),
        runtime_layout: Some(state.supervisor.runtime_layout_for_config(id, spawn_cfg)),
        socket_path: None,
        pid: None,
        created_at: now,
        updated_at: now,
    }
}

/// `created_at` is the attempt's own incarnation. Only a lifecycle this
/// attempt registered is failed; a VM that already held the id is left alone.
async fn fail_create_or_restore(
    state: &AppState,
    id: Uuid,
    created_at: Timestamp,
    cause: OrchError,
) -> Result<(), OrchError> {
    match lifecycle_state(state, id)? {
        Some(lifecycle) if lifecycle.record().created_at == created_at => {}
        _ => return Err(cause),
    }
    if is_shutdown_rejection(&cause) {
        return rollback_shutdown_rejected_lifecycle(state, id, None, cause).await;
    }
    match finish_failed_boot(state, id, Some(created_at)).await {
        Ok(()) => Err(cause),
        Err(cleanup) => Err(OrchError::Internal(format!(
            "{cause}; retained Creating lifecycle for terminal retry: {cleanup}"
        ))),
    }
}

/// A create whose request is refused while it is checked (an image it may not
/// use, a volume it cannot attach) never started anything, so it leaves no
/// VM behind: the caller is told the create was rejected, and a record in
/// `error` would be a VM it never got. Failures after the boot started keep
/// their `error` record, which shows what happened.
async fn reject_unstarted_create(
    state: &AppState,
    id: Uuid,
    cause: OrchError,
) -> Result<(), OrchError> {
    if lifecycle_state(state, id)?.is_none() {
        return Err(cause);
    }
    rollback_shutdown_rejected_lifecycle(state, id, None, cause).await
}

/// A DELETE/stop-all has marked a supervisor-owned lifecycle for cancellation.
/// Publication is never cancelled mid-await: the owner reaches this point only
/// after the current fleet/SQLite/cache operation has returned, then tears down
/// and durably clears ownership in terminal order.
async fn finish_cancelled_lifecycle<T>(
    state: &AppState,
    id: Uuid,
    task: &OwnedTaskControl,
    cause: OrchError,
) -> Result<T, OrchError>
where
    T: Send,
{
    let sup = Arc::clone(&state.supervisor);
    if let Err(error) = tokio::task::spawn_blocking(move || sup.stop_vm(id))
        .await
        .map_err(|error| {
            OrchError::Internal(format!("cancelled lifecycle teardown join: {error}"))
        })?
    {
        return Err(OrchError::Internal(format!(
            "{cause}; cancelled lifecycle teardown retained resources: {error}"
        )));
    }

    let terminal_result = match lifecycle_state(state, id)? {
        None => Ok(()),
        Some(LifecycleState::Terminal { .. }) => finish_terminal_transition(state, id)
            .await
            .map_err(|error| {
                OrchError::Internal(format!(
                    "{cause}; cancelled lifecycle terminal retry retained ownership: {error}"
                ))
            }),
        Some(_) => {
            start_terminal_transition(state, id, VmStatus::Stopped, true)?;
            finish_terminal_transition(state, id)
                .await
                .map_err(|error| {
                    OrchError::Internal(format!(
                        "{cause}; cancelled lifecycle terminal transition retained ownership: {error}"
                    ))
                })
        }
    };
    terminal_result?;
    task.mark_terminal_converged();
    Err(cause)
}

/// A lifecycle step that was cancelled under the request waiting on it.
/// During shutdown the request can be sent again, to this node once it is
/// back or to another: 429 with a retry hint. Otherwise the VM was deleted
/// or stopped under it, and asking again cannot succeed: it answers as every
/// later request will, that the VM is gone. A wake racing a delete used to
/// get 429, which told clients to back off and retry a VM that no longer
/// existed.
fn lifecycle_cancelled_error(state: &AppState, id: Uuid) -> OrchError {
    if state.supervisor.is_shutting_down() {
        OrchError::Overloaded {
            message: "VM lifecycle cancelled by shutdown".into(),
            retry_after_secs: 1,
        }
    } else {
        OrchError::NotFound(format!(
            "vm {id} was deleted while this request was waiting for it"
        ))
    }
}

async fn cancel_unstarted_lifecycle<T>(
    state: &AppState,
    id: Uuid,
    ticket: &crate::supervisor::BootTicket,
    task: &OwnedTaskControl,
    cause: OrchError,
) -> Result<T, OrchError>
where
    T: Send,
{
    state.supervisor.abort_unstarted_boot(ticket).await;
    finish_cancelled_lifecycle(state, id, task, cause).await
}

/// The caller awaits only this result channel. The worker is registered with
/// the supervisor before spawning, so dropping an API or peer-RPC future cannot
/// cancel an in-flight fleet, SQLite, cache, or VMM operation.
async fn run_supervised_lifecycle<T, F, Fut>(
    state: &AppState,
    id: Uuid,
    operation: F,
) -> Result<T, OrchError>
where
    T: Send + 'static,
    F: FnOnce(Arc<OwnedTaskControl>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, OrchError>> + Send + 'static,
{
    state
        .supervisor
        .run_owned_task(id, SpawnPurpose::Live, operation)
        .await
}

pub(crate) const NODE_CORDONED: &str = "this node is cordoned; new VMs are placed on other nodes";

#[cfg(test)]
pub(crate) async fn create_local(
    state: &AppState,
    req: &CreateVmRequest,
) -> Result<VmRecord, OrchError> {
    let (vm, _) = create_local_with_handover(state, req).await?;
    Ok(vm.record)
}

/// Create a VM on THIS node exactly once: a warm-pool hand-out if available,
/// else reserve a concurrency slot and cold-boot. Returns `Conflict` when the
/// local host is at capacity — the caller (public create) orchestrates cluster
/// spill; the internal create just reports back so the placer tries another
/// peer. Writes the local store and the fleet ownership map on success.
///
/// Returns the VM with its labels, and what its hook left for its create, if
/// the VM comes from a warm class with `handover`.
pub(crate) async fn create_local_with_handover(
    state: &AppState,
    req: &CreateVmRequest,
) -> Result<(LabelledVm, Option<Handover>), OrchError> {
    // Reported as capacity, so a local create spills to peers and a peer that
    // raced the cordon tries its next candidate.
    if state.supervisor.is_cordoned() {
        return Err(OrchError::Overloaded {
            message: NODE_CORDONED.into(),
            retry_after_secs: 1,
        });
    }
    let id = req.id.unwrap_or_else(Uuid::new_v4);
    let state = state.clone();
    let req = req.clone();
    let worker_state = state.clone();
    let idle_timeout_secs = req.idle_timeout_secs;
    if let Some(secs) = idle_timeout_secs {
        crate::idle::validate_idle_timeout(secs)?;
    }
    let volumes = req.volumes.clone();
    crate::volume_mounts::validate(&volumes)?;
    if crate::volume_mounts::has_root(&volumes) {
        if req.image.is_some() || req.rootfs_path.is_some() {
            return Err(OrchError::BadRequest(
                "a boot volume replaces image and rootfs_path".into(),
            ));
        }
        if state.config.image_admission_policy.require_signature || state.config.rootfs_read_only {
            return Err(OrchError::Unprocessable(
                "this node requires an immutable boot image".into(),
            ));
        }
    }
    let recorded = req.record;
    let labels = req.labels.clone();
    crate::labels::validate(&labels)?;
    let secrets = req.secrets.clone();
    let env = req.env.clone();
    crate::vm_env::validate(&env)?;
    let egress_exit = req.egress_exit.clone();
    let exit_address = egress_exit
        .as_deref()
        .map(|exit| crate::egress_exits::address(&state, exit))
        .transpose()?;
    let egress = req.egress.clone();
    if let Some(policy) = &egress {
        crate::egress_names::normalize_declared(&policy.allowlist)?;
    }
    let mut settings = CreateSettings {
        egress,
        idle_timeout_secs,
        secrets,
        egress_exit,
        env,
        labels,
        recorded,
        volumes,
    };
    // Everything a create sets up runs in the supervisor-owned worker, which
    // a caller that goes away cannot cancel: the VM is returned with all of
    // it, or removed by the worker. A delete or shutdown during setup
    // cancels the worker, which then removes the VM itself.
    run_supervised_lifecycle(&state, id, move |task| async move {
        // The exit is the network's from its first packet: recorded before
        // the VM boots, so its TAP is set up with the exit's NAT rule. A
        // create with an exit is never served from the warm pool, whose VMs
        // already have a network. A reused id starts on the default,
        // whatever an earlier VM chose.
        let prepare_state = worker_state.clone();
        tokio::task::spawn_blocking(move || {
            crate::egress_exits::prepare_create(&prepare_state, id, exit_address)
        })
        .await
        .map_err(|error| OrchError::Internal(format!("join: {error}")))??;
        // A crash between boot and the end of setup leaves a VM without what
        // was asked for. The record of the create names it, and startup
        // removes it. It is written before the VM's own record, under the id
        // the VM gets: a warm VM has its own, `id` is that of a cold boot.
        let durable = settings.any();
        let journaled_cold = std::sync::atomic::AtomicBool::new(false);
        let created =
            create_local_owned(&worker_state, &req, id, durable, &journaled_cold, &task).await;
        let (record, handover) = match created {
            Ok((record, egress_is_set, handover)) => {
                if egress_is_set {
                    settings.egress = None;
                }
                (record, handover)
            }
            Err(error) => {
                crate::egress_exits::abandon_create(&worker_state, id);
                if journaled_cold.load(std::sync::atomic::Ordering::Acquire)
                    && !crate::egress_exits::is_live_here(&worker_state, id)
                {
                    log_clear_pending_setup(&worker_state, id);
                }
                return Err(error);
            }
        };
        create_published_failpoint(record.id).await;
        let result = match apply_create_settings(&worker_state, &record, settings, &task).await {
            Ok(labels) => {
                let record = record.clone();
                Ok((LabelledVm { record, labels }, handover))
            }
            Err(error) => {
                tracing::warn!(vm = %record.id, %error,
                    "removing a new VM whose requested settings could not be applied");
                finish_cancelled_lifecycle(&worker_state, record.id, &task, error).await
            }
        };
        // A VM whose removal did not finish keeps its record, for startup.
        if durable {
            if result.is_ok() {
                if let Err(error) = clear_pending_setups(&worker_state, &[record.id]) {
                    // A successful response must not leave a restart cleanup
                    // marker that would destroy the VM we handed to the caller.
                    return finish_cancelled_lifecycle(&worker_state, record.id, &task, error)
                        .await;
                }
            } else if !crate::egress_exits::is_live_here(&worker_state, record.id) {
                log_clear_pending_setup(&worker_state, record.id);
            }
        }
        result
    })
    .await
}

fn begin_create_operation(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    journal_pending_setups(state, &[id])
}

/// Mark the entire group before any of its runtimes can become visible.
pub(crate) fn journal_pending_setups(state: &AppState, ids: &[Uuid]) -> Result<(), OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .begin_create_operations(ids, Timestamp::now())
        .map_err(crate::api::store_err)
}

pub(crate) fn clear_pending_setups(state: &AppState, ids: &[Uuid]) -> Result<(), OrchError> {
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::JournalClear) {
        return Err(OrchError::Internal("injected journal write failure".into()));
    }
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .finish_create_operations(ids)
        .map_err(crate::api::store_err)
}

pub(crate) fn log_clear_pending_setup(state: &AppState, id: Uuid) {
    if let Err(error) = clear_pending_setups(state, &[id]) {
        tracing::warn!(vm = %id, %error, "could not clear a pending VM setup");
    }
}

/// Before serving traffic, remove VMs left behind by a create or a batch fork
/// which never committed its setup. Failure must not admit traffic to them.
pub(crate) async fn remove_interrupted_setups(state: &AppState) -> Result<(), OrchError> {
    let pending = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_create_operations()
        .map_err(crate::api::store_err)?;
    for id in pending {
        if crate::egress_exits::is_live_here(state, id) {
            match stop_local(state, id).await {
                Ok(()) | Err(OrchError::NotFound(_)) => {
                    tracing::warn!(vm = %id, "removed a VM whose setup was interrupted")
                }
                Err(error) => return Err(error),
            }
        }
        clear_pending_setups(state, &[id])?;
    }

    // Children are removed first, so they cannot keep using a capture we
    // are about to discard. If capture failed before publication, it is
    // already absent; the ordinary orphan sweep handles unindexed files.
    let captures = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_batch_fork_captures()
        .map_err(crate::api::store_err)?;
    for (id, owner) in captures {
        match discard_snapshot_local(state, &owner, id).await {
            Ok(()) | Err(OrchError::NotFound(_)) => {}
            // A failed child holds its reference until it is deleted. Keep
            // the capture and its entry for a later start.
            Err(OrchError::SnapshotReferenced(reason)) => {
                tracing::warn!(snapshot = %id, %reason, "kept an interrupted fork's snapshot");
                continue;
            }
            Err(error) => return Err(error),
        }
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .finish_batch_fork(&[], id)
            .map_err(crate::api::store_err)?;
    }
    Ok(())
}

impl CreateSettings {
    /// Whether the create asks for anything beyond the VM itself.
    fn any(&self) -> bool {
        self.egress.is_some()
            || self.idle_timeout_secs.is_some()
            || !self.secrets.is_empty()
            || self.egress_exit.is_some()
            || !self.env.is_empty()
            || !self.labels.is_empty()
            || self.recorded
            || !self.volumes.is_empty()
    }
}

/// What a create sets up once its VM runs.
struct CreateSettings {
    egress: Option<EgressUpdateRequest>,
    idle_timeout_secs: Option<u64>,
    secrets: Vec<String>,
    egress_exit: Option<String>,
    env: std::collections::BTreeMap<String, String>,
    labels: std::collections::BTreeMap<String, String>,
    recorded: bool,
    volumes: Vec<tarit_types::VmVolumeAttachmentRequest>,
}

/// Apply a new VM's settings, in the create's owned worker. The policies
/// live on the node that runs the VM, which is this one whether the request
/// arrived here or was placed here by a peer. A failure, or a delete or
/// shutdown that cancels the worker, returns the error and the caller
/// removes the VM: all or nothing, like a create-time egress policy.
/// Returns the labels stored for the VM.
async fn apply_create_settings(
    state: &AppState,
    record: &VmRecord,
    settings: CreateSettings,
    task: &OwnedTaskControl,
) -> Result<Labels, OrchError> {
    let mut labels = Labels::new();
    let still_wanted = || {
        if task.is_cancelled() {
            Err(lifecycle_cancelled_error(state, record.id))
        } else {
            Ok(())
        }
    };
    still_wanted()?;
    if let Some(policy) = settings.egress {
        egress_local(state, record.id, policy.allowlist, policy.allow_existing).await?;
    }
    still_wanted()?;
    let Some(owner) = record.owner_key.as_deref() else {
        if !settings.secrets.is_empty() {
            return Err(OrchError::BadRequest(
                "an admin-owned VM has no tenant secrets".into(),
            ));
        }
        crate::volume_mounts::mount_all(state, record, &settings.volumes).await?;
        return Ok(labels);
    };
    if let Some(secs) = settings.idle_timeout_secs {
        set_idle_timeout_local(state, record.id, owner, Some(secs))?;
    }
    if !settings.secrets.is_empty() {
        still_wanted()?;
        crate::vault::bind(state, record.id, owner, &settings.secrets).await?;
    }
    if let Some(exit) = settings.egress_exit.as_deref() {
        still_wanted()?;
        crate::egress_exits::set(state, record.id, owner, Some(exit)).await?;
    }
    if !settings.env.is_empty() {
        crate::vm_env::set(state, record, &settings.env).await?;
    }
    if !settings.labels.is_empty() {
        labels = crate::labels::set(state, record.id, owner, &settings.labels).await?;
    }
    if settings.recorded {
        crate::recordings::set_policy(state, record.id, owner, Some(false))?;
    }
    still_wanted()?;
    crate::volume_mounts::mount_all(state, record, &settings.volumes).await?;
    still_wanted()?;
    Ok(labels)
}

/// The VM's idle timeout in seconds, if it has one.
pub(crate) fn idle_timeout_local(
    state: &AppState,
    id: Uuid,
    owner_key: &str,
) -> Result<Option<u64>, OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_idle_timeout(owner_key, id)
        .map_err(crate::api::store_err)
}

/// Set or clear the VM's idle timeout. Setting it counts as use, so the VM
/// gets a full timeout from now.
pub(crate) fn set_idle_timeout_local(
    state: &AppState,
    id: Uuid,
    owner_key: &str,
    idle_timeout_secs: Option<u64>,
) -> Result<(), OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .set_idle_timeout(owner_key, id, idle_timeout_secs, Timestamp::now())
        .map_err(crate::api::store_err)?;
    state.activity.touch(id);
    Ok(())
}

/// Why no VM of the warm pool can serve `req`, whichever VMs wait in it.
fn never_from_warm_pool(state: &AppState, req: &CreateVmRequest) -> Option<&'static str> {
    if !state.config.warm_pool.enabled {
        Some("this node keeps no warm pool")
    } else if req.id.is_some() {
        Some("a warm VM has its id already; leave out `id`")
    } else if !req.volumes.is_empty() {
        Some("a warm VM cannot be given volumes")
    } else if req.egress_exit.is_some() {
        Some("a warm VM has its network already; leave out `egress_exit`")
    } else {
        None
    }
}

/// Refuse a create with `warm_only` that needs no look at the pool to be
/// refused: whichever VMs wait in it, none can be handed to this one.
pub(crate) fn refuse_hopeless_warm_only(
    state: &AppState,
    req: &CreateVmRequest,
) -> Result<(), OrchError> {
    let reason = match never_from_warm_pool(state, req) {
        Some(reason) => reason,
        None if state.supervisor.is_cordoned() => "this node is cordoned",
        None => return Ok(()),
    };
    Err(OrchError::NoWarmVm(reason.into()))
}

/// Why a create that the pool could serve finds no VM for `spec` in it.
fn no_warm_vm(state: &AppState, spec: &VmSpawnConfig) -> OrchError {
    let classes = &state.config.warm_pool.classes;
    let kept = classes
        .iter()
        .any(|class| VmSpawnConfig::from_warm_class(&state.config, class) == *spec)
        || state.supervisor.learned_warm_class(spec).is_some();
    OrchError::NoWarmVm(
        if !kept {
            "this node keeps no warm VMs of this shape"
        } else if state.supervisor.restores_failing(spec) {
            "the last warm VM of this shape failed to start"
        } else {
            "every warm VM of this shape is taken or still being prepared"
        }
        .into(),
    )
}

/// The spawn configuration a warm VM must have to serve `req`, or `None` when
/// the pool can't serve it. A request naming a registered image is matched by
/// the rootfs that image resolves to, after the same admission check a cold
/// start makes, so a pool class built from the image serves it. A request
/// that fails to resolve skips the pool; the cold path resolves it again and
/// rejects the create with the error. With `warm_only` there is no cold path,
/// and the error is returned here.
async fn warm_pool_spawn_config(
    state: &AppState,
    req: &CreateVmRequest,
) -> Result<Option<VmSpawnConfig>, OrchError> {
    if never_from_warm_pool(state, req).is_some() {
        return Ok(None);
    }
    if req.image.is_none() {
        let spec = VmSpawnConfig::from_defaults(&state.config, req);
        // A raw path in a create request cannot introduce a shared base.
        // Only the node default and explicit operator classes can supply one.
        let configured = spec.rootfs_path.as_ref().is_some_and(|path| {
            path == &state.config.rootfs
                || state
                    .config
                    .warm_pool
                    .classes
                    .iter()
                    .any(|class| class.rootfs.as_ref() == Some(path))
        });
        return Ok(configured.then_some(spec));
    }
    match image::resolve_request_image(&state.store, req, &state.config.image_admission_policy)
        .await
    {
        Ok(resolved) => Ok(Some(VmSpawnConfig::from_defaults(&state.config, &resolved))),
        Err(error) if req.warm_only => Err(error),
        Err(_) => Ok(None),
    }
}

/// Whether the warm class here that serves `req` requires the post-fork hook.
pub(crate) async fn warm_class_requires_hook(state: &AppState, req: &CreateVmRequest) -> bool {
    let classes = &state.config.warm_pool.classes;
    if !classes.iter().any(|class| class.require_post_fork_hook) {
        return false;
    }
    match warm_pool_spawn_config(state, req).await {
        Ok(Some(spec)) => classes.iter().any(|class| {
            class.require_post_fork_hook
                && VmSpawnConfig::from_warm_class(&state.config, class) == spec
        }),
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Keep warm VMs for the shape of a pool-eligible create that no configured
/// class covers, or note fresh demand for one already learned.
fn learn_warm_class(state: &AppState, spec: &VmSpawnConfig) {
    if state.supervisor.note_learned_demand(spec) {
        return;
    }
    let prewarm = spec.rootfs_path.as_ref().and_then(|path| {
        state
            .store
            .lock()
            .ok()?
            .get_image_by_rootfs_path(&path.display().to_string())
            .ok()
            .flatten()
            .filter(|image| image.operator_base)
            .and_then(|image| image.prewarm)
    });
    if let Some(class) = crate::warmpool::learnable_class(&state.config, spec, prewarm) {
        state.supervisor.learn_warm_class(
            spec.clone(),
            class,
            state.config.warm_pool.learn.max_classes,
        );
    }
}

/// How many golden clones a create restores on demand before cold-booting.
const ON_DEMAND_WARM_RESTORES: usize = 3;

/// What an on-demand restore into the warm pool came to.
enum OnDemandRestore {
    /// A clone is in the pool; claim again.
    Restored,
    /// The host is full. Waiting for capacity and restoring then beats a
    /// cold boot, which needs the same capacity and starts slower.
    AtCapacity(OrchError),
    /// No restore class or golden for the shape, or the restore failed.
    Unavailable,
}

/// Restore one clone of the golden snapshot of the restore warm class whose
/// VMs `spec` describes into the pool.
async fn restore_warm_on_demand(state: &AppState, spec: &VmSpawnConfig) -> OnDemandRestore {
    #[cfg(test)]
    {
        if take_lifecycle_fault(state, LifecycleFault::OnDemandRestored) {
            let seeded = state
                .supervisor
                .seed_warm_for_test(Uuid::new_v4(), spec.clone());
            seeded.unwrap();
            return OnDemandRestore::Restored;
        }
        if take_lifecycle_fault(state, LifecycleFault::OnDemandAtCapacity) {
            return OnDemandRestore::AtCapacity(OrchError::Overloaded {
                message: "injected: the host is full".into(),
                retry_after_secs: 1,
            });
        }
    }
    let Some(class) = state
        .config
        .warm_pool
        .classes
        .iter()
        .find(|class| {
            class.restore && VmSpawnConfig::from_warm_class(&state.config, class) == *spec
        })
        .cloned()
        .or_else(|| state.supervisor.learned_warm_class(spec))
    else {
        return OnDemandRestore::Unavailable;
    };
    // The last clone failed. This one would most likely fail the same way, and
    // the create would wait for that before its cold boot. The refill keeps
    // trying, and its first clone that restores ends this.
    if state.supervisor.restores_failing(spec) {
        return OnDemandRestore::Unavailable;
    }
    let Some(bundle) = state.supervisor.golden(spec) else {
        return OnDemandRestore::Unavailable;
    };
    let supervisor = Arc::clone(&state.supervisor);
    let require_post_fork_hook = class.require_post_fork_hook;
    // Not from a blocking thread: the restore needs one itself, and enough
    // creates that each held one while waiting for another would never end.
    match supervisor.spawn_warm_restore(class, bundle, false).await {
        Ok(()) => OnDemandRestore::Restored,
        Err(error @ OrchError::HostCapacity { .. }) => OnDemandRestore::AtCapacity(error),
        Err(error) => {
            tracing::warn!(
                %error,
                vcpus = spec.vcpus,
                memory_mib = spec.memory_mib,
                require_post_fork_hook,
                "on-demand warm restore failed"
            );
            OnDemandRestore::Unavailable
        }
    }
}

/// The list a create asks for, if a warm VM can have it in force when it is
/// handed over: addresses only. Host names are resolved, and `allow_existing`
/// is set, once the VM runs, as is anything an admin-owned VM is refused.
fn egress_at_handover(req: &CreateVmRequest) -> Result<Option<Vec<String>>, OrchError> {
    let Some(policy) = req.egress.as_ref().filter(|policy| !policy.allow_existing) else {
        return Ok(None);
    };
    let allowlist = crate::egress_names::normalize_declared(&policy.allowlist)?;
    let addresses_only = crate::egress_names::domain_rules(&allowlist).is_empty();
    Ok((addresses_only && req.owner_key.is_some()).then_some(allowlist))
}

/// Returns the VM, whether the egress policy the create asks for is set
/// already, and what the VM's hook left for the create. `journaled_cold` tells
/// that `id` is in the create journal, which only a cold boot puts there.
async fn create_local_owned(
    state: &AppState,
    req: &CreateVmRequest,
    id: Uuid,
    durable_setup: bool,
    journaled_cold: &std::sync::atomic::AtomicBool,
    task: &OwnedTaskControl,
) -> Result<(VmRecord, bool, Option<Handover>), OrchError> {
    let now = Timestamp::now();
    tarit_proto::MemoryConfig {
        size_mib: req.memory_mib,
        boot_size_mib: req.boot_memory_mib,
    }
    .size_bytes()
    .map_err(|e| OrchError::BadRequest(e.to_string()))?;
    let unverified_cfg = VmSpawnConfig::from_defaults(&state.config, req);

    if let Some(warm_cfg) = warm_pool_spawn_config(state, req).await? {
        if req.warm_only {
            // Keeps a learned class, but never starts one: that boots VMs.
            state.supervisor.note_learned_demand(&warm_cfg);
        } else {
            learn_warm_class(state, &warm_cfg);
        }
        let egress = egress_at_handover(req)?;
        // A create that finds the pool empty restores a clone of the class's
        // golden into it and claims again, so a burst larger than the pool
        // is served at restore speed. A concurrent create may claim that
        // clone first, hence the retries before the cold boot.
        let mut restores = 0;
        let mut timer = crate::supervisor::PhaseTimer::start();
        loop {
            let lifecycle_id = Arc::new(std::sync::Mutex::new(id));
            let publication_state = state.clone();
            let publication_cfg = warm_cfg.clone();
            let owner_key = req.owner_key.clone();
            let api_key_id = req.api_key_id.clone();
            let registration_state = state.clone();
            let registration_cfg = warm_cfg.clone();
            let registration_owner = req.owner_key.clone();
            let registration_api_key = req.api_key_id.clone();
            let registration_lifecycle_id = Arc::clone(&lifecycle_id);
            let registration_egress = egress.clone();
            let egress_is_set = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let registration_egress_is_set = Arc::clone(&egress_is_set);
            let taken = state
                .supervisor
                .take_warm_with_publication(
                    &warm_cfg,
                    task,
                    move |warm_id| {
                        let registration_state = registration_state.clone();
                        let mut record = creating_record(
                            &registration_state,
                            &registration_cfg,
                            warm_id,
                            registration_owner,
                            registration_api_key,
                            now,
                        );
                        record.startup_path = Some(VmStartupPath::Warm);
                        async move {
                            *registration_lifecycle_id.lock().map_err(|_| {
                                OrchError::Internal("warm lifecycle id lock poisoned".into())
                            })? = warm_id;
                            // First, while the VM is still the pool's.
                            let supervisor = Arc::clone(&registration_state.supervisor);
                            let wanted = registration_egress.clone().unwrap_or_default();
                            let in_force = tokio::task::spawn_blocking(move || {
                                supervisor.fit_warm_egress(warm_id, &wanted)
                            })
                            .await
                            .map_err(|error| {
                                OrchError::Internal(format!("warm egress task: {error}"))
                            })??;
                            let egress = registration_egress.filter(|_| in_force);
                            if durable_setup {
                                // Journal the selected id before its Creating
                                // row or fleet ownership becomes visible.
                                begin_create_operation(&registration_state, warm_id)?;
                            }
                            let result = register_warm_creating_record(
                                &registration_state,
                                record,
                                egress.as_deref(),
                            )
                            .await;
                            registration_egress_is_set
                                .store(egress.is_some(), std::sync::atomic::Ordering::Release);
                            if durable_setup
                                && result.is_err()
                                && !crate::egress_exits::is_live_here(&registration_state, warm_id)
                            {
                                if let Err(error) =
                                    clear_pending_setups(&registration_state, &[warm_id])
                                {
                                    // Given to a later create, the VM would
                                    // be removed by the next start for this
                                    // entry.
                                    tracing::warn!(vm = %warm_id, %error,
                                        "could not clear a pending VM setup; retiring its warm VM");
                                    registration_state.supervisor.retire_warm(warm_id);
                                }
                            }
                            result
                        }
                    },
                    move |id, pid, socket_path| {
                        let mut record = running_record(
                            &publication_state,
                            &publication_cfg,
                            id,
                            pid,
                            &socket_path,
                            owner_key,
                            api_key_id,
                            now,
                        );
                        record.startup_path = Some(VmStartupPath::Warm);
                        async move {
                            publish_running_record(&publication_state, record.clone()).await?;
                            Ok(record)
                        }
                    },
                )
                .await;
            timer.mark("claim");
            match taken? {
                WarmClaimOutcome::Published(record, handover) => {
                    timer.log("create", record.id);
                    if task.is_cancelled() {
                        return finish_cancelled_lifecycle(
                            state,
                            record.id,
                            task,
                            lifecycle_cancelled_error(state, record.id),
                        )
                        .await;
                    }
                    mark_running(state, record.clone())?;
                    let id = record.id;
                    tracing::info!(id = %id, host = %state.config.host_id, "create: warm pool");
                    let egress_is_set = egress_is_set.load(std::sync::atomic::Ordering::Acquire);
                    return Ok((record, egress_is_set, handover));
                }
                WarmClaimOutcome::NoMatch if req.warm_only => {
                    return Err(no_warm_vm(state, &warm_cfg));
                }
                WarmClaimOutcome::NoMatch => {
                    if restores < ON_DEMAND_WARM_RESTORES && !task.is_cancelled() {
                        let restored = restore_warm_on_demand(state, &warm_cfg).await;
                        timer.mark("restore");
                        match restored {
                            OnDemandRestore::Restored => {
                                restores += 1;
                                continue;
                            }
                            // Nothing is registered for this create yet, so
                            // the admission loop can retry it from scratch.
                            OnDemandRestore::AtCapacity(error) => return Err(error),
                            OnDemandRestore::Unavailable => {}
                        }
                    }
                    break;
                }
                WarmClaimOutcome::PreRuntimeFailure(error) => {
                    if task.is_cancelled() {
                        let lifecycle_id = *lifecycle_id.lock().map_err(|_| {
                            OrchError::Internal("warm lifecycle id lock poisoned".into())
                        })?;
                        return finish_cancelled_lifecycle(state, lifecycle_id, task, error).await;
                    }
                    return Err(error);
                }
                WarmClaimOutcome::RetainedPublicationFailure(error) => {
                    // The retry of the publication knows nothing of what this
                    // create asked for (labels, environment, volumes). Its
                    // caller is told that it failed, so the VM goes.
                    if durable_setup || task.is_cancelled() {
                        let lifecycle_id = *lifecycle_id.lock().map_err(|_| {
                            OrchError::Internal("warm lifecycle id lock poisoned".into())
                        })?;
                        let failed =
                            finish_cancelled_lifecycle(state, lifecycle_id, task, error).await;
                        if durable_setup && !crate::egress_exits::is_live_here(state, lifecycle_id)
                        {
                            log_clear_pending_setup(state, lifecycle_id);
                        }
                        return failed;
                    }
                    return Err(error);
                }
            }
        }
    }

    if req.warm_only {
        return Err(no_warm_vm(state, &unverified_cfg));
    }

    let mut initial_record = creating_record(
        state,
        &unverified_cfg,
        id,
        req.owner_key.clone(),
        req.api_key_id.clone(),
        now,
    );
    initial_record.startup_path = Some(VmStartupPath::Cold);
    if durable_setup {
        begin_create_operation(state, id)?;
        journaled_cold.store(true, std::sync::atomic::Ordering::Release);
    }
    let creating_state = state.clone();
    let registration_record = initial_record.clone();
    let ticket =
        state
            .supervisor
            .begin_boot_with_registration(
                id,
                crate::supervisor::SpawnPurpose::Live,
                unverified_cfg.resource_shape(),
                move || async move {
                    register_creating_record(&creating_state, registration_record).await
                },
            )
            .await;
    let ticket = match ticket {
        Ok(ticket) => ticket,
        Err(error) => {
            fail_create_or_restore(state, id, now, error).await?;
            unreachable!("failed lifecycle helper always returns an error")
        }
    };
    let boot = ticket.identity();
    task.attach_boot(boot.clone());
    if task.is_cancelled() {
        return cancel_unstarted_lifecycle(
            state,
            id,
            &ticket,
            task,
            lifecycle_cancelled_error(state, id),
        )
        .await;
    }
    let resolved_request =
        image::resolve_request_image(&state.store, req, &state.config.image_admission_policy).await;
    let req = match resolved_request {
        Ok(req) => req,
        Err(error) => {
            state.supervisor.abort_unstarted_boot(&ticket).await;
            reject_unstarted_create(state, id, error).await?;
            unreachable!("failed lifecycle helper always returns an error")
        }
    };
    let mut spawn_cfg = VmSpawnConfig::from_defaults(&state.config, &req);
    spawn_cfg.data_volumes = match bind_requested_vm_volumes(state, &req, id).await {
        Ok(volumes) => volumes,
        Err(error) => {
            state.supervisor.abort_unstarted_boot(&ticket).await;
            reject_unstarted_create(state, id, error).await?;
            unreachable!("failed lifecycle helper always returns an error")
        }
    };
    let mut record = creating_record(
        state,
        &spawn_cfg,
        id,
        req.owner_key.clone(),
        req.api_key_id.clone(),
        now,
    );
    record.startup_path = Some(VmStartupPath::Cold);
    if let Err(error) = update_creating_record(state, record.clone()).await {
        state.supervisor.abort_unstarted_boot(&ticket).await;
        fail_create_or_restore(state, id, now, error).await?;
        unreachable!("failed lifecycle helper always returns an error")
    }
    if task.is_cancelled() {
        return cancel_unstarted_lifecycle(
            state,
            id,
            &ticket,
            task,
            lifecycle_cancelled_error(state, id),
        )
        .await;
    }
    let sup = Arc::clone(&state.supervisor);
    let cfg = spawn_cfg.clone();
    let booted = tokio::task::spawn_blocking(move || sup.spawn_vm(ticket, cfg)).await;
    let booted = match booted {
        Err(error) => {
            let error =
                state
                    .supervisor
                    .cleanup_boot_join_failure(&boot, "create boot task", error);
            if task.is_cancelled() {
                return finish_cancelled_lifecycle(state, id, task, error).await;
            }
            if state.supervisor.has_retained_boot(id) {
                return Err(error);
            }
            fail_create_or_restore(state, id, now, error).await?;
            unreachable!("failed lifecycle helper always returns an error")
        }
        Ok(Ok(booted)) => booted,
        Ok(Err(error)) => {
            if task.is_cancelled() {
                return finish_cancelled_lifecycle(state, id, task, error).await;
            }
            if state.supervisor.has_retained_boot(id) {
                return Err(error);
            }
            fail_create_or_restore(state, id, now, error).await?;
            unreachable!("failed lifecycle helper always returns an error")
        }
    };
    if task.is_cancelled() {
        let cause = state.supervisor.discard_booted_vm(booted);
        return finish_cancelled_lifecycle(state, id, task, cause).await;
    }
    let publication_state = state.clone();
    let publication_record = record.clone();
    let record = match state
        .supervisor
        .publish_running_with(booted, move |pid, socket_path| {
            let mut record = publication_record;
            record.status = VmStatus::Running;
            record.startup_path = Some(VmStartupPath::Cold);
            record.pid = Some(pid);
            record.socket_path = Some(socket_path.display().to_string());
            record.updated_at = Timestamp::now();
            async move {
                publish_running_record(&publication_state, record.clone()).await?;
                Ok(record)
            }
        })
        .await
    {
        Ok(record) => record,
        Err(error) => {
            if is_shutdown_rejection(&error) {
                rollback_shutdown_rejected_lifecycle(state, id, Some(task), error).await?;
                unreachable!("shutdown lifecycle rollback always returns an error")
            }
            // As for a warm VM: no VM without what its create asked for.
            if durable_setup || task.is_cancelled() {
                return finish_cancelled_lifecycle(state, id, task, error).await;
            }
            return Err(error);
        }
    };
    if task.is_cancelled() {
        return finish_cancelled_lifecycle(state, id, task, lifecycle_cancelled_error(state, id))
            .await;
    }
    mark_running(state, record.clone())?;
    tracing::info!(id = %id, host = %state.config.host_id, "create: cold start");
    Ok((record, false, None))
}

pub(crate) async fn bind_requested_vm_volumes(
    state: &AppState,
    request: &CreateVmRequest,
    vm_id: Uuid,
) -> Result<Vec<VmDataVolumeConfig>, OrchError> {
    if request.volumes.len() > 15 {
        return Err(OrchError::BadRequest(
            "a VM supports at most 15 persistent data volumes".into(),
        ));
    }
    let owner_key = request.owner_key.as_deref().ok_or_else(|| {
        OrchError::Internal(format!("VM {vm_id} volume request has no tenant owner"))
    })?;
    let mut seen = std::collections::HashSet::new();
    let mut bindings = Vec::with_capacity(request.volumes.len());
    let mut spawn = Vec::with_capacity(request.volumes.len());
    for (index, requested) in request.volumes.iter().enumerate() {
        if !seen.insert(requested.volume_id) {
            return Err(OrchError::BadRequest(format!(
                "volume {} is attached more than once",
                requested.volume_id
            )));
        }
        let volume = if let Some(fleet) = &state.fleet {
            crate::cluster::fleet_lookup(
                "fleet get_volume",
                fleet.get_volume(owner_key, requested.volume_id),
            )
            .await?
            .map_err(crate::api::volume_fleet_err)?
        } else {
            state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                .get_volume(owner_key, requested.volume_id)
                .map_err(crate::api::store_err)?
        };
        let target = crate::volume_provider::placement_target(&state.config, &volume)?;
        if target
            .as_deref()
            .is_some_and(|host| host != state.config.host_id)
        {
            return Err(OrchError::Conflict(format!(
                "volume {} is pinned to another host",
                requested.volume_id
            )));
        }
        if state.fleet.is_some() {
            state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                .insert_volume(&volume)
                .map_err(crate::api::store_err)?;
        }
        let read_only = requested.mode == VolumeAttachmentMode::ReadOnly;
        let record = VmVolumeAttachmentRecord {
            vm_id,
            volume_id: volume.id,
            device_index: u8::try_from(index).map_err(|_| {
                OrchError::BadRequest("persistent volume device index overflow".into())
            })?,
            owner_key: owner_key.to_string(),
            mode: requested.mode,
            volume_generation: volume.generation,
            created_at: Timestamp::now(),
            backing_key: volume.backing_key,
        };
        bindings.push(record);
        spawn.push(VmDataVolumeConfig {
            id: volume.id,
            provider: volume.provider.clone(),
            size_bytes: volume.size_bytes,
            read_only,
            generation: volume.generation,
            backing_key: volume.backing_key,
        });
    }
    if let Some(fleet) = &state.fleet {
        fleet
            .bind_vm_volumes(&bindings)
            .await
            .map_err(crate::api::volume_fleet_err)?;
    }
    let local_result = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .bind_vm_volumes(&bindings, state.fleet.is_none())
        .map_err(crate::api::store_err);
    if let Err(error) = local_result {
        if let Some(fleet) = &state.fleet {
            if let Err(rollback) = fleet.unbind_vm_volumes(owner_key, vm_id).await {
                return Err(OrchError::Internal(format!(
                    "{error}; failed to roll back fleet volume fence: {rollback}"
                )));
            }
        }
        return Err(error);
    }
    Ok(spawn)
}

async fn attached_volume_spawn_config(
    state: &AppState,
    owner_key: &str,
    vm_id: Uuid,
) -> Result<Vec<VmDataVolumeConfig>, OrchError> {
    let attachments = if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup(
            "fleet list_vm_volume_attachments",
            fleet.list_vm_volume_attachments(owner_key, vm_id),
        )
        .await?
        .map_err(crate::api::volume_fleet_err)?
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .list_vm_volume_attachments(owner_key, vm_id)
            .map_err(crate::api::store_err)?
    };
    let mut spawn = Vec::with_capacity(attachments.len());
    for attachment in &attachments {
        let volume = if let Some(fleet) = &state.fleet {
            crate::cluster::fleet_lookup(
                "fleet get_volume",
                fleet.get_volume(owner_key, attachment.volume_id),
            )
            .await?
            .map_err(crate::api::volume_fleet_err)?
        } else {
            state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                .get_volume(owner_key, attachment.volume_id)
                .map_err(crate::api::store_err)?
        };
        let target = crate::volume_provider::placement_target(&state.config, &volume)?;
        if volume.generation != attachment.volume_generation
            || volume.backing_key != attachment.backing_key
            || target
                .as_deref()
                .is_some_and(|host| host != state.config.host_id)
        {
            return Err(OrchError::Conflict(format!(
                "volume {} cannot be reattached on this host",
                volume.id
            )));
        }
        if state.fleet.is_some() {
            state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                .insert_volume(&volume)
                .map_err(crate::api::store_err)?;
        }
        spawn.push(VmDataVolumeConfig {
            id: volume.id,
            provider: volume.provider,
            size_bytes: volume.size_bytes,
            read_only: attachment.mode == VolumeAttachmentMode::ReadOnly,
            generation: volume.generation,
            backing_key: volume.backing_key,
        });
    }
    if state.fleet.is_some() {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .bind_vm_volumes(&attachments, false)
            .map_err(crate::api::store_err)?;
    }
    Ok(spawn)
}

/// Restore a VM from a node-local snapshot file on THIS node. Reserves a slot,
/// spawns `vmm serve`, and resumes. `Conflict` if the host is at capacity.
///
/// `owner_key` becomes the restored VM's owner and must equal the snapshot's
/// owner. There is deliberately no admin parameter: a snapshot carries its
/// source VM's RAM and disk, so no role may restore it into another tenant.
pub async fn restore_local(
    state: &AppState,
    snapshot_path: &str,
    id: Option<Uuid>,
    owner_key: Option<String>,
    api_key_id: Option<String>,
) -> Result<VmRecord, OrchError> {
    restore_local_with_target(state, snapshot_path, id, owner_key, api_key_id, None).await
}

pub async fn restore_local_with_target(
    state: &AppState,
    snapshot_path: &str,
    id: Option<Uuid>,
    owner_key: Option<String>,
    api_key_id: Option<String>,
    target_memory_mib: Option<u64>,
) -> Result<VmRecord, OrchError> {
    restore_local_with_policy(
        state,
        snapshot_path,
        id,
        owner_key,
        api_key_id,
        false,
        target_memory_mib,
    )
    .await
}

pub async fn restore_local_from_surviving_artifact(
    state: &AppState,
    snapshot_path: &str,
    id: Option<Uuid>,
    owner_key: Option<String>,
    api_key_id: Option<String>,
) -> Result<VmRecord, OrchError> {
    restore_local_with_policy(state, snapshot_path, id, owner_key, api_key_id, true, None).await
}

async fn restore_local_with_policy(
    state: &AppState,
    snapshot_path: &str,
    id: Option<Uuid>,
    owner_key: Option<String>,
    api_key_id: Option<String>,
    allow_degraded_fleet: bool,
    target_memory_mib: Option<u64>,
) -> Result<VmRecord, OrchError> {
    let id = id.unwrap_or_else(Uuid::new_v4);
    let state = state.clone();
    let snapshot_path = snapshot_path.to_string();
    let worker_state = state.clone();
    let access = RestoreAccess {
        owner_key,
        api_key_id,
        allow_degraded_fleet,
        target_memory_mib,
    };
    let head_path = snapshot_path.clone();
    let record = run_supervised_lifecycle(&state, id, move |task| async move {
        restore_local_owned(&worker_state, &snapshot_path, id, access, &task).await
    })
    .await?;
    adopt_restored_snapshot_head(&state, &record, &head_path);
    Ok(record)
}

/// A VM restored from a user snapshot descends from it. A fork's private
/// capture is not part of the tree; the fork handler gives the child its
/// source's head instead.
fn adopt_restored_snapshot_head(state: &AppState, record: &VmRecord, snapshot_path: &str) {
    let Some(owner_key) = record.owner_key.as_deref() else {
        return;
    };
    let snapshot = state
        .store
        .lock()
        .ok()
        .and_then(|store| store.get_snapshot(snapshot_path).ok().flatten());
    if let Some(snapshot) = snapshot.filter(|snapshot| snapshot.ephemeral_owner_vm_id.is_none()) {
        set_snapshot_head_local(state, record.id, owner_key, Some(snapshot.snapshot_id));
    }
}

struct RestoreAccess {
    owner_key: Option<String>,
    api_key_id: Option<String>,
    allow_degraded_fleet: bool,
    target_memory_mib: Option<u64>,
}

async fn restore_local_owned(
    state: &AppState,
    snapshot_path: &str,
    id: Uuid,
    access: RestoreAccess,
    task: &OwnedTaskControl,
) -> Result<VmRecord, OrchError> {
    let snapshot = verify_snapshot_access(state, snapshot_path, access.owner_key.as_deref())?;
    let backing_artifact = verify_snapshot_artifact_ready(
        state,
        &snapshot,
        state.config.image_admission_policy.require_signature,
        access.allow_degraded_fleet,
    )
    .await?;
    let integrity = crate::supervisor::verify_snapshot_integrity_async(&snapshot, || {
        task.is_cancelled()
            .then(|| lifecycle_cancelled_error(state, id))
    })
    .await?;
    let memory_mib = snapshot.memory_mib.ok_or_else(|| {
        OrchError::BadRequest("snapshot is missing resource metadata; create a new snapshot".into())
    })?;
    let vcpus = snapshot.vcpus.ok_or_else(|| {
        OrchError::BadRequest("snapshot is missing resource metadata; create a new snapshot".into())
    })?;
    let kernel_path = snapshot.kernel_path.ok_or_else(|| {
        OrchError::BadRequest("snapshot is missing boot metadata; create a new snapshot".into())
    })?;
    let cmdline = snapshot.cmdline.ok_or_else(|| {
        OrchError::BadRequest("snapshot is missing boot metadata; create a new snapshot".into())
    })?;
    let snapshot_overlay_path = match (
        snapshot.rootfs_path.as_ref(),
        snapshot.overlay_path.as_ref(),
    ) {
        (Some(_), Some(path)) => Some(path.clone()),
        (Some(_), None) => {
            return Err(OrchError::BadRequest(
                "snapshot is missing its disk artifact; create a new snapshot".into(),
            ));
        }
        (None, None) => None,
        (None, Some(_)) => {
            return Err(OrchError::BadRequest(
                "rootfs-less snapshot has unexpected disk metadata".into(),
            ));
        }
    };
    let restore_config = VmSpawnConfig {
        boot_memory_mib: None,
        target_memory_mib: access.target_memory_mib,
        memory_mib,
        vcpus,
        kernel_path: kernel_path.clone().into(),
        rootfs_path: snapshot.rootfs_path.clone().map(Into::into),
        cmdline: cmdline.clone(),
        read_only: restored_rootfs_read_only(snapshot.rootfs_read_only),
        egress_declared: Vec::new(),
        egress_allowlist: Vec::new(),
        egress_allow_existing: false,
        data_volumes: Vec::new(),
    };
    let now = Timestamp::now();
    let record = VmRecord {
        id,
        host_id: state.config.host_id.clone(),
        owner_key: access.owner_key.clone(),
        api_key_id: access.api_key_id.clone(),
        status: VmStatus::Creating,
        revision: 1,
        startup_path: Some(VmStartupPath::SnapshotRestore),
        memory_mib,
        vcpus,
        kernel_path,
        rootfs_path: snapshot.rootfs_path,
        rootfs_read_only: restore_config.read_only,
        cmdline,
        runtime_layout: Some(state.supervisor.runtime_layout_for_snapshot_restore(
            id,
            &restore_config,
            PathBuf::from(snapshot_path).as_path(),
        )),
        socket_path: None,
        pid: None,
        created_at: now,
        updated_at: now,
    };
    if let (Some(fleet), Some(artifact)) = (state.fleet.as_ref(), backing_artifact.as_ref()) {
        fleet
            .acquire_vm_artifact_ref(&record, artifact.artifact_id)
            .await
            .map_err(|error| crate::cluster::fleet_error("acquire VM artifact reference", error))?;
    }
    let binding_record = record.clone();
    let result = async {
        let creating_state = state.clone();
        let creating_record = record.clone();
        let ticket = state
            .supervisor
            .begin_restore_with_registration(id, restore_config.resource_shape(), || {
                register_creating_record(&creating_state, creating_record.clone())
            })
            .await;
        let ticket = match ticket {
            Ok(ticket) => ticket,
            Err(error) => {
                fail_create_or_restore(state, id, now, error).await?;
                unreachable!("failed lifecycle helper always returns an error")
            }
        };
        let boot = ticket.identity();
        task.attach_boot(boot.clone());
        if task.is_cancelled() {
            return cancel_unstarted_lifecycle(
                state,
                id,
                &ticket,
                task,
                lifecycle_cancelled_error(state, id),
            )
            .await;
        }
        let path = snapshot_path.to_string();
        let sup = Arc::clone(&state.supervisor);
        let restore_shape = restore_config.resource_shape();
        let publication_state = state.clone();
        let publication_record = record.clone();
        let booted = tokio::task::spawn_blocking(move || {
            sup.restore_vm(
                ticket,
                path,
                snapshot_overlay_path,
                restore_config,
                restore_shape,
                integrity,
            )
        })
        .await;
        let booted = match booted {
            Err(error) => {
                let error =
                    state
                        .supervisor
                        .cleanup_boot_join_failure(&boot, "restore boot task", error);
                if task.is_cancelled() {
                    return finish_cancelled_lifecycle(state, id, task, error).await;
                }
                if state.supervisor.has_retained_boot(id) {
                    return Err(error);
                }
                fail_create_or_restore(state, id, now, error).await?;
                unreachable!("failed lifecycle helper always returns an error")
            }
            Ok(Ok(booted)) => booted,
            Ok(Err(error)) => {
                if task.is_cancelled() {
                    return finish_cancelled_lifecycle(state, id, task, error).await;
                }
                if state.supervisor.has_retained_boot(id) {
                    return Err(error);
                }
                fail_create_or_restore(state, id, now, error).await?;
                unreachable!("failed lifecycle helper always returns an error")
            }
        };
        if task.is_cancelled() {
            let cause = state.supervisor.discard_booted_vm(booted);
            return finish_cancelled_lifecycle(state, id, task, cause).await;
        }
        let record = match state
            .supervisor
            .publish_running_with(booted, move |pid, socket_path| {
                let mut record = publication_record;
                record.status = VmStatus::Running;
                record.pid = Some(pid);
                record.socket_path = Some(socket_path.display().to_string());
                record.updated_at = Timestamp::now();
                async move {
                    publish_running_record(&publication_state, record.clone()).await?;
                    Ok(record)
                }
            })
            .await
        {
            Ok(record) => record,
            Err(error) => {
                if is_shutdown_rejection(&error) {
                    rollback_shutdown_rejected_lifecycle(state, id, Some(task), error).await?;
                    unreachable!("shutdown lifecycle rollback always returns an error")
                }
                if task.is_cancelled() {
                    return finish_cancelled_lifecycle(state, id, task, error).await;
                }
                return Err(error);
            }
        };
        if task.is_cancelled() {
            return finish_cancelled_lifecycle(
                state,
                id,
                task,
                lifecycle_cancelled_error(state, id),
            )
            .await;
        }
        mark_running(state, record.clone())?;
        tracing::info!(id = %id, host = %state.config.host_id, "restore: from snapshot");
        Ok(record)
    }
    .await;
    if result.is_err() && backing_artifact.is_some() {
        if let Some(fleet) = state.fleet.as_ref() {
            if let Err(cleanup) = fleet.release_vm_artifact_ref(&binding_record).await {
                return Err(OrchError::Internal(format!(
                    "restore failed and VM artifact reference cleanup failed: {cleanup}"
                )));
            }
        }
    }
    result
}

fn restored_rootfs_read_only(value: Option<bool>) -> bool {
    value.unwrap_or(true)
}

/// Latest instant a request-bound exec may wait for its VM's operation gate
/// and still run its full `timeout_ms` inside the API request deadline.
pub(crate) fn exec_gate_deadline(
    config: &crate::config::Config,
    timeout_ms: u64,
) -> tokio::time::Instant {
    tokio::time::Instant::now()
        + std::time::Duration::from_millis(config.api_request_timeout_ms.saturating_sub(timeout_ms))
}

/// Execute only against the owner/incarnation already authorized by ingress.
/// The deadline bounds queueing independently of the guest runtime timeout.
pub async fn exec_local(
    state: &AppState,
    tenant: &str,
    expected_vm: &VmRecord,
    command: String,
    timeout_ms: u64,
    gate_deadline: Option<tokio::time::Instant>,
) -> Result<(i32, String, String, u64), OrchError> {
    let vm_id = expected_vm.id;
    // In use from before the wake until the command ends, so an idle
    // timeout cannot hibernate the VM under a queued or running command.
    let _in_use = state.activity.begin(vm_id);
    ensure_active_local_checked(state, vm_id, tenant, |current| {
        ensure_vm_incarnation(expected_vm, current)
    })
    .await?;
    let gate = state.supervisor.operation_gate(vm_id)?;
    let operation = lock_operation_gate(gate, vm_id, gate_deadline).await?;
    let current = ensure_vm_status(state, vm_id, "exec", &[VmStatus::Running])?;
    ensure_vm_incarnation(expected_vm, &current)?;
    let sup = Arc::clone(&state.supervisor);
    crate::api::ensure_command_requested()?;
    let execution = sup.begin_execution(vm_id, operation)?;
    tokio::task::spawn_blocking(move || sup.exec_vm(vm_id, &command, timeout_ms, &execution))
        .await
        .map_err(|e| OrchError::Internal(format!("join: {e}")))?
}

/// Confirm, after taking a VM's live runtime handle, that its record is
/// still the owner and incarnation the caller authorised. A mismatch answers
/// like a VM the caller does not own.
pub(crate) fn ensure_authorised_incarnation(
    state: &AppState,
    authorised: &VmRecord,
) -> Result<(), OrchError> {
    match get_local(state, authorised.id) {
        Ok(current)
            if current.owner_key == authorised.owner_key
                && current.created_at == authorised.created_at =>
        {
            Ok(())
        }
        _ => Err(OrchError::NotFound(format!(
            "vm {} not found",
            authorised.id
        ))),
    }
}

fn ensure_vm_incarnation(expected: &VmRecord, current: &VmRecord) -> Result<(), OrchError> {
    if expected.id != current.id
        || expected.owner_key != current.owner_key
        || expected.created_at != current.created_at
    {
        return Err(OrchError::Conflict(
            "VM incarnation changed during operation".into(),
        ));
    }
    Ok(())
}

/// Let short operations finish without tying up HTTP admission behind a guest
/// command. Once acquired, keep the gate through publication and rollback.
pub(crate) async fn lock_live_operation_gate(
    state: &AppState,
    vm_id: Uuid,
) -> Result<tokio::sync::OwnedMutexGuard<()>, OrchError> {
    let gate = state.supervisor.operation_gate(vm_id)?;
    lock_live_runtime(state, vm_id, &gate).await
}

async fn lock_live_runtime(
    state: &AppState,
    vm_id: Uuid,
    gate: &Arc<tokio::sync::Mutex<()>>,
) -> Result<tokio::sync::OwnedMutexGuard<()>, OrchError> {
    let wait_ms = (state.config.api_request_timeout_ms / 4).min(100);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(wait_ms);
    let guard = lock_operation_gate(Arc::clone(gate), vm_id, Some(deadline)).await?;
    // A deletion or wake can replace the runtime while this request is queued.
    ensure_live_runtime(state, vm_id, gate)?;
    Ok(guard)
}

fn ensure_live_runtime(
    state: &AppState,
    vm_id: Uuid,
    gate: &Arc<tokio::sync::Mutex<()>>,
) -> Result<(), OrchError> {
    if !Arc::ptr_eq(gate, &state.supervisor.operation_gate(vm_id)?) {
        return Err(OrchError::Conflict(format!(
            "VM {vm_id} runtime changed during operation"
        )));
    }
    Ok(())
}

async fn lock_operation_gate(
    gate: Arc<tokio::sync::Mutex<()>>,
    vm_id: Uuid,
    deadline: Option<tokio::time::Instant>,
) -> Result<tokio::sync::OwnedMutexGuard<()>, OrchError> {
    let Some(deadline) = deadline else {
        return Ok(gate.lock_owned().await);
    };
    tokio::time::timeout_at(deadline, gate.lock_owned())
        .await
        .map_err(|_| OrchError::vm_busy(vm_id))
}

/// Stop and remove a VM. Its exit is forgotten by the terminal transition,
/// under the VM's gates: forgetting it after they are released could clear
/// the exit a restore under the same id has just been given.
pub async fn stop_local(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    // A host reset ends a running VM by itself. One that sleeps would be back,
    // able to wake.
    let asleep = vm_get(state, id).is_ok_and(|vm| vm.status == VmStatus::Hibernated);
    end_vm_local(state, id).await?;
    if asleep {
        sync_commits(state).await?;
    }
    Ok(())
}

async fn end_vm_local(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    let policy_owner = vm_get(state, id).ok().and_then(|vm| vm.owner_key);
    // Mark and await the supervisor-owned worker before taking the terminal
    // gate. That worker finishes its current publication operation and either
    // converges terminal state itself or hands a fully published VM to the
    // ordinary delete path below.
    let sup = Arc::clone(&state.supervisor);
    let worker_converged = tokio::task::spawn_blocking(move || sup.cancel_and_wait_owned_task(id))
        .await
        .map_err(|error| {
            OrchError::Internal(format!("cancelled lifecycle wait join: {error}"))
        })??;
    if worker_converged {
        if let Some(owner) = policy_owner.as_deref() {
            let store = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
            store
                .delete_egress_policy(owner, id)
                .map_err(crate::api::store_err)?;
            store
                .set_idle_timeout(owner, id, None, Timestamp::now())
                .map_err(crate::api::store_err)?;
            store
                .set_snapshot_head(owner, id, None, Timestamp::now())
                .map_err(crate::api::store_err)?;
        }
        return Ok(());
    }
    let activation = activation_gate(state, id)?.lock_owned().await;
    let operation_gate = match state.supervisor.operation_gate(id) {
        Ok(gate) => Some(gate),
        Err(OrchError::NotFound(_)) => None,
        Err(error) => return Err(error),
    };
    let _operation = match operation_gate {
        Some(gate) => Some(match Arc::clone(&gate).try_lock_owned() {
            Ok(guard) => guard,
            Err(_) if state.supervisor.cancel_execution_for_delete(id)? => {
                // Shutdown wakes the active socket immediately. A connection
                // not yet registered can spend at most the 5s connect budget;
                // wait for the blocking worker itself before touching the VM.
                lock_operation_gate(
                    gate,
                    id,
                    Some(tokio::time::Instant::now() + std::time::Duration::from_secs(6)),
                )
                .await?
            }
            Err(_) => return Err(OrchError::vm_busy(id)),
        }),
        None => None,
    };
    {
        let _terminal_gate = state.terminal_transition_gate.lock().await;
        match lifecycle_state(state, id)? {
            Some(LifecycleState::Terminal { .. }) => {
                finish_terminal_transition(state, id).await?;
                // A pending crash ends in a failed VM, which this DELETE
                // must still delete; a pending DELETE has done so.
                if !vm_get(state, id).is_ok_and(|record| record.status == VmStatus::Error) {
                    return Ok(());
                }
            }
            Some(LifecycleState::Publishing { .. }) => finish_publication(state, id).await?,
            Some(LifecycleState::Hibernating { .. }) => finish_hibernation(state, id).await?,
            Some(LifecycleState::Reconciling {
                stopped_at: Some(stopped_at),
                ..
            }) => crate::usage::meter_vm_final_at(state, id, stopped_at)?,
            Some(
                LifecycleState::Creating { .. }
                | LifecycleState::Running { .. }
                | LifecycleState::Reconciling { .. }
                | LifecycleState::Abandoned { .. },
            )
            | None => {}
        }
        if vm_get(state, id).is_ok_and(|record| record.status == VmStatus::Stopped) {
            // A caller that arrives after another DELETE completed may
            // already have resolved the VM as local before waiting on its
            // operation gate. Revalidate after the gate and expose the same
            // terminal 404 as a request that arrived after completion;
            // otherwise two racing deletes both claim the transition.
            return Err(OrchError::NotFound(format!("vm {id} not found")));
        }
        // A crash leaves attached the disks a process may still write, and
        // so does DELETE until that process is gone: try again later.
        if let Ok(VmRecord {
            status: VmStatus::Error,
            owner_key: Some(owner_key),
            ..
        }) = vm_get(state, id)
        {
            let attached = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                .list_vm_volume_attachments(&owner_key, id)
                .map_or(true, |attachments| !attachments.is_empty());
            if attached && !state.supervisor.disk_writers_exited_now(id) {
                return Err(OrchError::vm_busy(id));
            }
        }
    }
    // The VMM is torn down outside the host-wide terminal gate, so deletes of
    // different VMs stop their VMMs in parallel. This VM's operation gate is
    // still held, and its lifecycle is not Terminal yet, so neither a second
    // DELETE nor the exit reconciler acts on it meanwhile; the teardown
    // withdraws the runtime before signalling the VMM, so its exit is not
    // reported as unexpected.
    //
    let (_activation, _operation) = stop_under_vm_gates(state, id, activation, _operation).await?;
    state.pty_registry.close_vm_sessions(id);
    let _terminal_gate = state.terminal_transition_gate.lock().await;
    start_terminal_transition(state, id, VmStatus::Stopped, true)?;
    finish_terminal_transition(state, id).await?;
    Ok(())
}

// If the request is cancelled, the blocking worker must still own both
// leases until stop_vm has confirmed death or restored the runtime for retry.
async fn stop_under_vm_gates(
    state: &AppState,
    id: Uuid,
    activation: OwnedActivationGuard,
    operation: Option<tokio::sync::OwnedMutexGuard<()>>,
) -> Result<
    (
        OwnedActivationGuard,
        Option<tokio::sync::OwnedMutexGuard<()>>,
    ),
    OrchError,
> {
    let supervisor = Arc::clone(&state.supervisor);
    tokio::task::spawn_blocking(move || supervisor.stop_vm(id).map(|()| (activation, operation)))
        .await
        .map_err(|e| OrchError::Internal(format!("VMM teardown join: {e}")))?
}

/// Detect and persist unexpected VMM exits using one shared bounded scan.
/// Runtime cleanup and scheduler release have already happened synchronously;
/// this converges durable/cache/fleet state without touching the dead process.
pub(crate) async fn reconcile_unexpected_vmm_exits(state: &AppState) -> Vec<String> {
    let mut failures = retry_pending_lifecycle(state, false).await;
    let supervisor = Arc::clone(&state.supervisor);
    if let Err(error) = tokio::task::spawn_blocking(move || {
        supervisor.scan_for_exited_processes();
    })
    .await
    {
        failures.push(format!("VMM exit scan task failed: {error}"));
        return failures;
    }
    // Inspect under the terminal gate: overlapping scans must not both consume
    // an event after the first reconciler has transferred its retry ownership.
    let _terminal_gate = state.terminal_transition_gate.lock().await;
    let exits = state.supervisor.pending_unexpected_exits();
    if exits.is_empty() {
        return failures;
    }
    for exit in exits {
        if let Some(cleanup_error) = &exit.cleanup_error {
            tracing::error!(vm = %exit.id, pid = exit.pid, %cleanup_error, "dead VMM left resources requiring operator reconciliation");
        }
        let result = async {
            // A retained delivery must not terminate a replacement runtime.
            // The watcher withdraws the exited runtime before enqueuing this
            // event, so any currently registered runtime is a later owner.
            // That includes a create or restore of the same id whose boot is
            // still registered: it has no pid yet and is not in `running`
            // (publication moves a boot from `booting` to `running`
            // atomically, so the exited runtime itself is never in `booting`).
            let current = lifecycle_state(state, exit.id)?
                .map(|lifecycle| lifecycle.record().clone())
                .or_else(|| vm_get(state, exit.id).ok());
            if state.supervisor.is_running(exit.id)
                || state.supervisor.has_retained_boot(exit.id)
                || current.as_ref().is_none_or(|record| {
                    record.pid.is_some_and(|pid| pid != exit.pid)
                        || matches!(record.status, VmStatus::Stopped | VmStatus::Error)
                })
            {
                state.supervisor.acknowledge_unexpected_exit(&exit);
                return Ok(());
            }
            if matches!(
                lifecycle_state(state, exit.id)?,
                Some(LifecycleState::Hibernating { .. })
            ) {
                state.supervisor.acknowledge_unexpected_exit(&exit);
                return finish_hibernation(state, exit.id).await;
            }
            if matches!(
                lifecycle_state(state, exit.id)?,
                Some(LifecycleState::Terminal { .. })
            ) {
                state.supervisor.acknowledge_unexpected_exit(&exit);
                return finish_terminal_transition(state, exit.id).await;
            }
            state.pty_registry.close_vm_sessions(exit.id);
            if matches!(
                lifecycle_state(state, exit.id)?,
                Some(LifecycleState::Publishing { .. })
            ) {
                finish_publication(state, exit.id).await?;
            }
            start_terminal_transition(state, exit.id, VmStatus::Error, false)?;
            // No await between installing the retryable terminal intent and
            // acknowledging the event. Cancellation before this point retains
            // the exit; cancellation afterwards leaves the terminal retry.
            state.supervisor.acknowledge_unexpected_exit(&exit);
            finish_terminal_transition(state, exit.id).await
        }
        .await;
        if let Err(error) = result {
            failures.push(format!(
                "VM {} exited ({}) but durable reconciliation failed: {error}",
                exit.id, exit.status
            ));
        }
    }
    failures
}

pub async fn stop_all_local(state: &AppState) -> Result<ShutdownSummary, OrchError> {
    let sup = Arc::clone(&state.supervisor);
    let owned_task_failure =
        match tokio::task::spawn_blocking(move || sup.cancel_and_wait_all_owned_tasks()).await {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error.to_string()),
            Err(error) => Some(format!("cancelled lifecycle wait join: {error}")),
        };
    let _terminal_gate = state.terminal_transition_gate.lock().await;
    let mut failures = retry_pending_lifecycle(state, true).await;
    failures.extend(owned_task_failure);
    let sup = Arc::clone(&state.supervisor);
    let outcome = tokio::task::spawn_blocking(move || sup.stop_all())
        .await
        .map_err(|e| OrchError::Internal(format!("join: {e}")))?;
    let (summary, failure) = match outcome {
        Ok(summary) => (summary, None),
        Err(failure) => {
            let failure = *failure;
            (failure.summary, Some(failure.error))
        }
    };

    failures.extend(failure.into_iter().map(|error| error.to_string()));
    let stopped_ids = summary
        .running_ids
        .iter()
        .chain(summary.booting_ids.iter())
        .copied()
        .collect::<Vec<_>>();

    for id in stopped_ids {
        if matches!(
            lifecycle_state(state, id)?,
            Some(LifecycleState::Hibernating { .. })
        ) {
            if let Err(error) = finish_hibernation(state, id).await {
                failures.push(format!("VM {id} retained hibernation for retry: {error}"));
            }
            continue;
        }
        if let Err(error) = start_terminal_transition(state, id, VmStatus::Stopped, true) {
            failures.push(format!(
                "VM {id} shutdown transition retained scheduler and ownership reservation: {error}"
            ));
            continue;
        }
        if let Err(error) = finish_terminal_transition(state, id).await {
            failures.push(format!(
                "VM {id} shutdown transition retained scheduler and ownership reservation: {error}"
            ));
        }
    }
    for id in summary
        .warm_ids
        .iter()
        .chain(summary.internal_booting_ids.iter())
    {
        if let Err(error) = state.supervisor.release_reservation_after_terminal(*id) {
            failures.push(format!(
                "VM {id} shutdown cleanup retained scheduler reservation: {error}"
            ));
        }
    }

    if failures.is_empty() {
        Ok(summary)
    } else {
        Err(OrchError::Internal(failures.join("; ")))
    }
}

pub async fn pause_local(state: &AppState, id: Uuid) -> Result<VmRecord, OrchError> {
    vm_op(state, id, |sup, id| sup.pause_vm(id), VmStatus::Paused).await
}

pub async fn suspend_local(state: &AppState, id: Uuid) -> Result<VmRecord, OrchError> {
    vm_op(
        state,
        id,
        |supervisor, id| supervisor.suspend_vm(id),
        VmStatus::Suspended,
    )
    .await
}

pub async fn hibernate_local(
    state: &AppState,
    id: Uuid,
    identity: &crate::config::ApiIdentity,
) -> Result<VmRecord, OrchError> {
    hibernate_local_if(state, id, identity, None).await
}

/// A check made once hibernation holds the VM's gates. Returning false
/// abandons the hibernation before the guest is touched.
pub(crate) type HibernateCondition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Hibernate, but only if `condition` still holds once no request can be
/// activating the VM. Refused with a conflict when it does not.
///
/// Every hibernation, idle ones included, acts only for the VM's own tenant
/// and, with a required hook, only for a guest that could wake again.
pub(crate) async fn hibernate_local_if(
    state: &AppState,
    id: Uuid,
    identity: &crate::config::ApiIdentity,
    condition: Option<HibernateCondition>,
) -> Result<VmRecord, OrchError> {
    let current = ensure_vm_status(state, id, "hibernate", &[VmStatus::Running])?;
    crate::api::ensure_vm_ancestry_owner(&identity.tenant, &current)?;
    ensure_hook_for_wake(state, &identity.tenant, &current).await?;
    let worker_state = state.clone();
    let identity = identity.clone();
    // An HTTP timeout must not abandon a paused guest or a durable wake path.
    // DELETE and shutdown already wait for supervisor-owned lifecycle workers.
    run_supervised_lifecycle(state, id, move |task| async move {
        hibernate_local_owned(&worker_state, id, &identity, &task, condition).await
    })
    .await
}

/// Hibernation tears down the only running copy, and with a required hook
/// every wake of a guest without one fails. Refuse instead of stranding it.
/// The probe checks only for a regular, executable, non-symlink file; an
/// inconclusive probe (no shell, timeout) refuses too. Ownership and mode
/// checks, an outdated agent and a hook that fails when run are not caught.
async fn ensure_hook_for_wake(
    state: &AppState,
    tenant: &str,
    vm: &VmRecord,
) -> Result<(), OrchError> {
    const PROBE: &str =
        r#"p=/usr/libexec/tarit/post-fork; [ -f "$p" ] && [ ! -L "$p" ] && [ -x "$p" ]"#;
    const PROBE_TIMEOUT_MS: u64 = 10_000;
    if !state.config.require_post_fork_hook {
        return Ok(());
    }
    let deadline = exec_gate_deadline(&state.config, PROBE_TIMEOUT_MS);
    let (code, ..) = exec_local(
        state,
        tenant,
        vm,
        PROBE.into(),
        PROBE_TIMEOUT_MS,
        Some(deadline),
    )
    .await?;
    if code != 0 {
        return Err(OrchError::Conflict(format!(
            "VM {} has no executable post-fork hook, which every wake requires; \
             install it before hibernating",
            vm.id
        )));
    }
    Ok(())
}

async fn hibernate_local_owned(
    state: &AppState,
    id: Uuid,
    identity: &crate::config::ApiIdentity,
    task: &OwnedTaskControl,
    condition: Option<HibernateCondition>,
) -> Result<VmRecord, OrchError> {
    // Activation cleanup must not retire the newly captured wake image before
    // prepare_hibernation has installed its durable binding.
    task.hold_activation(activation_gate(state, id)?.lock_owned().await);
    let _operation = lock_live_operation_gate(state, id).await?;
    let current = ensure_vm_status(state, id, "hibernate", &[VmStatus::Running])?;
    crate::api::ensure_vm_ancestry_owner(&identity.tenant, &current)?;
    if condition.is_some_and(|holds| !holds()) {
        return Err(OrchError::Conflict(format!(
            "VM {id} came into use before it could be hibernated"
        )));
    }
    // Check revision exhaustion before pausing or persisting a wake path.
    let record = terminal_record(state, id, VmStatus::Hibernated)?;
    if let Err(error) = prepare_hibernation(state, id, &current, identity).await {
        if task.is_cancelled() {
            let _terminal_gate = state.terminal_transition_gate.lock().await;
            return finish_cancelled_lifecycle(state, id, task, error).await;
        }
        let supervisor = Arc::clone(&state.supervisor);
        let resumed = tokio::task::spawn_blocking(move || supervisor.resume_vm(id)).await;
        return Err(match resumed {
            Ok(Ok(())) => error,
            other => {
                reconcile_failed_live_operation(
                    state,
                    &current,
                    OrchError::Internal(format!(
                        "{error}; failed to resume after hibernation preparation: {other:?}"
                    )),
                )
                .await
            }
        });
    }

    // The durable binding now owns the captured state. Never discard it after
    // teardown starts: stop, publication and release are retryable as one unit.
    let _terminal_gate = state.terminal_transition_gate.lock().await;
    set_lifecycle_state(
        state,
        id,
        LifecycleState::Hibernating {
            record: record.clone(),
            stopped_at: None,
        },
    )?;
    finish_hibernation(state, id).await?;
    Ok(record)
}

async fn prepare_hibernation(
    state: &AppState,
    id: Uuid,
    current: &VmRecord,
    identity: &crate::config::ApiIdentity,
) -> Result<(), OrchError> {
    let snapshot_path = snapshot_local_locked(state, id, Some(id), None, SnapshotMode::LeavePaused)
        .await?
        .path;
    let snapshot = verify_snapshot_access(state, &snapshot_path, current.owner_key.as_deref())?;
    let owner_key = current.owner_key.as_ref().ok_or_else(|| {
        OrchError::Internal(format!("vm {id} has no tenant owner for hibernation"))
    })?;
    let mut replication_identity = identity.clone();
    replication_identity.tenant = owner_key.clone();
    replication_identity.api_key_id = current
        .api_key_id
        .clone()
        .unwrap_or_else(|| identity.api_key_id.clone());
    crate::api::ensure_artifact_replication_ready(
        state,
        &replication_identity,
        snapshot.snapshot_id,
    )
    .await?;
    verify_snapshot_artifact_ready(
        state,
        &snapshot,
        state.config.image_admission_policy.require_signature,
        false,
    )
    .await?;
    let owner_key = owner_key.clone();
    let now = Timestamp::now();
    let hibernation = tarit_store::HibernationRecord {
        vm_id: id,
        owner_key: owner_key.clone(),
        snapshot_path,
        created_at: now,
        updated_at: now,
    };
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .upsert_hibernation(&hibernation)
        .map_err(crate::api::store_err)?;
    sync_wake_binding(state, &owner_key, id).await
}

/// Put the wake binding just committed for a VM on disk, and with it everything
/// committed before: the VM's own record and the snapshot's. Without this a
/// host reset forgets them, and the VM with them, although its files are there.
/// Runs before the only running copy is stopped: on failure the binding is
/// taken back and the VM must go on.
async fn sync_wake_binding(state: &AppState, owner_key: &str, id: Uuid) -> Result<(), OrchError> {
    let Err(error) = sync_commits(state).await else {
        return Ok(());
    };
    // Left behind, the binding would bring the VM back as it is now if its
    // VMM died at any later time.
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .delete_hibernation(owner_key, id)
        .map_err(crate::api::store_err)?;
    Err(OrchError::Internal(format!(
        "VM {id} keeps running: its hibernation could not be put on disk: {error}"
    )))
}

/// Put everything the store has committed so far on disk. A commit alone
/// outlives this process, not the host: one that is reset within the next
/// seconds forgets it. For what a client keeps or has deleted, before it is
/// told so. Creates and commands do not wait for this: a running VM does not
/// outlive its host anyway.
pub(crate) async fn sync_commits(state: &AppState) -> Result<(), OrchError> {
    #[cfg(test)]
    if take_lifecycle_fault(state, LifecycleFault::CommitSync) {
        return Err(OrchError::Internal("injected sync failure".into()));
    }
    let log = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .commit_log();
    // The sync can wait for a busy disk: not on an async worker, and not with
    // the store held.
    tokio::task::spawn_blocking(move || log.map_or(Ok(()), |log| log.sync()))
        .await
        .map_err(|join| OrchError::Internal(format!("sync the store: {join}")))?
        .map_err(|error| OrchError::Internal(format!("sync the store: {error}")))
}

/// Caller holds terminal_transition_gate (and the runtime gate if present).
/// The durable hibernation row also lets startup recover after a daemon crash.
async fn finish_hibernation(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    let Some(LifecycleState::Hibernating { record, stopped_at }) = lifecycle_state(state, id)?
    else {
        return Ok(());
    };
    if let Some(fleet) = state.fleet.as_ref() {
        let owner_key = record.owner_key.as_ref().ok_or_else(|| {
            OrchError::Internal(format!("vm {id} has no tenant owner for hibernation"))
        })?;
        let (hibernation, snapshot) = {
            let store = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
            let hibernation = store
                .get_hibernation(owner_key, id)
                .map_err(crate::api::store_err)?;
            let snapshot = store
                .get_snapshot(&hibernation.snapshot_path)
                .map_err(crate::api::store_err)?
                .ok_or_else(|| {
                    OrchError::Internal(format!("vm {id} hibernation snapshot missing"))
                })?;
            (hibernation, snapshot)
        };
        // Publish the durable wake path before teardown. An ambiguous fleet
        // failure must retain the paused source and local binding for retry,
        // never resume it against a possibly published older snapshot.
        fleet
            .upsert_hibernation(&tarit_fleet::FleetHibernationRecord {
                vm_id: id,
                owner_key: owner_key.clone(),
                artifact_id: snapshot.snapshot_id,
                egress_policy: get_egress_policy_local(state, id, owner_key)?,
                idle_timeout_secs: idle_timeout_local(state, id, owner_key)?,
                created_at: hibernation.created_at,
                updated_at: hibernation.updated_at,
            })
            .await
            .map_err(|error| {
                crate::cluster::fleet_error("publish durable fleet hibernation", error)
            })?;
    }
    let stopped_at = match stopped_at {
        Some(end) => end,
        None => {
            state.pty_registry.close_vm_sessions(id);
            let supervisor = Arc::clone(&state.supervisor);
            tokio::task::spawn_blocking(move || supervisor.stop_vm(id))
                .await
                .map_err(|join| {
                    OrchError::Internal(format!("hibernate teardown join: {join}"))
                })??;
            let end = Timestamp::now();
            // Keep the exact boundary even if persisting the freeze itself
            // fails. Retries must not run teardown again and choose a later end.
            set_lifecycle_state(
                state,
                id,
                LifecycleState::Hibernating {
                    record: record.clone(),
                    stopped_at: Some(end),
                },
            )?;
            end
        }
    };
    crate::usage::meter_vm_final_at(state, id, stopped_at)?;
    claim_lifecycle_ownership(state, &record).await?;
    persist_vm_record(state, record.clone()).await?;
    commit_vm_record(state, record.clone())?;
    state.supervisor.release_reservation_after_terminal(id)?;
    state.supervisor.clear_runtime_stopped(id)?;
    mark_running(state, record)
}

pub async fn resume_local(state: &AppState, id: Uuid, tenant: &str) -> Result<VmRecord, OrchError> {
    // A hibernation in progress has its VM's gate, and ends with a VM to wake.
    if vm_get(state, id)?.status == VmStatus::Hibernated
        || matches!(
            lifecycle_state(state, id)?,
            Some(LifecycleState::Hibernating { .. })
        )
    {
        return resume_hibernated_local(state, id, tenant, false).await;
    }
    vm_op(state, id, |sup, id| sup.resume_vm(id), VmStatus::Running).await
}

/// Recover the same hibernated VM identity after its fleet owner becomes stale.
/// Artifact localization happens before the ownership CAS; only a verified
/// local survivor can become the new owner, and the CAS can never steal a live
/// or merely suspended runtime.
pub async fn recover_hibernated_on_stale_owner(
    state: &AppState,
    id: Uuid,
    identity: &crate::config::ApiIdentity,
) -> Result<VmRecord, OrchError> {
    let fleet = state
        .fleet
        .as_ref()
        .ok_or_else(|| OrchError::Unavailable("fleet recovery is not configured".into()))?;
    let fleet_vm = crate::cluster::fleet_lookup("read fleet VM for recovery", fleet.get_vm(id))
        .await?
        .map_err(|error| match error {
            tarit_fleet::FleetError::NotFound => OrchError::NotFound(format!("vm {id} not found")),
            other => crate::cluster::fleet_error("read fleet VM for recovery", other),
        })?;
    if fleet_vm.owner_key.as_deref() != Some(identity.tenant.as_str()) {
        return Err(OrchError::Forbidden("VM belongs to another tenant".into()));
    }
    if fleet_vm.status != VmStatus::Hibernated {
        return Err(OrchError::Unavailable(format!(
            "VM {id} cannot be recovered while {}",
            fleet_vm.status.as_str()
        )));
    }
    let owner_key = fleet_vm
        .owner_key
        .clone()
        .ok_or_else(|| OrchError::Internal(format!("hibernated VM {id} has no tenant owner")))?;
    let durable = crate::cluster::fleet_lookup(
        "read durable hibernation",
        fleet.get_hibernation(&owner_key, id),
    )
    .await?
    .map_err(|error| match error {
        tarit_fleet::FleetError::NotFound => {
            OrchError::Unavailable("durable hibernation binding is missing".into())
        }
        other => crate::cluster::fleet_error("read durable hibernation", other),
    })?;
    let artifact = crate::cluster::fleet_lookup(
        "read hibernation artifact",
        fleet.get_artifact(&owner_key, durable.artifact_id),
    )
    .await?
    .map_err(|error| match error {
        tarit_fleet::FleetError::NotFound => {
            OrchError::Unavailable("hibernation artifact is missing".into())
        }
        other => crate::cluster::fleet_error("read hibernation artifact", other),
    })?;
    if artifact.source_vm_id != Some(id)
        || artifact.status != ArtifactStatus::Available
        || !matches!(
            artifact.replication_state,
            ArtifactReplicationState::Ready | ArtifactReplicationState::Degraded
        )
    {
        return Err(OrchError::Unavailable(
            "hibernation artifact lineage or availability is invalid".into(),
        ));
    }

    let mut localization_identity = identity.clone();
    localization_identity.tenant = owner_key.clone();
    localization_identity.api_key_id = fleet_vm
        .api_key_id
        .clone()
        .unwrap_or_else(|| identity.api_key_id.clone());
    localize_branch_artifact(state, &artifact, &localization_identity, false).await?;
    let snapshot = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_snapshot_by_id(artifact.artifact_id)
        .map_err(crate::api::store_err)?
        .ok_or_else(|| {
            OrchError::Unavailable("localized hibernation snapshot is missing".into())
        })?;
    if snapshot.owner_key.as_deref() != Some(owner_key.as_str()) || snapshot.vm_id != id {
        return Err(OrchError::Unavailable(
            "localized hibernation snapshot identity is invalid".into(),
        ));
    }
    verify_artifact_boot_metadata(state, &snapshot, &artifact).await?;

    // Carry the authoritative environment to the new owner, including
    // an explicit clear. It may need to serve sessions while disconnected.
    let recovered_env = cluster::fleet_lookup(
        "read hibernated VM environment",
        fleet.get_vm_env(&owner_key, id),
    )
    .await?
    .map_err(|error| cluster::fleet_error("read hibernated VM environment", error))?;
    let mut claimed = fleet
        .claim_hibernated_vm(
            &owner_key,
            id,
            &state.config.host_id,
            state.config.host_session_id,
        )
        .await
        .map_err(|error| match error {
            tarit_fleet::FleetError::NotFound => OrchError::NotFound(format!("vm {id} not found")),
            tarit_fleet::FleetError::Conflict(message) => OrchError::Conflict(message),
            other => crate::cluster::fleet_error("claim hibernated VM", other),
        })?;
    claimed.memory_mib = snapshot.memory_mib.ok_or_else(|| {
        OrchError::Unavailable("hibernation snapshot is missing memory metadata".into())
    })?;
    claimed.vcpus = snapshot.vcpus.ok_or_else(|| {
        OrchError::Unavailable("hibernation snapshot is missing vCPU metadata".into())
    })?;
    claimed.kernel_path = snapshot.kernel_path.clone().ok_or_else(|| {
        OrchError::Unavailable("hibernation snapshot is missing kernel metadata".into())
    })?;
    claimed.rootfs_path = snapshot.rootfs_path.clone();
    claimed.rootfs_read_only = restored_rootfs_read_only(snapshot.rootfs_read_only);
    claimed.cmdline = snapshot.cmdline.clone().ok_or_else(|| {
        OrchError::Unavailable("hibernation snapshot is missing command-line metadata".into())
    })?;
    claimed.runtime_layout = None;
    claimed.socket_path = None;
    claimed.pid = None;
    let local_hibernation = tarit_store::HibernationRecord {
        vm_id: id,
        owner_key: owner_key.clone(),
        snapshot_path: snapshot.path.clone(),
        created_at: durable.created_at,
        updated_at: Timestamp::now(),
    };
    {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        store.insert_vm(&claimed).map_err(crate::api::store_err)?;
        if let Some(env) = recovered_env {
            store
                .set_vm_env(&owner_key, id, claimed.created_at, &env, Timestamp::now())
                .map_err(crate::api::store_err)?;
        }
        store
            .upsert_hibernation(&local_hibernation)
            .map_err(crate::api::store_err)?;
        store
            .upsert_recovered_egress_policy(&durable.egress_policy)
            .map_err(crate::api::store_err)?;
        store
            .set_idle_timeout(&owner_key, id, durable.idle_timeout_secs, Timestamp::now())
            .map_err(crate::api::store_err)?;
    }
    commit_vm_record(state, claimed.clone())?;
    refresh_running_lifecycle(state, &claimed)?;
    resume_hibernated_local(state, id, &identity.tenant, true).await
}

/// Resolve an activation-capable ingress and transparently recover a durable
/// hibernated VM when its former owner is stale. Healthy remote owners remain
/// remote and continue through the ordinary fenced peer path. Fails closed
/// while the fleet store is unavailable; see [`resolve_owner_for_session`].
pub async fn resolve_owner_for_activation(
    state: &AppState,
    id: Uuid,
    identity: &crate::config::ApiIdentity,
) -> Result<cluster::Owner, OrchError> {
    resolve_activation_owner(state, id, identity, false).await
}

/// [`resolve_owner_for_activation`] for ingress that keeps no fleet-wide
/// record of its own (exec and files under `/v1/vms/{id}`, PTY, SSH): while
/// the fleet store is unavailable it still reaches a running VM this node
/// supervises. `/v1/execute` must not use it: its command runs before its
/// fleet-wide execution record is written, so during an outage it would run
/// commands whose record could not be saved for other nodes to find. Shares do
/// not use it either: in fleet mode share records, and their revocation, live
/// only in the store.
pub async fn resolve_owner_for_session(
    state: &AppState,
    id: Uuid,
    identity: &crate::config::ApiIdentity,
) -> Result<cluster::Owner, OrchError> {
    resolve_activation_owner(state, id, identity, true).await
}

async fn resolve_activation_owner(
    state: &AppState,
    id: Uuid,
    identity: &crate::config::ApiIdentity,
    serve_during_outage: bool,
) -> Result<cluster::Owner, OrchError> {
    match cluster::resolve_owner(state, id).await {
        Ok(cluster::Owner::Local) => {
            if matches!(vm_get(state, id), Err(OrchError::NotFound(_))) {
                recover_hibernated_on_stale_owner(state, id, identity).await?;
            }
            Ok(cluster::Owner::Local)
        }
        Ok(owner) => Ok(owner),
        // Without the fleet store ownership cannot be read, but a VM whose VMM
        // this process runs is owned here: running VMs never change owner (only
        // hibernated ones can be claimed by another node), and no other node
        // can delete one while this node is unreachable. Serve it so that exec,
        // files, PTY and SSH keep working through the outage. Nothing else
        // is: a VM that is not running would need a wake, which requires the
        // store (see `confirm_wake_ownership`), and lifecycle operations
        // resolve their owner through `cluster::resolve_owner`, which still
        // fails closed. Recovery would read the same store, so it is skipped.
        Err(error) if cluster::is_fleet_outage(&error) => {
            if serve_during_outage && serving_without_fleet(state, id) {
                tracing::debug!(vm = %id, %error, "fleet store unavailable; serving a VM this node runs");
                Ok(cluster::Owner::Local)
            } else {
                Err(error)
            }
        }
        Err(OrchError::Unavailable(_)) => {
            recover_hibernated_on_stale_owner(state, id, identity).await?;
            Ok(cluster::Owner::Local)
        }
        Err(error) => Err(error),
    }
}

/// Whether `id` is a running VM whose VMM this process supervises, the only
/// VM ingress may reach while the fleet store is unavailable.
pub(crate) fn serving_without_fleet(state: &AppState, id: Uuid) -> bool {
    state.supervisor.is_running(id)
        && matches!(vm_get(state, id), Ok(vm) if vm.status == VmStatus::Running)
}

type ActivationGateMap =
    std::sync::Mutex<std::collections::HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>;

/// Owns one caller's place in activation serialization, including time spent
/// waiting. The map entry survives until the final caller releases its lease.
#[derive(Debug)]
pub(crate) struct ActivationGate {
    id: Uuid,
    gates: Arc<ActivationGateMap>,
    gate: Option<Arc<tokio::sync::Mutex<()>>>,
}

impl ActivationGate {
    fn try_lock_owned(self) -> Option<OwnedActivationGuard> {
        let guard = Arc::clone(self.gate.as_ref().expect("live activation lease"))
            .try_lock_owned()
            .ok()?;
        Some(OwnedActivationGuard {
            _guard: guard,
            _lease: self,
        })
    }

    pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.gate
            .as_ref()
            .expect("live activation lease")
            .lock()
            .await
    }

    /// Like [`Self::lock`], but the guard owns this lease, so it can be held
    /// across `spawn_blocking` or moved into a task. Both variants wait in the
    /// same FIFO queue of this id's single gate; other ids are never involved.
    pub(crate) async fn lock_owned(self) -> OwnedActivationGuard {
        // The temporary holding the extra gate reference is dropped before
        // `self` if this wait is cancelled, so the lease still retires the
        // map entry when it is the last one.
        let guard = Arc::clone(self.gate.as_ref().expect("live activation lease"))
            .lock_owned()
            .await;
        OwnedActivationGuard {
            _guard: guard,
            _lease: self,
        }
    }
}

/// An activation guard that owns its lease. Fields drop in declaration order:
/// the gate is unlocked first, then the lease is released (and the map entry
/// retired if this was the final lease).
#[derive(Debug)]
pub(crate) struct OwnedActivationGuard {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    _lease: ActivationGate,
}

impl Drop for ActivationGate {
    fn drop(&mut self) {
        // Acquisition and eviction share this mutex. A new caller therefore
        // cannot create a second gate while an existing waiter still uses it.
        let mut gates = self.gates.lock().unwrap_or_else(|error| error.into_inner());
        let gate = self.gate.take().expect("live activation lease");
        if Arc::strong_count(&gate) == 2
            && gates
                .get(&self.id)
                .is_some_and(|entry| Arc::ptr_eq(entry, &gate))
        {
            gates.remove(&self.id);
        }
        // Release this reference before unlocking: simultaneous final drops
        // must observe one another's release, or the map could retain a gate.
        drop(gate);
    }
}

pub(crate) fn activation_gate(state: &AppState, id: Uuid) -> Result<ActivationGate, OrchError> {
    let mut gates = state
        .activation_gates
        .lock()
        .map_err(|_| OrchError::Internal("activation gate map poisoned".into()))?;
    let gate = Arc::clone(
        gates
            .entry(id)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    );
    Ok(ActivationGate {
        id,
        gates: Arc::clone(&state.activation_gates),
        gate: Some(gate),
    })
}

/// A waiter (PTY, exec or file request) must still see the same owner and
/// incarnation it authorized before queueing. A wake runs as `tenant`, so
/// only the VM's own tenant can wake it.
pub(crate) async fn ensure_active_local_as(
    state: &AppState,
    vm: &VmRecord,
    tenant: &str,
) -> Result<VmRecord, OrchError> {
    ensure_active_local_checked(state, vm.id, tenant, |current| {
        if current.owner_key != vm.owner_key {
            return Err(cluster::vm_not_found(state, vm.id));
        }
        ensure_vm_incarnation(vm, current)
    })
    .await
}

/// Share ownership must be checked under the activation gate, before waking
/// or cleaning up anything belonging to the current VM incarnation.
pub(crate) async fn ensure_active_local_for_owner(
    state: &AppState,
    id: Uuid,
    owner_key: &str,
) -> Result<VmRecord, OrchError> {
    ensure_active_local_checked(state, id, owner_key, |current| {
        if current.owner_key.as_deref() != Some(owner_key) {
            return Err(OrchError::NotFound(format!("VM {id} not found")));
        }
        Ok(())
    })
    .await
}

/// Make a logical VM runnable, coalescing every concurrent wake source into
/// one restore. This is deliberately callable before a supervisor operation
/// gate exists: hibernation removes the old runtime and its operation gate.
async fn ensure_active_local_checked(
    state: &AppState,
    id: Uuid,
    wake_tenant: &str,
    check: impl FnOnce(&VmRecord) -> Result<(), OrchError>,
) -> Result<VmRecord, OrchError> {
    let activation = activation_gate(state, id)?.lock_owned().await;
    let current = get_local(state, id)?;
    check(&current)?;
    let active = if current.status == VmStatus::Hibernated {
        // The wake worker stamps the use before it releases the gate.
        wake_hibernated_local(state, current, wake_tenant, false, activation).await?
    } else {
        if current.status == VmStatus::Running {
            cleanup_hibernation_snapshots_for_vm(state, id).await?;
        }
        current
    };
    // Every way into a VM passes here. Stamping the use while the gate is
    // held means an idle hibernation, which rechecks under the same gate,
    // can never slip in between this caller's activation and its use.
    state.activity.touch(id);
    Ok(active)
}

async fn resume_hibernated_local(
    state: &AppState,
    id: Uuid,
    tenant: &str,
    allow_degraded_artifact: bool,
) -> Result<VmRecord, OrchError> {
    let activation = activation_gate(state, id)?.lock_owned().await;
    // A waiter in the same ingress burst observes the first caller's durable
    // publication and never starts a second VMM.
    let current = get_local(state, id)?;
    if current.status != VmStatus::Hibernated {
        return if current.status == VmStatus::Running {
            Ok(current)
        } else {
            Err(OrchError::Conflict(format!(
                "cannot activate VM {id} from {}",
                current.status.as_str()
            )))
        };
    }
    wake_hibernated_local(state, current, tenant, allow_degraded_artifact, activation).await
}

/// In fleet mode, start a hibernated VM only once the fleet store confirms
/// this node still owns it. A node that missed heartbeats can lose its
/// hibernated VMs to another node; starting one here as well would run it
/// twice. With the store out of reach the wake fails closed (503).
async fn confirm_wake_ownership(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    let Some(fleet) = state.fleet.as_ref() else {
        return Ok(());
    };
    const CONTEXT: &str = "confirm ownership before wake";
    match cluster::fleet_lookup(CONTEXT, fleet.get_vm_host(id))
        .await?
        .map_err(|error| cluster::fleet_error(CONTEXT, error))?
    {
        Some(host) if host == state.config.host_id => Ok(()),
        Some(host) => Err(OrchError::Conflict(format!(
            "VM {id} is now owned by node {host}; send the request to that node"
        ))),
        None => Err(OrchError::NotFound(format!("vm {id} not found"))),
    }
}

async fn wake_hibernated_local(
    state: &AppState,
    current: VmRecord,
    tenant: &str,
    allow_degraded_artifact: bool,
    activation: OwnedActivationGuard,
) -> Result<VmRecord, OrchError> {
    crate::api::ensure_vm_ancestry_owner(tenant, &current)?;
    confirm_wake_ownership(state, current.id).await?;
    let worker_state = state.clone();
    let owner_key = tenant.to_owned();
    run_supervised_lifecycle(state, current.id, move |task| async move {
        task.hold_activation(activation);
        // DELETE/shutdown wait for the wake, then perform their ordinary teardown.
        // A restore refusal is the request's result, not a failure of that wait.
        let id = current.id;
        let woken = restore_hibernated_vm(
            &worker_state,
            current,
            owner_key,
            allow_degraded_artifact,
            &task,
        )
        .await;
        if woken.is_ok() {
            // Stamp the use while this worker still holds the activation gate,
            // so an idle hibernation cannot slip in before the caller's use.
            worker_state.activity.touch(id);
            // The egress proxy sets the woken guest up for its bindings, or
            // removes a setup whose bindings went while it slept.
            worker_state.egress_proxy.secrets_changed();
        }
        Ok(woken)
    })
    .await?
}

async fn restore_hibernated_vm(
    state: &AppState,
    current: VmRecord,
    owner_key: String,
    allow_degraded_artifact: bool,
    task: &OwnedTaskControl,
) -> Result<VmRecord, OrchError> {
    let id = current.id;
    let desired_egress = {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        store
            .get_egress_policy(&owner_key, id)
            .map_err(crate::api::store_err)?
            .map(|policy| CommittedEgress::enforceable(&policy))
    };
    let hibernation = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_hibernation(&owner_key, id)
        .map_err(crate::api::store_err)?;
    let snapshot = verify_snapshot_access(state, &hibernation.snapshot_path, Some(&owner_key))?;
    verify_snapshot_artifact_ready(
        state,
        &snapshot,
        state.config.image_admission_policy.require_signature,
        allow_degraded_artifact,
    )
    .await?;
    let integrity = crate::supervisor::verify_snapshot_integrity_async(&snapshot, || {
        task.is_cancelled()
            .then(|| lifecycle_cancelled_error(state, id))
    })
    .await?;

    let memory_mib = snapshot.memory_mib.ok_or_else(|| {
        OrchError::BadRequest("hibernation snapshot is missing memory metadata".into())
    })?;
    let vcpus = snapshot.vcpus.ok_or_else(|| {
        OrchError::BadRequest("hibernation snapshot is missing vCPU metadata".into())
    })?;
    let kernel_path = snapshot.kernel_path.clone().ok_or_else(|| {
        OrchError::BadRequest("hibernation snapshot is missing kernel metadata".into())
    })?;
    let cmdline = snapshot.cmdline.clone().ok_or_else(|| {
        OrchError::BadRequest("hibernation snapshot is missing command-line metadata".into())
    })?;
    let snapshot_overlay_path = match (
        snapshot.rootfs_path.as_ref(),
        snapshot.overlay_path.as_ref(),
    ) {
        (Some(_), Some(path)) => Some(path.clone()),
        (None, None) => None,
        (Some(_), None) => {
            return Err(OrchError::BadRequest(
                "hibernation snapshot is missing its disk artifact".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(OrchError::BadRequest(
                "rootfs-less hibernation has unexpected disk metadata".into(),
            ));
        }
    };
    let data_volumes = attached_volume_spawn_config(state, &owner_key, id).await?;
    // The network is provisioned with the policy already in place, so host
    // names are resolved to addresses before the VM is started.
    let declared_egress = desired_egress
        .as_ref()
        .map(|policy| policy.allowlist.clone())
        .unwrap_or_default();
    let effective_egress = match desired_egress.as_ref() {
        Some(policy) => {
            let names = Arc::clone(&state.egress_names);
            let declared = policy.allowlist.clone();
            tokio::task::spawn_blocking(move || names.resolve(&declared))
                .await
                .map_err(|join| OrchError::Internal(format!("resolve egress names: {join}")))?
        }
        None => Vec::new(),
    };
    let restore_config = VmSpawnConfig {
        boot_memory_mib: None,
        target_memory_mib: None,
        memory_mib,
        vcpus,
        kernel_path: kernel_path.clone().into(),
        rootfs_path: snapshot.rootfs_path.clone().map(Into::into),
        cmdline: cmdline.clone(),
        read_only: restored_rootfs_read_only(snapshot.rootfs_read_only),
        egress_declared: declared_egress.clone(),
        egress_allowlist: effective_egress.clone(),
        egress_allow_existing: desired_egress
            .as_ref()
            .is_some_and(|policy| policy.allow_existing),
        data_volumes: data_volumes.clone(),
    };
    let ticket = match state
        .supervisor
        .begin_restore_with_registration(id, restore_config.resource_shape(), || async { Ok(()) })
        .await
    {
        Ok(ticket) => ticket,
        Err(error @ OrchError::Conflict(_)) => {
            if !state
                .supervisor
                .wait_for_registered_boot_or_running(id)
                .await?
            {
                return Err(error);
            }
            let joined = vm_get(state, id)?;
            if joined.status == VmStatus::Running {
                return Ok(joined);
            }
            return Err(OrchError::Conflict(format!(
                "registered activation for VM {id} completed in {}",
                joined.status.as_str()
            )));
        }
        Err(error) => return Err(error),
    };
    let boot = ticket.identity();
    task.attach_boot(boot.clone());
    if task.is_cancelled() {
        state.supervisor.abort_unstarted_boot(&ticket).await;
        return Err(release_failed_activation_reservation(
            state,
            id,
            lifecycle_cancelled_error(state, id),
        ));
    }
    let path = hibernation.snapshot_path.clone();
    let shape = restore_config.resource_shape();
    let supervisor = Arc::clone(&state.supervisor);
    let booted = match tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        let _activation_pause = pause_activation_restore(id);
        supervisor.restore_vm(
            ticket,
            path,
            snapshot_overlay_path,
            restore_config,
            shape,
            integrity,
        )
    })
    .await
    {
        Ok(Ok(booted)) => booted,
        Ok(Err(error)) => return Err(release_failed_activation_reservation(state, id, error)),
        Err(join) => {
            let error =
                state
                    .supervisor
                    .cleanup_boot_join_failure(&boot, "hibernation restore task", join);
            return Err(release_failed_activation_reservation(state, id, error));
        }
    };

    let publication_state = state.clone();
    let mut publication_record = current;
    publication_record.startup_path = Some(VmStartupPath::SnapshotRestore);
    publication_record.memory_mib = memory_mib;
    publication_record.vcpus = vcpus;
    publication_record.kernel_path = kernel_path;
    publication_record.rootfs_path = snapshot.rootfs_path;
    publication_record.rootfs_read_only = restored_rootfs_read_only(snapshot.rootfs_read_only);
    publication_record.cmdline = cmdline;
    publication_record.runtime_layout = Some(
        state.supervisor.runtime_layout_for_snapshot_restore(
            id,
            &VmSpawnConfig {
                boot_memory_mib: None,
                target_memory_mib: None,
                memory_mib,
                vcpus,
                kernel_path: publication_record.kernel_path.clone().into(),
                rootfs_path: publication_record.rootfs_path.clone().map(Into::into),
                cmdline: publication_record.cmdline.clone(),
                read_only: publication_record.rootfs_read_only,
                egress_declared: declared_egress,
                egress_allowlist: effective_egress,
                egress_allow_existing: desired_egress
                    .as_ref()
                    .is_some_and(|policy| policy.allow_existing),
                data_volumes,
            },
            PathBuf::from(&hibernation.snapshot_path).as_path(),
        ),
    );
    let record = state
        .supervisor
        .publish_running_with(booted, move |pid, socket_path| {
            let mut record = publication_record;
            record.status = VmStatus::Running;
            record.pid = Some(pid);
            record.socket_path = Some(socket_path.display().to_string());
            record.updated_at = Timestamp::now();
            async move {
                publish_running_record(&publication_state, record.clone()).await?;
                Ok(record)
            }
        })
        .await
        .map_err(|error| release_failed_activation_reservation(state, id, error))?;
    mark_running(state, record.clone())?;

    if let Some(fleet) = state.fleet.as_ref() {
        if let Err(error) = fleet.delete_hibernation(&owner_key, id).await {
            tracing::warn!(%id, %error, "durable fleet hibernation cleanup deferred after successful resume");
        }
    }

    // The relation is removed only after the replacement runtime is ready and
    // its Running record is durable. Snapshot GC remains separately governed
    // by its snapshot ownership row.
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .delete_hibernation(&owner_key, id)
        .map_err(crate::api::store_err)?;
    cleanup_hibernation_snapshots_for_vm(state, id).await?;
    Ok(record)
}

/// A failed wake leaves the VM durably Hibernated, so no terminal transition
/// will release the live boot reservation it took. Release it here unless the
/// supervisor still retains the boot for cleanup or the runtime was published.
fn release_failed_activation_reservation(
    state: &AppState,
    id: Uuid,
    error: OrchError,
) -> OrchError {
    if state.supervisor.has_retained_boot(id) || state.supervisor.is_running(id) {
        return error;
    }
    match state.supervisor.release_reservation_after_terminal(id) {
        Ok(()) => error,
        Err(release) => OrchError::Internal(format!(
            "{error}; activation retained its scheduler reservation: {release}"
        )),
    }
}

/// Path of a new unnamed user snapshot.
#[cfg(test)]
async fn snapshot_local(
    state: &AppState,
    id: Uuid,
    tenant: &str,
    _diff: bool,
) -> Result<String, OrchError> {
    Ok(snapshot_local_named(state, id, tenant, None)
        .await?
        .snapshot
        .path)
}

/// Take a user snapshot and add it to the snapshot tree under the snapshot
/// the VM currently descends from. The new snapshot becomes the VM's head.
///
/// Every orchestrator snapshot is a standalone full snapshot, so it can be
/// restored, moved or deleted on its own. Capture is incremental whenever the
/// VMM can use the runtime's last checkpoint as its base; the API's `diff`
/// flag is accepted for compatibility and changes nothing.
///
/// Only the VM's own tenant may capture it, admins included.
pub(crate) async fn snapshot_local_named(
    state: &AppState,
    id: Uuid,
    tenant: &str,
    name: Option<String>,
) -> Result<SnapshotNode, OrchError> {
    let node = snapshot_local_named_with_id(state, id, tenant, name, None).await?;
    keep_snapshot_local(state, tenant, node).await
}

/// Put a new snapshot's records on disk; its files are there already. If that
/// fails there is no snapshot: only what was just captured is removed.
async fn keep_snapshot_local(
    state: &AppState,
    tenant: &str,
    node: SnapshotNode,
) -> Result<SnapshotNode, OrchError> {
    let Err(error) = sync_commits(state).await else {
        return Ok(node);
    };
    let snapshot_id = node.snapshot.snapshot_id;
    if let Err(discard) = discard_snapshot_local(state, tenant, snapshot_id).await {
        tracing::warn!(%snapshot_id, error = %discard, "snapshot that could not be put on disk remains listed");
    }
    Err(error)
}

pub(crate) async fn snapshot_local_named_with_id(
    state: &AppState,
    id: Uuid,
    tenant: &str,
    name: Option<String>,
    snapshot_id: Option<Uuid>,
) -> Result<SnapshotNode, OrchError> {
    let name = validate_snapshot_name(name)?;
    // Scale-to-zero removes the supervisor gate, but not the VM. Check the
    // durable status before looking up a live-runtime gate so callers receive
    // a lifecycle conflict for hibernated VMs rather than a false 404.
    let vm = ensure_vm_status(
        state,
        id,
        "snapshot",
        &[VmStatus::Running, VmStatus::Paused],
    )?;
    crate::api::ensure_vm_ancestry_owner(tenant, &vm)?;
    ensure_no_data_volumes(state, &vm, "snapshot").await?;
    let _operation = lock_live_operation_gate(state, id).await?;
    ensure_vm_incarnation(&vm, &get_local(state, id)?)?;
    let path = snapshot_local_locked(state, id, None, snapshot_id, SnapshotMode::ResumeRunning)
        .await?
        .path;
    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
    let snapshot = store
        .get_snapshot(&path)
        .map_err(crate::api::store_err)?
        .ok_or_else(|| OrchError::Internal("snapshot publication missing".into()))?;
    // Recorded under the operation gate, so two snapshots of one VM chain in
    // the order they were taken. The snapshot itself is already published;
    // a failure here only leaves it without a parent or a name.
    let recorded = match snapshot.owner_key.as_deref() {
        Some(owner_key) => store
            .record_snapshot_lineage(
                owner_key,
                id,
                snapshot.snapshot_id,
                name.as_deref(),
                Timestamp::now(),
            )
            .map(|parent| (parent, name)),
        None => Ok((None, None)),
    };
    let (parent_snapshot_id, name) = recorded.unwrap_or_else(|error| {
        tracing::warn!(vm = %id, snapshot_id = %snapshot.snapshot_id, %error,
            "snapshot was published without its lineage");
        (None, None)
    });
    Ok(SnapshotNode {
        snapshot,
        parent_snapshot_id,
        name,
    })
}

/// Return a running VM to one of its snapshots, in place: same id, network
/// policy, shares and idle timeout, with memory and disk as they were when
/// the snapshot was taken. Everything since is discarded, and commands and
/// terminal sessions in progress end.
///
/// This is a hibernation onto an image that already exists followed by a
/// wake. Binding the snapshot as the VM's wake image before the runtime is
/// stopped makes the whole operation resumable: after a crash or a failed
/// start the VM is hibernated on the snapshot and starts from it on its next
/// use.
///
/// Only the VM's own tenant may roll it back, admins included: the wake
/// restores customer state, so it is owner-bound like every other restore.
pub(crate) async fn rollback_local(
    state: &AppState,
    id: Uuid,
    tenant: &str,
    snapshot_id: Uuid,
) -> Result<VmRecord, OrchError> {
    let vm = ensure_vm_status(state, id, "roll back", &[VmStatus::Running])?;
    crate::api::ensure_vm_ancestry_owner(tenant, &vm)?;
    if state.fleet.is_some() {
        // A fleet wake image must be an artifact captured from this VM and
        // published with it; rollback targets are not.
        return Err(OrchError::Unprocessable(
            "rollback is not available on a fleet node; restore the snapshot into a new VM".into(),
        ));
    }
    ensure_no_data_volumes(state, &vm, "roll back").await?;
    let worker_state = state.clone();
    let tenant = tenant.to_owned();
    run_supervised_lifecycle(state, id, move |task| async move {
        rollback_local_owned(&worker_state, id, &tenant, snapshot_id, &task).await
    })
    .await?
}

async fn rollback_local_owned(
    state: &AppState,
    id: Uuid,
    tenant: &str,
    snapshot_id: Uuid,
    task: &OwnedTaskControl,
) -> Result<Result<VmRecord, OrchError>, OrchError> {
    // Held across the stop and the start, so every request for the VM waits
    // and then finds it running from the snapshot. The task holds it until
    // its registry entry is removed, so a queued wake cannot collide with it.
    task.hold_activation(activation_gate(state, id)?.lock_owned().await);
    hibernate_onto_snapshot(state, id, tenant, snapshot_id, task).await?;
    let hibernated = get_local(state, id)?;
    if hibernated.status != VmStatus::Hibernated {
        return Err(OrchError::Conflict(format!(
            "cannot activate VM {id} from {}",
            hibernated.status.as_str()
        )));
    }
    crate::api::ensure_vm_ancestry_owner(tenant, &hibernated)?;
    // As for a wake, a start that fails or is cancelled (DELETE, shutdown)
    // leaves the VM hibernated on the snapshot. That is the request's result,
    // not a failure of the worker that DELETE or shutdown waits for.
    Ok(
        restore_hibernated_vm(state, hibernated, tenant.to_owned(), false, task)
            .await
            .inspect_err(|error| {
                tracing::warn!(vm = %id, %snapshot_id, %error,
                    "rolled-back VM did not start; it is hibernated on the snapshot");
            }),
    )
}

/// The first half of a rollback: stop the running VM and leave it hibernated
/// with one of its snapshots as the wake image. Caller holds the activation
/// gate.
async fn hibernate_onto_snapshot(
    state: &AppState,
    id: Uuid,
    tenant: &str,
    snapshot_id: Uuid,
    task: &OwnedTaskControl,
) -> Result<(), OrchError> {
    let owner_key = {
        let _operation = lock_live_operation_gate(state, id).await?;
        let current = ensure_vm_status(state, id, "roll back", &[VmStatus::Running])?;
        // Checked again under the gate: the record may have changed hands.
        crate::api::ensure_vm_ancestry_owner(tenant, &current)?;
        let owner_key = tenant.to_owned();
        let (_, candidates) = vm_snapshots_local(state, &current)?;
        let target = candidates
            .into_iter()
            .find(|node| node.snapshot.snapshot_id == snapshot_id)
            .ok_or_else(|| {
                OrchError::NotFound(format!(
                    "snapshot {snapshot_id} is not a snapshot of VM {id} or of a VM it descends from"
                ))
            })?
            .snapshot;
        // Everything the wake will check, checked while the VM still runs.
        let snapshot = verify_snapshot_access(state, &target.path, Some(&owner_key))?;
        verify_snapshot_artifact_ready(
            state,
            &snapshot,
            state.config.image_admission_policy.require_signature,
            false,
        )
        .await?;
        crate::supervisor::verify_snapshot_integrity_async(&snapshot, || {
            task.is_cancelled()
                .then(|| lifecycle_cancelled_error(state, id))
        })
        .await?;
        if snapshot.memory_mib.is_none()
            || snapshot.vcpus.is_none()
            || snapshot.kernel_path.is_none()
            || snapshot.cmdline.is_none()
            || snapshot.rootfs_path.is_some() != snapshot.overlay_path.is_some()
        {
            return Err(OrchError::BadRequest(
                "snapshot predates restore metadata; create a new snapshot".into(),
            ));
        }
        // Check revision exhaustion before anything is bound or stopped.
        let record = terminal_record(state, id, VmStatus::Hibernated)?;
        if task.is_cancelled() {
            let _terminal_gate = state.terminal_transition_gate.lock().await;
            return finish_cancelled_lifecycle(
                state,
                id,
                task,
                lifecycle_cancelled_error(state, id),
            )
            .await;
        }
        let now = Timestamp::now();
        {
            let store = state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
            // Deleting a snapshot re-checks wake bindings under this lock, so
            // either the delete already won and the snapshot is gone here, or
            // this binding wins and the delete is refused.
            if store
                .get_snapshot_by_id(snapshot_id)
                .map_err(crate::api::store_err)?
                .is_none()
            {
                return Err(OrchError::NotFound(format!(
                    "snapshot {snapshot_id} not found"
                )));
            }
            store
                .upsert_hibernation(&tarit_store::HibernationRecord {
                    vm_id: id,
                    owner_key: owner_key.clone(),
                    snapshot_path: snapshot.path.clone(),
                    created_at: now,
                    updated_at: now,
                })
                .map_err(crate::api::store_err)?;
        }
        sync_wake_binding(state, &owner_key, id).await?;
        // From here the snapshot is the VM's durable wake image. Stopping the
        // runtime and publishing the hibernated record are retried as a unit.
        let _terminal_gate = state.terminal_transition_gate.lock().await;
        set_lifecycle_state(
            state,
            id,
            LifecycleState::Hibernating {
                record,
                stopped_at: None,
            },
        )?;
        finish_hibernation(state, id).await?;
        owner_key
    };
    set_snapshot_head_local(state, id, &owner_key, Some(snapshot_id));
    Ok(())
}

pub(crate) struct ForkSnapshotOutcome {
    pub(crate) path: String,
    pub(crate) live_stats: Option<tarit_proto::LiveSnapshotStats>,
}

/// Create the private snapshot that backs one local live-fork attempt. Its
/// child binding is committed with the snapshot row, so terminal cleanup never
/// has to infer ownership from filenames or timing.
pub async fn snapshot_local_for_fork(
    state: &AppState,
    source_id: Uuid,
    tenant: &str,
    child_id: Uuid,
) -> Result<ForkSnapshotOutcome, OrchError> {
    crate::api::ensure_vm_ancestry_owner(tenant, &get_local(state, source_id)?)?;
    // The caller chose `child_id`, so it is never used as the snapshot's id:
    // a retry finds its snapshot by the child binding, and every snapshot
    // bound to another source or owner gets the same answer.
    let bound = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_ephemeral_snapshots_for_vm(child_id)
        .map_err(crate::api::store_err)?
        .into_iter()
        .find(|snapshot| snapshot.vm_id != child_id);
    if let Some(existing) = bound {
        if existing.owner_key.as_deref() != Some(tenant) || existing.vm_id != source_id {
            return Err(OrchError::Conflict(format!(
                "fork child {child_id} is already bound to another operation"
            )));
        }
        return Ok(ForkSnapshotOutcome {
            path: existing.path,
            live_stats: None,
        });
    }
    let source = ensure_vm_status(state, source_id, "fork", &[VmStatus::Running])?;
    crate::api::ensure_vm_ancestry_owner(tenant, &source)?;
    ensure_no_data_volumes(state, &source, "fork").await?;
    let _operation = lock_live_operation_gate(state, source_id).await?;
    ensure_vm_incarnation(
        &source,
        &ensure_vm_status(state, source_id, "fork", &[VmStatus::Running])?,
    )?;
    snapshot_local_locked(
        state,
        source_id,
        Some(child_id),
        None,
        SnapshotMode::ResumeRunning,
    )
    .await
}

pub fn bind_localized_snapshot_to_fork(
    state: &AppState,
    snapshot_path: &str,
    child_id: Uuid,
) -> Result<(), OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .bind_snapshot_ephemeral_owner(snapshot_path, child_id)
        .map_err(crate::api::store_err)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SnapshotMode {
    ResumeRunning,
    LeavePaused,
}

/// Snapshot implementation for callers that already hold the exact runtime's
/// operation gate (hibernate must keep it through snapshot and teardown).
async fn snapshot_local_locked(
    state: &AppState,
    id: Uuid,
    ephemeral_owner_vm_id: Option<Uuid>,
    snapshot_id: Option<Uuid>,
    mode: SnapshotMode,
) -> Result<ForkSnapshotOutcome, OrchError> {
    let vm = ensure_vm_status(
        state,
        id,
        "snapshot",
        &[VmStatus::Running, VmStatus::Paused],
    )?;
    let running = vm.status == VmStatus::Running;
    let overlay_path = vm
        .runtime_layout
        .as_ref()
        .and_then(|layout| layout.overlay_path.as_ref())
        .map(|path| {
            state
                .supervisor
                .live_overlay_path(id, std::path::Path::new(path))
        });
    let memory_mib = vm.memory_mib;
    let queued = std::time::Instant::now();
    let permit = state.supervisor.snapshot_permit().await?;
    let queued = queued.elapsed();
    if queued >= std::time::Duration::from_secs(1) {
        tracing::info!(%id, queued_ms = queued.as_millis() as u64, "snapshot waited for a capture slot");
    }
    let sup = Arc::clone(&state.supervisor);
    let bundle = tokio::task::spawn_blocking(move || {
        // Released when the bundle's files are durable, even if this request
        // is abandoned while the capture runs.
        let _permit = permit;
        if mode == SnapshotMode::LeavePaused {
            // Hibernate must capture disk and RAM while parked, and stay parked
            // through artifact replication, durable publication and shutdown.
            sup.pause_vm(id)?;
            return sup.snapshot_bundle_vm(id, false, overlay_path, memory_mib);
        }
        if !running {
            return sup.snapshot_bundle_vm(id, false, overlay_path, memory_mib);
        }
        // The atomic live path clones the disk upper inside its final stop
        // and therefore needs reflink. On ext4 or tmpfs take the atomic
        // paused snapshot instead: memory and disk are captured in one pause
        // (the disk by an extent copy) and the VM resumes. Check first, so a
        // live attempt does not copy all of guest memory only to fail.
        let reflink = overlay_path
            .as_deref()
            .and_then(std::path::Path::parent)
            .map_or(Some(true), crate::supervisor::directory_supports_reflink);
        if reflink == Some(false) {
            return sup.snapshot_bundle_vm(id, true, overlay_path, memory_mib);
        }
        match sup.live_snapshot_bundle_vm(id, memory_mib, overlay_path.as_deref()) {
            Err(OrchError::ReflinkRequired(_)) => {
                tracing::warn!(
                    %id,
                    "overlay filesystem lacks reflink; using a paused snapshot instead of a live one"
                );
                sup.snapshot_bundle_vm(id, true, overlay_path, memory_mib)
            }
            other => other,
        }
    })
    .await;
    let mut bundle = match bundle {
        Ok(Ok(bundle)) => bundle,
        Ok(Err(error)) if mode == SnapshotMode::LeavePaused => return Err(error),
        Err(error) if mode == SnapshotMode::LeavePaused => {
            return Err(OrchError::Internal(format!(
                "snapshot task failed: {error}"
            )));
        }
        Ok(Err(error)) => {
            return Err(reconcile_failed_live_operation(state, &vm, error).await);
        }
        Err(error) => {
            return Err(reconcile_failed_live_operation(
                state,
                &vm,
                OrchError::Internal(format!("snapshot task failed: {error}")),
            )
            .await);
        }
    };
    let integrity_started = std::time::Instant::now();
    let integrity = bundle.integrity()?;
    let integrity_elapsed = integrity_started.elapsed();
    let admitted_image = if let Some(rootfs_path) = vm.rootfs_path.as_deref() {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_image_by_rootfs_path(rootfs_path)
            .map_err(crate::api::store_err)?
    } else {
        None
    };
    if let Some(image_record) = &admitted_image {
        image::verify_admitted_image_async(image_record, &state.config.image_admission_policy)
            .await
            .map_err(|error| {
                OrchError::Unprocessable(format!(
                    "snapshot image failed immutable admission: {error}"
                ))
            })?;
    }
    let artifact_identity = admitted_image
        .map(|image_record| {
            let immutable_image_digest = image_record.source_digest.ok_or_else(|| {
                OrchError::Unprocessable("snapshot image has no immutable source digest".into())
            })?;
            let rootfs_digest = image_record.rootfs_digest.ok_or_else(|| {
                OrchError::Unprocessable("snapshot image has no immutable rootfs digest".into())
            })?;
            let agent_digest = image_record.agent_digest.ok_or_else(|| {
                OrchError::Unprocessable("snapshot image has no injected-agent digest".into())
            })?;
            let kernel_digest = image::sha256_regular_file(std::path::Path::new(&vm.kernel_path))
                .map_err(|error| {
                OrchError::Unprocessable(format!(
                    "snapshot kernel failed immutable admission: {error}"
                ))
            })?;
            let boot_manifest_digest = ArtifactBootMetadata {
                version: ArtifactBootMetadata::VERSION,
                kernel_digest,
                immutable_image_digest: immutable_image_digest.clone(),
                rootfs_digest,
                agent_digest: agent_digest.clone(),
                memory_mib: vm.memory_mib,
                vcpus: vm.vcpus,
                cmdline: vm.cmdline.clone(),
                rootfs_read_only: vm.rootfs_read_only,
            }
            .digest()
            .map_err(|error| {
                OrchError::Internal(format!("encode artifact boot manifest: {error}"))
            })?;
            Ok::<_, OrchError>((immutable_image_digest, agent_digest, boot_manifest_digest))
        })
        .transpose()?;
    // R-006: record who owns this snapshot file so a later restore can verify
    // tenant access before the path is handed to the VMM. Fail closed if the
    // record cannot be written, so an unregistered snapshot cannot be restored.
    let record = tarit_store::SnapshotRecord {
        snapshot_id: snapshot_id.unwrap_or_else(Uuid::new_v4),
        path: bundle.snapshot_path().to_string(),
        overlay_path: bundle.overlay_path().map(str::to_string),
        host_id: state.config.host_id.clone(),
        owner_key: vm.owner_key.clone(),
        api_key_id: vm.api_key_id.clone(),
        vm_id: id,
        ephemeral_owner_vm_id,
        memory_mib: Some(vm.memory_mib),
        vcpus: Some(vm.vcpus),
        kernel_path: Some(vm.kernel_path.clone()),
        rootfs_path: vm.rootfs_path.clone(),
        rootfs_read_only: Some(vm.rootfs_read_only),
        cmdline: Some(vm.cmdline.clone()),
        content_digest: Some(integrity.content_digest.clone()),
        size_bytes: Some(integrity.size_bytes),
        allocated_bytes: integrity.allocated_bytes,
        created_at: Timestamp::now(),
    };
    let artifact = artifact_identity.zip(record.owner_key.clone()).map(
        |((immutable_image_digest, agent_digest, boot_manifest_digest), owner_key)| {
            ArtifactRecord {
                artifact_id: record.snapshot_id,
                owner_key,
                host_id: record.host_id.clone(),
                storage_locator: record.path.clone(),
                kind: ArtifactKind::VmSnapshot,
                status: ArtifactStatus::Available,
                content_digest: integrity.content_digest,
                size_bytes: integrity.size_bytes,
                immutable_image_digest,
                agent_digest,
                boot_manifest_digest,
                parent_artifact_id: None,
                source_vm_id: Some(id),
                creation_revision: vm.revision,
                integrity_manifest_digest: record
                    .content_digest
                    .clone()
                    .expect("snapshot digest was populated"),
                chunk_size_bytes: integrity.chunk_size_bytes,
                chunk_count: integrity.chunk_count,
                replication_state: ArtifactReplicationState::Ready,
                reference_count: 0,
                created_at: record.created_at,
                updated_at: record.created_at,
            }
        },
    );
    tracing::debug!(
        vm = %id,
        integrity = ?integrity_elapsed,
        admission = ?integrity_started.elapsed().saturating_sub(integrity_elapsed),
        "snapshot artifact phases"
    );
    let insert = {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        store.insert_snapshot(&record).and_then(|_| {
            artifact
                .as_ref()
                .map_or(Ok(()), |artifact| store.insert_artifact(artifact))
        })
    };
    if let Err(error) = insert {
        // SnapshotBundle's exact-inode cleanup runs before the operation gate
        // is released, so a failed ownership write cannot leave a restorable
        // but unowned RAM/disk pair.
        if let Ok(store) = state.store.lock() {
            if let Some(artifact) = artifact.as_ref() {
                let _ = store
                    .delete_artifact_if_unreferenced(&artifact.owner_key, artifact.artifact_id);
            }
            let _ = store.delete_snapshot(&record.path);
        }
        drop(bundle);
        return Err(crate::api::store_err(error));
    }
    if let Some(fleet) = state.fleet.as_ref() {
        if let Err(error) = fleet.upsert_snapshot(&record).await {
            if let Ok(store) = state.store.lock() {
                if let Some(artifact) = artifact.as_ref() {
                    let _ = store
                        .delete_artifact_if_unreferenced(&artifact.owner_key, artifact.artifact_id);
                }
                let _ = store.delete_snapshot(&record.path);
            }
            drop(bundle);
            return Err(crate::cluster::fleet_error(
                "publish opaque snapshot locator",
                error,
            ));
        }
        if let Some(artifact) = artifact.as_ref() {
            if let Err(error) = fleet.insert_artifact(artifact).await {
                let _ = fleet.delete_snapshot(&record).await;
                if let Ok(store) = state.store.lock() {
                    let _ = store
                        .delete_artifact_if_unreferenced(&artifact.owner_key, artifact.artifact_id);
                    let _ = store.delete_snapshot(&record.path);
                }
                drop(bundle);
                return Err(crate::cluster::fleet_error(
                    "publish immutable artifact",
                    error,
                ));
            }
            let primary_replica = tarit_types::ArtifactReplicaRecord {
                artifact_id: artifact.artifact_id,
                owner_key: artifact.owner_key.clone(),
                host_id: state.config.host_id.clone(),
                failure_domain: state.config.zone.clone(),
                storage_locator: artifact.storage_locator.clone(),
                status: tarit_types::ArtifactReplicaStatus::Available,
                content_digest: artifact.content_digest.clone(),
                size_bytes: artifact.size_bytes,
                integrity_manifest_digest: artifact.integrity_manifest_digest.clone(),
                verified_at: Some(artifact.updated_at),
                created_at: artifact.created_at,
                updated_at: artifact.updated_at,
            };
            if let Err(error) = fleet.upsert_artifact_replica(&primary_replica).await {
                let _ = fleet
                    .delete_artifact_if_unreferenced(&artifact.owner_key, artifact.artifact_id)
                    .await;
                let _ = fleet.delete_snapshot(&record).await;
                if let Ok(store) = state.store.lock() {
                    let _ = store
                        .delete_artifact_if_unreferenced(&artifact.owner_key, artifact.artifact_id);
                    let _ = store.delete_snapshot(&record.path);
                }
                drop(bundle);
                return Err(crate::cluster::fleet_error(
                    "publish primary artifact replica",
                    error,
                ));
            }
        }
    }
    let path = record.path;
    let live_stats = bundle.live_stats().cloned();
    bundle.persist();
    Ok(ForkSnapshotOutcome { path, live_stats })
}

/// Customer snapshots carry the source VM's RAM and disk. Only a known,
/// matching owner can restore them. Operator goldens use a separate type.
fn verify_snapshot_access(
    state: &AppState,
    snapshot_path: &str,
    restored_owner: Option<&str>,
) -> Result<tarit_store::SnapshotRecord, OrchError> {
    let snapshot = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_snapshot(snapshot_path)
        .map_err(crate::api::store_err)?;
    match snapshot {
        Some(rec) if restored_owner.is_some() && rec.owner_key.as_deref() == restored_owner => {
            Ok(rec)
        }
        Some(_) => Err(OrchError::Forbidden(
            "snapshot belongs to another tenant".into(),
        )),
        None => Err(OrchError::BadRequest(
            "unknown snapshot or missing manifest; restore requires a registered snapshot".into(),
        )),
    }
}

async fn verify_snapshot_artifact_ready(
    state: &AppState,
    snapshot: &tarit_store::SnapshotRecord,
    artifact_required: bool,
    allow_degraded_fleet: bool,
) -> Result<Option<ArtifactRecord>, OrchError> {
    let Some(owner_key) = snapshot.owner_key.as_deref() else {
        if artifact_required {
            return Err(OrchError::Unprocessable(
                "production restore requires a tenant-owned immutable artifact".into(),
            ));
        }
        return Ok(None);
    };
    let local = {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        match store.get_artifact(owner_key, snapshot.snapshot_id) {
            Ok(artifact) => Some(artifact),
            Err(tarit_store::StoreError::NotFound) => None,
            Err(error) => return Err(crate::api::store_err(error)),
        }
    };
    let Some(local) = local else {
        if artifact_required {
            return Err(OrchError::Unprocessable(
                "production restore requires a replicated immutable artifact".into(),
            ));
        }
        return Ok(None);
    };
    let snapshot_digest = snapshot.content_digest.as_deref().ok_or_else(|| {
        OrchError::Unprocessable("artifact-backed snapshot has no authenticated digest".into())
    })?;
    if local.status != ArtifactStatus::Available
        || local.replication_state != ArtifactReplicationState::Ready
        || local.content_digest != snapshot_digest
        || local.integrity_manifest_digest != snapshot_digest
        || local.size_bytes != snapshot.size_bytes.unwrap_or_default()
        || local.host_id != snapshot.host_id
        || local.storage_locator != snapshot.path
    {
        return Err(OrchError::Unavailable(
            "snapshot artifact is not verified and replication-ready".into(),
        ));
    }
    verify_artifact_boot_metadata(state, snapshot, &local).await?;
    if let Some(fleet) = state.fleet.as_ref() {
        let global = crate::cluster::fleet_lookup(
            "fleet get_artifact",
            fleet.get_artifact(owner_key, snapshot.snapshot_id),
        )
        .await?
        .map_err(|error| match error {
            tarit_fleet::FleetError::NotFound => {
                OrchError::Unavailable("snapshot artifact is absent from the fleet index".into())
            }
            error => crate::cluster::fleet_error("read fleet artifact", error),
        })?;
        if global.status != ArtifactStatus::Available
            || (!allow_degraded_fleet
                && global.replication_state != ArtifactReplicationState::Ready)
            || (allow_degraded_fleet
                && !matches!(
                    global.replication_state,
                    ArtifactReplicationState::Ready | ArtifactReplicationState::Degraded
                ))
            || global.content_digest != local.content_digest
            || global.integrity_manifest_digest != local.integrity_manifest_digest
            || global.boot_manifest_digest != local.boot_manifest_digest
            || global.size_bytes != local.size_bytes
        {
            return Err(OrchError::Unavailable(
                "fleet artifact is not verified and replication-ready".into(),
            ));
        }
    }
    Ok(Some(local))
}

async fn verify_artifact_boot_metadata(
    state: &AppState,
    snapshot: &tarit_store::SnapshotRecord,
    artifact: &ArtifactRecord,
) -> Result<(), OrchError> {
    let kernel_path = snapshot.kernel_path.as_deref().ok_or_else(|| {
        OrchError::Unprocessable("artifact is missing authenticated kernel metadata".into())
    })?;
    let rootfs_path = snapshot.rootfs_path.as_deref().ok_or_else(|| {
        OrchError::Unprocessable("artifact is missing authenticated rootfs metadata".into())
    })?;
    let image_record = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_image_by_rootfs_path(rootfs_path)
        .map_err(crate::api::store_err)?
        .ok_or_else(|| OrchError::Unavailable("artifact image is not admitted locally".into()))?;
    image::verify_admitted_image_async(&image_record, &state.config.image_admission_policy)
        .await
        .map_err(|error| OrchError::Unavailable(format!("artifact image verification: {error}")))?;
    let immutable_image_digest = image_record.source_digest.ok_or_else(|| {
        OrchError::Unprocessable("artifact image has no immutable source digest".into())
    })?;
    let rootfs_digest = image_record.rootfs_digest.ok_or_else(|| {
        OrchError::Unprocessable("artifact image has no immutable rootfs digest".into())
    })?;
    let agent_digest = image_record.agent_digest.ok_or_else(|| {
        OrchError::Unprocessable("artifact image has no injected-agent digest".into())
    })?;
    let boot = ArtifactBootMetadata {
        version: ArtifactBootMetadata::VERSION,
        kernel_digest: image::sha256_regular_file(std::path::Path::new(kernel_path)).map_err(
            |error| OrchError::Unavailable(format!("artifact kernel verification: {error}")),
        )?,
        immutable_image_digest,
        rootfs_digest,
        agent_digest,
        memory_mib: snapshot.memory_mib.ok_or_else(|| {
            OrchError::Unprocessable("artifact is missing authenticated memory metadata".into())
        })?,
        vcpus: snapshot.vcpus.ok_or_else(|| {
            OrchError::Unprocessable("artifact is missing authenticated vCPU metadata".into())
        })?,
        cmdline: snapshot.cmdline.clone().ok_or_else(|| {
            OrchError::Unprocessable("artifact is missing authenticated command line".into())
        })?,
        rootfs_read_only: snapshot.rootfs_read_only.ok_or_else(|| {
            OrchError::Unprocessable("artifact is missing authenticated rootfs mode".into())
        })?,
    };
    let digest = boot
        .digest()
        .map_err(|error| OrchError::Internal(format!("encode artifact boot metadata: {error}")))?;
    if digest != artifact.boot_manifest_digest
        || boot.immutable_image_digest != artifact.immutable_image_digest
        || boot.agent_digest != artifact.agent_digest
    {
        return Err(OrchError::Unavailable(
            "artifact boot metadata authentication failed".into(),
        ));
    }
    Ok(())
}

pub async fn localize_branch_artifact(
    state: &AppState,
    artifact: &ArtifactRecord,
    identity: &crate::config::ApiIdentity,
    require_replication_ready: bool,
) -> Result<String, OrchError> {
    if artifact.owner_key != identity.tenant {
        return Err(OrchError::Forbidden(
            "artifact belongs to another tenant".into(),
        ));
    }
    if state.supervisor.disk_pressure_snapshot().pressured {
        return Err(OrchError::Overloaded {
            message: "artifact localization is blocked by filesystem pressure".into(),
            retry_after_secs: 5,
        });
    }
    let gate = activation_gate(state, artifact.artifact_id)?;
    let _localization = gate.lock().await;
    let existing_local = {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        store
            .get_artifact(&identity.tenant, artifact.artifact_id)
            .ok()
            .and_then(|local| {
                store
                    .get_snapshot_by_id(artifact.artifact_id)
                    .ok()
                    .flatten()
                    .map(|snapshot| (local, snapshot))
            })
    };
    if let Some((local, snapshot)) = existing_local {
        if local.status == ArtifactStatus::Available
            && local.replication_state == ArtifactReplicationState::Ready
        {
            verify_artifact_boot_metadata(state, &snapshot, &local).await?;
            if let Some(fleet) = state.fleet.as_ref() {
                let replica = tarit_types::ArtifactReplicaRecord {
                    artifact_id: artifact.artifact_id,
                    owner_key: identity.tenant.clone(),
                    host_id: state.config.host_id.clone(),
                    failure_domain: state.config.zone.clone(),
                    storage_locator: local.storage_locator.clone(),
                    status: tarit_types::ArtifactReplicaStatus::Available,
                    content_digest: local.content_digest.clone(),
                    size_bytes: local.size_bytes,
                    integrity_manifest_digest: local.integrity_manifest_digest.clone(),
                    verified_at: Some(Timestamp::now()),
                    created_at: snapshot.created_at,
                    updated_at: Timestamp::now(),
                };
                let replication_state =
                    fleet
                        .upsert_artifact_replica(&replica)
                        .await
                        .map_err(|error| {
                            crate::cluster::fleet_error("repair fleet replica publication", error)
                        })?;
                if require_replication_ready && replication_state != ArtifactReplicationState::Ready
                {
                    return Err(OrchError::Unavailable(
                        "localized artifact has not satisfied replication policy".into(),
                    ));
                }
            }
            return Ok(local.storage_locator);
        }
    }
    let fleet = state
        .fleet
        .as_ref()
        .ok_or_else(|| OrchError::NotFound("artifact is not available on this node".into()))?;
    let mut replicas = crate::cluster::fleet_lookup(
        "fleet list_artifact_replicas",
        fleet.list_artifact_replicas(&identity.tenant, artifact.artifact_id),
    )
    .await?
    .map_err(|error| crate::cluster::fleet_error("list fleet replicas", error))?;
    replicas.retain(|replica| {
        replica.status == tarit_types::ArtifactReplicaStatus::Available
            && replica.verified_at.is_some()
            && replica.host_id != state.config.host_id
    });
    replicas.sort_by_key(|replica| (replica.host_id != artifact.host_id, replica.host_id.clone()));
    let mut source = None;
    for replica in replicas {
        match cluster::peer_rpc(state, &replica.host_id).await {
            Ok(Some(target)) => {
                source = Some(target);
                break;
            }
            Ok(None) | Err(OrchError::NotFound(_) | OrchError::Unavailable(_)) => continue,
            Err(error) => return Err(error),
        }
    }
    let source = source.ok_or_else(|| {
        OrchError::Unavailable("no healthy verified artifact replica is reachable".into())
    })?;
    let peer = Arc::clone(&state.peer);
    let descriptor_target = source.clone();
    let descriptor_identity = identity.clone();
    let artifact_id = artifact.artifact_id;
    let descriptor = tokio::task::spawn_blocking(move || {
        peer.artifact_descriptor(&descriptor_target, artifact_id, &descriptor_identity)
    })
    .await
    .map_err(|error| OrchError::Internal(format!("artifact descriptor join: {error}")))??;
    if descriptor.artifact_id != artifact.artifact_id
        || descriptor.content_digest != artifact.content_digest
        || descriptor.size_bytes != artifact.size_bytes
        || descriptor.immutable_image_digest != artifact.immutable_image_digest
        || descriptor.agent_digest != artifact.agent_digest
        || descriptor.boot_manifest_digest != artifact.boot_manifest_digest
        || descriptor.creation_revision != artifact.creation_revision
        || descriptor.integrity_manifest_digest != artifact.integrity_manifest_digest
        || descriptor.chunk_size_bytes != artifact.chunk_size_bytes
        || descriptor.chunk_count != artifact.chunk_count
        || descriptor.ram_bytes.checked_add(descriptor.overlay_bytes) != Some(descriptor.size_bytes)
        || descriptor.has_overlay != (descriptor.overlay_bytes > 0)
    {
        return Err(OrchError::Unavailable(
            "peer artifact descriptor does not match the fleet manifest".into(),
        ));
    }
    let boot_metadata = ArtifactBootMetadata {
        version: ArtifactBootMetadata::VERSION,
        kernel_digest: descriptor.kernel_digest.clone(),
        immutable_image_digest: descriptor.immutable_image_digest.clone(),
        rootfs_digest: descriptor.rootfs_digest.clone(),
        agent_digest: descriptor.agent_digest.clone(),
        memory_mib: descriptor.memory_mib,
        vcpus: descriptor.vcpus,
        cmdline: descriptor.cmdline.clone(),
        rootfs_read_only: descriptor.rootfs_read_only,
    };
    if boot_metadata.digest().map_err(|error| {
        OrchError::Internal(format!("encode peer artifact boot metadata: {error}"))
    })? != artifact.boot_manifest_digest
    {
        return Err(OrchError::Unavailable(
            "peer artifact boot metadata failed authentication".into(),
        ));
    }
    let local_kernel = image::sha256_regular_file(&state.config.kernel)
        .ok()
        .filter(|digest| digest == &descriptor.kernel_digest)
        .map(|_| state.config.kernel.clone());
    let local_image = {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_image_by_source_digest(&artifact.immutable_image_digest)
            .map_err(crate::api::store_err)?
    }
    .filter(|image_record| {
        image_record.rootfs_digest.as_deref() == Some(descriptor.rootfs_digest.as_str())
            && image_record.size_bytes == descriptor.rootfs_bytes
            && image_record.agent_digest.as_deref() == Some(artifact.agent_digest.as_str())
    });
    let local_image = match local_image {
        Some(record)
            if image::verify_admitted_image_async(
                &record,
                &state.config.image_admission_policy,
            )
            .await
            .is_ok() =>
        {
            Some(record)
        }
        _ => None,
    };

    let boot_dir = state.config.images_dir.join("peer-boot-inputs");
    if local_kernel.is_none() || local_image.is_none() {
        create_private_directory(&boot_dir, "peer boot-input directory")?;
    }
    let boot_bytes = (local_kernel.is_none() as u64)
        .checked_mul(descriptor.kernel_bytes)
        .and_then(|bytes| {
            bytes.checked_add((local_image.is_none() as u64) * descriptor.rootfs_bytes)
        })
        .ok_or_else(|| OrchError::Unprocessable("boot-input localization size overflow".into()))?;
    let _boot_reservation = (boot_bytes > 0)
        .then(|| {
            state.supervisor.reserve_artifact_localization(
                boot_dir.clone(),
                boot_bytes,
                u64::from(local_kernel.is_none()) + u64::from(local_image.is_none()),
            )
        })
        .transpose()?;
    let boot_token = Uuid::new_v4();
    let staging_kernel = boot_dir.join(format!(".kernel-stage-{boot_token}"));
    let staging_rootfs = boot_dir.join(format!(".rootfs-stage-{boot_token}"));
    let final_kernel = boot_dir.join(format!("kernel-{}-{boot_token}", artifact.artifact_id));
    let final_rootfs = boot_dir.join(format!("rootfs-{}-{boot_token}.ext4", artifact.artifact_id));
    if local_kernel.is_none() || local_image.is_none() {
        let peer = Arc::clone(&state.peer);
        let target = source.clone();
        let transfer_identity = identity.clone();
        let transfer_descriptor = descriptor.clone();
        let need_kernel = local_kernel.is_none();
        let need_rootfs = local_image.is_none();
        let kernel_stage = staging_kernel.clone();
        let rootfs_stage = staging_rootfs.clone();
        let transfer = tokio::task::spawn_blocking(move || {
            if need_kernel {
                let mut kernel = create_private_replica_file(&kernel_stage)?;
                let (bytes, digest) = peer.download_artifact_component(
                    &target,
                    transfer_descriptor.artifact_id,
                    "kernel",
                    &transfer_identity,
                    &mut kernel,
                    transfer_descriptor.kernel_bytes,
                )?;
                if bytes != transfer_descriptor.kernel_bytes
                    || digest != transfer_descriptor.kernel_digest
                {
                    return Err(OrchError::Unprocessable(
                        "peer kernel digest or length mismatch".into(),
                    ));
                }
            }
            if need_rootfs {
                let mut rootfs = create_private_replica_file(&rootfs_stage)?;
                let (bytes, digest) = peer.download_artifact_component(
                    &target,
                    transfer_descriptor.artifact_id,
                    "rootfs",
                    &transfer_identity,
                    &mut rootfs,
                    transfer_descriptor.rootfs_bytes,
                )?;
                if bytes != transfer_descriptor.rootfs_bytes
                    || digest != transfer_descriptor.rootfs_digest
                {
                    return Err(OrchError::Unprocessable(
                        "peer rootfs digest or length mismatch".into(),
                    ));
                }
            }
            Ok::<(), OrchError>(())
        })
        .await
        .map_err(|error| OrchError::Internal(format!("boot-input transfer join: {error}")))?;
        if let Err(error) = transfer {
            cleanup_replica_paths([&staging_kernel, &staging_rootfs]);
            return Err(error);
        }
        use std::os::unix::fs::PermissionsExt as _;
        let publish = (|| -> std::io::Result<()> {
            if local_kernel.is_none() {
                std::fs::set_permissions(&staging_kernel, std::fs::Permissions::from_mode(0o444))?;
                std::fs::rename(&staging_kernel, &final_kernel)?;
            }
            if local_image.is_none() {
                std::fs::set_permissions(&staging_rootfs, std::fs::Permissions::from_mode(0o444))?;
                std::fs::rename(&staging_rootfs, &final_rootfs)?;
            }
            Ok(())
        })();
        if let Err(error) = publish {
            cleanup_replica_paths([
                &staging_kernel,
                &staging_rootfs,
                &final_kernel,
                &final_rootfs,
            ]);
            return Err(OrchError::Internal(format!(
                "publish localized boot inputs: {error}"
            )));
        }
    }
    let kernel_path = local_kernel.unwrap_or(final_kernel);
    let image_record = match local_image {
        Some(image_record) => image_record,
        None => {
            let image_record = tarit_store::ImageRecord {
                name: format!("peer-{}", artifact.artifact_id),
                tag: "immutable".into(),
                rootfs_path: final_rootfs.display().to_string(),
                created_at: Timestamp::now(),
                size_bytes: descriptor.rootfs_bytes,
                source_ref: descriptor.image_source_ref.clone(),
                source_digest: Some(descriptor.immutable_image_digest.clone()),
                rootfs_digest: Some(descriptor.rootfs_digest.clone()),
                agent_digest: Some(descriptor.agent_digest.clone()),
                provenance_key_digest: descriptor.provenance_key_digest.clone(),
                provenance_verified_at: descriptor.provenance_verified_at,
                operator_base: false,
                golden_snapshot_path: None,
                prewarm: None,
            };
            if let Err(error) = image::verify_admitted_image_async(
                &image_record,
                &state.config.image_admission_policy,
            )
            .await
            {
                cleanup_replica_paths([&final_rootfs]);
                return Err(OrchError::Unavailable(format!(
                    "transferred image failed admission: {error}"
                )));
            }
            state
                .store
                .lock()
                .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                .upsert_image(&image_record)
                .map_err(crate::api::store_err)?;
            image_record
        }
    };

    let snapshot_dir = state.config.socket_dir.join("snapshots");
    if !snapshot_dir.exists() {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&snapshot_dir).map_err(|error| {
            OrchError::Internal(format!("create replica snapshot directory: {error}"))
        })?;
    }
    let snapshot_dir_metadata = std::fs::symlink_metadata(&snapshot_dir).map_err(|error| {
        OrchError::Internal(format!("inspect replica snapshot directory: {error}"))
    })?;
    use std::os::unix::fs::PermissionsExt as _;
    if !snapshot_dir_metadata.is_dir()
        || snapshot_dir_metadata.file_type().is_symlink()
        || snapshot_dir_metadata.permissions().mode() & 0o077 != 0
    {
        return Err(OrchError::Unavailable(
            "replica snapshot directory is not a private real directory".into(),
        ));
    }
    let localization_bytes = descriptor
        .ram_bytes
        .checked_add(descriptor.overlay_bytes)
        .and_then(|bytes| bytes.checked_add(descriptor.integrity_bytes))
        .ok_or_else(|| OrchError::Unprocessable("artifact localization size overflow".into()))?;
    // Hold the exact reservation through sync+rename+metadata publication so
    // concurrent snapshots/localizations cannot turn a clean preflight into a
    // partial ENOSPC transfer.
    let _disk_reservation = state.supervisor.reserve_artifact_localization(
        snapshot_dir.clone(),
        localization_bytes,
        if descriptor.has_overlay { 3 } else { 2 },
    )?;
    artifact_localization_reservation_failpoint(artifact.artifact_id).await;
    let token = Uuid::new_v4();
    let staging_ram = snapshot_dir.join(format!(".replica-stage-{token}.ram"));
    let staging_overlay = snapshot_dir.join(format!(".replica-stage-{token}.cow"));
    let staging_integrity = PathBuf::from(format!("{}.integrity", staging_ram.display()));
    let final_ram = snapshot_dir.join(format!("replica-{}-{token}.ram", artifact.artifact_id));
    let final_overlay = snapshot_dir.join(format!("replica-{}-{token}.cow", artifact.artifact_id));
    let final_integrity = PathBuf::from(format!("{}.integrity", final_ram.display()));
    let transfer_result = {
        let peer = Arc::clone(&state.peer);
        let target = source.clone();
        let identity = identity.clone();
        let ram_path = staging_ram.clone();
        let overlay_path = staging_overlay.clone();
        let integrity_path = staging_integrity.clone();
        let descriptor = descriptor.clone();
        tokio::task::spawn_blocking(move || {
            let mut ram = create_private_replica_file(&ram_path)?;
            let (ram_bytes, _) = peer.download_artifact_component(
                &target,
                descriptor.artifact_id,
                "ram",
                &identity,
                &mut ram,
                descriptor.ram_bytes,
            )?;
            if ram_bytes != descriptor.ram_bytes {
                return Err(OrchError::Unprocessable(
                    "peer RAM artifact length mismatch".into(),
                ));
            }
            if descriptor.has_overlay {
                let mut overlay = create_private_replica_file(&overlay_path)?;
                let (bytes, _) = peer.download_artifact_component(
                    &target,
                    descriptor.artifact_id,
                    "overlay",
                    &identity,
                    &mut overlay,
                    descriptor.overlay_bytes,
                )?;
                if bytes != descriptor.overlay_bytes {
                    return Err(OrchError::Unprocessable(
                        "peer overlay artifact length mismatch".into(),
                    ));
                }
            }
            let manifest_bound = descriptor
                .chunk_count
                .checked_mul(128)
                .and_then(|bytes| bytes.checked_add(1024 * 1024))
                .ok_or_else(|| OrchError::Unprocessable("manifest size bound overflow".into()))?;
            if descriptor.integrity_bytes > manifest_bound {
                return Err(OrchError::Unprocessable(
                    "peer integrity manifest exceeds its authenticated bound".into(),
                ));
            }
            let mut integrity = create_private_replica_file(&integrity_path)?;
            let (bytes, digest) = peer.download_artifact_component(
                &target,
                descriptor.artifact_id,
                "integrity",
                &identity,
                &mut integrity,
                manifest_bound,
            )?;
            if bytes != descriptor.integrity_bytes || digest != descriptor.integrity_manifest_digest
            {
                return Err(OrchError::Unprocessable(
                    "peer integrity manifest digest or length mismatch".into(),
                ));
            }
            Ok::<(), OrchError>(())
        })
        .await
        .map_err(|error| OrchError::Internal(format!("artifact transfer join: {error}")))?
    };
    if let Err(error) = transfer_result {
        cleanup_replica_paths([&staging_ram, &staging_overlay, &staging_integrity]);
        return Err(error);
    }
    let staging_snapshot = tarit_store::SnapshotRecord {
        snapshot_id: artifact.artifact_id,
        path: staging_ram.display().to_string(),
        overlay_path: descriptor
            .has_overlay
            .then(|| staging_overlay.display().to_string()),
        host_id: state.config.host_id.clone(),
        owner_key: Some(identity.tenant.clone()),
        api_key_id: Some(identity.api_key_id.clone()),
        vm_id: descriptor.source_vm_id,
        ephemeral_owner_vm_id: None,
        memory_mib: Some(descriptor.memory_mib),
        vcpus: Some(descriptor.vcpus),
        kernel_path: Some(kernel_path.display().to_string()),
        rootfs_path: Some(image_record.rootfs_path.clone()),
        rootfs_read_only: Some(descriptor.rootfs_read_only),
        cmdline: Some(descriptor.cmdline.clone()),
        content_digest: Some(descriptor.content_digest.clone()),
        size_bytes: Some(descriptor.size_bytes),
        allocated_bytes: None,
        created_at: Timestamp::now(),
    };
    if let Err(error) =
        crate::supervisor::verify_snapshot_integrity_async(&staging_snapshot, || None).await
    {
        cleanup_replica_paths([&staging_ram, &staging_overlay, &staging_integrity]);
        return Err(error);
    }
    let mut files = vec![
        (&staging_ram, &final_ram),
        (&staging_integrity, &final_integrity),
    ];
    files.extend(
        descriptor
            .has_overlay
            .then_some((&staging_overlay, &final_overlay)),
    );
    publish_replica_files(&files).map_err(|error| {
        cleanup_replica_paths([
            &staging_ram,
            &staging_overlay,
            &staging_integrity,
            &final_ram,
            &final_overlay,
            &final_integrity,
        ]);
        OrchError::Internal(format!("publish localized artifact files: {error}"))
    })?;
    let final_snapshot = tarit_store::SnapshotRecord {
        path: final_ram.display().to_string(),
        overlay_path: descriptor
            .has_overlay
            .then(|| final_overlay.display().to_string()),
        // Of this copy: the files of another node may be laid out differently.
        allocated_bytes: crate::supervisor::allocated_bytes(
            std::iter::once(&final_ram)
                .chain(descriptor.has_overlay.then_some(&final_overlay))
                .map(std::fs::metadata),
        ),
        ..staging_snapshot
    };
    let local_artifact = ArtifactRecord {
        host_id: state.config.host_id.clone(),
        storage_locator: final_snapshot.path.clone(),
        replication_state: ArtifactReplicationState::Ready,
        reference_count: 0,
        created_at: final_snapshot.created_at,
        updated_at: final_snapshot.created_at,
        ..artifact.clone()
    };
    let local_insert = {
        let store = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        store
            .insert_snapshot(&final_snapshot)
            .and_then(|_| store.insert_artifact(&local_artifact))
    };
    if let Err(error) = local_insert {
        if let Ok(store) = state.store.lock() {
            let _ = store.delete_snapshot(&final_snapshot.path);
            let _ = store
                .delete_artifact_if_unreferenced(&local_artifact.owner_key, artifact.artifact_id);
        }
        cleanup_replica_paths([&final_ram, &final_overlay, &final_integrity]);
        return Err(crate::api::store_err(error));
    }
    let replica = tarit_types::ArtifactReplicaRecord {
        artifact_id: artifact.artifact_id,
        owner_key: identity.tenant.clone(),
        host_id: state.config.host_id.clone(),
        failure_domain: state.config.zone.clone(),
        storage_locator: final_snapshot.path.clone(),
        status: tarit_types::ArtifactReplicaStatus::Available,
        content_digest: artifact.content_digest.clone(),
        size_bytes: artifact.size_bytes,
        integrity_manifest_digest: artifact.integrity_manifest_digest.clone(),
        verified_at: Some(Timestamp::now()),
        created_at: final_snapshot.created_at,
        updated_at: Timestamp::now(),
    };
    let state_value = fleet
        .upsert_artifact_replica(&replica)
        .await
        .map_err(|error| crate::cluster::fleet_error("publish fleet replica", error))?;
    if require_replication_ready && state_value != ArtifactReplicationState::Ready {
        return Err(OrchError::Unavailable(
            "artifact replica was verified but the failure-domain policy is not yet satisfied"
                .into(),
        ));
    }
    Ok(final_snapshot.path)
}

/// Test builds: hold a create after its VM is published and before its
/// settings are applied, so a test can drop the request there.
#[cfg(feature = "test-failpoints")]
async fn create_published_failpoint(id: Uuid) {
    let Some(milliseconds) = std::env::var("TARIT_TEST_CREATE_PAUSE_AFTER_BOOT_MS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|milliseconds| *milliseconds > 0)
    else {
        return;
    };
    tracing::warn!(vm = %id, milliseconds, "test create paused after its VM was published");
    tokio::time::sleep(std::time::Duration::from_millis(milliseconds)).await;
}

#[cfg(not(feature = "test-failpoints"))]
async fn create_published_failpoint(_id: Uuid) {}

#[cfg(feature = "test-failpoints")]
async fn artifact_localization_reservation_failpoint(artifact_id: Uuid) {
    let Ok(value) = std::env::var("TARIT_TEST_LOCALIZE_PAUSE_AFTER_RESERVE_MS") else {
        return;
    };
    let Ok(milliseconds) = value.parse::<u64>() else {
        return;
    };
    if milliseconds == 0 {
        return;
    }
    tracing::warn!(
        %artifact_id,
        milliseconds,
        "test artifact localization paused after disk reservation"
    );
    tokio::time::sleep(std::time::Duration::from_millis(milliseconds)).await;
}

#[cfg(not(feature = "test-failpoints"))]
async fn artifact_localization_reservation_failpoint(_artifact_id: Uuid) {}

fn create_private_replica_file(path: &std::path::Path) -> Result<std::fs::File, OrchError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| OrchError::Internal(format!("create replica staging file: {error}")))
}

fn create_private_directory(path: &std::path::Path, purpose: &str) -> Result<(), OrchError> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    if !path.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(path)
            .map_err(|error| OrchError::Internal(format!("create {purpose}: {error}")))?;
    }
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| OrchError::Internal(format!("inspect {purpose}: {error}")))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(OrchError::Unavailable(format!(
            "{purpose} is not a private real directory"
        )));
    }
    Ok(())
}

/// Give the verified files of a replica their final names. They can be as old as
/// their download, so they are dated now first, and never back: the artifact
/// sweep then sees that they are newer than the references it has read.
fn publish_replica_files(files: &[(&PathBuf, &PathBuf)]) -> std::io::Result<()> {
    for (staging, _) in files {
        let file = std::fs::File::open(staging)?;
        let modified = file.metadata()?.modified()?;
        file.set_modified(modified.max(std::time::SystemTime::now()))?;
    }
    for (staging, destination) in files {
        std::fs::rename(staging, destination)?;
    }
    Ok(())
}

fn cleanup_replica_paths<'a>(paths: impl IntoIterator<Item = &'a PathBuf>) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

pub async fn egress_local(
    state: &AppState,
    id: Uuid,
    allowlist: Vec<String>,
    allow_existing: bool,
) -> Result<usize, OrchError> {
    let owner_key = vm_get(state, id)?.owner_key.ok_or_else(|| {
        OrchError::BadRequest("admin-owned VM has no durable tenant policy".into())
    })?;
    let current = get_egress_policy_local(state, id, &owner_key)?;
    let policy = put_egress_policy_local(
        state,
        id,
        &owner_key,
        current.revision,
        allowlist,
        allow_existing,
    )
    .await?;
    Ok(policy.allowlist.len())
}

/// Bring the host's rules for a running VM in line with what its policy's
/// host names resolve to now. The stored policy and its revision do not
/// change. Returns whether the rules were replaced.
///
/// Replacing rules briefly holds the VM's traffic (see
/// `NetProvisioner::apply_egress`), so this does nothing when the addresses
/// are the ones already applied.
pub(crate) async fn refresh_egress_names_local(
    state: &AppState,
    id: Uuid,
    owner_key: &str,
) -> Result<bool, OrchError> {
    // Same gates, in the same order, as a policy update.
    let activation = activation_gate(state, id)?;
    let activation_guard = activation.lock_owned().await;
    let vm = vm_get(state, id)?;
    if vm.status != VmStatus::Running || vm.owner_key.as_deref() != Some(owner_key) {
        return Ok(false);
    }
    let operation = lock_live_operation_gate(state, id).await?;
    let policy = get_egress_policy_local(state, id, owner_key)?;
    let policy = CommittedEgress::enforceable(&policy);
    let effective = state.egress_names.expand(&policy.allowlist);
    // Without a provisioned network there are no rules to follow the names.
    let Some(applied) = state.supervisor.applied_egress(id) else {
        return Ok(false);
    };
    if applied == effective {
        return Ok(false);
    }
    let supervisor = Arc::clone(&state.supervisor);
    let allow_existing = policy.allow_existing;
    tokio::task::spawn_blocking(move || {
        let _activation = activation_guard;
        let _operation = operation;
        supervisor.update_egress(id, &policy.allowlist, effective, allow_existing)
    })
    .await
    .map_err(|join| OrchError::Internal(format!("egress refresh join: {join}")))??;
    Ok(true)
}

pub fn get_egress_policy_local(
    state: &AppState,
    id: Uuid,
    owner_key: &str,
) -> Result<EgressPolicyRecord, OrchError> {
    let vm = vm_get(state, id)?;
    if vm.owner_key.as_deref() != Some(owner_key) {
        return Err(OrchError::Forbidden("VM belongs to another tenant".into()));
    }
    let stored = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .read_egress_policy(owner_key, id)
        .map_err(crate::api::store_err)?;
    let policy = stored.map(|(policy, damage)| {
        if let Some(damage) = damage {
            tracing::error!(vm = %id, %damage, "the VM's stored egress policy is damaged; it reads as deny all until a policy is set");
        }
        policy
    });
    Ok(policy.unwrap_or(EgressPolicyRecord {
        vm_id: id,
        owner_key: owner_key.to_string(),
        revision: 1,
        allowlist: Vec::new(),
        allow_existing: false,
        created_at: vm.created_at,
        updated_at: vm.updated_at,
    }))
}

pub async fn put_egress_policy_local(
    state: &AppState,
    id: Uuid,
    owner_key: &str,
    expected_revision: u64,
    allowlist: Vec<String>,
    allow_existing: bool,
) -> Result<EgressPolicyRecord, OrchError> {
    // Serialize with HTTP/PTY/SSH activation so a policy update cannot race a
    // hibernated VM's transition back to a newly provisioned TAP.
    let activation = activation_gate(state, id)?;
    let activation_guard = activation.lock_owned().await;
    let vm = vm_get(state, id)?;
    if vm.owner_key.as_deref() != Some(owner_key) {
        return Err(OrchError::Forbidden("VM belongs to another tenant".into()));
    }
    if !LIVE_CONTROL_STATUSES.contains(&vm.status) && vm.status != VmStatus::Hibernated {
        return Err(OrchError::Conflict(format!(
            "cannot update egress for VM {id} while {}",
            vm.status.as_str()
        )));
    }
    let _operation = if vm.status == VmStatus::Hibernated {
        None
    } else {
        Some(lock_live_operation_gate(state, id).await?)
    };
    let allowlist = crate::egress_names::normalize_declared(&allowlist)?;
    let now = Timestamp::now();
    if vm.status != VmStatus::Hibernated {
        let current = get_egress_policy_local(state, id, owner_key)?;
        if current.revision != expected_revision {
            return Err(OrchError::Conflict(format!(
                "egress policy revision is {}, expected {expected_revision}",
                current.revision
            )));
        }
        expected_revision
            .checked_add(1)
            .ok_or_else(|| OrchError::Conflict("egress policy revision overflow".into()))?;
        // The owned blocking operation survives request cancellation with both
        // lifecycle gates held until host application and persistence settle.
        let state = state.clone();
        let owner_key = owner_key.to_owned();
        return tokio::task::spawn_blocking(move || {
            let _activation = activation_guard;
            let _operation = _operation;
            apply_and_commit_egress(
                &current,
                &allowlist,
                allow_existing,
                // The stored policy keeps host names; the host is given the
                // addresses they resolve to (this thread may block on DNS).
                |rules, existing| {
                    state.supervisor.update_egress(
                        id,
                        rules,
                        state.egress_names.resolve(rules),
                        existing,
                    )
                },
                || {
                    state
                        .store
                        .lock()
                        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                        .update_egress_policy(
                            &owner_key,
                            id,
                            expected_revision,
                            &allowlist,
                            allow_existing,
                            now,
                        )
                        .map_err(crate::api::store_err)
                },
            )
        })
        .await
        .map_err(|error| OrchError::Internal(format!("egress update join: {error}")))?;
    }
    if vm.status == VmStatus::Hibernated {
        if let Some(fleet) = state.fleet.as_ref() {
            let current = get_egress_policy_local(state, id, owner_key)?;
            if current.revision != expected_revision {
                return Err(OrchError::Conflict(format!(
                    "egress policy revision is {}, expected {expected_revision}",
                    current.revision
                )));
            }
            let replacement = EgressPolicyRecord {
                vm_id: id,
                owner_key: owner_key.to_string(),
                revision: expected_revision
                    .checked_add(1)
                    .ok_or_else(|| OrchError::Conflict("egress policy revision overflow".into()))?,
                allowlist: allowlist.clone(),
                allow_existing,
                created_at: current.created_at,
                updated_at: now,
            };
            if let Err(error) = fleet
                .update_hibernation_egress(owner_key, id, expected_revision, &replacement)
                .await
            {
                tracing::warn!(%id, tenant = owner_key, %error,
                    "durable hibernation egress update failed");
                return Err(OrchError::Conflict(format!(
                    "durable hibernation egress update: {error}"
                )));
            }
        }
    }
    let policy = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .update_egress_policy(
            owner_key,
            id,
            expected_revision,
            &allowlist,
            allow_existing,
            now,
        )
        .map_err(|error| {
            tracing::error!(%id, tenant = owner_key, %error,
                "local hibernation egress persistence failed after fleet CAS");
            crate::api::store_err(error)
        })?;
    Ok(policy)
}

// Host application may have partially changed rules even on error. Restore the
// last committed policy on either failure; never publish the requested revision
// before successful host application. NetProvisioner contains failed updates.
//
// BadRequest/Conflict/NotFound from the apply step are refusals, not host failures
// (see Supervisor::update_egress and NetProvisioner::apply_egress). BadRequest
// (no host networking, no allocation, invalid rule) is always raised before
// any host rule is touched, and so is Conflict (the VM lost its TAP). NotFound means this VM's allocation is not, or no
// longer, active; if it is raised after rules were touched, apply_egress has
// already taken the TAP down. In all cases a restore would be refused the
// same way and turn a clean 4xx into a 500, so return the refusal as is.
fn apply_and_commit_egress(
    current: &EgressPolicyRecord,
    allowlist: &[String],
    allow_existing: bool,
    mut apply: impl FnMut(&[String], bool) -> Result<usize, OrchError>,
    persist: impl FnOnce() -> Result<EgressPolicyRecord, OrchError>,
) -> Result<EgressPolicyRecord, OrchError> {
    let result = match apply(allowlist, allow_existing) {
        Err(
            refused @ (OrchError::BadRequest(_) | OrchError::Conflict(_) | OrchError::NotFound(_)),
        ) => return Err(refused),
        applied => applied.and_then(|_| persist()),
    };
    // A damaged policy cannot be applied again: back to the VM being blocked.
    let committed = CommittedEgress::enforceable(current);
    match result {
        Ok(policy) => Ok(policy),
        Err(error) => match apply(&committed.allowlist, committed.allow_existing) {
            Ok(_) => Err(error),
            Err(rollback) => Err(OrchError::Internal(format!(
                "egress update failed: {error}; restoring committed revision {} also failed: {rollback}; host containment remains required; policy update was not committed",
                current.revision
            ))),
        },
    }
}

/// DELETE must still authorize the tenant while a retryable transition is
/// pending; stop_local serializes and finishes that transition before teardown.
pub(crate) fn get_local_for_delete(state: &AppState, id: Uuid) -> Result<VmRecord, OrchError> {
    vm_get(state, id)
}

pub fn get_local(state: &AppState, id: Uuid) -> Result<VmRecord, OrchError> {
    if matches!(
        lifecycle_state(state, id)?,
        Some(LifecycleState::Reconciling { .. } | LifecycleState::Hibernating { .. })
    ) {
        return Err(OrchError::Unavailable(format!(
            "vm {id} lifecycle reconciliation is pending"
        )));
    }
    vm_get(state, id)
}

/// A VM's record for a read, which neither waits for nor joins an operation.
///
/// While a hibernation runs, reads answer as the VM list does: with the
/// committed record until teardown has stopped the VMM, and with the
/// hibernated record from then on, when the captured state is already durable.
/// [`get_local`] refuses both, which made a client polling a sandbox that
/// hibernated itself fail with 503. A transition that could not be observed
/// still refuses: no record is known to be true.
///
/// It also authorizes requests that make the VM run before they use it (exec,
/// files, terminals, shares, resume). They are not refused during a
/// hibernation either: they queue on the activation gate it holds and then
/// wake the VM. Such a caller must go on through [`ensure_active_local_as`] or
/// the like, which checks the record again under that gate.
pub fn get_local_view(state: &AppState, id: Uuid) -> Result<VmRecord, OrchError> {
    match lifecycle_state(state, id)? {
        Some(LifecycleState::Reconciling { .. }) => Err(OrchError::Unavailable(format!(
            "vm {id} lifecycle reconciliation is pending"
        ))),
        Some(LifecycleState::Hibernating {
            record,
            stopped_at: Some(_),
        }) => Ok(record),
        _ => vm_get(state, id),
    }
}

/// Live VMM status for a locally-owned VM (state/uptime/vcpus/mem/vcpu_alive),
/// queried from the `vmm serve` process over its UDS.
pub async fn status_local(
    state: &AppState,
    expected: &VmRecord,
) -> Result<serde_json::Value, OrchError> {
    let id = expected.id;
    let live_record = || {
        let record = ensure_vm_status(state, id, "query live status for", LIVE_CONTROL_STATUSES)?;
        ensure_vm_incarnation(expected, &record)?;
        Ok::<_, OrchError>(record)
    };
    live_record()?;
    let runtime = state.supervisor.operation_gate(id)?;
    // Confirm the record again now that the runtime is pinned, before asking it.
    live_record()?;
    let mut status = read_live_status(state, id).await?;
    ensure_live_runtime(state, id, &runtime)?;
    if status.state == tarit_vmm_client::VmState::Stopped {
        // Recording shutdown changes lifecycle and billing. Confirm it on the
        // same runtime under its operation gate before publishing either change.
        let _operation = lock_live_runtime(state, id, &runtime).await?;
        status = read_live_status(state, id).await?;
        ensure_live_runtime(state, id, &runtime)?;
        let record = live_record()?;
        if status.state == tarit_vmm_client::VmState::Stopped {
            retain_confirmed_guest_stop(state, record, Timestamp::now())?;
        }
    } else {
        live_record()?;
    }
    serde_json::to_value(status).map_err(|e| OrchError::Internal(format!("status encode: {e}")))
}

pub async fn set_balloon_local(
    state: &AppState,
    id: Uuid,
    target_mib: u64,
) -> Result<(u64, u64, u32, u32), OrchError> {
    let vm = ensure_vm_status(
        state,
        id,
        "set balloon for",
        &[VmStatus::Running, VmStatus::Paused],
    )?;
    if target_mib > vm.memory_mib {
        return Err(OrchError::BadRequest(format!(
            "balloon target {target_mib} MiB exceeds VM memory {} MiB",
            vm.memory_mib
        )));
    }
    let _operation = lock_live_operation_gate(state, id).await?;
    let vm = ensure_vm_status(
        state,
        id,
        "set balloon for",
        &[VmStatus::Running, VmStatus::Paused],
    )?;
    if target_mib > vm.memory_mib {
        return Err(OrchError::BadRequest(format!(
            "balloon target {target_mib} MiB exceeds VM memory {} MiB",
            vm.memory_mib
        )));
    }
    let supervisor = Arc::clone(&state.supervisor);
    tokio::task::spawn_blocking(move || supervisor.set_balloon_vm(id, target_mib))
        .await
        .map_err(|error| OrchError::Internal(format!("balloon join: {error}")))?
}

pub async fn balloon_local(state: &AppState, id: Uuid) -> Result<(u64, u64, u32, u32), OrchError> {
    ensure_vm_status(
        state,
        id,
        "get balloon for",
        &[VmStatus::Running, VmStatus::Paused],
    )?;
    let _operation = lock_live_operation_gate(state, id).await?;
    ensure_vm_status(
        state,
        id,
        "get balloon for",
        &[VmStatus::Running, VmStatus::Paused],
    )?;
    let supervisor = Arc::clone(&state.supervisor);
    tokio::task::spawn_blocking(move || supervisor.balloon_vm(id))
        .await
        .map_err(|error| OrchError::Internal(format!("balloon join: {error}")))?
}

async fn vm_op<F>(
    state: &AppState,
    id: Uuid,
    op: F,
    new_status: VmStatus,
) -> Result<VmRecord, OrchError>
where
    F: FnOnce(&VmmSupervisor, Uuid) -> Result<(), OrchError> + Send + 'static,
{
    // Durable VM state outlives a scale-to-zero runtime. Preflight the state
    // before supervisor lookup, then validate again under the operation gate
    // to preserve serialization with concurrent live transitions.
    let observed = get_local(state, id)?;
    validate_live_transition(id, observed.status, new_status)?;
    let _operation = lock_live_operation_gate(state, id).await?;
    let current = get_local(state, id)?;
    match validate_live_transition(id, current.status, new_status)? {
        TransitionDecision::Noop => return Ok(current),
        TransitionDecision::Apply => {}
    }
    let operation_supervisor = Arc::clone(&state.supervisor);
    let operation = tokio::task::spawn_blocking(move || op(&operation_supervisor, id))
        .await
        .map_err(|e| OrchError::Internal(format!("join: {e}")))?;
    if let Err(error) = operation {
        tracing::warn!(
            vm = %id,
            from = current.status.as_str(),
            to = new_status.as_str(),
            %error,
            "VMM lifecycle operation failed"
        );
        return Err(reconcile_failed_live_operation(state, &current, error).await);
    }
    match vm_set_status(state, id, new_status).await {
        Ok(record) => Ok(record),
        Err(persist_error) => {
            let rollback_supervisor = Arc::clone(&state.supervisor);
            let prior_status = current.status;
            let rollback = tokio::task::spawn_blocking(move || {
                rollback_vmm_transition(&rollback_supervisor, id, prior_status, new_status)
            })
            .await
            .map_err(|error| OrchError::Internal(format!("rollback join: {error}")))?;
            match rollback {
                Ok(()) => {
                    match compensate_vm_status(state, &current, prior_status).await {
                        Ok(compensation) => {
                            tracing::warn!(
                                vm = %id,
                                from = prior_status.as_str(),
                                to = new_status.as_str(),
                                revision = compensation.revision,
                                %persist_error,
                                "rolled back VMM and fenced the failed lifecycle transition"
                            );
                            Err(persist_error)
                        }
                        Err(compensation_error) => Err(OrchError::Internal(format!(
                            "persist VM {id} transition {} -> {} failed: {persist_error}; VMM rollback to {} succeeded but revision-N+2 control-plane compensation failed: {compensation_error}",
                            prior_status.as_str(),
                            new_status.as_str(),
                            prior_status.as_str()
                        ))),
                    }
                }
                Err(rollback_error) => {
                    match observe_and_compensate_vm_status(state, &current).await {
                        Ok(None) => Err(OrchError::Internal(format!(
                            "persist VM {id} transition failed: {persist_error}; VMM rollback failed: {rollback_error}; VMM stopped and teardown is pending"
                        ))),
                        Ok(Some(observed)) => {
                            let _ = set_lifecycle_state(
                                state,
                                id,
                                LifecycleState::Running {
                                    record: observed.clone(),
                                },
                            );
                            Err(OrchError::Internal(format!(
                                "persist VM {id} transition {} -> {} failed: {persist_error}; rollback to {} failed: {rollback_error}; fenced observed VMM state {} at revision {}",
                                prior_status.as_str(),
                                new_status.as_str(),
                                prior_status.as_str(),
                                observed.status.as_str(),
                                observed.revision
                            )))
                        }
                        Err(reconcile_error) => {
                            let retain_error = set_lifecycle_state(
                                state,
                                id,
                                LifecycleState::Reconciling {
                                    record: current.clone(),
                                    stopped_at: None,
                                },
                            )
                            .err()
                            .map(|error| format!("; retaining reconciliation failed: {error}"))
                            .unwrap_or_default();
                            Err(OrchError::Internal(format!(
                                "persist VM {id} transition {} -> {} failed: {persist_error}; rollback to {} failed: {rollback_error}; observing/fencing the VMM failed and remains retryable: {reconcile_error}{retain_error}",
                                prior_status.as_str(),
                                new_status.as_str(),
                                prior_status.as_str()
                            )))
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransitionDecision {
    Noop,
    Apply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RollbackPlan {
    Resume,
    Pause,
    Suspend,
    ResumeThenPause,
}

fn rollback_plan(prior: VmStatus, target: VmStatus) -> Option<RollbackPlan> {
    match (prior, target) {
        (VmStatus::Running, VmStatus::Paused | VmStatus::Suspended) => Some(RollbackPlan::Resume),
        (VmStatus::Paused, VmStatus::Running) => Some(RollbackPlan::Pause),
        (VmStatus::Paused, VmStatus::Suspended) => Some(RollbackPlan::ResumeThenPause),
        (VmStatus::Suspended, VmStatus::Running) => Some(RollbackPlan::Suspend),
        _ => None,
    }
}

fn rollback_vmm_transition(
    supervisor: &VmmSupervisor,
    id: Uuid,
    prior: VmStatus,
    target: VmStatus,
) -> Result<(), OrchError> {
    match rollback_plan(prior, target).ok_or_else(|| {
        OrchError::Internal(format!(
            "no rollback plan for VM {id} transition {} -> {}",
            prior.as_str(),
            target.as_str()
        ))
    })? {
        RollbackPlan::Resume => supervisor.resume_vm(id),
        RollbackPlan::Pause => supervisor.pause_vm(id),
        RollbackPlan::Suspend => supervisor.suspend_vm(id),
        RollbackPlan::ResumeThenPause => {
            supervisor.resume_vm(id)?;
            supervisor.pause_vm(id)
        }
    }
}

fn validate_live_transition(
    id: Uuid,
    current: VmStatus,
    target: VmStatus,
) -> Result<TransitionDecision, OrchError> {
    if current == target {
        return Ok(TransitionDecision::Noop);
    }
    let allowed = match target {
        VmStatus::Paused => matches!(current, VmStatus::Running),
        VmStatus::Suspended => matches!(current, VmStatus::Running | VmStatus::Paused),
        VmStatus::Running => matches!(current, VmStatus::Paused | VmStatus::Suspended),
        _ => false,
    };
    if allowed {
        Ok(TransitionDecision::Apply)
    } else {
        Err(OrchError::Conflict(format!(
            "cannot transition vm {id} from {} to {}",
            current.as_str(),
            target.as_str()
        )))
    }
}

/// A snapshot or fork child cannot reopen the source's persistent volumes:
/// a writable one has a single writer, and the VMM refuses to restore a
/// snapshot without its data devices. Reject before pausing the source so the
/// caller gets a conflict instead of an unrestorable artifact. Hibernate keeps
/// the same attachment and does not come through here.
pub(crate) async fn ensure_no_data_volumes(
    state: &AppState,
    vm: &VmRecord,
    operation: &str,
) -> Result<(), OrchError> {
    let Some(owner_key) = vm.owner_key.as_deref() else {
        return Ok(());
    };
    let attached = if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup(
            "fleet list_vm_volume_attachments",
            fleet.list_vm_volume_attachments(owner_key, vm.id),
        )
        .await?
        .map_err(crate::api::volume_fleet_err)?
        .len()
    } else {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .list_vm_volume_attachments(owner_key, vm.id)
            .map_err(crate::api::store_err)?
            .len()
    };
    if attached > 0 {
        return Err(OrchError::Conflict(format!(
            "cannot {operation} vm {} while it has {attached} persistent volume(s) attached; \
             hibernate keeps them attached",
            vm.id
        )));
    }
    Ok(())
}

fn ensure_vm_status(
    state: &AppState,
    id: Uuid,
    operation: &str,
    allowed: &[VmStatus],
) -> Result<VmRecord, OrchError> {
    let record = get_local(state, id)?;
    if allowed.contains(&record.status) {
        Ok(record)
    } else {
        Err(OrchError::Conflict(format!(
            "cannot {operation} vm {id} while it is {}",
            record.status.as_str()
        )))
    }
}

#[cfg(test)]
pub(crate) fn take_lifecycle_fault(state: &AppState, fault: LifecycleFault) -> bool {
    let Ok(mut faults) = state.lifecycle_faults.lock() else {
        return false;
    };
    let Some(index) = faults.iter().position(|candidate| *candidate == fault) else {
        return false;
    };
    faults.remove(index);
    true
}

#[cfg(test)]
fn inject_lifecycle_fault(state: &AppState, fault: LifecycleFault) {
    state.lifecycle_faults.lock().unwrap().push(fault);
}

#[cfg(test)]
pub(crate) async fn wait_lifecycle_pause(state: &AppState, pause: LifecyclePause) {
    let control = state
        .lifecycle_pauses
        .lock()
        .ok()
        .and_then(|pauses| pauses.get(&pause).cloned());
    if let Some(control) = control {
        control.entered.notify_one();
        control.release.notified().await;
    }
}

#[cfg(test)]
pub(crate) fn pause_lifecycle(state: &AppState, pause: LifecyclePause) -> LifecyclePauseControl {
    let control = LifecyclePauseControl::default();
    state
        .lifecycle_pauses
        .lock()
        .unwrap()
        .insert(pause, control.clone());
    control
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ApiKeyRegistry, ApiRole, AutoscaleConfig, Config, WarmPoolConfig};
    use crate::metrics::Metrics;
    use crate::peer::PeerClient;
    use crate::pty::PtyRegistry;
    use crate::scheduler::Scheduler;
    #[cfg(target_os = "linux")]
    use sha2::Digest as _;
    use std::collections::HashMap;
    #[cfg(target_os = "linux")]
    use std::io::{Read, Write};
    #[cfg(target_os = "linux")]
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::sync::{Mutex, RwLock};
    use std::time::Duration;
    use tarit_store::Store;

    #[test]
    fn activation_gates_retire_after_missing_vm_requests() {
        let (state, _writes) = test_state_with_durable_writer();
        test_runtime().block_on(async {
            for _ in 0..1000 {
                assert!(matches!(
                    ensure_active_local_for_owner(&state, Uuid::new_v4(), "test").await,
                    Err(OrchError::NotFound(_))
                ));
                assert!(state.activation_gates.lock().unwrap().is_empty());
            }
        });
    }

    #[test]
    fn activation_gates_preserve_waiters_and_cross_vm_concurrency() {
        let (state, _writes) = test_state_with_durable_writer();
        test_runtime().block_on(async {
            let id = Uuid::new_v4();
            let first = activation_gate(&state, id).unwrap();
            let held = first.lock().await;
            let waiter = activation_gate(&state, id).unwrap();
            {
                let mut waiting = std::pin::pin!(waiter.lock());
                assert!(tokio::time::timeout(Duration::ZERO, &mut waiting)
                    .await
                    .is_err());
                let other = activation_gate(&state, Uuid::new_v4()).unwrap();
                let independent = other
                    .gate
                    .as_ref()
                    .unwrap()
                    .try_lock()
                    .expect("different VMs do not serialize");
                drop(independent);
                drop(other);
                drop(held);
                drop(first);
                let next = activation_gate(&state, id).unwrap();
                assert!(Arc::ptr_eq(
                    waiter.gate.as_ref().unwrap(),
                    next.gate.as_ref().unwrap()
                ));
                let acquired = waiting.await;
                assert!(next.gate.as_ref().unwrap().try_lock().is_err());
                drop(acquired);
                drop(next);
            }
            drop(waiter);
            assert!(state.activation_gates.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn simultaneous_final_activation_leases_do_not_leave_entries() {
        let (state, _writes) = test_state_with_durable_writer();
        for _ in 0..50 {
            let id = Uuid::new_v4();
            let leases: Vec<_> = (0..8)
                .map(|_| activation_gate(&state, id).unwrap())
                .collect();
            let barrier = Arc::new(std::sync::Barrier::new(leases.len()));
            std::thread::scope(|scope| {
                for lease in leases {
                    let barrier = Arc::clone(&barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        drop(lease);
                    });
                }
            });
            assert!(state.activation_gates.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn cancelled_activation_waiter_releases_its_lease() {
        let (state, _writes) = test_state_with_durable_writer();
        test_runtime().block_on(async {
            let id = Uuid::new_v4();
            let first = activation_gate(&state, id).unwrap();
            let held = first.lock().await;
            let waiter = activation_gate(&state, id).unwrap();
            let (started, ready) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(async move {
                started.send(()).unwrap();
                let _guard = waiter.lock().await;
            });
            ready.await.unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(state.activation_gates.lock().unwrap().len(), 1);
            drop(held);
            drop(first);
            assert!(state.activation_gates.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn owned_activation_guard_crosses_tasks_and_keeps_per_vm_serialization() {
        let (state, _writes) = test_state_with_durable_writer();
        test_runtime().block_on(async {
            let id = Uuid::new_v4();
            let held = activation_gate(&state, id).unwrap().lock_owned().await;
            let (release, released) = std::sync::mpsc::channel::<()>();
            // The owned guard is held on a blocking worker, not by this task.
            let holder = tokio::task::spawn_blocking(move || {
                let _held = held;
                released.recv().unwrap();
            });
            let waiter = activation_gate(&state, id).unwrap();
            {
                let mut waiting = std::pin::pin!(waiter.lock());
                assert!(futures_util::poll!(&mut waiting).is_pending());
                let other = activation_gate(&state, Uuid::new_v4()).unwrap();
                let _independent = tokio::time::timeout(Duration::ZERO, other.lock_owned())
                    .await
                    .expect("a held gate never blocks another VM's gate");
                release.send(()).unwrap();
                holder.await.unwrap();
                drop(waiting.await);
            }
            drop(waiter);
            assert!(state.activation_gates.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn owned_and_borrowed_activation_waiters_share_one_fifo_queue() {
        let (state, _writes) = test_state_with_durable_writer();
        test_runtime().block_on(async {
            let id = Uuid::new_v4();
            let first = activation_gate(&state, id).unwrap();
            let held = first.lock().await;
            let borrowed_lease = activation_gate(&state, id).unwrap();
            {
                let mut owned = Box::pin(activation_gate(&state, id).unwrap().lock_owned());
                assert!(futures_util::poll!(&mut owned).is_pending());
                let mut borrowed = std::pin::pin!(borrowed_lease.lock());
                assert!(futures_util::poll!(&mut borrowed).is_pending());
                drop(held);
                drop(first);
                // The earlier owned waiter is served first; the borrowed one waits.
                assert!(futures_util::poll!(&mut borrowed).is_pending());
                let owned_guard = match futures_util::poll!(&mut owned) {
                    std::task::Poll::Ready(guard) => guard,
                    std::task::Poll::Pending => panic!("first queued waiter must be served"),
                };
                drop(owned);
                assert!(futures_util::poll!(&mut borrowed).is_pending());
                drop(owned_guard);
                drop(borrowed.await);
            }
            drop(borrowed_lease);
            assert!(state.activation_gates.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn cancelled_owned_activation_waiter_retires_the_final_lease() {
        let (state, _writes) = test_state_with_durable_writer();
        test_runtime().block_on(async {
            let id = Uuid::new_v4();
            let first = activation_gate(&state, id).unwrap();
            let held = first.lock().await;
            let mut waiting = Box::pin(activation_gate(&state, id).unwrap().lock_owned());
            assert!(futures_util::poll!(&mut waiting).is_pending());
            drop(held);
            drop(first);
            // The cancelled waiter is now the final lease; dropping it must
            // not leave the entry behind because of its own extra reference.
            drop(waiting);
            assert!(state.activation_gates.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn held_activation_guard_never_blocks_another_tenants_vm() {
        let (state, _writes) = test_state_with_durable_writer();
        let tenant_a = insert_running_vm(&state);
        let tenant_b = insert_running_vm(&state);
        state
            .vm_cache
            .write()
            .unwrap()
            .get_mut(&tenant_b)
            .unwrap()
            .owner_key = Some("tenant-b".into());
        test_runtime().block_on(async {
            // Tenant A's activation and egress gates are held indefinitely.
            let held = activation_gate(&state, tenant_a)
                .unwrap()
                .lock_owned()
                .await;
            let blocked = tokio::spawn(async move {
                let _held = held;
                std::future::pending::<()>().await;
            });
            let deadline = Duration::from_secs(5);
            tokio::time::timeout(
                deadline,
                ensure_active_local_for_owner(&state, tenant_b, "tenant-b"),
            )
            .await
            .expect("tenant B activation is not blocked by tenant A")
            .unwrap();
            let egress = tokio::time::timeout(
                deadline,
                put_egress_policy_local(&state, tenant_b, "tenant-b", 1, Vec::new(), true),
            )
            .await
            .expect("tenant B egress update is not blocked by tenant A");
            // Tests have no host networking, so the update itself is refused;
            // only that it was never queued behind tenant A matters here.
            assert!(egress.is_err());
            {
                let gates = state.activation_gates.lock().unwrap();
                assert_eq!(gates.len(), 1);
                assert!(gates.contains_key(&tenant_a));
            }
            blocked.abort();
            let _ = blocked.await;
            assert!(state.activation_gates.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn live_transition_validation_is_idempotent_and_rejects_wrong_states() {
        let id = Uuid::new_v4();
        for status in [VmStatus::Running, VmStatus::Paused, VmStatus::Suspended] {
            assert_eq!(
                validate_live_transition(id, status, status).unwrap(),
                TransitionDecision::Noop
            );
        }
        for (from, to) in [
            (VmStatus::Running, VmStatus::Paused),
            (VmStatus::Running, VmStatus::Suspended),
            (VmStatus::Paused, VmStatus::Suspended),
            (VmStatus::Paused, VmStatus::Running),
            (VmStatus::Suspended, VmStatus::Running),
        ] {
            assert_eq!(
                validate_live_transition(id, from, to).unwrap(),
                TransitionDecision::Apply
            );
        }
        for invalid in [
            VmStatus::Creating,
            VmStatus::Hibernated,
            VmStatus::Stopped,
            VmStatus::Error,
        ] {
            assert!(validate_live_transition(id, invalid, VmStatus::Paused).is_err());
            assert!(validate_live_transition(id, invalid, VmStatus::Suspended).is_err());
            assert!(validate_live_transition(id, invalid, VmStatus::Running).is_err());
        }
        assert!(
            validate_live_transition(id, VmStatus::Suspended, VmStatus::Paused).is_err(),
            "suspended RAM must be rehydrated via resume before pause"
        );
    }

    #[test]
    fn incremental_orchestrator_snapshot_is_a_full_snapshot_request() {
        // diff=true is no longer refused up front: it takes the same path as
        // a full snapshot, so an unknown VM is a plain 404.
        let (state, _) = test_state_with_durable_writer();
        let error = test_runtime()
            .block_on(snapshot_local(&state, Uuid::new_v4(), "test", true))
            .expect_err("unknown VM");
        assert_eq!(error.http_status(), 404, "{error}");
    }

    #[test]
    fn artifact_backed_restore_requires_exact_ready_metadata() {
        let (state, _) = test_state_with_durable_writer();
        let now = Timestamp::now();
        let boot_dir = PathBuf::from(format!("target/artifact-boot-metadata-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&boot_dir).unwrap();
        let kernel_path = boot_dir.join("vmlinux");
        let rootfs_path = boot_dir.join("rootfs.ext4");
        std::fs::write(&kernel_path, b"exact test kernel").unwrap();
        std::fs::write(&rootfs_path, b"exact test rootfs").unwrap();
        let immutable_image_digest = format!("sha256:{}", "2".repeat(64));
        let agent_digest = format!("sha256:{}", "3".repeat(64));
        let kernel_digest = image::sha256_regular_file(&kernel_path).unwrap();
        let rootfs_digest = image::sha256_regular_file(&rootfs_path).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .upsert_image(&tarit_store::ImageRecord {
                name: "artifact-test".into(),
                tag: "latest".into(),
                rootfs_path: rootfs_path.display().to_string(),
                created_at: now,
                size_bytes: std::fs::metadata(&rootfs_path).unwrap().len(),
                source_ref: format!("docker://example.invalid/test@{immutable_image_digest}"),
                source_digest: Some(immutable_image_digest.clone()),
                rootfs_digest: Some(rootfs_digest.clone()),
                agent_digest: Some(agent_digest.clone()),
                provenance_key_digest: None,
                provenance_verified_at: None,
                operator_base: true,
                golden_snapshot_path: None,
                prewarm: None,
            })
            .unwrap();
        let snapshot = tarit_store::SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: "/private/snapshot.ram".into(),
            overlay_path: None,
            host_id: state.config.host_id.clone(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("key-a".into()),
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: None,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some(kernel_path.display().to_string()),
            rootfs_path: Some(rootfs_path.display().to_string()),
            rootfs_read_only: Some(true),
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some("sha256:manifest".into()),
            size_bytes: Some(8192),
            allocated_bytes: None,
            created_at: now,
        };
        state
            .store
            .lock()
            .unwrap()
            .insert_snapshot(&snapshot)
            .unwrap();
        let runtime = test_runtime();
        assert!(runtime
            .block_on(verify_snapshot_artifact_ready(
                &state, &snapshot, false, false,
            ))
            .unwrap()
            .is_none());
        assert!(matches!(
            runtime.block_on(verify_snapshot_artifact_ready(
                &state, &snapshot, true, false,
            )),
            Err(OrchError::Unprocessable(_))
        ));

        let artifact = ArtifactRecord {
            artifact_id: snapshot.snapshot_id,
            owner_key: "tenant-a".into(),
            host_id: snapshot.host_id.clone(),
            storage_locator: snapshot.path.clone(),
            kind: ArtifactKind::VmSnapshot,
            status: ArtifactStatus::Available,
            content_digest: "sha256:manifest".into(),
            size_bytes: 8192,
            immutable_image_digest: immutable_image_digest.clone(),
            agent_digest: agent_digest.clone(),
            boot_manifest_digest: ArtifactBootMetadata {
                version: ArtifactBootMetadata::VERSION,
                kernel_digest,
                immutable_image_digest,
                rootfs_digest,
                agent_digest,
                memory_mib: snapshot.memory_mib.unwrap(),
                vcpus: snapshot.vcpus.unwrap(),
                cmdline: snapshot.cmdline.clone().unwrap(),
                rootfs_read_only: snapshot.rootfs_read_only.unwrap(),
            }
            .digest()
            .unwrap(),
            parent_artifact_id: None,
            source_vm_id: Some(snapshot.vm_id),
            creation_revision: 1,
            integrity_manifest_digest: "sha256:manifest".into(),
            chunk_size_bytes: 4096,
            chunk_count: 2,
            replication_state: ArtifactReplicationState::Ready,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        };
        state
            .store
            .lock()
            .unwrap()
            .insert_artifact(&artifact)
            .unwrap();
        assert_eq!(
            runtime
                .block_on(verify_snapshot_artifact_ready(
                    &state, &snapshot, true, false,
                ))
                .unwrap(),
            Some(artifact.clone())
        );
        let mut tampered_boot = snapshot.clone();
        tampered_boot.cmdline = Some("console=ttyS0 init=/bin/sh".into());
        assert!(matches!(
            runtime.block_on(verify_artifact_boot_metadata(
                &state,
                &tampered_boot,
                &artifact
            )),
            Err(OrchError::Unavailable(_))
        ));

        let replica = tarit_types::ArtifactReplicaRecord {
            artifact_id: artifact.artifact_id,
            owner_key: artifact.owner_key.clone(),
            host_id: "host-b".into(),
            failure_domain: "zone-b".into(),
            storage_locator: "/private/replica-b".into(),
            status: tarit_types::ArtifactReplicaStatus::Staging,
            content_digest: artifact.content_digest.clone(),
            size_bytes: artifact.size_bytes,
            integrity_manifest_digest: artifact.integrity_manifest_digest.clone(),
            verified_at: None,
            created_at: now,
            updated_at: Timestamp::now(),
        };
        state
            .store
            .lock()
            .unwrap()
            .upsert_artifact_replica(&replica, 2, 2)
            .unwrap();
        assert!(matches!(
            runtime.block_on(verify_snapshot_artifact_ready(
                &state, &snapshot, true, false,
            )),
            Err(OrchError::Unavailable(_))
        ));
        std::fs::remove_dir_all(boot_dir).unwrap();
    }

    #[test]
    fn live_status_and_egress_state_gate_excludes_terminal_or_unpublished_vms() {
        assert_eq!(
            LIVE_CONTROL_STATUSES,
            &[VmStatus::Running, VmStatus::Paused, VmStatus::Suspended]
        );
        for status in [VmStatus::Creating, VmStatus::Stopped, VmStatus::Error] {
            assert!(!LIVE_CONTROL_STATUSES.contains(&status));
        }
    }

    #[test]
    fn vmm_observation_maps_only_controllable_live_states() {
        assert_eq!(
            control_status(tarit_vmm_client::VmState::Running).unwrap(),
            VmStatus::Running
        );
        assert_eq!(
            control_status(tarit_vmm_client::VmState::Paused).unwrap(),
            VmStatus::Paused
        );
        assert_eq!(
            control_status(tarit_vmm_client::VmState::Suspended).unwrap(),
            VmStatus::Suspended
        );
        assert!(control_status(tarit_vmm_client::VmState::Created).is_err());
        assert!(control_status(tarit_vmm_client::VmState::Stopped).is_err());
    }

    #[test]
    fn every_live_transition_has_an_exact_vmm_rollback_plan() {
        assert_eq!(
            rollback_plan(VmStatus::Running, VmStatus::Paused),
            Some(RollbackPlan::Resume)
        );
        assert_eq!(
            rollback_plan(VmStatus::Running, VmStatus::Suspended),
            Some(RollbackPlan::Resume)
        );
        assert_eq!(
            rollback_plan(VmStatus::Paused, VmStatus::Running),
            Some(RollbackPlan::Pause)
        );
        assert_eq!(
            rollback_plan(VmStatus::Paused, VmStatus::Suspended),
            Some(RollbackPlan::ResumeThenPause)
        );
        assert_eq!(
            rollback_plan(VmStatus::Suspended, VmStatus::Running),
            Some(RollbackPlan::Suspend)
        );
    }

    #[test]
    fn live_status_rechecks_the_runtime_before_recording_shutdown() {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;
        use tarit_vmm_client::{ApiRequest, ApiResponse, VmState};

        // A replacement between request and response must never inherit the
        // old runtime's billing end. A stopped reply on the same runtime must
        // also survive a second observation under the operation gate.
        for (replace, confirmed_state) in [
            (true, VmState::Stopped),
            (false, VmState::Running),
            (false, VmState::Stopped),
        ] {
            let (state, _rx) = test_state_with_durable_writer();
            let id = insert_running_vm(&state);
            let record = vm_get(&state, id).unwrap();
            state.store.lock().unwrap().insert_vm(&record).unwrap();
            let socket = PathBuf::from(format!("/tmp/tarit-status-{id}.sock"));
            let listener = UnixListener::bind(&socket).unwrap();
            state
                .supervisor
                .install_test_control_runtime(id, socket.clone());
            let supervisor = state.supervisor.clone();
            let server = std::thread::spawn(move || {
                for observed in [VmState::Stopped, confirmed_state] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut length = [0; 4];
                    stream.read_exact(&mut length).unwrap();
                    let mut body = vec![0; u32::from_be_bytes(length) as usize];
                    stream.read_exact(&mut body).unwrap();
                    assert!(matches!(
                        serde_json::from_slice(&body),
                        Ok(ApiRequest::Status)
                    ));
                    if replace {
                        supervisor.install_test_control_runtime(id, "replacement.sock".into());
                    }
                    let response = ApiResponse::Status(tarit_vmm_client::VmStatus {
                        state: observed,
                        uptime_ms: 42,
                        vcpus: 1,
                        mem_mib: 256,
                        volumes: 0,
                        nets: 0,
                        kernel: "kernel".into(),
                        vcpu_alive: observed == VmState::Running,
                        migration_outcome_unknown: false,
                        migration_id: None,
                    });
                    let data = serde_json::to_vec(&response).unwrap();
                    stream
                        .write_all(&(data.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&data).unwrap();
                    if replace {
                        break;
                    }
                }
            });
            let reply = test_runtime().block_on(status_local(&state, &record));
            if replace {
                assert!(matches!(reply, Err(OrchError::Conflict(_))), "{reply:?}");
            } else {
                assert_eq!(reply.unwrap()["state"], serde_json::json!(confirmed_state));
            }
            let stopped = !replace && confirmed_state == VmState::Stopped;
            assert_eq!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .get_billing_end(id)
                    .unwrap()
                    .is_some(),
                stopped
            );
            assert_eq!(
                matches!(
                    lifecycle_state(&state, id).unwrap(),
                    Some(LifecycleState::Reconciling {
                        stopped_at: Some(_),
                        ..
                    })
                ),
                stopped
            );
            server.join().unwrap();
            std::fs::remove_file(socket).unwrap();
        }
    }

    #[test]
    fn live_control_waits_for_a_short_operation() {
        let (state, _rx) = test_state_with_durable_writer();
        let id = Uuid::new_v4();
        state
            .supervisor
            .install_test_control_runtime(id, "unused.sock".into());
        test_runtime().block_on(async {
            let gate = state.supervisor.operation_gate(id).unwrap();
            let held = gate.lock_owned().await;
            let waiter = lock_live_operation_gate(&state, id);
            tokio::pin!(waiter);
            tokio::select! {
                biased;
                _ = &mut waiter => panic!("control did not wait for the current operation"),
                _ = std::future::ready(()) => {}
            }
            drop(held);
            drop(waiter.await.unwrap());
        });
    }

    #[test]
    fn request_bound_exec_stops_waiting_for_a_busy_vm_at_its_deadline() {
        let id = Uuid::new_v4();
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        test_runtime().block_on(async {
            let held = Arc::clone(&gate).lock_owned().await;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(20);
            let error = lock_operation_gate(Arc::clone(&gate), id, Some(deadline))
                .await
                .expect_err("a busy gate must not be awaited past the deadline");
            assert!(matches!(error, OrchError::Conflict(_)));
            assert!(error.to_string().contains("busy"));
            assert_eq!(error.code(), Some(tarit_types::ERROR_CODE_BUSY));
            drop(held);
            // A free gate is still taken once its deadline has passed.
            let expired = tokio::time::Instant::now();
            drop(
                lock_operation_gate(Arc::clone(&gate), id, Some(expired))
                    .await
                    .unwrap(),
            );
            drop(lock_operation_gate(gate, id, None).await.unwrap());
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exec_against_suspended_vm_is_a_conflict() {
        let (state, _rx) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        state.vm_cache.write().unwrap().get_mut(&id).unwrap().status = VmStatus::Suspended;
        state
            .supervisor
            .install_test_control_runtime(id, PathBuf::from("unused.sock"));

        let error = test_runtime()
            .block_on(exec_local(
                &state,
                "test",
                &vm_get(&state, id).unwrap(),
                "true".into(),
                100,
                None,
            ))
            .expect_err("exec against a suspended VM must be rejected");

        assert!(matches!(error, OrchError::Conflict(_)));
        assert!(error.to_string().contains("suspended"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_live_transition_is_rolled_back_and_fenced_at_revision_n_plus_two() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let initial = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&initial).unwrap();

        let socket = PathBuf::from(format!("/tmp/taritd-{}-{id}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let (requests_tx, requests_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            let response = match &request {
                tarit_vmm_client::ApiRequest::Status => {
                    tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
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
                    })
                }
                tarit_vmm_client::ApiRequest::Exec { .. } => tarit_vmm_client::ApiResponse::Exec {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    duration_ms: 1,
                },
                _ => tarit_vmm_client::ApiResponse::Ok,
            };
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
            let stopped = matches!(request, tarit_vmm_client::ApiRequest::Stop);
            requests_tx.send(request).unwrap();
            if stopped {
                break;
            }
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());
        inject_lifecycle_fault(&state, LifecycleFault::SQLite);

        let error = test_runtime()
            .block_on(pause_local(&state, id))
            .expect_err("injected local persistence failure must fail the request");
        assert!(error.to_string().contains("injected SQLite failure"));

        let cached = vm_get(&state, id).unwrap();
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(cached.status, VmStatus::Running);
        assert_eq!(durable.status, VmStatus::Running);
        assert_eq!(cached.revision, initial.revision + 2);
        assert_eq!(durable.revision, initial.revision + 2);

        state.supervisor.stop_vm(id).unwrap();
        server.join().unwrap();
        let requests = requests_rx.into_iter().collect::<Vec<_>>();
        assert!(
            matches!(
                requests.as_slice(),
                [
                    tarit_vmm_client::ApiRequest::Pause,
                    tarit_vmm_client::ApiRequest::Status,
                    tarit_vmm_client::ApiRequest::Resume,
                    tarit_vmm_client::ApiRequest::Exec { .. },
                    tarit_vmm_client::ApiRequest::Stop
                ]
            ),
            "unexpected VMM request sequence: {requests:?}"
        );
        assert!(!socket.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_pause_is_observed_and_fenced_to_the_actual_vmm_state() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let initial = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&initial).unwrap();

        let socket = PathBuf::from(format!(
            "/tmp/taritd-pause-reconcile-{}-{id}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let (requests_tx, requests_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            let response = match &request {
                tarit_vmm_client::ApiRequest::Pause => tarit_vmm_client::ApiResponse::Err {
                    msg: "injected I/O quiescence failure".into(),
                    code: None,
                },
                tarit_vmm_client::ApiRequest::Status => {
                    tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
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
                    })
                }
                _ => tarit_vmm_client::ApiResponse::Ok,
            };
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
            let stopped = matches!(request, tarit_vmm_client::ApiRequest::Stop);
            requests_tx.send(request).unwrap();
            if stopped {
                break;
            }
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());

        let error = test_runtime()
            .block_on(pause_local(&state, id))
            .expect_err("a failed pause must reconcile an actually paused VMM");
        assert!(error.to_string().contains("fenced paused"));

        let cached = vm_get(&state, id).unwrap();
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(cached.status, VmStatus::Paused);
        assert_eq!(durable.status, VmStatus::Paused);
        assert_eq!(cached.revision, initial.revision + 2);
        assert_eq!(durable.revision, initial.revision + 2);

        state.supervisor.stop_vm(id).unwrap();
        server.join().unwrap();
        let requests = requests_rx.into_iter().collect::<Vec<_>>();
        assert!(
            matches!(
                requests.as_slice(),
                [
                    tarit_vmm_client::ApiRequest::Pause,
                    tarit_vmm_client::ApiRequest::Status,
                    tarit_vmm_client::ApiRequest::Stop
                ]
            ),
            "unexpected VMM request sequence: {requests:?}"
        );
        assert!(!socket.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn failed_live_snapshot_is_observed_and_fenced_paused() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let initial = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&initial).unwrap();

        let socket = PathBuf::from(format!(
            "/tmp/taritd-snapshot-{}-{id}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let (requests_tx, requests_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            let response = match &request {
                tarit_vmm_client::ApiRequest::Snapshot { .. } => {
                    tarit_vmm_client::ApiResponse::Err {
                        msg: "injected snapshot failure".into(),
                        code: None,
                    }
                }
                tarit_vmm_client::ApiRequest::Status => {
                    tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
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
                    })
                }
                _ => tarit_vmm_client::ApiResponse::Ok,
            };
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
            let stopped = matches!(request, tarit_vmm_client::ApiRequest::Stop);
            requests_tx.send(request).unwrap();
            if stopped {
                break;
            }
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());

        let error = test_runtime()
            .block_on(snapshot_local(&state, id, "test", false))
            .expect_err("a failed live snapshot must not leave an assumed-running record");
        assert!(error.to_string().contains("fenced paused"));

        let cached = vm_get(&state, id).unwrap();
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(cached.status, VmStatus::Paused);
        assert_eq!(durable.status, VmStatus::Paused);
        assert_eq!(cached.revision, initial.revision + 2);
        assert_eq!(durable.revision, initial.revision + 2);

        state.supervisor.stop_vm(id).unwrap();
        server.join().unwrap();
        let requests = requests_rx.into_iter().collect::<Vec<_>>();
        assert!(
            matches!(
                requests.as_slice(),
                [
                    tarit_vmm_client::ApiRequest::Snapshot { live: true, .. },
                    tarit_vmm_client::ApiRequest::Status,
                    tarit_vmm_client::ApiRequest::Stop
                ]
            ),
            "unexpected VMM request sequence: {requests:?}"
        );
        assert!(!socket.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unobservable_snapshot_state_stays_reconciling_until_retry_converges() {
        snapshot_reconciliation_after_status_outage(
            tarit_vmm_client::VmState::Paused,
            VmStatus::Paused,
        );
    }

    #[test]
    fn confirmed_guest_stop_retries_after_runtime_has_been_withdrawn() {
        // Model the handoff left after containment removed the supervisor's
        // runtime, but before the stop could be durably published.
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let mut record = vm_get(&state, id).unwrap();
        record.api_key_id = Some("test-api-key".into());
        commit_vm_record(&state, record.clone()).unwrap();
        state.supervisor.reserve_existing_for_test(id);
        let stopped_at = Timestamp::now() - time::SignedDuration::seconds(5);
        let billing_start = stopped_at - time::SignedDuration::seconds(10);
        {
            let store = state.store.lock().unwrap();
            store.insert_vm(&record).unwrap();
            store.set_billing_watermark(id, billing_start).unwrap();
        }
        retain_confirmed_guest_stop(&state, record.clone(), stopped_at).unwrap();

        // DELETE has withdrawn the runtime but is still waiting for process death.
        test_runtime().block_on(async {
            let held = activation_gate(&state, id).unwrap().lock_owned().await;
            retry_live_reconciliation(&state, &record).await.unwrap();
            assert!(state.scheduler.is_reserved(id));
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
            assert!(activation_gate(&state, Uuid::new_v4())
                .unwrap()
                .try_lock_owned()
                .is_some());
            drop(held);
        });
        let runtime = test_runtime();
        for _ in 0..2 {
            assert!(runtime
                .block_on(reconcile_unexpected_vmm_exits(&state))
                .is_empty());
        }
        assert!(lifecycle_state(&state, id).unwrap().is_none());
        assert!(!state.scheduler.is_reserved(id));
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
        let store = state.store.lock().unwrap();
        assert_eq!(store.get_vm(id).unwrap().status, VmStatus::Stopped);
        assert_eq!(store.get_billing_watermark(id).unwrap(), None);
        let usage = store.list_unsent_usage(10).unwrap();
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].window_start, billing_start);
        assert_eq!(usage[0].window_end, stopped_at);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retry_during_delete_keeps_withdrawn_runtime_reserved_through_failed_teardown() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let other = insert_running_vm(&state);
        let record = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&record).unwrap();
        state.supervisor.reserve_existing_for_test(id);
        retain_confirmed_guest_stop(&state, record.clone(), Timestamp::now()).unwrap();

        test_runtime().block_on(async {
            let socket = std::env::temp_dir().join(format!("delete-{id}.sock"));
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            state
                .supervisor
                .install_test_control_runtime(id, socket.clone());
            let deleting = tokio::spawn({
                let state = state.clone();
                async move { stop_local(&state, id).await }
            });
            // stop_vm sends Stop on this socket only after withdrawing the runtime.
            let (stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(
                state.supervisor.operation_gate(id),
                Err(OrchError::NotFound(_))
            ));
            retry_live_reconciliation(&state, &record).await.unwrap();
            stop_local(&state, other).await.unwrap();
            assert_eq!(vm_get(&state, other).unwrap().status, VmStatus::Stopped);
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
            assert!(state.scheduler.is_reserved(id));

            // Force the real cleanup to fail after the stop response is released.
            drop(listener);
            std::fs::remove_file(&socket).unwrap();
            std::fs::create_dir(&socket).unwrap();
            drop(stream);
            let err = deleting.await.unwrap().unwrap_err();
            assert!(err.to_string().contains("remove VMM socket"));
            assert!(state.supervisor.operation_gate(id).is_ok());
            assert!(state.scheduler.is_reserved(id));
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);

            std::fs::remove_dir(&socket).unwrap();
            retry_live_reconciliation(&state, &record).await.unwrap();
            assert!(!state.scheduler.is_reserved(id));
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stopped_vmm_during_snapshot_retry_finalizes_runtime_and_usage() {
        snapshot_reconciliation_after_status_outage(
            tarit_vmm_client::VmState::Stopped,
            VmStatus::Stopped,
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_without_vcpu_handle_is_not_a_confirmed_stop() {
        snapshot_reconciliation_after_status_outage(
            tarit_vmm_client::VmState::Running,
            VmStatus::Running,
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resume_failure_from_paused_or_suspended_freezes_confirmed_stop() {
        for prior in [VmStatus::Paused, VmStatus::Suspended] {
            let (state, _) = test_state_with_durable_writer();
            let id = insert_running_vm(&state);
            let mut vm = vm_get(&state, id).unwrap();
            vm.status = prior;
            vm.api_key_id = Some("key".into());
            commit_vm_record(&state, vm.clone()).unwrap();
            state.store.lock().unwrap().insert_vm(&vm).unwrap();
            let socket = std::env::temp_dir().join(format!("resume-{id}.sock"));
            let listener = UnixListener::bind(&socket).unwrap();
            state
                .supervisor
                .install_test_control_runtime(id, socket.clone());
            let server = std::thread::spawn(move || {
                for i in 0..3 {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut length = [0; 4];
                    stream.read_exact(&mut length).unwrap();
                    let mut body = vec![0; u32::from_be_bytes(length) as usize];
                    stream.read_exact(&mut body).unwrap();
                    let req: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
                    let response = if i == 1 {
                        assert!(matches!(req, tarit_vmm_client::ApiRequest::Resume));
                        tarit_vmm_client::ApiResponse::Err {
                            msg: "resume failed".into(),
                            code: None,
                        }
                    } else {
                        assert!(matches!(req, tarit_vmm_client::ApiRequest::Status));
                        tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
                            state: match (i, prior) {
                                (0, VmStatus::Paused) => tarit_vmm_client::VmState::Paused,
                                (0, VmStatus::Suspended) => tarit_vmm_client::VmState::Suspended,
                                _ => tarit_vmm_client::VmState::Stopped,
                            },
                            uptime_ms: 1,
                            vcpus: 1,
                            mem_mib: 256,
                            volumes: 0,
                            nets: 0,
                            kernel: "kernel".into(),
                            vcpu_alive: false,
                            migration_outcome_unknown: false,
                            migration_id: None,
                        })
                    };
                    let bytes = serde_json::to_vec(&response).unwrap();
                    stream
                        .write_all(&(bytes.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&bytes).unwrap();
                }
            });
            let err = test_runtime()
                .block_on(resume_local(&state, id, "test"))
                .unwrap_err();
            assert!(err.to_string().contains("teardown is pending"));
            server.join().unwrap();
            assert!(state
                .store
                .lock()
                .unwrap()
                .get_billing_end(id)
                .unwrap()
                .is_some());
            test_runtime()
                .block_on(retry_live_reconciliation(&state, &vm))
                .unwrap();
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
            assert!(!socket.exists());
        }
    }

    #[cfg(target_os = "linux")]
    fn snapshot_reconciliation_after_status_outage(
        observed: tarit_vmm_client::VmState,
        expected: VmStatus,
    ) {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let mut initial = vm_get(&state, id).unwrap();
        initial.api_key_id = Some("test-api-key".into());
        commit_vm_record(&state, initial.clone()).unwrap();
        let billing_start = Timestamp::now() - time::SignedDuration::seconds(1);
        {
            let store = state.store.lock().unwrap();
            store.insert_vm(&initial).unwrap();
            store.set_billing_watermark(id, billing_start).unwrap();
        }

        let socket = PathBuf::from(format!(
            "/tmp/taritd-snapshot-reconcile-{}-{id}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let (requests_tx, requests_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let mut status_requests = 0;
            loop {
                let (mut stream, _) = listener.accept().unwrap();
                let mut length = [0_u8; 4];
                stream.read_exact(&mut length).unwrap();
                let mut body = vec![0; u32::from_be_bytes(length) as usize];
                stream.read_exact(&mut body).unwrap();
                let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
                let response = match &request {
                    tarit_vmm_client::ApiRequest::Snapshot { .. } => {
                        tarit_vmm_client::ApiResponse::Err {
                            msg: "injected snapshot failure".into(),
                            code: None,
                        }
                    }
                    tarit_vmm_client::ApiRequest::Status => {
                        status_requests += 1;
                        if status_requests == 1 {
                            tarit_vmm_client::ApiResponse::Err {
                                msg: "injected status outage".into(),
                                code: None,
                            }
                        } else {
                            tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
                                state: observed,
                                uptime_ms: 1,
                                vcpus: 1,
                                mem_mib: 256,
                                volumes: 0,
                                nets: 0,
                                kernel: "kernel".into(),
                                vcpu_alive: observed == tarit_vmm_client::VmState::Paused,
                                migration_outcome_unknown: false,
                                migration_id: None,
                            })
                        }
                    }
                    _ => tarit_vmm_client::ApiResponse::Ok,
                };
                let encoded = serde_json::to_vec(&response).unwrap();
                stream
                    .write_all(&(encoded.len() as u32).to_be_bytes())
                    .unwrap();
                stream.write_all(&encoded).unwrap();
                stream.flush().unwrap();
                let stopped = matches!(request, tarit_vmm_client::ApiRequest::Stop);
                requests_tx.send(request).unwrap();
                if stopped {
                    break;
                }
            }
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());

        let runtime = test_runtime();
        let error = runtime
            .block_on(snapshot_local(&state, id, "test", false))
            .expect_err("unobservable compensation must retain reconciliation");
        assert!(error.to_string().contains("remains unknown and retryable"));
        assert!(matches!(
            lifecycle_state(&state, id).unwrap(),
            Some(LifecycleState::Reconciling { .. })
        ));
        assert!(matches!(
            get_local(&state, id),
            Err(OrchError::Unavailable(_))
        ));
        assert!(matches!(
            runtime.block_on(exec_local(
                &state,
                "test",
                &vm_get(&state, id).unwrap(),
                "true".into(),
                100,
                None
            )),
            Err(OrchError::Unavailable(_))
        ));
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
        assert_eq!(
            state.store.lock().unwrap().get_vm(id).unwrap().status,
            VmStatus::Running
        );

        let initial_requests = (0..2)
            .map(|index| {
                requests_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap_or_else(|error| panic!("missing initial VMM request {index}: {error}"))
            })
            .collect::<Vec<_>>();
        assert!(matches!(
            initial_requests.as_slice(),
            [
                tarit_vmm_client::ApiRequest::Snapshot { live: true, .. },
                tarit_vmm_client::ApiRequest::Status
            ]
        ));
        let gate = state.supervisor.operation_gate(id).unwrap();
        runtime.block_on(async {
            let held_operation = gate.lock_owned().await;
            let retry_state = state.clone();
            let retry =
                tokio::spawn(async move { reconcile_unexpected_vmm_exits(&retry_state).await });
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                requests_rx.try_recv().is_err(),
                "periodic status/fencing must wait for the runtime operation gate"
            );
            drop(held_operation);
            assert!(
                retry.await.unwrap().is_empty(),
                "periodic reconciliation must observe and durably fence the VMM"
            );
        });
        let cached = vm_get(&state, id).unwrap();
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(cached.status, expected);
        assert_eq!(durable.status, expected);
        if expected == VmStatus::Stopped {
            assert_eq!(cached.revision, initial.revision + 1);
            assert_eq!(durable.revision, initial.revision + 1);
            assert!(lifecycle_state(&state, id).unwrap().is_none());
            assert!(!state.supervisor.is_running(id));
            assert!(runtime
                .block_on(reconcile_unexpected_vmm_exits(&state))
                .is_empty());
            let store = state.store.lock().unwrap();
            assert_eq!(store.get_billing_watermark(id).unwrap(), None);
            let usage = store.list_unsent_usage(10).unwrap();
            assert_eq!(usage.len(), 1, "closed usage must be emitted exactly once");
            assert_eq!(usage[0].window_start, billing_start);
            assert!(usage[0].window_end <= durable.updated_at);
        } else {
            assert_eq!(cached.revision, initial.revision + 2);
            assert_eq!(durable.revision, initial.revision + 2);
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Running { record }) if record.status == expected
            ));
            assert_eq!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .get_billing_watermark(id)
                    .unwrap(),
                Some(billing_start)
            );
            state.supervisor.stop_vm(id).unwrap();
        }
        server.join().unwrap();
        let requests = requests_rx.into_iter().collect::<Vec<_>>();
        assert!(
            matches!(
                requests.as_slice(),
                [
                    tarit_vmm_client::ApiRequest::Status,
                    tarit_vmm_client::ApiRequest::Stop
                ]
            ),
            "unexpected VMM request sequence: {requests:?}"
        );
        assert!(!socket.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_snapshot_resumes_before_ram_scratch_handoff() {
        use std::os::unix::fs::OpenOptionsExt;

        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let initial = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&initial).unwrap();
        let scratch = PathBuf::from(format!(
            "/tmp/vmm-snap-{}-{}.snap",
            std::process::id(),
            Uuid::new_v4()
        ));
        let mut options = std::fs::OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut scratch_file = options.open(&scratch).unwrap();
        let memory = b"immutable RAM image";
        let mut snapshot_bytes = Vec::new();
        snapshot_bytes.extend_from_slice(b"VMSN");
        snapshot_bytes.extend_from_slice(&1u16.to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u16.to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u64.to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u32.to_le_bytes());
        snapshot_bytes.extend_from_slice(&(memory.len() as u64).to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u32.to_le_bytes());
        snapshot_bytes.extend_from_slice(memory);
        scratch_file.write_all(&snapshot_bytes).unwrap();
        scratch_file.sync_all().unwrap();
        drop(scratch_file);
        let integrity_scratch = PathBuf::from(format!("{}.precomputed", scratch.display()));
        let manifest = tarit_proto::IntegrityManifest {
            chunk_size: tarit_proto::INTEGRITY_CHUNK_SIZE,
            artifacts: vec![
                tarit_proto::ArtifactIntegrity {
                    kind: tarit_proto::ArtifactKind::SnapshotMetadata,
                    len: 32,
                    chunk_hashes: vec![sha2::Sha256::digest(&snapshot_bytes[..32]).into()],
                },
                tarit_proto::ArtifactIntegrity {
                    kind: tarit_proto::ArtifactKind::Ram,
                    len: memory.len() as u64,
                    chunk_hashes: vec![sha2::Sha256::digest(memory).into()],
                },
            ],
            working_set: Vec::new(),
        };
        let mut integrity_options = std::fs::OpenOptions::new();
        integrity_options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut integrity_file = integrity_options.open(&integrity_scratch).unwrap();
        integrity_file
            .write_all(&manifest.encode().unwrap())
            .unwrap();
        integrity_file.sync_all().unwrap();
        drop(integrity_file);

        let socket = PathBuf::from(format!(
            "/tmp/taritd-snapshot-order-{}-{id}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let (requests_tx, requests_rx) = std::sync::mpsc::channel();
        let server_scratch = scratch.display().to_string();
        let server_integrity_scratch = integrity_scratch.display().to_string();
        let server = std::thread::spawn(move || loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            let response = match &request {
                tarit_vmm_client::ApiRequest::Snapshot { .. } => {
                    tarit_vmm_client::ApiResponse::Snapshot {
                        path: server_scratch.clone(),
                        overlay_path: None,
                        volume_paths: Vec::new(),
                        integrity_path: Some(server_integrity_scratch.clone()),
                        live_stats: Some(tarit_vmm_client::LiveSnapshotStats {
                            rounds: 2,
                            pages_copied: 1,
                            final_dirty_pages: 0,
                            elapsed_us: 1,
                            downtime_us: 1,
                            termination: tarit_vmm_client::LiveSnapshotTermination::Converged,
                        }),
                    }
                }
                _ => tarit_vmm_client::ApiResponse::Ok,
            };
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
            let stopped = matches!(request, tarit_vmm_client::ApiRequest::Stop);
            requests_tx.send(request).unwrap();
            if stopped {
                break;
            }
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());

        let durable = test_runtime()
            .block_on(snapshot_local(&state, id, "test", false))
            .expect("full snapshot succeeds");
        assert_ne!(durable, scratch.display().to_string());
        assert!(durable.contains("/snapshots/bundle-"));
        assert_eq!(std::fs::read(&durable).unwrap(), snapshot_bytes);
        assert!(!scratch.exists(), "released VMM scratch must be removed");
        assert!(
            !integrity_scratch.exists(),
            "consumed VMM integrity scratch must be removed"
        );

        state.supervisor.stop_vm(id).unwrap();
        server.join().unwrap();
        let requests = requests_rx.into_iter().collect::<Vec<_>>();
        assert!(
            matches!(
                requests.as_slice(),
                [
                    // A successful live Snapshot response means the VMM has
                    // already resumed. Only then may taritd hand off scratch.
                    tarit_vmm_client::ApiRequest::Snapshot { live: true, .. },
                    tarit_vmm_client::ApiRequest::ReleaseScratch { .. },
                    tarit_vmm_client::ApiRequest::ReleaseScratch { .. },
                    tarit_vmm_client::ApiRequest::Stop
                ]
            ),
            "unexpected VMM request sequence: {requests:?}"
        );
        std::fs::remove_file(&durable).unwrap();
        std::fs::remove_file(format!("{durable}.integrity")).unwrap();
        assert!(!socket.exists());
    }

    #[test]
    fn delete_cancels_active_exec_and_fences_queued_exec_before_teardown() {
        use std::io::Read;
        use std::os::unix::net::UnixListener;
        use tower::ServiceExt;
        let (mut state, writes) = test_state_with_durable_writer();
        drop(writes); // Exercise direct durable fallback instead of an unconsumed queue.
        state.config.api_keys = ApiKeyRegistry::from_plaintext_entries(vec![
            ("test-key".into(), "test".into(), ApiRole::User, 0),
            ("foreign-key".into(), "foreign".into(), ApiRole::User, 0),
        ])
        .unwrap();
        let id = insert_running_vm(&state);
        let initial = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&initial).unwrap();
        mark_running(&state, initial.clone()).unwrap();
        state
            .scheduler
            .reserve_existing(id, crate::scheduler::ResourceShape::new(1, 256))
            .unwrap();
        let socket = PathBuf::from(format!("/tmp/tarit-exec-delete-{}.sock", Uuid::new_v4()));
        let listener = UnixListener::bind(&socket).unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let server = std::thread::spawn(move || {
            let read_request = |stream: &mut std::os::unix::net::UnixStream| {
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .unwrap();
                let mut length = [0; 4];
                stream.read_exact(&mut length).unwrap();
                let mut body = vec![0; u32::from_be_bytes(length) as usize];
                stream.read_exact(&mut body).unwrap();
                serde_json::from_slice::<tarit_vmm_client::ApiRequest>(&body).unwrap()
            };
            let (mut stream, _) = listener.accept().unwrap();
            assert!(matches!(
                read_request(&mut stream),
                tarit_vmm_client::ApiRequest::Exec {
                    timeout_ms: 3_600_000,
                    ..
                }
            ));
            started_tx.send(()).unwrap();
            // The cancelled blocking worker must close before DELETE tears down the VM.
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
            // Real VMM dispatch remains inside guest exec after transport
            // shutdown; DELETE must not wait for another RPC response.
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());
        test_runtime().block_on(async {
            let exec_state = state.clone();
            let expected = initial.clone();
            let active = tokio::spawn(async move {
                exec_local(
                    &exec_state,
                    "tenant-a",
                    &expected,
                    "sleep 3600".into(),
                    3_600_000,
                    None,
                )
                .await
            });
            started_rx.await.unwrap();
            let app = crate::api::router(state.clone());
            let delete = |key| {
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri(format!("/v1/vms/{id}"))
                    .header("X-API-Key", key)
                    .body(axum::body::Body::empty())
                    .unwrap()
            };
            let denied = app.clone().oneshot(delete("foreign-key")).await.unwrap();
            assert_eq!(denied.status(), axum::http::StatusCode::FORBIDDEN);
            assert!(
                !active.is_finished(),
                "unauthorized DELETE must not cancel exec"
            );
            let queued = exec_local(
                &state,
                "tenant-a",
                &initial,
                "must not execute".into(),
                1000,
                None,
            );
            tokio::pin!(queued);
            assert!(futures_util::poll!(&mut queued).is_pending());
            let (deleted, queued) =
                tokio::time::timeout(std::time::Duration::from_secs(3), async {
                    tokio::join!(app.oneshot(delete("test-key")), queued)
                })
                .await
                .expect("DELETE must not wait for the hour-long guest timeout");
            assert_eq!(
                deleted.unwrap().status(),
                axum::http::StatusCode::NO_CONTENT
            );
            assert!(queued.is_err());
            assert!(active.await.unwrap().is_err());
            assert_eq!(
                state.store.lock().unwrap().get_vm(id).unwrap().status,
                VmStatus::Stopped
            );
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
            assert!(state.supervisor.operation_gate(id).is_err());
        });
        server.join().unwrap();
        assert!(!socket.exists());
    }

    /// DELETE waits for the VM's lifecycle worker. When that one is refused,
    /// the refusal is its own caller's answer and the VM is still deleted.
    #[test]
    fn a_delete_does_not_answer_with_the_refusal_of_the_operation_it_waited_for() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes); // Exercise direct durable fallback instead of an unconsumed queue.
        let id = insert_running_vm(&state);
        let initial = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&initial).unwrap();
        mark_running(&state, initial).unwrap();
        state
            .scheduler
            .reserve_existing(id, crate::scheduler::ResourceShape::new(1, 256))
            .unwrap();
        let socket = std::env::temp_dir().join(format!("refused-{id}.sock"));
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());
        test_runtime().block_on(async {
            let other = state
                .supervisor
                .operation_gate(id)
                .unwrap()
                .lock_owned()
                .await;
            let (started_tx, started) = tokio::sync::oneshot::channel();
            let hibernating = tokio::spawn({
                let state = state.clone();
                let identity = crate::config::ApiIdentity {
                    tenant: "test".into(),
                    role: ApiRole::User,
                    max_vms: None,
                    api_key_id: "test".into(),
                };
                async move {
                    let worker_state = state.clone();
                    run_supervised_lifecycle(&state, id, move |task| async move {
                        started_tx.send(()).unwrap();
                        while !task.is_cancelled() {
                            tokio::task::yield_now().await;
                        }
                        let refused =
                            hibernate_local_owned(&worker_state, id, &identity, &task, None).await;
                        drop(other);
                        refused
                    })
                    .await
                }
            });
            started.await.unwrap();
            stop_local(&state, id).await.unwrap();
            let refused = hibernating.await.unwrap().unwrap_err();
            assert_eq!(refused.code(), Some("busy"), "{refused}");
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
        });
        let _ = std::fs::remove_file(socket);
    }

    /// What asks for the hibernation under test.
    #[derive(Clone, Copy, PartialEq)]
    enum HibernateTrigger {
        /// `POST /v1/vms/{id}/hibernate`.
        Request,
        /// The idle reaper, for a VM past its idle timeout.
        IdleTimeout,
        /// A conditional hibernation whose condition fails under the gates.
        ConditionFails,
        /// `POST /v1/vms/{id}/rollback` to a snapshot taken just before.
        Rollback,
    }

    fn check_hibernation_capture(
        fault: Option<LifecycleFault>,
        fail_snapshot: bool,
        delete_during_capture: bool,
        trigger: HibernateTrigger,
    ) {
        use std::io::{Read, Write};
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::net::UnixListener;

        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let initial = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&initial).unwrap();
        let scratch = PathBuf::from(format!(
            "/tmp/vmm-snap-{}-{}.snap",
            std::process::id(),
            Uuid::new_v4()
        ));
        let mut options = std::fs::OpenOptions::new();
        options
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut scratch_file = options.open(&scratch).unwrap();
        let memory = b"immutable RAM image";
        let mut snapshot_bytes = Vec::new();
        snapshot_bytes.extend_from_slice(b"VMSN");
        snapshot_bytes.extend_from_slice(&1u16.to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u16.to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u64.to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u32.to_le_bytes());
        snapshot_bytes.extend_from_slice(&(memory.len() as u64).to_le_bytes());
        snapshot_bytes.extend_from_slice(&0u32.to_le_bytes());
        snapshot_bytes.extend_from_slice(memory);
        scratch_file.write_all(&snapshot_bytes).unwrap();
        scratch_file.sync_all().unwrap();
        drop(scratch_file);
        let socket = PathBuf::from(format!(
            "/tmp/taritd-snapshot-order-{}-{id}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let (requests_tx, requests_rx) = std::sync::mpsc::channel();
        let (task_tx, task_rx) = std::sync::mpsc::channel::<Arc<OwnedTaskControl>>();
        let (capture_tx, capture_rx) = tokio::sync::oneshot::channel();
        let mut capture_tx = Some(capture_tx);
        let server_scratch = scratch.display().to_string();
        let server = std::thread::spawn(move || loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            let response = match &request {
                tarit_vmm_client::ApiRequest::Status => {
                    tarit_vmm_client::ApiResponse::Status(tarit_vmm_client::VmStatus {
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
                    })
                }
                tarit_vmm_client::ApiRequest::Exec { .. } => tarit_vmm_client::ApiResponse::Exec {
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    duration_ms: 1,
                },
                tarit_vmm_client::ApiRequest::Snapshot { .. } if fail_snapshot => {
                    if delete_during_capture {
                        capture_tx.take().unwrap().send(()).unwrap();
                        // Hold the capture response until DELETE has marked
                        // this exact supervisor-owned worker for cancellation.
                        task_rx.recv().unwrap().wait_for_cancellation();
                    }
                    tarit_vmm_client::ApiResponse::Err {
                        msg: "injected capture failure".into(),
                        code: None,
                    }
                }
                tarit_vmm_client::ApiRequest::Snapshot { .. } => {
                    tarit_vmm_client::ApiResponse::Snapshot {
                        path: server_scratch.clone(),
                        overlay_path: None,
                        volume_paths: Vec::new(),
                        integrity_path: None,
                        live_stats: None,
                    }
                }
                _ => tarit_vmm_client::ApiResponse::Ok,
            };
            let encoded = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            stream.flush().unwrap();
            let stopped = matches!(request, tarit_vmm_client::ApiRequest::Stop);
            requests_tx.send(request).unwrap();
            if stopped {
                break;
            }
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());

        mark_running(&state, initial.clone()).unwrap();
        state
            .scheduler
            .reserve_existing(id, crate::scheduler::ResourceShape::new(1, 256))
            .unwrap();
        if let Some(fault) = fault {
            inject_lifecycle_fault(&state, fault);
        }
        let identity = crate::config::ApiIdentity {
            tenant: "test".into(),
            role: ApiRole::Admin,
            max_vms: None,
            api_key_id: "test".into(),
        };
        let runtime = test_runtime();
        let mut rollback_target = None;
        let result = runtime.block_on(async {
            if delete_during_capture {
                let request_state = state.clone();
                let request = tokio::spawn(async move {
                    let worker_state = request_state.clone();
                    run_supervised_lifecycle(&request_state, id, move |task| async move {
                        task_tx.send(Arc::clone(&task)).unwrap();
                        hibernate_local_owned(&worker_state, id, &identity, &task, None).await
                    })
                    .await
                });
                capture_rx.await.expect("capture must start before DELETE");
                assert!(state.supervisor.has_owned_task(id));
                stop_local(&state, id)
                    .await
                    .expect("DELETE must converge despite the failed capture");
                request.await.expect("hibernate waiter must complete")
            } else {
                match trigger {
                    HibernateTrigger::Request => hibernate_local(&state, id, &identity).await,
                    HibernateTrigger::IdleTimeout => {
                        set_idle_timeout_local(&state, id, "test", Some(5)).unwrap();
                        let mut retry_after = Vec::new();
                        // Setting the timeout counted as use: nothing is due.
                        crate::idle::reap_idle(&state, &mut retry_after).await;
                        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
                        state
                            .activity
                            .age_for_test(std::time::Duration::from_secs(6));
                        crate::idle::reap_idle(&state, &mut retry_after).await;
                        assert!(retry_after.is_empty());
                        get_local(&state, id)
                    }
                    HibernateTrigger::ConditionFails => {
                        hibernate_local_if(&state, id, &identity, Some(Arc::new(|| false))).await
                    }
                    HibernateTrigger::Rollback => {
                        // A user snapshot of the VM, captured the way this
                        // fake VMM supports and entered into the tree as
                        // `snapshot_local_named` does.
                        let path = {
                            let _operation = lock_live_operation_gate(&state, id).await.unwrap();
                            snapshot_local_locked(&state, id, None, None, SnapshotMode::LeavePaused)
                                .await
                                .unwrap()
                                .path
                        };
                        let snapshot = verify_snapshot_access(&state, &path, Some("test")).unwrap();
                        assert_eq!(snapshot.ephemeral_owner_vm_id, None);
                        state
                            .store
                            .lock()
                            .unwrap()
                            .record_snapshot_lineage(
                                "test",
                                id,
                                snapshot.snapshot_id,
                                Some("before"),
                                Timestamp::now(),
                            )
                            .unwrap();
                        let (head, listed) = vm_snapshots_local(&state, &initial).unwrap();
                        assert_eq!(head, Some(snapshot.snapshot_id));
                        assert_eq!(listed.len(), 1);
                        assert_eq!(listed[0].name.as_deref(), Some("before"));
                        let node = listed.into_iter().next().unwrap();
                        // A snapshot that is not one of this VM's is refused
                        // while the VM is still untouched.
                        let unknown = rollback_local(&state, id, "test", Uuid::new_v4()).await;
                        assert!(
                            matches!(unknown, Err(OrchError::NotFound(_))),
                            "{unknown:?}"
                        );
                        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
                        assert!(state.supervisor.is_running(id));
                        let snapshot_id = node.snapshot.snapshot_id;
                        rollback_target = Some(node.snapshot);
                        // The stop half, exactly as `rollback_local` runs it.
                        // The start half is the ordinary wake of a hibernated
                        // VM, which needs a real VMM.
                        let worker_state = state.clone();
                        run_supervised_lifecycle(&state, id, move |task| async move {
                            let activation = activation_gate(&worker_state, id)?;
                            let _activation = activation.lock().await;
                            hibernate_onto_snapshot(&worker_state, id, "test", snapshot_id, &task)
                                .await
                        })
                        .await
                        .and_then(|()| get_local(&state, id))
                    }
                }
            }
        });
        if fault == Some(LifecycleFault::CommitSync) {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("keeps running"), "{error}");
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
            assert!(state.supervisor.is_running(id));
            assert!(!matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Hibernating { .. })
            ));
            {
                let store = state.store.lock().unwrap();
                assert_eq!(store.get_vm(id).unwrap().status, VmStatus::Running);
                assert!(store.get_hibernation("test", id).is_err());
                // What was captured is still there, files and row.
                let snapshots = store.list_snapshots().unwrap();
                assert_eq!(snapshots.len(), 1);
                assert_eq!(std::fs::read(&snapshots[0].path).unwrap(), snapshot_bytes);
                std::fs::remove_file(&snapshots[0].path).unwrap();
                std::fs::remove_file(format!("{}.integrity", snapshots[0].path)).unwrap();
            }
            state.supervisor.stop_vm(id).unwrap();
            server.join().unwrap();
            let requests = requests_rx.into_iter().collect::<Vec<_>>();
            // A hibernation has paused the guest by then, a rollback has not.
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| matches!(request, tarit_vmm_client::ApiRequest::Resume))
                    .count(),
                usize::from(trigger == HibernateTrigger::Request),
                "{requests:?}"
            );
            return;
        }
        if trigger == HibernateTrigger::Rollback {
            // Between the two halves, and after a start that fails, nothing
            // is lost: the VM is hibernated on the chosen snapshot and starts
            // from it on its next use.
            let snapshot = rollback_target.unwrap();
            assert_eq!(result.unwrap().status, VmStatus::Hibernated);
            assert_eq!(
                state.store.lock().unwrap().get_vm(id).unwrap().status,
                VmStatus::Hibernated
            );
            assert!(!state.supervisor.is_running(id));
            assert!(!state.scheduler.is_reserved(id));
            let wake_image = state
                .store
                .lock()
                .unwrap()
                .get_hibernation("test", id)
                .unwrap()
                .snapshot_path;
            assert_eq!(wake_image, snapshot.path);
            assert_eq!(std::fs::read(&wake_image).unwrap(), snapshot_bytes);
            let vm = get_local(&state, id).unwrap();
            assert_eq!(
                snapshot_head_local(&state, &vm).unwrap(),
                Some(snapshot.snapshot_id)
            );
            // The wake image cannot be deleted from under the VM.
            let deleted = runtime.block_on(delete_snapshot_local(
                &state,
                Some("test"),
                snapshot.snapshot_id,
            ));
            assert!(
                matches!(deleted, Err(OrchError::Conflict(_))),
                "{deleted:?}"
            );
            server.join().unwrap();
            let requests = requests_rx.into_iter().collect::<Vec<_>>();
            assert_eq!(
                requests
                    .iter()
                    .filter(|request| matches!(
                        request,
                        tarit_vmm_client::ApiRequest::Snapshot { .. }
                    ))
                    .count(),
                1,
                "{requests:?}"
            );
            assert!(
                matches!(requests.last(), Some(tarit_vmm_client::ApiRequest::Stop)),
                "{requests:?}"
            );
            std::fs::remove_file(&wake_image).unwrap();
            std::fs::remove_file(format!("{wake_image}.integrity")).unwrap();
            return;
        }
        if trigger == HibernateTrigger::ConditionFails {
            // Refused before the guest was touched: still running, never
            // paused, and nothing captured.
            assert!(matches!(result, Err(OrchError::Conflict(_))), "{result:?}");
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
            assert!(state
                .store
                .lock()
                .unwrap()
                .get_hibernation("test", id)
                .is_err());
            state.supervisor.stop_vm(id).unwrap();
            server.join().unwrap();
            let requests = requests_rx.into_iter().collect::<Vec<_>>();
            assert!(
                matches!(requests.as_slice(), [tarit_vmm_client::ApiRequest::Stop]),
                "{requests:?}"
            );
            std::fs::remove_file(&scratch).unwrap();
            return;
        }
        if fail_snapshot {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("injected capture failure"));
            assert!(state
                .store
                .lock()
                .unwrap()
                .get_hibernation("test", id)
                .is_err());
            if delete_during_capture {
                assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
                assert_eq!(
                    state.store.lock().unwrap().get_vm(id).unwrap().status,
                    VmStatus::Stopped
                );
                assert!(!state.supervisor.is_running(id));
                assert!(!state.supervisor.has_owned_task(id));
                assert!(!state.scheduler.is_reserved(id));
                assert!(lifecycle_state(&state, id).unwrap().is_none());
            } else {
                assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
                assert!(state.supervisor.is_running(id));
                state.supervisor.stop_vm(id).unwrap();
            }
        } else {
            if fault.is_some() {
                assert!(result.is_err());
                assert!(!state.supervisor.is_running(id));
                assert!(state.scheduler.is_reserved(id));
                assert!(matches!(
                    lifecycle_state(&state, id).unwrap(),
                    Some(LifecycleState::Hibernating { .. })
                ));
                assert!(matches!(
                    get_local(&state, id),
                    Err(OrchError::Unavailable(_))
                ));
                assert!(matches!(
                    runtime.block_on(ensure_active_local_for_owner(&state, id, "test")),
                    Err(OrchError::Unavailable(_))
                ));
                assert_eq!(
                    runtime
                        .block_on(cleanup_hibernation_snapshots_for_vm(&state, id))
                        .unwrap(),
                    0
                );
                let failures = runtime.block_on(reconcile_unexpected_vmm_exits(&state));
                assert!(failures.is_empty(), "{failures:?}");
            } else {
                assert_eq!(result.unwrap().status, VmStatus::Hibernated);
            }
            assert_eq!(get_local(&state, id).unwrap().status, VmStatus::Hibernated);
            assert_eq!(
                state.store.lock().unwrap().get_vm(id).unwrap().status,
                VmStatus::Hibernated
            );
            assert!(!state.scheduler.is_reserved(id));
            let durable = state
                .store
                .lock()
                .unwrap()
                .get_hibernation("test", id)
                .unwrap()
                .snapshot_path;
            assert_eq!(std::fs::read(&durable).unwrap(), snapshot_bytes);
            std::fs::remove_file(&durable).unwrap();
            std::fs::remove_file(format!("{durable}.integrity")).unwrap();
        }
        server.join().unwrap();
        let requests = requests_rx.into_iter().collect::<Vec<_>>();
        if fail_snapshot {
            if delete_during_capture {
                assert!(
                    matches!(
                        requests.as_slice(),
                        [
                            tarit_vmm_client::ApiRequest::Pause,
                            tarit_vmm_client::ApiRequest::Snapshot {
                                live: false,
                                resume: false,
                                ..
                            },
                            tarit_vmm_client::ApiRequest::Stop,
                        ]
                    ),
                    "cancelled capture must stop without resuming: {requests:?}"
                );
            } else {
                assert!(
                    matches!(
                        requests.as_slice(),
                        [
                            tarit_vmm_client::ApiRequest::Pause,
                            tarit_vmm_client::ApiRequest::Snapshot {
                                live: false,
                                resume: false,
                                ..
                            },
                            tarit_vmm_client::ApiRequest::Status,
                            tarit_vmm_client::ApiRequest::Resume,
                            tarit_vmm_client::ApiRequest::Exec { .. },
                            tarit_vmm_client::ApiRequest::Stop,
                        ]
                    ),
                    "{requests:?}"
                );
            }
            std::fs::remove_file(&scratch).unwrap();
        } else {
            assert!(
                matches!(
                    requests.as_slice(),
                    [
                        tarit_vmm_client::ApiRequest::Pause,
                        tarit_vmm_client::ApiRequest::Snapshot {
                            live: false,
                            resume: false,
                            ..
                        },
                        tarit_vmm_client::ApiRequest::ReleaseScratch { .. },
                        tarit_vmm_client::ApiRequest::Stop,
                    ]
                ),
                "guest must stay paused until stop: {requests:?}"
            );
        }
        assert!(!socket.exists());
    }

    #[test]
    fn hibernation_stays_paused_until_stop() {
        check_hibernation_capture(None, false, false, HibernateTrigger::Request);
    }

    #[test]
    fn an_idle_vm_past_its_timeout_is_hibernated_by_the_reaper() {
        check_hibernation_capture(None, false, false, HibernateTrigger::IdleTimeout);
    }

    #[test]
    fn a_rollback_binds_the_snapshot_as_the_wake_image_before_stopping_the_vm() {
        check_hibernation_capture(None, false, false, HibernateTrigger::Rollback);
    }

    #[test]
    fn a_conditional_hibernation_is_refused_before_the_guest_is_paused() {
        check_hibernation_capture(None, false, false, HibernateTrigger::ConditionFails);
    }

    #[test]
    fn hibernation_retries_every_post_stop_publication_failure() {
        for fault in [
            LifecycleFault::FleetClaim,
            LifecycleFault::SQLite,
            LifecycleFault::CacheCommit,
        ] {
            check_hibernation_capture(Some(fault), false, false, HibernateTrigger::Request);
        }
    }

    /// Stopping the VM is what a wake binding must be on disk for. When it
    /// cannot be, the VM goes on and nothing says that it sleeps.
    #[test]
    fn a_vm_keeps_running_when_its_wake_binding_cannot_be_put_on_disk() {
        for trigger in [HibernateTrigger::Request, HibernateTrigger::Rollback] {
            check_hibernation_capture(Some(LifecycleFault::CommitSync), false, false, trigger);
        }
    }

    #[test]
    fn failed_hibernation_capture_resumes_the_source() {
        check_hibernation_capture(None, true, false, HibernateTrigger::Request);
    }

    #[test]
    fn delete_during_failed_hibernation_capture_converges_without_resume() {
        check_hibernation_capture(None, true, true, HibernateTrigger::Request);
    }

    /// A request waiting on a wake that a delete cancelled hears that the VM
    /// is gone; one cancelled by shutdown is told to retry.
    #[test]
    fn a_lifecycle_cancelled_by_delete_is_gone_and_one_cancelled_by_shutdown_is_retried() {
        let state = crate::api::tests::test_state();
        let id = Uuid::new_v4();
        let deleted = lifecycle_cancelled_error(&state, id);
        assert!(matches!(deleted, OrchError::NotFound(_)), "{deleted:?}");
        assert_eq!(deleted.http_status(), 404);
        state.supervisor.begin_shutdown();
        let shutdown = lifecycle_cancelled_error(&state, id);
        assert!(
            matches!(
                shutdown,
                OrchError::Overloaded {
                    retry_after_secs: 1,
                    ..
                }
            ),
            "{shutdown:?}"
        );
    }

    #[test]
    fn shutdown_rejection_is_identified_precisely() {
        assert!(is_shutdown_rejection(&OrchError::Overloaded {
            message: "taritd is shutting down".into(),
            retry_after_secs: 1,
        }));
        assert!(!is_shutdown_rejection(&OrchError::Overloaded {
            message: "cluster at capacity".into(),
            retry_after_secs: 1,
        }));
        assert!(!is_shutdown_rejection(&OrchError::Internal(
            "store unavailable".into()
        )));
    }

    /// Every path to a terminal state forgets the VM's exit, under the gates
    /// that path holds: an unexpected exit found by the reconciler as well as
    /// a delete. A VM that later takes the same id must not start on it.
    #[test]
    fn a_vm_that_ends_on_any_path_forgets_its_exit() {
        let (mut state, writes) = test_state_with_durable_writer();
        drop(writes);
        state.supervisor = Arc::new(VmmSupervisor::with_exit_cache_for_tests(
            state.config.clone(),
        ));
        for status in [VmStatus::Error, VmStatus::Stopped] {
            let id = insert_running_vm(&state);
            state
                .supervisor
                .set_exit(id, Some("192.0.2.20".parse().unwrap()))
                .unwrap();
            start_terminal_transition(&state, id, status, false).unwrap();
            test_runtime()
                .block_on(finish_terminal_transition(&state, id))
                .unwrap();
            assert_eq!(
                state.supervisor.desired_exit_entry(id),
                None,
                "a VM that ended {status:?} kept its exit"
            );
        }
    }

    #[test]
    fn terminal_usage_survives_publication_retry_and_later_delete() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        let mut record = vm_get(&state, id).unwrap();
        record.api_key_id = Some("key".into());
        state.vm_cache.write().unwrap().insert(id, record.clone());
        state.store.lock().unwrap().insert_vm(&record).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .set_billing_watermark(id, Timestamp::now() - time::SignedDuration::seconds(10))
            .unwrap();
        // Unexpected exit enters retryable terminal convergence. Fail durable
        // status publication after the usage interval has already committed.
        start_terminal_transition(&state, id, VmStatus::Error, false).unwrap();
        inject_lifecycle_fault(&state, LifecycleFault::SQLite);
        test_runtime().block_on(async {
            assert!(finish_terminal_transition(&state, id).await.is_err());
            finish_terminal_transition(&state, id).await.unwrap();
            // DELETE of the Error VM must not reconstruct lifetime usage.
            start_terminal_transition(&state, id, VmStatus::Stopped, false).unwrap();
            finish_terminal_transition(&state, id).await.unwrap();
        });
        let store = state.store.lock().unwrap();
        assert_eq!(store.list_unsent_usage(100).unwrap().len(), 1);
        assert!(store.get_billing_watermark(id).unwrap().is_none());
        assert_eq!(store.get_vm(id).unwrap().status, VmStatus::Stopped);
    }

    #[test]
    fn a_vm_whose_vmm_died_stays_owned_until_delete_withdraws_it() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        // Unexpected exit: the failed record is published, not withdrawn, so a
        // fleet claim fault blocks it and a fleet clear fault does not.
        start_terminal_transition(&state, id, VmStatus::Error, false).unwrap();
        inject_lifecycle_fault(&state, LifecycleFault::FleetClear);
        inject_lifecycle_fault(&state, LifecycleFault::FleetClaim);
        test_runtime().block_on(async {
            assert!(finish_terminal_transition(&state, id).await.is_err());
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Terminal {
                    phase: TerminalPhase::PublishFailedOwnership,
                    ..
                })
            ));
            finish_terminal_transition(&state, id).await.unwrap();
        });
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Error);
        // DELETE of the failed VM withdraws ownership: the pending clear fault
        // now fails it once.
        start_terminal_transition(&state, id, VmStatus::Stopped, false).unwrap();
        test_runtime().block_on(async {
            assert!(finish_terminal_transition(&state, id).await.is_err());
            finish_terminal_transition(&state, id).await.unwrap();
        });
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
    }

    /// A daemon killed during a fork leaves a failed child that still holds
    /// its reference on the fork's snapshot. The next start succeeds, and one
    /// after the child's DELETE removes the snapshot.
    #[test]
    fn a_start_keeps_an_interrupted_forks_snapshot_while_a_child_holds_it() {
        use std::os::unix::fs::PermissionsExt as _;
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
        let socket_dir =
            std::env::temp_dir().join(format!("tarit-interrupted-fork-{}", Uuid::new_v4()));
        let (mut state, writes) = test_state_with_config(|config| {
            config.host_id = format!("interrupted-fork-host-{}", Uuid::new_v4());
            config.socket_dir = socket_dir.clone();
        });
        drop(writes);
        let snapshots = socket_dir.join("snapshots");
        std::fs::create_dir_all(&snapshots).unwrap();
        std::fs::set_permissions(&snapshots, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = format!("tenant-{}", Uuid::new_v4());
        let now = Timestamp::now();
        let snapshot_id = Uuid::new_v4();
        // As startup leaves a child it found Creating.
        let child = VmRecord {
            id: Uuid::new_v4(),
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            status: VmStatus::Error,
            revision: 3,
            startup_path: Some(VmStartupPath::SnapshotRestore),
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        let snapshot = tarit_store::SnapshotRecord {
            snapshot_id,
            path: snapshots
                .join(format!("bundle-{snapshot_id}.ram"))
                .display()
                .to_string(),
            overlay_path: None,
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: None,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some("kernel".into()),
            rootfs_path: None,
            rootfs_read_only: Some(true),
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some("sha256:fork".into()),
            size_bytes: Some(3),
            allocated_bytes: None,
            created_at: now,
        };
        let artifact = ArtifactRecord {
            artifact_id: snapshot_id,
            owner_key: owner.clone(),
            host_id: state.config.host_id.clone(),
            storage_locator: snapshot.path.clone(),
            kind: ArtifactKind::VmSnapshot,
            status: ArtifactStatus::Available,
            content_digest: "sha256:fork".into(),
            size_bytes: 3,
            immutable_image_digest: "sha256:image".into(),
            agent_digest: "sha256:agent".into(),
            boot_manifest_digest: "sha256:boot".into(),
            parent_artifact_id: None,
            source_vm_id: Some(snapshot.vm_id),
            creation_revision: 1,
            integrity_manifest_digest: "sha256:fork".into(),
            chunk_size_bytes: 4096,
            chunk_count: 1,
            replication_state: ArtifactReplicationState::Ready,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        };
        std::fs::write(&snapshot.path, b"ram").unwrap();
        std::fs::set_permissions(&snapshot.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        {
            let store = state.store.lock().unwrap();
            store
                .begin_batch_fork(&[child.id], now, snapshot_id, &owner)
                .unwrap();
            store.insert_snapshot(&snapshot).unwrap();
            store.insert_artifact(&artifact).unwrap();
            store.insert_vm(&child).unwrap();
        }
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(child.id, child.clone());
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(Arc::clone(&fleet));
            fleet.upsert_snapshot(&snapshot).await.unwrap();
            fleet.insert_artifact(&artifact).await.unwrap();
            fleet
                .acquire_vm_artifact_ref(&child, snapshot_id)
                .await
                .unwrap();
            fleet.upsert_vm(&child).await.unwrap();
            let captures = || state.store.lock().unwrap().list_batch_fork_captures();

            remove_interrupted_setups(&state)
                .await
                .unwrap_or_else(|error| panic!("the start fails: {error}"));
            assert_eq!(captures().unwrap(), [(snapshot_id, owner.clone())]);
            assert!(Path::new(&snapshot.path).exists());
            let kept = fleet.get_artifact(&owner, snapshot_id).await.unwrap();
            assert_eq!(kept.reference_count, 1);

            // Other conflicts still stop the start: a count that lost the
            // child's reference, which PostgreSQL refuses to delete...
            let (sql, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            let count = "UPDATE fleet_artifacts SET reference_count = $2 WHERE artifact_id = $1";
            sql.execute(count, &[&snapshot_id, &0_i64]).await.unwrap();
            let stopped = remove_interrupted_setups(&state).await;
            assert!(
                matches!(stopped, Err(OrchError::Conflict(_))),
                "{stopped:?}"
            );
            sql.execute(count, &[&snapshot_id, &1_i64]).await.unwrap();

            stop_local(&state, child.id).await.unwrap();

            // ...and a local record that names another file.
            let replace_local = |artifact: &ArtifactRecord| {
                let store = state.store.lock().unwrap();
                store
                    .delete_artifact_if_unreferenced(&owner, snapshot_id)
                    .unwrap();
                store.insert_artifact(artifact).unwrap();
            };
            replace_local(&ArtifactRecord {
                storage_locator: format!("{}.other", snapshot.path),
                ..artifact.clone()
            });
            let stopped = remove_interrupted_setups(&state).await;
            assert!(
                matches!(stopped, Err(OrchError::Conflict(_))),
                "{stopped:?}"
            );
            assert_eq!(captures().unwrap(), [(snapshot_id, owner.clone())]);
            replace_local(&artifact);

            remove_interrupted_setups(&state).await.unwrap();
            assert!(captures().unwrap().is_empty());
            assert!(!Path::new(&snapshot.path).exists());
            assert!(matches!(
                fleet.get_artifact(&owner, snapshot_id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));
        });
        let _ = std::fs::remove_dir_all(socket_dir);
    }

    #[test]
    fn a_failed_fork_child_retires_its_artifact_backed_fork_snapshot() {
        use std::os::unix::fs::PermissionsExt as _;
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
        let socket_dir =
            std::env::temp_dir().join(format!("tarit-failed-fork-child-{}", Uuid::new_v4()));
        let (mut state, writes) = test_state_with_config(|config| {
            config.host_id = format!("failed-fork-host-{}", Uuid::new_v4());
            config.socket_dir = socket_dir.clone();
        });
        drop(writes);
        let snapshots = socket_dir.join("snapshots");
        std::fs::create_dir_all(&snapshots).unwrap();
        std::fs::set_permissions(&snapshots, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = format!("tenant-{}", Uuid::new_v4());
        let now = Timestamp::now();
        let child = VmRecord {
            id: Uuid::new_v4(),
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            status: VmStatus::Running,
            revision: 1,
            startup_path: Some(VmStartupPath::SnapshotRestore),
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        // The fork's private capture of an admitted-image source: leased to
        // the child and backed by an immutable artifact the child restored from.
        let snapshot_id = Uuid::new_v4();
        let snapshot = tarit_store::SnapshotRecord {
            snapshot_id,
            path: snapshots
                .join(format!("bundle-{snapshot_id}.ram"))
                .display()
                .to_string(),
            overlay_path: None,
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: Some(child.id),
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some("kernel".into()),
            rootfs_path: None,
            rootfs_read_only: Some(true),
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some("sha256:fork".into()),
            size_bytes: Some(3),
            allocated_bytes: None,
            created_at: now,
        };
        let artifact = ArtifactRecord {
            artifact_id: snapshot_id,
            owner_key: owner.clone(),
            host_id: state.config.host_id.clone(),
            storage_locator: snapshot.path.clone(),
            kind: ArtifactKind::VmSnapshot,
            status: ArtifactStatus::Available,
            content_digest: "sha256:fork".into(),
            size_bytes: 3,
            immutable_image_digest: "sha256:image".into(),
            agent_digest: "sha256:agent".into(),
            boot_manifest_digest: "sha256:boot".into(),
            parent_artifact_id: None,
            source_vm_id: Some(snapshot.vm_id),
            creation_revision: 1,
            integrity_manifest_digest: "sha256:fork".into(),
            chunk_size_bytes: 4096,
            chunk_count: 1,
            replication_state: ArtifactReplicationState::Ready,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        };
        std::fs::write(&snapshot.path, b"ram").unwrap();
        std::fs::set_permissions(&snapshot.path, std::fs::Permissions::from_mode(0o600)).unwrap();
        {
            let store = state.store.lock().unwrap();
            store.insert_vm(&child).unwrap();
            store.insert_snapshot(&snapshot).unwrap();
            store.insert_artifact(&artifact).unwrap();
        }
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(child.id, child.clone());
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(Arc::clone(&fleet));
            fleet.upsert_snapshot(&snapshot).await.unwrap();
            fleet.insert_artifact(&artifact).await.unwrap();
            fleet
                .acquire_vm_artifact_ref(&child, snapshot_id)
                .await
                .unwrap();
            fleet.upsert_vm(&child).await.unwrap();

            // The child's VMM dies unexpectedly.
            start_terminal_transition(&state, child.id, VmStatus::Error, false).unwrap();
            finish_terminal_transition(&state, child.id)
                .await
                .unwrap_or_else(|error| panic!("failed child cleanup: {error}"));
            assert!(lifecycle_state(&state, child.id).unwrap().is_none());
            // The failed VM stays visible and owned until DELETE...
            assert_eq!(
                fleet.get_vm(child.id).await.unwrap().status,
                VmStatus::Error
            );
            // ...while its private fork snapshot is retired everywhere.
            assert!(matches!(
                fleet.get_artifact(&owner, snapshot_id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));
            assert!(fleet
                .get_snapshot_location(snapshot_id)
                .await
                .unwrap()
                .is_none());
            assert!(!Path::new(&snapshot.path).exists());
            assert!(state
                .store
                .lock()
                .unwrap()
                .list_ephemeral_snapshots_for_vm(child.id)
                .unwrap()
                .is_empty());

            // DELETE of the failed VM withdraws its ownership.
            start_terminal_transition(&state, child.id, VmStatus::Stopped, false).unwrap();
            finish_terminal_transition(&state, child.id)
                .await
                .unwrap_or_else(|error| panic!("delete failed child: {error}"));
            assert!(matches!(
                fleet.get_vm(child.id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));

            // A failed VM restored from a user snapshot that another VM also
            // runs from releases only its own reference, once, across a
            // retried failure transition and the later DELETE.
            let durable_id = Uuid::new_v4();
            let mut durable = snapshot.clone();
            durable.snapshot_id = durable_id;
            durable.path = snapshots
                .join(format!("bundle-{durable_id}.ram"))
                .display()
                .to_string();
            durable.ephemeral_owner_vm_id = None;
            let mut durable_artifact = artifact.clone();
            durable_artifact.artifact_id = durable_id;
            durable_artifact.storage_locator = durable.path.clone();
            fleet.upsert_snapshot(&durable).await.unwrap();
            fleet.insert_artifact(&durable_artifact).await.unwrap();
            let failed = VmRecord {
                id: Uuid::new_v4(),
                ..child.clone()
            };
            let other = VmRecord {
                id: Uuid::new_v4(),
                ..child.clone()
            };
            for vm in [&failed, &other] {
                fleet.acquire_vm_artifact_ref(vm, durable_id).await.unwrap();
            }
            fleet.upsert_vm(&failed).await.unwrap();
            state.store.lock().unwrap().insert_vm(&failed).unwrap();
            state
                .vm_cache
                .write()
                .unwrap()
                .insert(failed.id, failed.clone());
            let references = |artifact: ArtifactRecord| artifact.reference_count;
            assert_eq!(
                references(fleet.get_artifact(&owner, durable_id).await.unwrap()),
                2
            );
            start_terminal_transition(&state, failed.id, VmStatus::Error, false).unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();
            assert_eq!(
                references(fleet.get_artifact(&owner, durable_id).await.unwrap()),
                1
            );
            set_lifecycle_state(
                &state,
                failed.id,
                LifecycleState::Terminal {
                    record: vm_get(&state, failed.id).unwrap(),
                    phase: TerminalPhase::PublishFailedOwnership,
                },
            )
            .unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();
            assert_eq!(
                references(fleet.get_artifact(&owner, durable_id).await.unwrap()),
                1
            );
            start_terminal_transition(&state, failed.id, VmStatus::Stopped, false).unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();
            assert_eq!(
                references(fleet.get_artifact(&owner, durable_id).await.unwrap()),
                1
            );
            fleet.release_vm_artifact_ref(&other).await.unwrap();
            fleet
                .delete_snapshot_by_id(&owner, durable_id)
                .await
                .unwrap();
            fleet
                .delete_artifact_if_unreferenced(&owner, durable_id)
                .await
                .unwrap();
        });
        assert_eq!(vm_get(&state, child.id).unwrap().status, VmStatus::Stopped);
        std::fs::remove_dir_all(&socket_dir).unwrap();
    }

    /// How a crash scenario leaves the VM's exact cgroup.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CrashCgroup {
        /// No exact cgroup; the VMM runs behind a PID-namespace launcher.
        LauncherWithout,
        /// An exact cgroup that teardown could not remove, empty since.
        StillPresent,
        /// An exact cgroup a process still holds (here, a file in it).
        Busy,
        /// An exact cgroup teardown removed: every process in it exited.
        Removed,
    }

    /// Crash a VM holding a read-write disk, then DELETE it. Answers the
    /// disk's attachment count in SQLite and, with PostgreSQL, the fleet,
    /// right after the crash is recorded. An `interrupted` crash fails to
    /// commit its cache, and DELETE arrives before the reconciler retries.
    fn crash_a_vm_with_a_disk(cgroup: CrashCgroup, interrupted: bool) -> (u64, Option<u64>) {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let _guard = crate::api::tests::API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        // Under the working directory, whose ancestors a jail base accepts.
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("target/crash-disks-{}", Uuid::new_v4().simple()));
        let (mut state, writes) = test_state_with_config(|config| {
            config.host_id = format!("crash-disks-host-{}", Uuid::new_v4());
            config.socket_dir = root.join("sockets");
            if cgroup == CrashCgroup::LauncherWithout {
                // A jail resolves the VMM binary, which must exist.
                config.vmm_bin = std::env::current_exe().unwrap();
                config.vm_jail = Some(crate::config::VmJailConfig {
                    base_dir: root.join("jails"),
                    uid_base: 20_000,
                    gid_base: 30_000,
                    id_count: 4,
                    profile: crate::config::SUPPORTED_VM_JAIL_PROFILE.into(),
                    seccomp: true,
                    pid_namespace: true,
                    network_namespace: true,
                });
            } else {
                config.vm_cgroup_parent = Some(root.join("cgroups").display().to_string());
            }
        });
        drop(writes);
        let owner = format!("tenant-{}", Uuid::new_v4());
        let now = Timestamp::now();
        let failed = VmRecord {
            id: Uuid::new_v4(),
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            status: VmStatus::Running,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        let exact_cgroup = root.join("cgroups").join(format!("tarit-{}", failed.id));
        if matches!(cgroup, CrashCgroup::StillPresent | CrashCgroup::Busy) {
            std::fs::create_dir_all(&exact_cgroup).unwrap();
        }
        if cgroup == CrashCgroup::Busy {
            std::fs::write(exact_cgroup.join("member"), b"").unwrap();
        }
        let volume = tarit_types::VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: owner.clone(),
            name: format!("data-{}", Uuid::new_v4()),
            provider: "local_block".into(),
            storage_class: tarit_types::VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: tarit_types::VolumeStatus::Available,
            capabilities: tarit_types::VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(state.config.host_id.clone()),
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
        let writer = VmVolumeAttachmentRecord {
            vm_id: failed.id,
            volume_id: volume.id,
            device_index: 0,
            owner_key: owner.clone(),
            mode: VolumeAttachmentMode::ReadWrite,
            volume_generation: volume.generation,
            created_at: now,
            backing_key: volume.backing_key,
        };
        {
            let store = state.store.lock().unwrap();
            store.insert_vm(&failed).unwrap();
            store.insert_volume(&volume).unwrap();
            store
                .bind_vm_volumes(std::slice::from_ref(&writer), true)
                .unwrap();
        }
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(failed.id, failed.clone());
        let sqlite = |state: &AppState| {
            state
                .store
                .lock()
                .unwrap()
                .volume_attachment_count(&owner, volume.id)
                .unwrap()
        };
        let counts = test_runtime().block_on(async {
            let fleet = match &url {
                Some(url) => {
                    let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(url).await.unwrap());
                    fleet.insert_volume(&volume).await.unwrap();
                    fleet.upsert_vm(&failed).await.unwrap();
                    fleet
                        .bind_vm_volumes(std::slice::from_ref(&writer))
                        .await
                        .unwrap();
                    state.fleet = Some(Arc::clone(&fleet));
                    Some(fleet)
                }
                None => None,
            };
            // The VMM dies; the crash completes, nothing stays pending.
            start_terminal_transition(&state, failed.id, VmStatus::Error, false).unwrap();
            if interrupted {
                inject_lifecycle_fault(&state, LifecycleFault::CacheCommit);
                finish_terminal_transition(&state, failed.id)
                    .await
                    .unwrap_err();
                assert!(matches!(
                    lifecycle_state(&state, failed.id).unwrap(),
                    Some(LifecycleState::Terminal { .. })
                ));
            } else {
                finish_terminal_transition(&state, failed.id).await.unwrap();
                assert!(lifecycle_state(&state, failed.id).unwrap().is_none());
                assert_eq!(vm_get(&state, failed.id).unwrap().status, VmStatus::Error);
            }
            let mut counts = (sqlite(&state), None);
            if let Some(fleet) = &fleet {
                counts.1 = Some(
                    fleet
                        .volume_attachment_count(&owner, volume.id)
                        .await
                        .unwrap(),
                );
            }
            let fleet_count = || async {
                match &fleet {
                    Some(fleet) => Some(
                        fleet
                            .volume_attachment_count(&owner, volume.id)
                            .await
                            .unwrap(),
                    ),
                    None => None,
                }
            };
            if matches!(cgroup, CrashCgroup::LauncherWithout | CrashCgroup::Busy) {
                // While a process may still write the disk, DELETE answers
                // busy and keeps the VM and its disk.
                let busy = stop_local(&state, failed.id).await.unwrap_err();
                assert_eq!(busy.code(), Some(tarit_types::ERROR_CODE_BUSY), "{busy:?}");
                assert_eq!(vm_get(&state, failed.id).unwrap().status, VmStatus::Error);
                assert_eq!((sqlite(&state), fleet_count().await), counts);
                if cgroup == CrashCgroup::LauncherWithout {
                    // Nothing can prove this launcher's child gone.
                    return counts;
                }
                std::fs::remove_file(exact_cgroup.join("member")).unwrap();
            }
            // DELETE works: it deletes the VM and releases the disk in both
            // stores.
            stop_local(&state, failed.id).await.unwrap();
            assert!(lifecycle_state(&state, failed.id).unwrap().is_none());
            assert_eq!(vm_get(&state, failed.id).unwrap().status, VmStatus::Stopped);
            assert_eq!(sqlite(&state), 0);
            if let Some(fleet) = &fleet {
                assert_eq!(
                    fleet
                        .volume_attachment_count(&owner, volume.id)
                        .await
                        .unwrap(),
                    0
                );
                // Writable attachments advance the disk's revision.
                let current = fleet.get_volume(&owner, volume.id).await.unwrap();
                let deleting = fleet
                    .begin_volume_delete(
                        &owner,
                        volume.id,
                        tarit_types::VolumeStatus::Available,
                        current.revision,
                        current.backing_key,
                        Timestamp::now(),
                    )
                    .await
                    .unwrap();
                fleet
                    .delete_volume_metadata(
                        &owner,
                        volume.id,
                        deleting.revision,
                        deleting.backing_key,
                    )
                    .await
                    .unwrap();
            }
            counts
        });
        drop(state);
        let _ = std::fs::remove_dir_all(root);
        counts
    }

    #[test]
    fn a_crash_behind_a_launcher_without_a_cgroup_keeps_the_disk() {
        let (sqlite, fleet) = crash_a_vm_with_a_disk(CrashCgroup::LauncherWithout, false);
        assert_eq!(sqlite, 1);
        assert!(fleet.is_none_or(|count| count == 1));
    }

    #[test]
    fn a_crash_whose_cgroup_is_still_present_leaves_the_disk_for_delete() {
        let (sqlite, fleet) = crash_a_vm_with_a_disk(CrashCgroup::StillPresent, false);
        assert_eq!(sqlite, 1);
        assert!(fleet.is_none_or(|count| count == 1));
    }

    #[test]
    fn delete_during_a_pending_crash_waits_for_the_disk_writer_then_deletes() {
        let (sqlite, fleet) = crash_a_vm_with_a_disk(CrashCgroup::Busy, true);
        assert_eq!(sqlite, 1);
        assert!(fleet.is_none_or(|count| count == 1));
    }

    #[test]
    fn a_crash_whose_cgroup_a_process_holds_leaves_the_disk_until_it_is_gone() {
        let (sqlite, fleet) = crash_a_vm_with_a_disk(CrashCgroup::Busy, false);
        assert_eq!(sqlite, 1);
        assert!(fleet.is_none_or(|count| count == 1));
    }

    #[test]
    fn a_crash_whose_cgroup_is_gone_releases_the_disk_at_once() {
        let (sqlite, fleet) = crash_a_vm_with_a_disk(CrashCgroup::Removed, false);
        assert_eq!(sqlite, 0);
        assert!(fleet.is_none_or(|count| count == 0));
    }

    #[test]
    fn a_crashed_vm_releases_its_fleet_volume_attachments() {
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
        let (mut state, writes) = test_state_with_config(|config| {
            config.host_id = format!("crashed-volume-host-{}", Uuid::new_v4());
        });
        drop(writes);
        let owner = format!("tenant-{}", Uuid::new_v4());
        let now = Timestamp::now();
        let failed = VmRecord {
            id: Uuid::new_v4(),
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            status: VmStatus::Running,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        let replacement = VmRecord {
            id: Uuid::new_v4(),
            ..failed.clone()
        };
        let volume = tarit_types::VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: owner.clone(),
            name: format!("data-{}", Uuid::new_v4()),
            provider: "local_block".into(),
            storage_class: tarit_types::VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: tarit_types::VolumeStatus::Available,
            capabilities: tarit_types::VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(state.config.host_id.clone()),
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
        let writer = |vm_id| VmVolumeAttachmentRecord {
            vm_id,
            volume_id: volume.id,
            device_index: 0,
            owner_key: owner.clone(),
            mode: VolumeAttachmentMode::ReadWrite,
            volume_generation: volume.generation,
            created_at: now,
            backing_key: None,
        };
        {
            let store = state.store.lock().unwrap();
            store.insert_vm(&failed).unwrap();
            store.insert_vm(&replacement).unwrap();
            store.insert_volume(&volume).unwrap();
            store.bind_vm_volumes(&[writer(failed.id)], true).unwrap();
        }
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(failed.id, failed.clone());
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(Arc::clone(&fleet));
            fleet.insert_volume(&volume).await.unwrap();
            fleet.upsert_vm(&failed).await.unwrap();
            fleet.upsert_vm(&replacement).await.unwrap();
            fleet.bind_vm_volumes(&[writer(failed.id)]).await.unwrap();

            // The VMM dies unexpectedly.
            start_terminal_transition(&state, failed.id, VmStatus::Error, false).unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();
            // The failed VM stays visible and owned until DELETE...
            assert_eq!(vm_get(&state, failed.id).unwrap().status, VmStatus::Error);
            assert_eq!(
                fleet.get_vm(failed.id).await.unwrap().status,
                VmStatus::Error
            );
            // ...while both stores release its disk, as single-node mode does.
            assert_eq!(
                fleet
                    .volume_attachment_count(&owner, volume.id)
                    .await
                    .unwrap(),
                0,
                "the fleet store still holds the dead VM's volume attachment"
            );
            assert_eq!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .volume_attachment_count(&owner, volume.id)
                    .unwrap(),
                0
            );
            // A replacement VM may take the disk read-write.
            fleet
                .bind_vm_volumes(&[writer(replacement.id)])
                .await
                .unwrap_or_else(|error| panic!("replacement attach: {error}"));
            state
                .store
                .lock()
                .unwrap()
                .bind_vm_volumes(&[writer(replacement.id)], true)
                .unwrap();

            // A retried failure transition and the later DELETE of the failed
            // VM neither error nor touch the replacement's attachment.
            set_lifecycle_state(
                &state,
                failed.id,
                LifecycleState::Terminal {
                    record: vm_get(&state, failed.id).unwrap(),
                    phase: TerminalPhase::PublishFailedOwnership,
                },
            )
            .unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();
            start_terminal_transition(&state, failed.id, VmStatus::Stopped, false).unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();
            assert!(matches!(
                fleet.get_vm(failed.id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));
            let attached = fleet
                .list_vm_volume_attachments(&owner, replacement.id)
                .await
                .unwrap();
            assert_eq!(attached.len(), 1);
            assert_eq!(
                (attached[0].vm_id, attached[0].volume_id),
                (replacement.id, volume.id)
            );
            assert_eq!(
                state
                    .store
                    .lock()
                    .unwrap()
                    .volume_attachment_count(&owner, volume.id)
                    .unwrap(),
                1
            );

            fleet.delete_vm(&replacement).await.unwrap();
            // Claim the delete at the disk's current revision, not the one
            // read before the attachments above.
            let revision = fleet.get_volume(&owner, volume.id).await.unwrap().revision;
            fleet
                .begin_volume_delete(
                    &owner,
                    volume.id,
                    tarit_types::VolumeStatus::Available,
                    revision,
                    None,
                    Timestamp::now(),
                )
                .await
                .unwrap();
            fleet
                .delete_volume_metadata(&owner, volume.id, revision + 1, None)
                .await
                .unwrap();
        });
    }

    /// A worker that died between acquiring a restore's artifact reference
    /// and publishing the VM leaves that binding behind; once its quota
    /// reservation expires the id can be created again. The crash and the
    /// DELETE of that later VM must complete without touching the earlier
    /// binding.
    #[test]
    fn a_crashed_vm_leaves_an_earlier_incarnations_artifact_binding_alone() {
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
        let (mut state, writes) = test_state_with_config(|config| {
            config.host_id = format!("stale-binding-host-{}", Uuid::new_v4());
        });
        drop(writes);
        let owner = format!("tenant-{}", Uuid::new_v4());
        let now = Timestamp::now();
        let earlier = Timestamp::from_timestamp(now.unix_timestamp() - 3600, 0).unwrap();
        let reborn = VmRecord {
            id: Uuid::new_v4(),
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            status: VmStatus::Running,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        // The same id, restored an hour earlier by the worker that died.
        let abandoned = VmRecord {
            startup_path: Some(VmStartupPath::SnapshotRestore),
            created_at: earlier,
            updated_at: earlier,
            ..reborn.clone()
        };
        let artifact_id = Uuid::new_v4();
        let artifact = ArtifactRecord {
            artifact_id,
            owner_key: owner.clone(),
            host_id: state.config.host_id.clone(),
            storage_locator: format!("/nonexistent/bundle-{artifact_id}.ram"),
            kind: ArtifactKind::VmSnapshot,
            status: ArtifactStatus::Available,
            content_digest: "sha256:user".into(),
            size_bytes: 3,
            immutable_image_digest: "sha256:image".into(),
            agent_digest: "sha256:agent".into(),
            boot_manifest_digest: "sha256:boot".into(),
            parent_artifact_id: None,
            source_vm_id: Some(Uuid::new_v4()),
            creation_revision: 1,
            integrity_manifest_digest: "sha256:user".into(),
            chunk_size_bytes: 4096,
            chunk_count: 1,
            replication_state: ArtifactReplicationState::Ready,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        };
        state.store.lock().unwrap().insert_vm(&reborn).unwrap();
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(reborn.id, reborn.clone());
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(Arc::clone(&fleet));
            fleet.insert_artifact(&artifact).await.unwrap();
            fleet
                .acquire_vm_artifact_ref(&abandoned, artifact_id)
                .await
                .unwrap();
            fleet.upsert_vm(&reborn).await.unwrap();

            // The later VM's VMM dies unexpectedly.
            start_terminal_transition(&state, reborn.id, VmStatus::Error, false).unwrap();
            finish_terminal_transition(&state, reborn.id)
                .await
                .unwrap_or_else(|error| panic!("crash of the later VM: {error}"));
            assert!(lifecycle_state(&state, reborn.id).unwrap().is_none());
            assert_eq!(vm_get(&state, reborn.id).unwrap().status, VmStatus::Error);
            assert_eq!(
                fleet.get_vm(reborn.id).await.unwrap().status,
                VmStatus::Error
            );
            // The earlier binding still holds its reference.
            assert_eq!(
                fleet
                    .get_artifact(&owner, artifact_id)
                    .await
                    .unwrap()
                    .reference_count,
                1
            );

            // DELETE of the later VM completes and still leaves the earlier
            // binding alone.
            start_terminal_transition(&state, reborn.id, VmStatus::Stopped, false).unwrap();
            finish_terminal_transition(&state, reborn.id)
                .await
                .unwrap_or_else(|error| panic!("delete of the later VM: {error}"));
            assert!(matches!(
                fleet.get_vm(reborn.id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));
            assert_eq!(
                fleet
                    .get_artifact(&owner, artifact_id)
                    .await
                    .unwrap()
                    .reference_count,
                1
            );

            fleet.release_vm_artifact_ref(&abandoned).await.unwrap();
            assert!(matches!(
                fleet.get_artifact(&owner, artifact_id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));
        });
    }

    /// Only a binding the store proves is another incarnation's is left
    /// alone. A conflict on this VM's own binding (here its artifact's count
    /// is missing) keeps the crash pending for a retry.
    #[test]
    fn a_crashed_vm_whose_own_artifact_release_conflicts_retries_it() {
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
        let (mut state, writes) = test_state_with_config(|config| {
            config.host_id = format!("own-binding-host-{}", Uuid::new_v4());
        });
        drop(writes);
        let owner = format!("tenant-{}", Uuid::new_v4());
        let now = Timestamp::now();
        let failed = VmRecord {
            id: Uuid::new_v4(),
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            status: VmStatus::Running,
            revision: 1,
            startup_path: Some(VmStartupPath::SnapshotRestore),
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        let artifact_id = Uuid::new_v4();
        let artifact = ArtifactRecord {
            artifact_id,
            owner_key: owner.clone(),
            host_id: state.config.host_id.clone(),
            storage_locator: format!("/nonexistent/bundle-{artifact_id}.ram"),
            kind: ArtifactKind::VmSnapshot,
            status: ArtifactStatus::Available,
            content_digest: "sha256:user".into(),
            size_bytes: 3,
            immutable_image_digest: "sha256:image".into(),
            agent_digest: "sha256:agent".into(),
            boot_manifest_digest: "sha256:boot".into(),
            parent_artifact_id: None,
            source_vm_id: Some(Uuid::new_v4()),
            creation_revision: 1,
            integrity_manifest_digest: "sha256:user".into(),
            chunk_size_bytes: 4096,
            chunk_count: 1,
            replication_state: ArtifactReplicationState::Ready,
            reference_count: 0,
            created_at: now,
            updated_at: now,
        };
        state.store.lock().unwrap().insert_vm(&failed).unwrap();
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(failed.id, failed.clone());
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(Arc::clone(&fleet));
            fleet.insert_artifact(&artifact).await.unwrap();
            fleet
                .acquire_vm_artifact_ref(&failed, artifact_id)
                .await
                .unwrap();
            fleet.upsert_vm(&failed).await.unwrap();
            let (sql, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            let set_references = |count: i64| {
                let sql = &sql;
                async move {
                    sql.execute(
                        "UPDATE fleet_artifacts SET reference_count = $2 WHERE artifact_id = $1",
                        &[&artifact_id, &count],
                    )
                    .await
                    .unwrap()
                }
            };
            set_references(0).await;

            start_terminal_transition(&state, failed.id, VmStatus::Error, false).unwrap();
            assert!(finish_terminal_transition(&state, failed.id).await.is_err());
            assert!(matches!(
                lifecycle_state(&state, failed.id).unwrap(),
                Some(LifecycleState::Terminal {
                    phase: TerminalPhase::PublishFailedOwnership,
                    ..
                })
            ));

            // Once the count is repaired the retry releases the reference.
            set_references(1).await;
            finish_terminal_transition(&state, failed.id).await.unwrap();
            assert!(lifecycle_state(&state, failed.id).unwrap().is_none());
            assert!(matches!(
                fleet.get_artifact(&owner, artifact_id).await,
                Err(tarit_fleet::FleetError::NotFound)
            ));
            start_terminal_transition(&state, failed.id, VmStatus::Stopped, false).unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();
        });
    }

    /// A failed release of a crashed VM's fleet attachments keeps the crash
    /// pending, so a later retry frees the disk without waiting for DELETE.
    #[test]
    fn a_crashed_vm_whose_volume_release_fails_retries_it() {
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
        let (mut state, writes) = test_state_with_config(|config| {
            config.host_id = format!("volume-release-host-{}", Uuid::new_v4());
        });
        drop(writes);
        let owner = format!("tenant-{}", Uuid::new_v4());
        let now = Timestamp::now();
        let failed = VmRecord {
            id: Uuid::new_v4(),
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.clone()),
            api_key_id: None,
            status: VmStatus::Running,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: None,
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        let volume = tarit_types::VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: owner.clone(),
            name: format!("data-{}", Uuid::new_v4()),
            provider: "local_block".into(),
            storage_class: tarit_types::VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: tarit_types::VolumeStatus::Available,
            capabilities: tarit_types::VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(state.config.host_id.clone()),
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
        let writer = VmVolumeAttachmentRecord {
            vm_id: failed.id,
            volume_id: volume.id,
            device_index: 0,
            owner_key: owner.clone(),
            mode: VolumeAttachmentMode::ReadWrite,
            volume_generation: volume.generation,
            created_at: now,
            backing_key: None,
        };
        {
            let store = state.store.lock().unwrap();
            store.insert_vm(&failed).unwrap();
            store.insert_volume(&volume).unwrap();
            store
                .bind_vm_volumes(std::slice::from_ref(&writer), true)
                .unwrap();
        }
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(failed.id, failed.clone());
        test_runtime().block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(Arc::clone(&fleet));
            fleet.insert_volume(&volume).await.unwrap();
            fleet.upsert_vm(&failed).await.unwrap();
            fleet
                .bind_vm_volumes(std::slice::from_ref(&writer))
                .await
                .unwrap();
            state
                .lifecycle_faults
                .lock()
                .unwrap()
                .push(LifecycleFault::FleetVolumeUnbind);

            // The VMM dies and the store blinks as its disks are released.
            start_terminal_transition(&state, failed.id, VmStatus::Error, false).unwrap();
            assert!(finish_terminal_transition(&state, failed.id).await.is_err());
            assert!(matches!(
                lifecycle_state(&state, failed.id).unwrap(),
                Some(LifecycleState::Terminal {
                    phase: TerminalPhase::PublishFailedOwnership,
                    ..
                })
            ));
            assert_eq!(
                fleet
                    .volume_attachment_count(&owner, volume.id)
                    .await
                    .unwrap(),
                1
            );

            // The reconciler's retry releases the disk; the VM stays failed.
            finish_terminal_transition(&state, failed.id).await.unwrap();
            assert!(lifecycle_state(&state, failed.id).unwrap().is_none());
            assert_eq!(vm_get(&state, failed.id).unwrap().status, VmStatus::Error);
            assert_eq!(
                fleet.get_vm(failed.id).await.unwrap().status,
                VmStatus::Error
            );
            assert_eq!(
                fleet
                    .volume_attachment_count(&owner, volume.id)
                    .await
                    .unwrap(),
                0
            );

            start_terminal_transition(&state, failed.id, VmStatus::Stopped, false).unwrap();
            finish_terminal_transition(&state, failed.id).await.unwrap();

            let revision = fleet.get_volume(&owner, volume.id).await.unwrap().revision;
            fleet
                .begin_volume_delete(
                    &owner,
                    volume.id,
                    tarit_types::VolumeStatus::Available,
                    revision,
                    None,
                    Timestamp::now(),
                )
                .await
                .unwrap();
            fleet
                .delete_volume_metadata(&owner, volume.id, revision + 1, None)
                .await
                .unwrap();
        });
    }

    #[test]
    fn stopped_record_persists_directly_after_store_writer_stops() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        let mut record = vm_get(&state, id).unwrap();
        record.status = VmStatus::Stopped;

        test_runtime()
            .block_on(persist_vm_record(&state, record))
            .expect("a stopped record must persist after the store writer stops");

        let persisted = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(persisted.status, VmStatus::Stopped);
    }

    #[test]
    fn shutdown_rejection_releases_its_boot_reservation() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        let mut record = vm_get(&state, id).unwrap();
        record.status = VmStatus::Creating;
        state.store.lock().unwrap().insert_vm(&record).unwrap();
        commit_vm_record(&state, record.clone()).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Creating {
                record,
                phase: CreatingPhase::FleetClaimed,
            },
        )
        .unwrap();
        state.supervisor.reserve_existing_for_test(id);
        let created_at = vm_get(&state, id).unwrap().created_at;

        let error = test_runtime()
            .block_on(fail_create_or_restore(
                &state,
                id,
                created_at,
                OrchError::Overloaded {
                    message: "taritd is shutting down".into(),
                    retry_after_secs: 1,
                },
            ))
            .expect_err("shutdown rejection must be returned to the unacknowledged request");

        assert!(matches!(
            error,
            OrchError::Overloaded { message, .. } if message == "taritd is shutting down"
        ));
        assert!(state.store.lock().unwrap().get_vm(id).is_err());
        assert!(state.vm_cache.read().unwrap().get(&id).is_none());
        assert!(lifecycle_state(&state, id).unwrap().is_none());
        assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 0);
    }

    /// A recovered VM (another tenant's, another incarnation) and a failing
    /// restore under the same id, set up the way recovery leaves them.
    fn failed_restore_racing_recovery(state: &AppState) -> (VmRecord, VmRecord) {
        let id = insert_running_vm(state);
        let mut recovered = vm_get(state, id).unwrap();
        recovered.owner_key = Some("tenant-b".into());
        recovered.status = VmStatus::Hibernated;
        recovered.revision = 3;
        recovered.created_at -= time::SignedDuration::minutes(5);
        let mut attempt = recovered.clone();
        attempt.owner_key = Some("tenant-a".into());
        attempt.status = VmStatus::Creating;
        attempt.revision = 1;
        attempt.created_at = Timestamp::now();
        set_lifecycle_state(
            state,
            id,
            LifecycleState::Creating {
                record: attempt.clone(),
                phase: CreatingPhase::CacheVisible,
            },
        )
        .unwrap();
        state.vm_cache.write().unwrap().insert(id, attempt.clone());
        (recovered, attempt)
    }

    /// Recovery publishes the VM while the failed restore's cleanup waits for
    /// the terminal gate: the cleanup must find it no longer owns the id.
    #[test]
    fn a_failed_restore_waiting_for_the_terminal_gate_leaves_a_recovered_vm_alone() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let (recovered, attempt) = failed_restore_racing_recovery(&state);
        let id = recovered.id;
        state.store.lock().unwrap().insert_vm(&recovered).unwrap();
        test_runtime().block_on(async {
            let gate = Arc::clone(&state.terminal_transition_gate);
            let held = gate.lock().await;
            let cleanup = tokio::spawn({
                let state = state.clone();
                async move {
                    fail_create_or_restore(
                        &state,
                        id,
                        attempt.created_at,
                        OrchError::Internal("boot failed".into()),
                    )
                    .await
                }
            });
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            commit_vm_record(&state, recovered.clone()).unwrap();
            mark_running(&state, recovered.clone()).unwrap();
            drop(held);
            cleanup.await.unwrap().expect_err("the restore still fails");
        });
        assert_eq!(vm_get(&state, id).unwrap(), recovered);
        assert_eq!(state.store.lock().unwrap().get_vm(id).unwrap(), recovered);
        assert!(matches!(
            lifecycle_state(&state, id).unwrap(),
            Some(LifecycleState::Running { record }) if record == recovered
        ));
    }

    /// Recovery won the durable insert, so the failed restore never became
    /// durable. Its cleanup removes only what it published and finishes,
    /// instead of retrying a terminal write that can never land and that
    /// would block the recovered VM's own lifecycle (DELETE included).
    #[test]
    fn a_failed_restore_that_lost_the_durable_insert_finishes_cleanly() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let (recovered, attempt) = failed_restore_racing_recovery(&state);
        let id = recovered.id;
        state.store.lock().unwrap().insert_vm(&recovered).unwrap();
        let error = test_runtime()
            .block_on(fail_create_or_restore(
                &state,
                id,
                attempt.created_at,
                OrchError::Conflict("VM belongs to another resource incarnation".into()),
            ))
            .expect_err("the restore still fails");
        assert!(matches!(error, OrchError::Conflict(_)), "{error}");
        assert!(lifecycle_state(&state, id).unwrap().is_none());
        assert!(vm_get(&state, id).is_err(), "the attempt's record is gone");
        assert_eq!(state.store.lock().unwrap().get_vm(id).unwrap(), recovered);
        assert!(test_runtime()
            .block_on(retry_pending_lifecycle(&state, false))
            .is_empty());
    }

    /// A failing create's terminal record is its own, even when the cache
    /// holds a newer record of another VM (another incarnation) under its id.
    #[test]
    fn a_terminal_record_never_comes_from_another_incarnation() {
        let (state, _writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let mut other = vm_get(&state, id).unwrap();
        other.owner_key = Some("tenant-b".into());
        other.status = VmStatus::Hibernated;
        other.revision = 5;
        other.created_at -= time::SignedDuration::minutes(5);
        commit_vm_record(&state, other).unwrap();
        let mut attempt = vm_get(&state, id).unwrap();
        attempt.owner_key = Some("tenant-a".into());
        attempt.status = VmStatus::Creating;
        attempt.revision = 1;
        attempt.created_at = Timestamp::now();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Creating {
                record: attempt.clone(),
                phase: CreatingPhase::SQLitePersisted,
            },
        )
        .unwrap();

        let terminal = terminal_record(&state, id, VmStatus::Error).unwrap();
        assert_eq!(terminal.created_at, attempt.created_at);
        assert_eq!(terminal.owner_key.as_deref(), Some("tenant-a"));
        assert_eq!(terminal.revision, 2);
    }

    #[test]
    fn the_warm_pool_serves_a_request_for_its_image() {
        let (mut state, _writes) = test_state_with_durable_writer();
        let runtime = test_runtime();
        state.config.warm_pool.enabled = true;
        let dir = PathBuf::from(format!("target/warm-image-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let rootfs = dir.join("node.ext4");
        std::fs::write(&rootfs, b"node rootfs").unwrap();
        let source_digest = format!("sha256:{}", "4".repeat(64));
        state
            .store
            .lock()
            .unwrap()
            .upsert_image(&tarit_store::ImageRecord {
                name: "node".into(),
                tag: "22".into(),
                rootfs_path: rootfs.display().to_string(),
                created_at: Timestamp::now(),
                size_bytes: std::fs::metadata(&rootfs).unwrap().len(),
                source_ref: format!("docker://docker.io/library/node@{source_digest}"),
                source_digest: Some(source_digest),
                rootfs_digest: Some(image::sha256_regular_file(&rootfs).unwrap()),
                agent_digest: Some(format!("sha256:{}", "5".repeat(64))),
                provenance_key_digest: None,
                provenance_verified_at: None,
                operator_base: true,
                golden_snapshot_path: None,
                prewarm: None,
            })
            .unwrap();
        let request = |image: Option<&str>| CreateVmRequest {
            id: None,
            boot_memory_mib: None,
            owner_key: Some("test".into()),
            api_key_id: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: None,
            image: image.map(Into::into),
            rootfs_path: None,
            cmdline: None,
            volumes: Vec::new(),
            egress: None,
            idle_timeout_secs: None,
            secrets: Vec::new(),
            egress_exit: None,
            env: Default::default(),
            labels: Default::default(),
            record: false,
            warm_only: false,
        };

        let by_image = runtime
            .block_on(warm_pool_spawn_config(&state, &request(Some("node:22"))))
            .unwrap()
            .expect("a registered image can be served warm");
        let by_path = VmSpawnConfig::from_defaults(
            &state.config,
            &CreateVmRequest {
                rootfs_path: Some(rootfs.display().to_string()),
                ..request(None)
            },
        );
        assert!(by_image == by_path, "matches a class built from the image");
        let default = runtime
            .block_on(warm_pool_spawn_config(&state, &request(None)))
            .unwrap()
            .unwrap();
        assert_eq!(default.rootfs_path, Some(state.config.rootfs.clone()));

        assert!(
            runtime
                .block_on(warm_pool_spawn_config(&state, &request(Some("node:20"))))
                .unwrap()
                .is_none(),
            "an unknown image is left to the cold path to reject"
        );
        let raw = CreateVmRequest {
            rootfs_path: Some(rootfs.display().to_string()),
            ..request(None)
        };
        assert!(runtime
            .block_on(warm_pool_spawn_config(&state, &raw))
            .unwrap()
            .is_none());
        let mut localized = state.store.lock().unwrap().get_image("node", "22").unwrap();
        localized.operator_base = false;
        state
            .store
            .lock()
            .unwrap()
            .upsert_image(&localized)
            .unwrap();
        assert!(runtime
            .block_on(warm_pool_spawn_config(&state, &request(Some("node:22"))))
            .unwrap()
            .is_none());
        let mut pool = state.config.warm_pool.clone();
        let mut class = crate::config::WarmClass::learned(1, 256, None, 1, None);
        class.image = Some("node:22".into());
        pool.classes = vec![class];
        assert!(
            image::resolve_warm_pool_image_refs(&mut pool, &state.store.lock().unwrap()).is_err()
        );
        localized.operator_base = true;
        state
            .store
            .lock()
            .unwrap()
            .upsert_image(&localized)
            .unwrap();
        std::fs::write(&rootfs, b"tampered rootfs").unwrap();
        assert!(
            runtime
                .block_on(warm_pool_spawn_config(&state, &request(Some("node:22"))))
                .unwrap()
                .is_none(),
            "an image failing admission is never served warm"
        );
        state.config.warm_pool.enabled = false;
        assert!(runtime
            .block_on(warm_pool_spawn_config(&state, &request(None)))
            .unwrap()
            .is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_create_rejected_before_it_starts_leaves_no_vm() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        let mut record = vm_get(&state, id).unwrap();
        record.status = VmStatus::Creating;
        state.store.lock().unwrap().insert_vm(&record).unwrap();
        commit_vm_record(&state, record.clone()).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Creating {
                record,
                phase: CreatingPhase::FleetClaimed,
            },
        )
        .unwrap();
        state.supervisor.reserve_existing_for_test(id);

        let error = test_runtime()
            .block_on(reject_unstarted_create(
                &state,
                id,
                OrchError::Conflict("read-write volume attachment is exclusive".into()),
            ))
            .expect_err("the rejection is returned to the caller");

        assert!(matches!(error, OrchError::Conflict(_)));
        assert!(
            state.store.lock().unwrap().get_vm(id).is_err(),
            "no record left"
        );
        assert!(state.vm_cache.read().unwrap().get(&id).is_none());
        assert!(lifecycle_state(&state, id).unwrap().is_none());
        assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 0);
    }

    #[test]
    fn ordinary_delete_writer_failure_keeps_a_retryable_transition_and_reservation() {
        let (state, mut writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        state.supervisor.reserve_existing_for_test(id);
        let runtime = test_runtime();
        runtime.block_on(async {
            let writer = tokio::spawn(async move {
                let StoreWrite::VmDurable(_, completion) = writes.recv().await.unwrap() else {
                    panic!("ordinary stop must use the durable lifecycle writer");
                };
                completion
                    .send(Err(OrchError::Internal("injected SQLite failure".into())))
                    .unwrap();
            });

            let error = stop_local(&state, id)
                .await
                .expect_err("ordinary stop must fail when SQLite rejects its stopped record");
            writer.await.unwrap();

            assert!(error.to_string().contains("injected SQLite failure"));
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Terminal { .. })
            ));
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 1);
        });
        drop(runtime);
        drop(state);
    }

    #[test]
    fn later_stop_retries_pending_persistence_without_releasing_early() {
        let (state, mut writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        state.supervisor.reserve_existing_for_test(id);
        let durable_attempts = Arc::new(AtomicUsize::new(0));
        let writer_attempts = Arc::clone(&durable_attempts);
        let runtime = test_runtime();
        runtime.block_on(async {
            let writer = tokio::spawn(async move {
                for result in [
                    Err(OrchError::Internal("injected SQLite failure".into())),
                    Ok(()),
                ] {
                    let StoreWrite::VmDurable(_, completion) = writes.recv().await.unwrap() else {
                        panic!("terminal transitions must stay on the durable writer path");
                    };
                    writer_attempts.fetch_add(1, Ordering::SeqCst);
                    completion.send(result).unwrap();
                }
            });

            assert!(stop_local(&state, id).await.is_err());
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Terminal { .. })
            ));
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 1);

            stop_local(&state, id)
                .await
                .expect("a later stop must retry only the retained stopped transition");
            writer.await.unwrap();

            assert_eq!(durable_attempts.load(Ordering::SeqCst), 2);
            assert!(lifecycle_state(&state, id).unwrap().is_none());
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 0);
        });
        drop(runtime);
        drop(state);
    }

    fn enqueue_test_exit(state: &AppState, id: Uuid, pid: u32) {
        state
            .supervisor
            .enqueue_unexpected_exit_for_test(crate::supervisor::UnexpectedVmmExit {
                id,
                pid,
                status: "exit 7".into(),
                cleanup_error: None,
            });
    }

    #[test]
    fn exit_delivery_survives_publication_failure_until_terminal_handoff() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        let record = vm_get(&state, id).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Publishing {
                record,
                phase: PublicationPhase::FleetUpdated,
            },
        )
        .unwrap();
        enqueue_test_exit(&state, id, 42);
        // Both the ordinary lifecycle retry and the event's publication retry
        // fail before a terminal intent exists.
        inject_lifecycle_fault(&state, LifecycleFault::SQLite);
        inject_lifecycle_fault(&state, LifecycleFault::SQLite);
        test_runtime().block_on(async {
            assert_eq!(reconcile_unexpected_vmm_exits(&state).await.len(), 2);
            assert_eq!(state.supervisor.pending_unexpected_exits().len(), 1);
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
            assert!(reconcile_unexpected_vmm_exits(&state).await.is_empty());
            assert!(state.supervisor.pending_unexpected_exits().is_empty());
            let terminal = vm_get(&state, id).unwrap();
            assert_eq!(terminal.status, VmStatus::Error);
            assert_eq!(state.store.lock().unwrap().get_vm(id).unwrap(), terminal);
            assert!(reconcile_unexpected_vmm_exits(&state).await.is_empty());
            assert_eq!(vm_get(&state, id).unwrap(), terminal);
        });
    }

    #[test]
    fn terminal_intent_owns_exit_retry_after_delivery_is_acknowledged() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        enqueue_test_exit(&state, id, 42);
        inject_lifecycle_fault(&state, LifecycleFault::SQLite);
        test_runtime().block_on(async {
            assert_eq!(reconcile_unexpected_vmm_exits(&state).await.len(), 1);
            assert!(state.supervisor.pending_unexpected_exits().is_empty());
            let Some(LifecycleState::Terminal { record, .. }) =
                lifecycle_state(&state, id).unwrap()
            else {
                panic!("terminal retry must own the acknowledged exit");
            };
            assert!(reconcile_unexpected_vmm_exits(&state).await.is_empty());
            assert_eq!(vm_get(&state, id).unwrap(), record);
        });
    }

    #[test]
    fn cancelled_exit_reconciliation_preserves_delivery_and_replacement_owner() {
        let (state, mut writes) = test_state_with_durable_writer();
        let state = Arc::new(state);
        let id = insert_running_vm(&state);
        let record = vm_get(&state, id).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Publishing {
                record,
                phase: PublicationPhase::FleetUpdated,
            },
        )
        .unwrap();
        enqueue_test_exit(&state, id, 42);
        inject_lifecycle_fault(&state, LifecycleFault::SQLite);
        test_runtime().block_on(async {
            let task_state = Arc::clone(&state);
            let task =
                tokio::spawn(async move { reconcile_unexpected_vmm_exits(&task_state).await });
            let write = tokio::time::timeout(Duration::from_secs(2), writes.recv())
                .await
                .unwrap()
                .unwrap();
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            drop(write);
            drop(writes);
            assert_eq!(state.supervisor.pending_unexpected_exits().len(), 1);
            // A later incarnation acquired the UUID while delivery was pending.
            let mut replacement = vm_get(&state, id).unwrap();
            replacement.pid = Some(99);
            replacement.created_at += time::SignedDuration::seconds(1);
            set_lifecycle_state(
                &state,
                id,
                LifecycleState::Running {
                    record: replacement.clone(),
                },
            )
            .unwrap();
            state
                .vm_cache
                .write()
                .unwrap()
                .insert(id, replacement.clone());
            assert!(reconcile_unexpected_vmm_exits(&state).await.is_empty());
            assert!(state.supervisor.pending_unexpected_exits().is_empty());
            assert_eq!(vm_get(&state, id).unwrap(), replacement);
        });
    }

    #[test]
    fn retained_exit_does_not_fail_a_replacement_that_is_still_booting() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        enqueue_test_exit(&state, id, 42);
        // While the delivery was pending, a create or restore of the same id
        // registered its boot. It has no pid yet and is not in `running`.
        let mut replacement = vm_get(&state, id).unwrap();
        replacement.status = VmStatus::Creating;
        replacement.pid = None;
        replacement.created_at += time::SignedDuration::seconds(1);
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Creating {
                record: replacement.clone(),
                phase: CreatingPhase::CacheVisible,
            },
        )
        .unwrap();
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(id, replacement.clone());
        test_runtime().block_on(async {
            let ticket = state
                .supervisor
                .begin_boot_with_registration(
                    id,
                    SpawnPurpose::Live,
                    crate::scheduler::ResourceShape::new(1, 256),
                    || async { Ok(()) },
                )
                .await
                .unwrap();
            assert!(!state.supervisor.is_running(id));
            assert!(state.supervisor.has_retained_boot(id));

            assert!(reconcile_unexpected_vmm_exits(&state).await.is_empty());
            assert!(state.supervisor.pending_unexpected_exits().is_empty());
            assert_eq!(vm_get(&state, id).unwrap(), replacement);
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Creating { .. })
            ));
            assert!(state.supervisor.has_retained_boot(id));
            state.supervisor.abort_unstarted_boot(&ticket).await;
        });
    }

    #[test]
    fn publication_boundary_failures_retain_running_ownership_and_reservation() {
        let (state, mut writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        state.supervisor.reserve_existing_for_test(id);
        let running = vm_get(&state, id).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Creating {
                record: running.clone(),
                phase: CreatingPhase::FleetClaimed,
            },
        )
        .unwrap();
        let runtime = test_runtime();
        runtime.block_on(async {
            inject_lifecycle_fault(&state, LifecycleFault::SQLite);
            assert!(publish_running_record(&state, running.clone())
                .await
                .is_err());
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Publishing {
                    phase: PublicationPhase::FleetUpdated,
                    ..
                })
            ));
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 1);

            inject_lifecycle_fault(&state, LifecycleFault::FleetClaim);
            assert!(publish_running_record(&state, running.clone())
                .await
                .is_err());
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Publishing {
                    phase: PublicationPhase::NeedFleetUpdate,
                    ..
                })
            ));

            let writer = tokio::spawn(async move {
                let StoreWrite::VmDurable(_, completion) = writes.recv().await.unwrap() else {
                    panic!("publication must use the durable SQLite writer");
                };
                completion.send(Ok(())).unwrap();
            });
            inject_lifecycle_fault(&state, LifecycleFault::CacheCommit);
            assert!(publish_running_record(&state, running).await.is_err());
            writer.await.unwrap();
            assert!(matches!(
                lifecycle_state(&state, id).unwrap(),
                Some(LifecycleState::Publishing {
                    phase: PublicationPhase::SQLitePersisted,
                    ..
                })
            ));
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 1);
        });
        drop(runtime);
        drop(state);
    }

    #[test]
    fn a_publication_after_the_store_writer_stopped_still_commits() {
        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let id = insert_running_vm(&state);
        let mut record = vm_get(&state, id).unwrap();
        record.revision += 1;
        record.status = VmStatus::Running;

        test_runtime()
            .block_on(persist_vm_record(&state, record.clone()))
            .expect("a shutdown-window publication lands directly");

        let stored = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(stored.revision, record.revision);
    }

    /// A create that finds the pool empty waits for one failing clone at most.
    /// While clones of the golden are known to fail, it boots cold at once.
    #[test]
    fn an_empty_pool_does_not_restore_a_golden_whose_clones_fail() {
        let (state, _writes) = test_state_with_config(|config| {
            config.vmm_bin = "target/never-created/vmm".into();
            config.warm_pool.enabled = true;
            config.warm_pool.classes = vec![crate::config::WarmClass::learned(
                1,
                256,
                Some("rootfs".into()),
                1,
                None,
            )];
        });
        let spec =
            VmSpawnConfig::from_warm_class(&state.config, &state.config.warm_pool.classes[0]);
        state
            .supervisor
            .publish_missing_golden_for_test(spec.clone());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        for (create, attempts) in [(1, 1), (2, 1), (3, 1)] {
            assert!(matches!(
                runtime.block_on(restore_warm_on_demand(&state, &spec)),
                OnDemandRestore::Unavailable
            ));
            assert_eq!(
                state.supervisor.warm_spawn_attempts_for_test(),
                attempts,
                "clones tried after create {create}"
            );
        }
        drop(runtime);
        drop(state);
    }

    /// The copy an empty pool restores for a create follows the class.
    #[test]
    fn an_empty_pool_restores_with_the_hook_its_class_requires() {
        use tarit_proto::CloneRepairPolicy::{Identity, RequireHook};
        for (class_requires, hook_succeeds, asked) in [
            (false, false, Identity),
            (true, false, RequireHook),
            (true, true, RequireHook),
        ] {
            let mut vmms = None;
            let (state, _writes) = test_state_with_config(|config| {
                config.warm_pool.enabled = true;
                let mut class =
                    crate::config::WarmClass::learned(1, 256, Some("rootfs".into()), 1, None);
                class.require_post_fork_hook = class_requires;
                config.warm_pool.classes = vec![class];
                vmms = Some(crate::supervisor::fake_vmm::FakeVmms::start(
                    config,
                    crate::supervisor::fake_vmm::guest(hook_succeeds),
                ));
            });
            let vmms = vmms.unwrap();
            let spec =
                VmSpawnConfig::from_warm_class(&state.config, &state.config.warm_pool.classes[0]);
            state
                .supervisor
                .publish_missing_golden_for_test(spec.clone());
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let pooled = !class_requires || hook_succeeds;
            // After a failure the next create does not wait for another one.
            for _ in 0..2 {
                assert_eq!(
                    matches!(
                        runtime.block_on(restore_warm_on_demand(&state, &spec)),
                        OnDemandRestore::Restored
                    ),
                    pooled
                );
            }
            let restores = if pooled { 2 } else { 1 };
            assert_eq!(vmms.restores(), vec![Some(asked); restores]);
            assert_eq!(
                state.supervisor.warm_count(&spec),
                if pooled { 2 } else { 0 }
            );
            let label = "taritd_warm_pool_restore_failures_total{class=\"1vcpu_256mib_";
            let metrics = crate::metrics::render_metrics(&state);
            let failures = metrics
                .lines()
                .find(|line| line.starts_with(label))
                .expect("a class has the metric before its first failure");
            assert!(
                failures.ends_with(if pooled { " 0" } else { " 1" }),
                "{failures}"
            );
            state.supervisor.stop_all().unwrap();
        }
    }

    /// Everything logged here and on the threads of its runtime.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Log {
        fn dispatch(&self) -> tracing::Dispatch {
            let log = self.clone();
            tracing::Dispatch::new(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .with_writer(move || log.clone())
                    .finish(),
            )
        }

        fn runtime(&self) -> tokio::runtime::Runtime {
            let subscriber = self.dispatch();
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .on_thread_start(move || {
                    std::mem::forget(tracing::dispatcher::set_default(&subscriber));
                })
                .enable_all()
                .build()
                .unwrap()
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    /// A node with one warm class that takes a handover, over stand-in VMMs
    /// whose guests are `guests`, one per restore.
    fn handover_state(
        guests: Vec<FakeGuest>,
        configure: impl FnOnce(&mut Config),
    ) -> (
        AppState,
        tokio::sync::mpsc::Receiver<StoreWrite>,
        crate::supervisor::fake_vmm::FakeVmms,
    ) {
        use crate::supervisor::fake_vmm;
        let mut vmms = None;
        let (state, writes) = test_state_with_config(|config| {
            config.warm_pool.enabled = true;
            let mut class =
                crate::config::WarmClass::learned(1, 256, Some("rootfs".into()), 1, None);
            class.require_post_fork_hook = true;
            class.handover = true;
            config.warm_pool.classes = vec![class];
            configure(config);
            vmms = Some(fake_vmm::FakeVmms::start(config, fake_vmm::guest(true)));
        });
        let vmms = vmms.unwrap();
        *vmms.guests.lock().unwrap() = guests;
        let class = &state.config.warm_pool.classes[0];
        state
            .supervisor
            .publish_missing_golden_for_test(VmSpawnConfig::from_warm_class(&state.config, class));
        (state, writes, vmms)
    }

    const HANDOVER: &str = "/run/tarit/handover";
    use crate::supervisor::fake_vmm::FakeGuest;

    /// A guest whose repair had this clone id, and what its hook left.
    fn hooked_guest(clone: u8, text: &str) -> FakeGuest {
        let id = format!("{clone:032x}");
        let handover = format!("{id}\n{text}\n").into_bytes();
        FakeGuest {
            clone_id: Some(id),
            files: [(HANDOVER.into(), (0o100_600, 0, handover))].into(),
            ..Default::default()
        }
    }

    fn refill_once(state: &AppState) -> Result<(), OrchError> {
        let class = state.config.warm_pool.classes[0].clone();
        let spec = VmSpawnConfig::from_warm_class(&state.config, &class);
        let bundle = state.supervisor.golden(&spec).unwrap();
        let supervisor = Arc::clone(&state.supervisor);
        test_runtime().block_on(supervisor.spawn_warm_restore(class, bundle, false))
    }

    /// The text is a secret: it is in the answer to the create that gets the
    /// VM, and in nothing else that taritd stores, sends or writes.
    #[test]
    fn a_handover_is_returned_once_and_appears_nowhere_else() {
        let texts = ["first-secret \"quoted\"\nline two", "second-secret"];
        let guests = vec![hooked_guest(1, texts[0]), hooked_guest(2, texts[1])];
        let (mut state, mut writes, vmms) = handover_state(guests, |_| {});
        let dir = PathBuf::from(format!("target/handover-{}", Uuid::new_v4().simple()));
        let store = Store::open(dir.join("fleet.db")).unwrap();
        state.store = Arc::new(Mutex::new(store));
        state.audit_outbox = Arc::new(crate::audit::LocalAuditOutbox::new(Arc::clone(
            &state.store,
        )));
        refill_once(&state).unwrap();
        let mut elsewhere = format!("{:?}", state.config);
        let mut last_id = Uuid::nil();

        let log = Log::default();
        let _logged_here = tracing::dispatcher::set_default(&log.dispatch());
        let runtime = log.runtime();
        runtime.block_on(async {
            let (store, metrics) = (Arc::clone(&state.store), state.metrics.clone());
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    crate::write_store_batch(&store, &metrics, vec![write]);
                }
            });
            let app = crate::api::router(state.clone());
            let send = |method: &'static str, path: String| {
                let app = app.clone();
                async move {
                    let body = serde_json::json!({"vcpus": 1, "memory_mib": 256});
                    let answer =
                        crate::api::tests::request_json(app, method, &path, "test-key", body).await;
                    let ok = answer.status().is_success();
                    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
                        .await
                        .unwrap();
                    let body = String::from_utf8(body.to_vec()).unwrap();
                    assert!(ok, "{method} {path}: {body}");
                    body
                }
            };
            // The first VM waits in the pool, the second is restored for its
            // create.
            for text in texts {
                let answer = send("POST", "/v1/vms".into()).await;
                let mut answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
                assert_eq!(answer["startup_path"], "warm");
                let handover = answer.as_object_mut().unwrap().remove("handover");
                assert_eq!(handover.unwrap(), text);
                elsewhere += &answer.to_string();
                let id: Uuid = answer["id"].as_str().unwrap().parse().unwrap();
                last_id = id;
                elsewhere += &send("GET", format!("/v1/vms/{id}")).await;
                // What a peer is sent.
                let record = get_local(&state, id).unwrap();
                elsewhere += &serde_json::to_string(&record).unwrap();
                elsewhere += &format!("{record:?}");
            }
            for path in ["vms", "events", "audit", "usage", "warm-pool", "cluster"] {
                elsewhere += &send("GET", format!("/v1/{path}")).await;
            }
            elsewhere += &send("GET", "/metrics".into()).await;
            // The requests above are in the log and the database.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        assert_eq!(vmms.restores().len(), 2);
        for guest in vmms.guests.lock().unwrap().iter() {
            assert!(!guest.files.contains_key(HANDOVER), "still in the guest");
        }
        elsewhere += &log.text();
        assert!(elsewhere.contains("create: warm pool"), "no log");
        let database = elsewhere.len();
        for file in std::fs::read_dir(&dir).unwrap() {
            let contents = std::fs::read(file.unwrap().path()).unwrap();
            elsewhere += &String::from_utf8_lossy(&contents);
        }
        assert!(
            elsewhere[database..].contains(&last_id.to_string()),
            "no database"
        );
        for word in ["first-secret", "line two", "second-secret"] {
            assert!(!elsewhere.contains(word), "{word}");
        }
        state.supervisor.stop_all().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Whatever the guest answers, the VM is destroyed, and neither the error
    /// nor the log has a word of the guest.
    #[test]
    fn a_vm_without_a_proper_handover_never_reaches_the_pool() {
        use tarit_proto::agent::SessionOp;
        let file = |mode: u32, uid: u32, contents: &str| {
            let mut guest = hooked_guest(1, "");
            guest
                .files
                .insert(HANDOVER.into(), (mode, uid, contents.into()));
            guest
        };
        let good = format!("{:032x}\nleaked\n", 1);
        let fits = 4096 - good.len();
        let long = |more: usize| good.clone() + &"x".repeat(more);
        let mut missing = hooked_guest(1, "");
        missing.files.clear();
        let mut old_vmm = hooked_guest(1, "leaked");
        old_vmm.clone_id = None;
        // Everything in the guest agrees, and all of it is the parent's.
        let mut parents = hooked_guest(2, "leaked");
        let id = (0o100_600, 0, format!("{:032x}\n", 2).into_bytes());
        parents.files.insert("/run/tarit/clone-id".into(), id);
        parents.clone_id = Some(format!("{:032x}", 1));
        let fault = |op, answer: Option<&str>| {
            let mut guest = hooked_guest(1, "leaked");
            guest.fault = Some((op, answer.map(String::from)));
            guest
        };
        for (case, guest, reason) in [
            ("good", file(0o100_600, 0, &good), None),
            ("just fits", file(0o100_400, 0, &long(fits)), None),
            (
                "too large",
                file(0o100_600, 0, &long(fits + 1)),
                Some("is larger than"),
            ),
            (
                "far too large",
                file(0o100_600, 0, &long(100_000)),
                Some("is larger than"),
            ),
            ("missing", missing, Some("is missing or")),
            ("the VMM reports no id", old_vmm, Some("cannot be checked")),
            (
                "the parent's",
                parents,
                Some("does not begin with the clone id"),
            ),
            ("no text", hooked_guest(1, ""), Some("holds no text")),
            (
                "others may read it",
                file(0o100_604, 0, &good),
                Some("must be a regular"),
            ),
            (
                "another owner",
                file(0o100_600, 1000, &good),
                Some("must be a regular"),
            ),
            (
                "a link",
                file(0o120_700, 0, &good),
                Some("must be a regular"),
            ),
            (
                "stat fails",
                fault(SessionOp::Stat, Some("leaked")),
                Some("is missing or"),
            ),
            (
                "read fails",
                fault(SessionOp::ReadFile, Some("leaked")),
                Some("cannot be read"),
            ),
            (
                "removal fails",
                fault(SessionOp::Remove, Some("leaked")),
                Some("cannot be removed"),
            ),
            (
                "no answer",
                fault(SessionOp::ReadFile, None),
                Some("not handed over in time"),
            ),
        ] {
            let log = Log::default();
            let _logged_here = tracing::dispatcher::set_default(&log.dispatch());
            let (state, _writes, _vmms) = handover_state(vec![guest], |_| {});
            let spec =
                VmSpawnConfig::from_warm_class(&state.config, &state.config.warm_pool.classes[0]);
            let restored = log
                .runtime()
                .block_on(restore_warm_on_demand(&state, &spec));
            let pooled = reason.is_none();
            assert_eq!(
                matches!(restored, OnDemandRestore::Restored),
                pooled,
                "{case}"
            );
            assert_eq!(
                state.supervisor.warm_count(&spec),
                usize::from(pooled),
                "{case}"
            );
            assert_eq!(
                state.supervisor.restore_failure_count(&spec),
                u64::from(!pooled),
                "{case}"
            );
            let log = log.text();
            assert!(!log.contains("leaked"), "{case}: {log}");
            if let Some(reason) = reason {
                let logged = format!("post-fork handover: {HANDOVER} ");
                assert!(
                    log.contains(&logged) && log.contains(reason),
                    "{case}: {log}"
                );
            }
            state.supervisor.stop_all().unwrap();
        }
    }

    /// Creates that run at the same time, one served from the pool and the
    /// others by restores of their own.
    #[test]
    fn simultaneous_creates_each_get_the_text_of_their_own_vm() {
        let guests = (1..=3).map(|n| hooked_guest(n, &format!("text-{n}")));
        let (state, mut writes, vmms) = handover_state(guests.collect(), |_| {});
        refill_once(&state).unwrap();
        let request: CreateVmRequest =
            serde_json::from_value(serde_json::json!({"vcpus": 1, "memory_mib": 256})).unwrap();
        let (store, metrics) = (Arc::clone(&state.store), state.metrics.clone());
        let created = Log::default().runtime().block_on(async {
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    crate::write_store_batch(&store, &metrics, vec![write]);
                }
            });
            tokio::join!(
                create_local_with_handover(&state, &request),
                create_local_with_handover(&state, &request),
                create_local_with_handover(&state, &request),
            )
        });
        let mut seen = std::collections::HashSet::new();
        for created in [created.0, created.1, created.2] {
            let (LabelledVm { record, .. }, handover) = created.unwrap();
            let guests = vmms.guests.lock().unwrap();
            let own = guests
                .iter()
                .position(|guest| {
                    let socket = guest.socket.to_str().unwrap();
                    socket.contains(&record.id.to_string())
                })
                .unwrap();
            let text = serde_json::to_value(handover.unwrap()).unwrap();
            assert_eq!(text, format!("text-{}", own + 1));
            assert!(seen.insert(own));
        }
        state.supervisor.stop_all().unwrap();
    }

    #[test]
    fn a_class_without_the_setting_leaves_the_file_and_the_field_out() {
        let (state, mut writes, vmms) = handover_state(vec![hooked_guest(1, "text")], |config| {
            config.warm_pool.classes[0].handover = false;
        });
        refill_once(&state).unwrap();
        assert!(vmms.guests.lock().unwrap()[0].files.contains_key(HANDOVER));
        let request: CreateVmRequest =
            serde_json::from_value(serde_json::json!({"vcpus": 1, "memory_mib": 256})).unwrap();
        let (store, metrics) = (Arc::clone(&state.store), state.metrics.clone());
        let (_, handover) = test_runtime().block_on(async {
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    crate::write_store_batch(&store, &metrics, vec![write]);
                }
            });
            create_local_with_handover(&state, &request).await.unwrap()
        });
        assert!(handover.is_none());
        state.supervisor.stop_all().unwrap();
    }

    /// Only the acknowledgement that names the required policy counts.
    #[test]
    fn a_restore_without_the_right_acknowledgement_never_reaches_the_pool() {
        use tarit_proto::CloneRepairPolicy::Identity;
        use tarit_vmm_client::ApiResponse;
        let answers: [fn() -> ApiResponse; 3] = [
            || ApiResponse::Restored,
            || ApiResponse::Ok,
            || ApiResponse::CloneRepaired {
                policy: Identity,
                clone_id: Some("0".repeat(32)),
            },
        ];
        for answer in answers {
            for on_demand in [false, true] {
                let mut vmms = None;
                let (state, _writes) = test_state_with_config(|config| {
                    config.warm_pool.enabled = true;
                    let mut class =
                        crate::config::WarmClass::learned(1, 256, Some("rootfs".into()), 1, None);
                    class.require_post_fork_hook = true;
                    config.warm_pool.classes = vec![class];
                    vmms = Some(crate::supervisor::fake_vmm::FakeVmms::start(
                        config,
                        move |_| answer(),
                    ));
                });
                let class = state.config.warm_pool.classes[0].clone();
                let spec = VmSpawnConfig::from_warm_class(&state.config, &class);
                state
                    .supervisor
                    .publish_missing_golden_for_test(spec.clone());
                let runtime = test_runtime();
                if on_demand {
                    assert!(matches!(
                        runtime.block_on(restore_warm_on_demand(&state, &spec)),
                        OnDemandRestore::Unavailable
                    ));
                } else {
                    let bundle = state.supervisor.golden(&spec).unwrap();
                    let supervisor = Arc::clone(&state.supervisor);
                    let error = runtime
                        .block_on(supervisor.spawn_warm_restore(class, bundle, false))
                        .unwrap_err();
                    assert!(error.to_string().contains("acknowledgement"), "{error}");
                }
                assert_eq!(vmms.as_ref().unwrap().restores().len(), 1);
                assert_eq!(state.supervisor.warm_count(&spec), 0);
                assert_eq!(state.supervisor.restore_failure_count(&spec), 1);
                state.supervisor.stop_all().unwrap();
            }
        }
    }

    /// The restore works on a blocking thread. A create that waited for it on
    /// another one would wait forever once such waits hold all of them.
    #[test]
    fn a_restore_for_a_create_needs_one_blocking_thread_only() {
        let (state, _writes) = test_state_with_config(|config| {
            config.vmm_bin = "target/never-created/vmm".into();
            config.warm_pool.enabled = true;
            let class = crate::config::WarmClass::learned(1, 256, Some("rootfs".into()), 1, None);
            config.warm_pool.classes = vec![class];
        });
        let spec =
            VmSpawnConfig::from_warm_class(&state.config, &state.config.warm_pool.classes[0]);
        state
            .supervisor
            .publish_missing_golden_for_test(spec.clone());
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let restored = runtime.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                restore_warm_on_demand(&state, &spec),
            )
            .await
        });
        runtime.shutdown_background();
        assert!(matches!(restored, Ok(OnDemandRestore::Unavailable)));
        assert_eq!(state.supervisor.warm_spawn_attempts_for_test(), 1);
    }

    #[test]
    fn concurrent_warm_claims_publish_together_and_take_different_vms() {
        let (state, _writes) = test_state_with_durable_writer();
        let warm_cfg = VmSpawnConfig {
            boot_memory_mib: None,
            target_memory_mib: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: PathBuf::from("kernel"),
            rootfs_path: Some(PathBuf::from("rootfs")),
            cmdline: "console=ttyS0".into(),
            read_only: false,
            egress_declared: Vec::new(),
            egress_allowlist: Vec::new(),
            egress_allow_existing: false,
            data_volumes: Vec::new(),
        };
        const CLAIMS: usize = 4;
        for _ in 0..CLAIMS {
            state
                .supervisor
                .seed_warm_for_test(Uuid::new_v4(), warm_cfg.clone())
                .unwrap();
        }
        // Every publication waits until all of them are in flight, so the
        // claims finish only if none waits for another's durable publication.
        let all_publishing = Arc::new(tokio::sync::Barrier::new(CLAIMS));

        let claimed = test_runtime().block_on(async {
            let claims = (0..CLAIMS).map(|_| {
                let state = state.clone();
                let warm_cfg = warm_cfg.clone();
                let all_publishing = Arc::clone(&all_publishing);
                async move {
                    let task = Arc::new(OwnedTaskControl::new());
                    state
                        .supervisor
                        .take_warm_with_publication(
                            &warm_cfg,
                            &task,
                            |_| async { Ok(()) },
                            move |id, _, _| async move {
                                all_publishing.wait().await;
                                Ok(id)
                            },
                        )
                        .await
                }
            });
            tokio::time::timeout(
                Duration::from_secs(10),
                futures_util::future::join_all(claims),
            )
            .await
            .expect("claims serialized behind one another")
        });

        let ids: std::collections::HashSet<Uuid> = claimed
            .into_iter()
            .map(|outcome| match outcome.unwrap() {
                WarmClaimOutcome::Published(id, _) => id,
                _ => panic!("every claim takes a warm VM"),
            })
            .collect();
        assert_eq!(ids.len(), CLAIMS, "no VM claimed twice");
        assert_eq!(state.supervisor.warm_count(&warm_cfg), 0);
    }

    #[test]
    fn warm_publication_failures_retain_the_live_vm_and_retry_ownership() {
        let (state, writes) = test_state_with_durable_writer();
        let writes = Arc::new(tokio::sync::Mutex::new(writes));
        let warm_cfg = VmSpawnConfig {
            boot_memory_mib: None,
            target_memory_mib: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: PathBuf::from("kernel"),
            rootfs_path: Some(PathBuf::from("rootfs")),
            cmdline: "console=ttyS0".into(),
            read_only: false,
            egress_declared: Vec::new(),
            egress_allowlist: Vec::new(),
            egress_allow_existing: false,
            data_volumes: Vec::new(),
        };
        let runtime = test_runtime();

        runtime.block_on(async {
            for (index, (fault, expected_phase)) in [
                (
                    LifecycleFault::FleetClaim,
                    PublicationPhase::NeedFleetUpdate,
                ),
                (LifecycleFault::SQLite, PublicationPhase::FleetUpdated),
                (
                    LifecycleFault::CacheCommit,
                    PublicationPhase::SQLitePersisted,
                ),
            ]
            .into_iter()
            .enumerate()
            {
                let id = Uuid::new_v4();
                state
                    .supervisor
                    .seed_warm_for_test(id, warm_cfg.clone())
                    .unwrap();
                let record = running_record(
                    &state,
                    &warm_cfg,
                    id,
                    1,
                    &PathBuf::from(format!("warm-publication-{id}.sock")),
                    None,
                    None,
                    Timestamp::now(),
                );
                set_lifecycle_state(
                    &state,
                    id,
                    LifecycleState::Creating {
                        record: record.clone(),
                        phase: CreatingPhase::FleetClaimed,
                    },
                )
                .unwrap();
                inject_lifecycle_fault(&state, fault);
                let writer = if fault == LifecycleFault::CacheCommit {
                    let writes = Arc::clone(&writes);
                    Some(tokio::spawn(async move {
                        let StoreWrite::VmDurable(_, completion) =
                            writes.lock().await.recv().await.unwrap()
                        else {
                            panic!("warm publication must use durable SQLite");
                        };
                        completion.send(Ok(())).unwrap();
                    }))
                } else {
                    None
                };
                let publication_state = state.clone();
                let publication_record = record.clone();
                let task = Arc::new(OwnedTaskControl::new());
                let outcome = state
                    .supervisor
                    .take_warm_with_publication(
                        &warm_cfg,
                        &task,
                        |_| async { Ok(()) },
                        move |_, _, _| async move {
                            publish_running_record(&publication_state, publication_record).await?;
                            Ok(())
                        },
                    )
                    .await
                    .unwrap();
                if let Some(writer) = writer {
                    writer.await.unwrap();
                }

                assert!(matches!(
                    outcome,
                    WarmClaimOutcome::RetainedPublicationFailure(_)
                ));
                assert!(state.supervisor.is_running(id));
                assert_eq!(state.supervisor.warm_count(&warm_cfg), 0);
                assert_eq!(
                    state.scheduler.local_capacity(1, 1).sandbox_count,
                    index + 1
                );
                assert!(matches!(
                    lifecycle_state(&state, id).unwrap(),
                    Some(LifecycleState::Publishing { phase, .. }) if phase == expected_phase
                ));
            }
        });
        drop(runtime);
        drop(state);
    }

    /// A create whose VM could not be published answers with an error. The
    /// publication is retried, but only the create knew its labels and other
    /// settings: a VM that was to have some is removed instead.
    #[test]
    fn a_vm_whose_create_failed_is_not_published_without_its_settings() {
        // What the create asks for, and how many writes the store refuses: the
        // publication, and then also the record of the VM's end.
        for (body, refused) in [
            (serde_json::json!({}), 1),
            (serde_json::json!({"labels": {"team": "blue"}}), 1),
            (serde_json::json!({"labels": {"team": "blue"}}), 2),
            (serde_json::json!({"idle_timeout_secs": 120}), 1),
        ] {
            let plain = body == serde_json::json!({});
            let (state, writes) = test_state_with_config(|config| config.warm_pool.enabled = true);
            drop(writes);
            let mut request: CreateVmRequest = serde_json::from_value(body).unwrap();
            request.owner_key = Some("test".into());
            let id = Uuid::new_v4();
            state
                .supervisor
                .seed_warm_for_test(id, VmSpawnConfig::from_defaults(&state.config, &request))
                .unwrap();
            let pause = pause_lifecycle(&state, LifecyclePause::SQLite);
            test_runtime().block_on(async {
                let mut create = Box::pin(create_local(&state, &request));
                tokio::select! {
                    _ = pause.entered.notified() => {}
                    result = &mut create => panic!("create ended before publication: {result:?}"),
                }
                for _ in 0..refused {
                    inject_lifecycle_fault(&state, LifecycleFault::SQLite);
                }
                pause.release.notify_one();
                assert!(matches!(create.await, Err(OrchError::Internal(_))));
                assert_eq!(state.supervisor.is_running(id), plain);
                assert!(retry_pending_lifecycle(&state, false).await.is_empty());

                let (status, count) = if plain {
                    (VmStatus::Running, 1)
                } else {
                    (VmStatus::Stopped, 0)
                };
                assert_eq!(vm_get(&state, id).unwrap().status, status);
                assert_eq!(
                    state.store.lock().unwrap().get_vm(id).unwrap().status,
                    status
                );
                assert_eq!(state.supervisor.is_running(id), plain);
                assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, count);
                if refused == 1 {
                    let journal = state.store.lock().unwrap().list_create_operations();
                    assert!(journal.unwrap().is_empty());
                }
                if plain {
                    stop_local(&state, id).await.unwrap();
                }
            });
        }
    }

    /// A VM's record is never stored before the create journal names that VM,
    /// and the journal never names another id: a create served by the warm
    /// pool journals the pool's VM only, and one that got no VM nothing. The
    /// entry stays until every setting of the create is stored.
    #[test]
    fn the_create_journal_names_the_vm_that_a_create_gets_and_no_other() {
        #[derive(Debug, PartialEq)]
        enum Case {
            Hit,
            RestoreRetry,
            AtCapacity,
            Miss,
            NoPool,
        }
        for (case, inserts, path) in [
            (Case::Hit, 1, Some(VmStartupPath::Warm)),
            (Case::RestoreRetry, 1, Some(VmStartupPath::Warm)),
            (Case::AtCapacity, 0, None),
            (Case::Miss, 1, Some(VmStartupPath::Cold)),
            (Case::NoPool, 1, Some(VmStartupPath::Cold)),
        ] {
            let (state, mut writes) = test_state_with_config(|config| {
                config.warm_pool.enabled = case != Case::NoPool;
                // A cold boot fails at once, after the VM is registered.
                config.vmm_bin = PathBuf::from("target/never-created/vmm");
            });
            let request: CreateVmRequest = serde_json::from_value(serde_json::json!({
                "owner_key": "test", "labels": {"team": "blue"},
                "idle_timeout_secs": 120, "record": true
            }))
            .unwrap();
            let spec = VmSpawnConfig::from_defaults(&state.config, &request);
            match case {
                Case::Hit => state
                    .supervisor
                    .seed_warm_for_test(Uuid::new_v4(), spec)
                    .unwrap(),
                Case::RestoreRetry => {
                    inject_lifecycle_fault(&state, LifecycleFault::OnDemandRestored)
                }
                Case::AtCapacity => {
                    inject_lifecycle_fault(&state, LifecycleFault::OnDemandAtCapacity)
                }
                Case::Miss | Case::NoPool => {}
            }
            let statements = Arc::new(Mutex::new(Vec::new()));
            state
                .store
                .lock()
                .unwrap()
                .trace_statements(Some(Arc::clone(&statements)))
                .unwrap();

            let runtime = test_runtime();
            // Each record on its way to the store, with the journal then.
            let stored = Arc::new(Mutex::new(Vec::new()));
            let (store, seen) = (Arc::clone(&state.store), Arc::clone(&stored));
            runtime.spawn(async move {
                while let Some(write) = writes.recv().await {
                    if let StoreWrite::VmDurable(record, completion) = write {
                        let store = store.lock().unwrap();
                        let journal = store.list_create_operations().unwrap();
                        let result = store.insert_vm(&record).map_err(crate::api::store_err);
                        seen.lock().unwrap().push((record, journal));
                        let _ = completion.send(result);
                    }
                }
            });
            let created = runtime.block_on(create_local(&state, &request));

            // A cold create ends in an error: there is no VMM to boot.
            assert_eq!(
                created.is_ok(),
                path == Some(VmStartupPath::Warm),
                "{case:?}: {created:?}"
            );
            let stored = std::mem::take(&mut *stored.lock().unwrap());
            assert_eq!(stored.is_empty(), path.is_none(), "{case:?}");
            for (record, journal) in &stored {
                assert_eq!(record.id, stored[0].0.id, "{case:?}");
                assert_eq!(record.startup_path, path, "{case:?}");
                assert_eq!(journal, &[record.id], "{case:?}: {:?}", record.status);
            }
            let statements = std::mem::take(&mut *statements.lock().unwrap());
            let runs_of = |text: &str| {
                let runs = statements.iter().enumerate();
                runs.filter(|(_, sql)| sql.contains(text))
                    .map(|(at, _)| at)
                    .collect::<Vec<_>>()
            };
            let journaled = runs_of("INSERT INTO create_operations");
            assert_eq!(journaled.len(), inserts, "{case:?}");
            if created.is_ok() {
                let [cleared] = runs_of("DELETE FROM create_operations")[..] else {
                    panic!("{case:?}: the entry is cleared once: {statements:#?}");
                };
                for setting in ["vm_idle_policies", "vm_labels", "vm_recording"] {
                    let stored = runs_of(&format!("INSERT INTO {setting}"));
                    assert_eq!(stored.len(), 1, "{case:?}: {setting}");
                    assert!(
                        journaled[0] < stored[0] && stored[0] < cleared,
                        "{case:?}: {setting} was stored without a journal entry"
                    );
                }
            }
            let store = state.store.lock().unwrap();
            assert!(
                store.list_create_operations().unwrap().is_empty(),
                "{case:?}"
            );
            drop(store);
            state.supervisor.stop_all().unwrap();
        }
    }

    #[test]
    fn aborted_request_with_delayed_fleet_publication_stays_owned_until_delete_converges() {
        let (mut state, mut writes) = test_state_with_durable_writer();
        state.config.warm_pool.enabled = true;
        let warm_cfg = VmSpawnConfig::from_defaults(
            &state.config,
            &CreateVmRequest {
                boot_memory_mib: None,
                id: None,
                owner_key: Some("test".into()),
                api_key_id: None,
                memory_mib: 256,
                vcpus: 1,
                kernel_path: None,
                image: None,
                rootfs_path: None,
                cmdline: None,
                volumes: Vec::new(),
                egress: None,
                idle_timeout_secs: None,
                secrets: Vec::new(),
                egress_exit: None,
                env: Default::default(),
                labels: Default::default(),
                record: false,
                warm_only: false,
            },
        );
        let id = Uuid::new_v4();
        state
            .supervisor
            .seed_warm_for_test(id, warm_cfg)
            .expect("a warm VM must be available for the lifecycle request");
        let fleet_pause = pause_lifecycle(&state, LifecyclePause::Fleet);
        let runtime = test_runtime();

        runtime.block_on(async {
            let writer = tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    if let StoreWrite::VmDurable(_, completion) = write {
                        let _ = completion.send(Ok(()));
                    }
                }
            });
            let request_state = state.clone();
            let request = tokio::spawn(async move {
                create_local(
                    &request_state,
                    &CreateVmRequest {
                        boot_memory_mib: None,
                        id: None,
                        owner_key: Some("test".into()),
                        api_key_id: None,
                        memory_mib: 256,
                        vcpus: 1,
                        kernel_path: None,
                        image: None,
                        rootfs_path: None,
                        cmdline: None,
                        volumes: Vec::new(),
                        egress: None,
                        idle_timeout_secs: None,
                        secrets: Vec::new(),
                        egress_exit: None,
                        env: Default::default(),
                        labels: Default::default(),
                        record: false,
                        warm_only: false,
                    },
                )
                .await
            });

            fleet_pause.entered.notified().await;
            request.abort();
            assert!(matches!(request.await, Err(error) if error.is_cancelled()));
            assert!(
                state.supervisor.has_owned_task(id),
                "dropping the API future must detach from the supervisor-owned publication"
            );

            let delete_state = state.clone();
            let delete = tokio::spawn(async move { stop_local(&delete_state, id).await });
            tokio::task::yield_now().await;
            assert!(
                !delete.is_finished(),
                "DELETE must wait for the delayed fleet operation before terminal clear"
            );
            fleet_pause.release.notify_one();
            delete
                .await
                .expect("DELETE task must finish")
                .expect("DELETE must converge the owned lifecycle");

            assert!(!state.supervisor.has_owned_task(id));
            assert!(lifecycle_state(&state, id).unwrap().is_none());
            assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
            assert!(!state.supervisor.is_running(id));
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 0);
            writer.abort();
        });
        drop(runtime);
        drop(state);
    }

    #[test]
    fn stop_all_converges_an_abandoned_warm_publication_without_releasing_early() {
        let (state, mut writes) = test_state_with_durable_writer();
        let warm_cfg = VmSpawnConfig {
            boot_memory_mib: None,
            target_memory_mib: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: PathBuf::from("kernel"),
            rootfs_path: Some(PathBuf::from("rootfs")),
            cmdline: "console=ttyS0".into(),
            read_only: false,
            egress_declared: Vec::new(),
            egress_allowlist: Vec::new(),
            egress_allow_existing: false,
            data_volumes: Vec::new(),
        };
        let id = Uuid::new_v4();
        state
            .supervisor
            .seed_warm_for_test(id, warm_cfg.clone())
            .unwrap();
        let record = running_record(
            &state,
            &warm_cfg,
            id,
            1,
            &PathBuf::from(format!("warm-stop-all-{id}.sock")),
            None,
            None,
            Timestamp::now(),
        );
        set_lifecycle_state(&state, id, LifecycleState::Abandoned { record }).unwrap();
        state.supervisor.abandon_lifecycle(id);
        assert!(state.supervisor.is_running(id));
        assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 1);

        let runtime = test_runtime();
        runtime.block_on(async {
            let writer = tokio::spawn(async move {
                let StoreWrite::VmDurable(_, completion) = writes.recv().await.unwrap() else {
                    panic!("stop-all must durably persist the abandoned VM terminal record");
                };
                completion.send(Ok(())).unwrap();
            });
            stop_all_local(&state)
                .await
                .expect("stop-all must converge an abandoned warm VM");
            writer.await.unwrap();
        });

        assert!(lifecycle_state(&state, id).unwrap().is_none());
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Stopped);
        assert!(!state.supervisor.is_running(id));
        assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 0);
        drop(runtime);
        drop(state);
    }

    #[test]
    fn the_reconciler_waits_for_a_terminal_transition_a_delete_is_driving() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let record = terminal_record(&state, id, VmStatus::Stopped).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Terminal {
                record,
                phase: TerminalPhase::CommitCacheOnly,
            },
        )
        .unwrap();
        let runtime = test_runtime();
        runtime.block_on(async {
            // A DELETE holds the terminal gate while it drives the transition.
            let delete = state.terminal_transition_gate.clone().lock_owned().await;
            let reconciler = {
                let state = state.clone();
                tokio::spawn(async move { retry_pending_lifecycle(&state, false).await })
            };
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            assert!(
                !reconciler.is_finished(),
                "the reconciler must not drive a transition another holder is driving"
            );
            // The DELETE finishes it, then releases the gate.
            finish_terminal_transition(&state, id).await.unwrap();
            drop(delete);
            let failures = reconciler.await.unwrap();
            assert!(failures.is_empty(), "{failures:?}");
        });
        assert!(lifecycle_state(&state, id).unwrap().is_none());
    }

    #[test]
    fn terminal_fleet_clear_failure_retains_the_creating_reservation_for_retry() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        state.supervisor.reserve_existing_for_test(id);
        let record = terminal_record(&state, id, VmStatus::Error).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Terminal {
                record,
                phase: TerminalPhase::ClearFleetOwnershipAndRelease,
            },
        )
        .unwrap();
        inject_lifecycle_fault(&state, LifecycleFault::FleetClear);

        let error = test_runtime()
            .block_on(finish_terminal_transition(&state, id))
            .expect_err("a failed fleet clear must retain the terminal lifecycle");

        assert!(error.to_string().contains("injected fleet clear failure"));
        assert!(matches!(
            lifecycle_state(&state, id).unwrap(),
            Some(LifecycleState::Terminal {
                phase: TerminalPhase::ClearFleetOwnershipAndRelease,
                ..
            })
        ));
        assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 1);
    }

    #[test]
    fn terminal_record_drops_dead_runtime_ownership() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        {
            let mut cache = state.vm_cache.write().unwrap();
            let record = cache.get_mut(&id).unwrap();
            record.runtime_layout = Some(tarit_types::VmRuntimeLayout {
                overlay_path: Some("/runtime/rootfs.cow".into()),
                jail_path: Some("/runtime/jail".into()),
                artifact_paths: vec!["/runtime/vmm.sock".into()],
            });
            record.socket_path = Some("/runtime/vmm.sock".into());
            record.pid = Some(4242);
        }

        let record = terminal_record(&state, id, VmStatus::Error).unwrap();

        assert_eq!(record.status, VmStatus::Error);
        assert!(record.runtime_layout.is_none());
        assert!(record.socket_path.is_none());
        assert!(record.pid.is_none());
    }

    #[test]
    fn registered_creating_record_routes_delete_to_the_local_cluster_owner() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let mut creating = vm_get(&state, id).unwrap();
        creating.status = VmStatus::Creating;
        commit_vm_record(&state, creating.clone()).unwrap();
        set_lifecycle_state(
            &state,
            id,
            LifecycleState::Creating {
                record: creating,
                phase: CreatingPhase::FleetClaimed,
            },
        )
        .unwrap();

        let owner = test_runtime()
            .block_on(cluster::resolve_owner(&state, id))
            .expect("a registered Creating record must be routable for DELETE");
        assert!(matches!(owner, cluster::Owner::Local));
    }

    #[test]
    fn only_shapes_a_restore_class_reproduces_are_learned() {
        let (state, _writes) = test_state_with_durable_writer();
        let mut config = state.config.clone();
        config.warm_pool.enabled = true;
        let request = |body: serde_json::Value| {
            let request: tarit_types::CreateVmRequest = serde_json::from_value(body).unwrap();
            VmSpawnConfig::from_defaults(&config, &request)
        };
        let image = request(serde_json::json!({ "rootfs_path": "/images/node.ext4" }));
        let class = crate::warmpool::learnable_class(&config, &image, None)
            .expect("an image at default shape");
        assert_eq!((class.vcpus, class.memory_mib), (1, 256));
        assert!(class.restore);

        // The configured default class already covers the default rootfs.
        assert!(
            crate::warmpool::learnable_class(&config, &request(serde_json::json!({})), None)
                .is_none()
        );
        // A custom kernel command line is not something a warm class reproduces.
        let custom =
            request(serde_json::json!({ "rootfs_path": "/images/node.ext4", "cmdline": "quiet" }));
        assert!(crate::warmpool::learnable_class(&config, &custom, None).is_none());

        config.warm_pool.learn.max_classes = 0;
        assert!(crate::warmpool::learnable_class(&config, &image, None).is_none());
    }

    fn test_state_with_durable_writer() -> (AppState, tokio::sync::mpsc::Receiver<StoreWrite>) {
        test_state_with_config(|_| {})
    }

    fn test_state_with_config(
        configure: impl FnOnce(&mut Config),
    ) -> (AppState, tokio::sync::mpsc::Receiver<StoreWrite>) {
        let mut config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            api_keys: ApiKeyRegistry::from_plaintext_entries(vec![(
                "test-key".into(),
                "test".into(),
                ApiRole::Admin,
                0,
            )])
            .unwrap(),
            host_id: "test-host".into(),
            host_session_id: Uuid::nil(),
            vmm_bin: PathBuf::from("true"),
            kernel: PathBuf::from("kernel"),
            rootfs: PathBuf::from("rootfs"),
            socket_dir: PathBuf::from("target/taritd-ops-test/sockets"),
            db_path: PathBuf::from("target/taritd-ops-test/fleet.db"),
            net_state_path: PathBuf::from("target/taritd-ops-test/net-state.json"),
            images_dir: PathBuf::from("target/taritd-ops-test/images"),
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
            warm_pool: WarmPoolConfig::default(),
            admission_timeout_ms: 1,
            reap_on_shutdown: true,
            readopt_max_wait: None,
            verified_files: Default::default(),
            region: "local".into(),
            zone: "local".into(),
            cloud: "onprem".into(),
            autoscale: AutoscaleConfig::default(),
            ssh_gateway_enabled: false,
            ssh_gateway_addr: "127.0.0.1:0".parse().unwrap(),
            ssh_gateway_host_key_path: PathBuf::from("target/taritd-ops-test/ssh_host"),
            share_listen: None,
            share_domain: None,
            share_token_key: None,
            share_token_ttl_secs: 300,
            share_connect_timeout_ms: 1_000,
            share_idle_timeout_secs: 1,
            share_private_forward_headers: None,
        };
        configure(&mut config);
        let (store_tx, store_rx) = tokio::sync::mpsc::channel(128);
        let scheduler = Arc::new(Scheduler::new(config.clone()));
        let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
        let shares = crate::shares::ShareRepository::new(Arc::clone(&store), None);
        let supervisor = Arc::new(
            VmmSupervisor::new_with_live_vms(
                config.clone(),
                std::iter::empty(),
                &[],
                Arc::clone(&scheduler),
                &std::collections::HashMap::new(),
                &std::collections::HashMap::new(),
            )
            .unwrap(),
        );
        (
            AppState {
                config: config.clone(),
                audit_outbox: Arc::new(crate::audit::LocalAuditOutbox::new(Arc::clone(&store))),
                store,
                exec_cache: Arc::new(RwLock::new(HashMap::new())),
                vm_cache: Arc::new(RwLock::new(HashMap::new())),
                store_tx,
                lifecycle: Arc::new(Mutex::new(HashMap::new())),
                activation_gates: Arc::new(Mutex::new(HashMap::new())),
                lifecycle_faults: Arc::new(Mutex::new(Vec::new())),
                lifecycle_pauses: Arc::new(Mutex::new(HashMap::new())),
                terminal_transition_gate: Arc::new(tokio::sync::Mutex::new(())),
                pty_registry: Arc::new(PtyRegistry::default()),
                activity: Default::default(),
                agent_limits: Default::default(),
                egress_names: Default::default(),
                vault: Default::default(),
                egress_proxy: Default::default(),
                events: Default::default(),
                supervisor,
                scheduler,
                peer: Arc::new(PeerClient::new("peer-secret".into())),
                shares,
                fleet: None,
                metrics: Arc::new(Metrics::default()),
                share_runtime: Arc::new(crate::share_gateway::ShareRuntime::default()),
            },
            store_rx,
        )
    }

    #[test]
    fn snapshot_captures_beyond_the_host_limit_wait_for_a_slot() {
        let (state, _) = test_state_with_durable_writer();
        assert_eq!(state.config.max_concurrent_snapshots, 2);
        test_runtime().block_on(async {
            let first = state.supervisor.snapshot_permit().await.unwrap();
            let _second = state.supervisor.snapshot_permit().await.unwrap();
            let third = tokio::time::timeout(
                std::time::Duration::from_millis(50),
                state.supervisor.snapshot_permit(),
            )
            .await;
            assert!(third.is_err(), "a third capture must wait for a slot");
            drop(first);
            let _admitted = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                state.supervisor.snapshot_permit(),
            )
            .await
            .expect("a freed slot admits the waiting capture")
            .unwrap();
        });
    }

    #[test]
    fn deleted_vms_leave_the_cache_after_the_grace_unless_still_in_a_lifecycle() {
        let (state, _) = test_state_with_durable_writer();
        let running = insert_running_vm(&state);
        let old = Timestamp::now() - time::SignedDuration::minutes(10);
        let stop = |id: Uuid, updated_at: tarit_types::Timestamp| {
            let mut cache = state.vm_cache.write().unwrap();
            let vm = cache.get_mut(&id).unwrap();
            vm.status = VmStatus::Stopped;
            vm.updated_at = updated_at;
        };
        let expired = insert_running_vm(&state);
        stop(expired, old);
        let recent = insert_running_vm(&state);
        stop(recent, Timestamp::now());
        let terminating = insert_running_vm(&state);
        stop(terminating, old);
        let record = vm_get(&state, terminating).unwrap();
        state
            .lifecycle
            .lock()
            .unwrap()
            .insert(terminating, LifecycleState::Running { record });

        let grace = std::time::Duration::from_secs(300);
        assert_eq!(crate::usage::evict_stopped_vms_from_cache(&state, grace), 1);
        assert!(vm_get(&state, expired).is_err());
        for kept in [running, recent, terminating] {
            vm_get(&state, kept).unwrap();
        }
    }

    #[test]
    fn only_a_running_vm_this_node_supervises_is_served_without_the_fleet() {
        let (state, _writes) = test_state_with_durable_writer();
        assert!(!serving_without_fleet(&state, Uuid::new_v4()), "unknown VM");

        let id = insert_running_vm(&state);
        assert!(
            !serving_without_fleet(&state, id),
            "a Running record without a supervised VMM is not proof of ownership"
        );
        state
            .supervisor
            .install_test_control_runtime(id, "unused.sock".into());
        assert!(serving_without_fleet(&state, id));

        for status in [
            VmStatus::Paused,
            VmStatus::Suspended,
            VmStatus::Hibernated,
            VmStatus::Creating,
        ] {
            state.vm_cache.write().unwrap().get_mut(&id).unwrap().status = status;
            assert!(
                !serving_without_fleet(&state, id),
                "{status:?} would need a lifecycle change"
            );
        }
    }

    #[test]
    fn disconnected_sessions_use_only_the_supervised_incarnations_environment() {
        let (mut state, _writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let vm = vm_get(&state, id).unwrap();
        state.store.lock().unwrap().insert_vm(&vm).unwrap();
        let env = std::collections::BTreeMap::from([("MODE".into(), "local".into())]);
        let runtime = test_runtime();
        runtime
            .block_on(crate::vm_env::set(&state, &vm, &env))
            .unwrap();
        state.fleet = Some(cluster::unreachable_fleet());
        let read = |vm: &VmRecord| runtime.block_on(crate::vm_env::of_vm(&state, vm));
        assert!(matches!(read(&vm), Err(OrchError::Unavailable(_))));
        state
            .supervisor
            .install_test_control_runtime(id, "unused.sock".into());
        assert_eq!(read(&vm).unwrap(), env);
        let mut other = vm.clone();
        other.owner_key = Some("other".into());
        assert!(matches!(read(&other), Err(OrchError::NotFound(_))));
        let mut previous = vm;
        previous.created_at -= time::SignedDuration::seconds(1);
        assert!(matches!(read(&previous), Err(OrchError::NotFound(_))));
    }

    #[test]
    fn a_wake_without_a_fleet_needs_no_ownership_check() {
        let (state, _writes) = test_state_with_durable_writer();
        test_runtime()
            .block_on(confirm_wake_ownership(&state, Uuid::new_v4()))
            .expect("single-node wakes are owned locally");
    }

    fn insert_running_vm(state: &AppState) -> Uuid {
        let id = Uuid::new_v4();
        let now = Timestamp::now();
        state.vm_cache.write().unwrap().insert(
            id,
            VmRecord {
                id,
                host_id: state.config.host_id.clone(),
                owner_key: Some("test".into()),
                api_key_id: None,
                status: VmStatus::Running,
                revision: 1,
                startup_path: None,
                memory_mib: 256,
                vcpus: 1,
                kernel_path: "kernel".into(),
                rootfs_path: None,
                rootfs_read_only: false,
                cmdline: "console=ttyS0".into(),
                runtime_layout: None,
                socket_path: None,
                pid: None,
                created_at: now,
                updated_at: now,
            },
        );
        id
    }

    /// A VM whose wake left its `Running` publication half-done, recorded
    /// hibernated in SQLite, plus a second VM mid-hibernation.
    fn pending_publication(state: &AppState) -> (Uuid, VmRecord, Uuid) {
        let id = insert_running_vm(state);
        let mut hibernated = vm_get(state, id).unwrap();
        hibernated.status = VmStatus::Hibernated;
        state.store.lock().unwrap().insert_vm(&hibernated).unwrap();
        state
            .vm_cache
            .write()
            .unwrap()
            .insert(id, hibernated.clone());
        let mut running = hibernated;
        running.status = VmStatus::Running;
        running.revision += 1;
        set_lifecycle_state(
            state,
            id,
            LifecycleState::Publishing {
                record: running.clone(),
                phase: PublicationPhase::FleetUpdated,
            },
        )
        .unwrap();
        let other = insert_running_vm(state);
        set_lifecycle_state(
            state,
            other,
            LifecycleState::Hibernating {
                record: vm_get(state, other).unwrap(),
                stopped_at: None,
            },
        )
        .unwrap();
        (id, running, other)
    }

    #[test]
    fn pending_publications_finish_and_leave_other_transitions_alone() {
        let (state, _) = test_state_with_durable_writer();
        let (id, running, other) = pending_publication(&state);

        let failures = test_runtime().block_on(finish_pending_publications(
            &state,
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        ));

        assert!(failures.is_empty(), "{failures:?}");
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(durable.status, VmStatus::Running);
        assert_eq!(durable.revision, running.revision);
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
        assert!(matches!(
            lifecycle_state(&state, id).unwrap(),
            Some(LifecycleState::Running { .. })
        ));
        assert!(matches!(
            lifecycle_state(&state, other).unwrap(),
            Some(LifecycleState::Hibernating { .. })
        ));
    }

    #[test]
    fn no_publication_starts_after_the_deadline() {
        let (state, _) = test_state_with_durable_writer();
        let (id, _, _) = pending_publication(&state);

        let failures = test_runtime().block_on(finish_pending_publications(
            &state,
            tokio::time::Instant::now(),
        ));

        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("out of time"));
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(durable.status, VmStatus::Hibernated);
        assert!(matches!(
            lifecycle_state(&state, id).unwrap(),
            Some(LifecycleState::Publishing { .. })
        ));
    }

    #[test]
    fn an_unfinished_publication_is_reported_and_left_as_it_was() {
        let (state, _) = test_state_with_durable_writer();
        let (id, _, _) = pending_publication(&state);
        inject_lifecycle_fault(&state, LifecycleFault::SQLite);

        let failures = test_runtime().block_on(finish_pending_publications(
            &state,
            tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        ));

        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("injected SQLite failure"));
        let durable = state.store.lock().unwrap().get_vm(id).unwrap();
        assert_eq!(durable.status, VmStatus::Hibernated);
        assert!(matches!(
            lifecycle_state(&state, id).unwrap(),
            Some(LifecycleState::Publishing {
                phase: PublicationPhase::FleetUpdated,
                ..
            })
        ));
    }

    #[test]
    fn required_hook_refuses_to_hibernate_a_guest_that_could_not_wake() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;

        let (mut state, _writes) = test_state_with_durable_writer();
        state.config.require_post_fork_hook = true;
        let id = insert_running_vm(&state);
        let socket = PathBuf::from(format!(
            "/tmp/taritd-hook-probe-{}-{id}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        // Answer exactly one request: the probe, reporting a missing hook.
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut length = [0_u8; 4];
            stream.read_exact(&mut length).unwrap();
            let mut body = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut body).unwrap();
            let request: tarit_vmm_client::ApiRequest = serde_json::from_slice(&body).unwrap();
            let encoded = serde_json::to_vec(&tarit_vmm_client::ApiResponse::Exec {
                exit_code: 1,
                stdout: String::new(),
                stderr: String::new(),
                duration_ms: 1,
            })
            .unwrap();
            stream
                .write_all(&(encoded.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&encoded).unwrap();
            request
        });
        state
            .supervisor
            .install_test_control_runtime(id, socket.clone());
        let identity = crate::config::ApiIdentity {
            tenant: "test".into(),
            role: ApiRole::User,
            max_vms: None,
            api_key_id: "test".into(),
        };
        let error = test_runtime()
            .block_on(hibernate_local(&state, id, &identity))
            .expect_err("a guest without the required hook must keep running");
        assert!(matches!(error, OrchError::Conflict(_)), "{error}");
        assert!(matches!(
            server.join().unwrap(),
            tarit_vmm_client::ApiRequest::Exec { .. }
        ));
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Running);
        assert!(state.supervisor.is_running(id));
        let _ = std::fs::remove_file(&socket);
    }

    #[test]
    fn rollback_is_bound_to_the_vm_tenant_and_its_own_snapshots() {
        let (state, _writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        // A runtime whose socket nothing serves: no check below may reach it.
        state.supervisor.install_test_control_runtime(
            id,
            PathBuf::from(format!(
                "/tmp/taritd-rollback-owner-{}-{id}.sock",
                std::process::id()
            )),
        );
        let own = crate::api::tests::snapshot_fixture(&state, "test", false);
        let foreign = crate::api::tests::snapshot_fixture(&state, "other", false);
        // Forge the tree so the VM claims to descend from the other tenant's
        // snapshot.
        {
            let store = state.store.lock().unwrap();
            let now = Timestamp::now();
            store
                .record_snapshot_lineage("test", id, own.snapshot_id, None, now)
                .unwrap();
            store
                .record_snapshot_lineage("test", id, foreign.snapshot_id, None, now)
                .unwrap();
            store
                .set_snapshot_head("test", id, Some(foreign.snapshot_id), now)
                .unwrap();
        }
        let runtime = test_runtime();
        // Another tenant, admin or not, is refused for either snapshot.
        for snapshot_id in [own.snapshot_id, foreign.snapshot_id] {
            let error = runtime
                .block_on(rollback_local(&state, id, "other", snapshot_id))
                .expect_err("another tenant must not roll the VM back");
            assert!(matches!(error, OrchError::Forbidden(_)), "{error}");
        }
        // The owner cannot roll back onto another tenant's snapshot.
        let error = runtime
            .block_on(rollback_local(&state, id, "test", foreign.snapshot_id))
            .expect_err("another tenant's snapshot is not a rollback target");
        assert!(matches!(error, OrchError::NotFound(_)), "{error}");
        let vm = vm_get(&state, id).unwrap();
        assert_eq!(vm.status, VmStatus::Running);
        assert!(state.supervisor.is_running(id));
        assert!(state
            .store
            .lock()
            .unwrap()
            .get_hibernation("test", id)
            .is_err());
        let (_, candidates) = vm_snapshots_local(&state, &vm).unwrap();
        assert!(candidates
            .iter()
            .all(|node| node.snapshot.snapshot_id != foreign.snapshot_id));
    }

    #[test]
    fn restore_requires_a_registered_snapshot_and_two_matching_owners() {
        let (state, _writes) = test_state_with_durable_writer();
        let mut snapshot = crate::api::tests::snapshot_fixture(&state, "tenant-a", false);
        assert!(verify_snapshot_access(&state, &snapshot.path, Some("tenant-a")).is_ok());
        for owner in [None, Some("other")] {
            assert!(matches!(
                verify_snapshot_access(&state, &snapshot.path, owner),
                Err(OrchError::Forbidden(_))
            ));
        }
        snapshot.owner_key = None;
        state
            .store
            .lock()
            .unwrap()
            .insert_snapshot(&snapshot)
            .unwrap();
        for owner in [None, Some("tenant-a")] {
            assert!(matches!(
                verify_snapshot_access(&state, &snapshot.path, owner),
                Err(OrchError::Forbidden(_))
            ));
            assert!(matches!(
                verify_snapshot_access(&state, "missing", owner),
                Err(OrchError::BadRequest(_))
            ));
        }
    }

    #[test]
    fn snapshot_and_fork_refuse_vms_with_persistent_volumes() {
        let (state, _writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let now = Timestamp::now();
        let volume = tarit_types::VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "test".into(),
            name: "data".into(),
            provider: "local_block".into(),
            storage_class: tarit_types::VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: tarit_types::VolumeStatus::Available,
            capabilities: tarit_types::VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(state.config.host_id.clone()),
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
        {
            let record = state.vm_cache.read().unwrap()[&id].clone();
            let store = state.store.lock().unwrap();
            store.insert_vm(&record).unwrap();
            store.insert_volume(&volume).unwrap();
            store
                .bind_vm_volumes(
                    &[tarit_types::VmVolumeAttachmentRecord {
                        vm_id: id,
                        volume_id: volume.id,
                        device_index: 0,
                        owner_key: "test".into(),
                        mode: tarit_types::VolumeAttachmentMode::ReadWrite,
                        volume_generation: 1,
                        created_at: now,
                        backing_key: None,
                    }],
                    true,
                )
                .unwrap();
        }
        let runtime = test_runtime();
        for result in [
            runtime
                .block_on(snapshot_local(&state, id, "test", false))
                .map(drop),
            runtime
                .block_on(snapshot_local_for_fork(&state, id, "test", Uuid::new_v4()))
                .map(drop),
        ] {
            match result {
                Err(OrchError::Conflict(message)) => {
                    assert!(message.contains("persistent volume"), "{message}")
                }
                other => panic!("expected a volume conflict, got {:?}", other.err()),
            }
        }
    }

    /// A caller picks a fork's child id, so it must not double as the id of
    /// the fork's snapshot: naming another tenant's snapshot id gets the same
    /// answer as any unused id and leaves that snapshot alone, and a retried
    /// fork still finds the snapshot bound to its child.
    #[test]
    fn a_fork_child_id_is_not_a_snapshot_id() {
        let (state, _writes) = test_state_with_durable_writer();
        let source = insert_running_vm(&state);
        let foreign = crate::api::tests::snapshot_fixture(&state, "tenant-b", false);
        let runtime = test_runtime();
        let fork = |child_id: Uuid| {
            runtime
                .block_on(snapshot_local_for_fork(&state, source, "test", child_id))
                .map(|outcome| outcome.path)
        };
        let unused = fork(Uuid::new_v4()).expect_err("no runtime to capture");
        let named_after_foreign = fork(foreign.snapshot_id).expect_err("no runtime to capture");
        assert_eq!(format!("{named_after_foreign:?}"), format!("{unused:?}"));
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_snapshot_by_id(foreign.snapshot_id)
                .unwrap(),
            Some(foreign)
        );

        let child = Uuid::new_v4();
        let mut bound = crate::api::tests::snapshot_fixture(&state, "test", true);
        bound.vm_id = source;
        bound.ephemeral_owner_vm_id = Some(child);
        state.store.lock().unwrap().insert_snapshot(&bound).unwrap();
        assert_eq!(fork(child).unwrap(), bound.path);
    }

    #[test]
    fn snapshot_delete_refuses_snapshots_something_still_needs() {
        let (state, _writes) = test_state_with_durable_writer();
        let now = Timestamp::now();
        let snapshot = |path: &str, ephemeral: Option<Uuid>| tarit_store::SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path: path.into(),
            overlay_path: None,
            host_id: state.config.host_id.clone(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("key-a".into()),
            vm_id: Uuid::new_v4(),
            ephemeral_owner_vm_id: ephemeral,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: None,
            rootfs_path: None,
            rootfs_read_only: None,
            cmdline: None,
            content_digest: None,
            size_bytes: Some(4096),
            allocated_bytes: None,
            created_at: now,
        };
        let wake = snapshot("/private/wake.ram", None);
        let forked = snapshot("/private/fork.ram", Some(Uuid::new_v4()));
        {
            let store = state.store.lock().unwrap();
            store.insert_snapshot(&wake).unwrap();
            store.insert_snapshot(&forked).unwrap();
            store
                .upsert_hibernation(&tarit_store::HibernationRecord {
                    vm_id: Uuid::new_v4(),
                    owner_key: "tenant-a".into(),
                    snapshot_path: wake.path.clone(),
                    created_at: now,
                    updated_at: now,
                })
                .unwrap();
        }
        let runtime = test_runtime();
        let delete = |tenant: &str, id: Uuid| {
            runtime.block_on(delete_snapshot_local(&state, Some(tenant), id))
        };

        assert!(matches!(
            delete("tenant-b", wake.snapshot_id),
            Err(OrchError::NotFound(_))
        ));
        assert!(matches!(
            delete("tenant-a", wake.snapshot_id),
            Err(OrchError::Conflict(message)) if message.contains("hibernated")
        ));
        assert!(matches!(
            delete("tenant-a", forked.snapshot_id),
            Err(OrchError::Conflict(_))
        ));
        assert!(matches!(
            delete("tenant-a", Uuid::new_v4()),
            Err(OrchError::NotFound(_))
        ));
        // Refused deletes leave every record in place.
        let store = state.store.lock().unwrap();
        assert!(store
            .get_snapshot_by_id(wake.snapshot_id)
            .unwrap()
            .is_some());
        assert!(store
            .get_snapshot_by_id(forked.snapshot_id)
            .unwrap()
            .is_some());
        drop(store);
        let listed = list_snapshots_local(&state, Some("tenant-a")).unwrap();
        assert_eq!(
            listed.iter().map(|s| s.snapshot_id).collect::<Vec<_>>(),
            vec![wake.snapshot_id],
            "fork-owned snapshots are not listed"
        );
        assert!(list_snapshots_local(&state, Some("tenant-b"))
            .unwrap()
            .is_empty());
    }

    /// The artifact sweep reads which files are referenced, and deletes files
    /// later. A replica published in between, or not yet recorded when it read,
    /// is not in its list.
    #[test]
    fn a_replica_published_during_an_artifact_sweep_keeps_its_files() {
        let hour = Duration::from_secs(3600);
        for sweep_takes in [Duration::ZERO, hour] {
            let root = PathBuf::from(format!("target/replica-sweep-{}", Uuid::new_v4()));
            let (state, _writes) =
                test_state_with_config(|config| config.socket_dir = root.clone());
            let read_references = || {
                let read_at = std::time::SystemTime::now();
                let snapshots = state.store.lock().unwrap().list_snapshots().unwrap();
                crate::artifact_references(read_at, &[], &snapshots)
            };
            let removed = |references| {
                let report = state.supervisor.sweep_owned_artifacts(references).unwrap();
                report.removed_files
            };
            let paths = |prefix: String| {
                ["ram", "ram.integrity", "cow"]
                    .map(|kind| root.join("snapshots").join(format!("{prefix}.{kind}")))
            };
            let grow_older = |paths: &[PathBuf; 3], by: Duration| {
                for path in paths {
                    let file = std::fs::File::open(path).unwrap();
                    let modified = file.metadata().unwrap().modified().unwrap();
                    file.set_modified(modified - by).unwrap();
                }
            };
            let id = Uuid::new_v4();
            let staging = paths(format!(".replica-stage-{id}"));
            let replica = paths(format!("replica-{id}-{}", Uuid::new_v4()));
            let abandoned = paths(format!("replica-{id}-{}", Uuid::new_v4()));
            for files in [&staging, &abandoned] {
                for path in files {
                    create_private_replica_file(path).unwrap();
                }
                grow_older(files, 24 * hour);
            }

            let before = read_references();
            publish_replica_files(&staging.iter().zip(&replica).collect::<Vec<_>>()).unwrap();
            let unrecorded = read_references();
            let snapshot = tarit_store::SnapshotRecord {
                snapshot_id: Uuid::new_v4(),
                path: replica[0].display().to_string(),
                overlay_path: Some(replica[2].display().to_string()),
                ..crate::api::tests::snapshot_fixture(&state, "tenant-a", false)
            };
            state
                .store
                .lock()
                .unwrap()
                .insert_snapshot(&snapshot)
                .unwrap();

            grow_older(&replica, sweep_takes);
            for (mut references, expected) in [(before, 3), (unrecorded, 0)] {
                references.read_at -= sweep_takes;
                assert_eq!(removed(references), expected);
                assert!(replica.iter().all(|path| path.exists()));
            }
            assert!(!abandoned.iter().any(|path| path.exists()));

            // A deletion that ends between the record and the files leaves
            // them to a later sweep.
            inject_lifecycle_fault(&state, LifecycleFault::CommitSync);
            test_runtime()
                .block_on(delete_snapshot_local(
                    &state,
                    Some("tenant-a"),
                    snapshot.snapshot_id,
                ))
                .unwrap_err();
            assert!(replica.iter().all(|path| path.exists()));
            grow_older(&replica, hour);
            assert_eq!(removed(read_references()), 3);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn stop_revalidates_a_terminal_record_after_waiting_for_another_delete() {
        let (state, _writes) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        state.vm_cache.write().unwrap().get_mut(&id).unwrap().status = VmStatus::Stopped;

        let error = test_runtime()
            .block_on(stop_local(&state, id))
            .expect_err("a completed concurrent delete must be terminal");
        assert!(matches!(error, OrchError::NotFound(_)));
    }

    #[test]
    fn live_egress_commits_only_after_apply_and_restores_on_apply_or_store_failure() {
        for failure in ["none", "apply", "persist", "restore"] {
            let (state, _) = test_state_with_durable_writer();
            let id = insert_running_vm(&state);
            let current = get_egress_policy_local(&state, id, "test").unwrap();
            let requested = vec!["1.1.1.1:443/tcp".to_owned()];
            let effective = std::cell::RefCell::new(current.allowlist.clone());
            let calls = std::cell::Cell::new(0);
            let result = apply_and_commit_egress(
                &current,
                &requested,
                true,
                |rules, _| {
                    let call = calls.get() + 1;
                    calls.set(call);
                    *effective.borrow_mut() = rules.to_vec();
                    if failure == "apply" && call == 1 || failure == "restore" && call == 2 {
                        return Err(OrchError::Internal("injected host failure".into()));
                    }
                    Ok(rules.len())
                },
                || {
                    // Real SQLite has not advanced while host application runs.
                    assert_eq!(
                        get_egress_policy_local(&state, id, "test")
                            .unwrap()
                            .revision,
                        1
                    );
                    assert_eq!(*effective.borrow(), requested);
                    if failure == "persist" || failure == "restore" {
                        return state
                            .store
                            .lock()
                            .unwrap()
                            .update_egress_policy("test", id, 0, &requested, true, Timestamp::now())
                            .map_err(crate::api::store_err);
                    }
                    state
                        .store
                        .lock()
                        .unwrap()
                        .update_egress_policy("test", id, 1, &requested, true, Timestamp::now())
                        .map_err(crate::api::store_err)
                },
            );
            let stored = get_egress_policy_local(&state, id, "test").unwrap();
            if failure == "none" {
                assert_eq!(result.unwrap().revision, 2);
                assert_eq!(stored.allowlist, requested);
                assert_eq!(calls.get(), 1);
            } else {
                let error = result.unwrap_err();
                assert_eq!(stored.revision, 1);
                assert_eq!(stored.allowlist, current.allowlist);
                assert_eq!(calls.get(), 2);
                if failure == "restore" {
                    assert!(error
                        .to_string()
                        .contains("restoring committed revision 1 also failed"));
                } else {
                    assert_eq!(*effective.borrow(), current.allowlist);
                }
            }
        }
    }

    #[test]
    fn live_egress_without_host_network_does_not_advance_persisted_policy() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        // A live runtime without host networking, so the request reaches
        // Supervisor::update_egress instead of stopping at the operation gate.
        state
            .supervisor
            .install_test_control_runtime(id, PathBuf::from("unused.sock"));
        let result = test_runtime().block_on(put_egress_policy_local(
            &state,
            id,
            "test",
            1,
            vec!["1.1.1.1:443".into()],
            true,
        ));
        // The host refused before touching any rule: a clean 400, not the
        // 500 "restoring committed revision ... also failed" of a restore.
        let error = result.unwrap_err();
        assert!(
            matches!(&error, OrchError::BadRequest(message) if message.contains("TARIT_ENABLE_NET")),
            "{error:?}"
        );
        assert_eq!(error.http_status(), 400);
        let stored = get_egress_policy_local(&state, id, "test").unwrap();
        assert_eq!(stored.revision, 1);
        assert!(stored.allowlist.is_empty());
    }

    #[test]
    fn a_failed_repair_of_a_damaged_policy_goes_back_to_blocking() {
        for damaged in [&["1.1.1.1", "10.0.0.0/99"][..], &["1.1.1.1", "a.example:0"]] {
            let current = EgressPolicyRecord {
                vm_id: Uuid::new_v4(),
                owner_key: "test".into(),
                revision: 2,
                allowlist: damaged.iter().map(ToString::to_string).collect(),
                allow_existing: true,
                created_at: Timestamp::now(),
                updated_at: Timestamp::now(),
            };
            let applied = std::cell::RefCell::new(Vec::new());
            apply_and_commit_egress(
                &current,
                &["8.8.8.8".to_owned()],
                true,
                |rules, existing| {
                    applied.borrow_mut().push((rules.to_vec(), existing));
                    Ok(rules.len())
                },
                || Err(OrchError::Internal("injected store failure".into())),
            )
            .unwrap_err();
            assert_eq!(
                *applied.borrow(),
                [(vec!["8.8.8.8".to_owned()], true), (vec![], false)]
            );
        }
    }

    #[test]
    fn live_egress_refused_before_host_apply_skips_restore() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        let current = get_egress_policy_local(&state, id, "test").unwrap();
        for refusal in [
            OrchError::BadRequest("no host networking".into()),
            OrchError::Conflict("the VM lost its network device".into()),
            OrchError::NotFound("allocation no longer active".into()),
        ] {
            let status = refusal.http_status();
            let refusal = std::cell::RefCell::new(Some(refusal));
            let calls = std::cell::Cell::new(0);
            let error = apply_and_commit_egress(
                &current,
                &["1.1.1.1:443/tcp".to_owned()],
                true,
                |_, _| {
                    calls.set(calls.get() + 1);
                    Err(refusal
                        .borrow_mut()
                        .take()
                        .unwrap_or_else(|| OrchError::BadRequest("refused again".into())))
                },
                || panic!("a refused policy must not be persisted"),
            )
            .unwrap_err();
            assert_eq!(calls.get(), 1, "no restore after a refusal");
            assert_eq!(error.http_status(), status);
            assert_ne!(status, 500);
        }
        assert_eq!(
            get_egress_policy_local(&state, id, "test")
                .unwrap()
                .revision,
            1
        );
    }

    #[test]
    fn hibernated_egress_policy_updates_without_a_live_network_and_uses_cas() {
        let (state, _) = test_state_with_durable_writer();
        let id = insert_running_vm(&state);
        {
            let mut cache = state.vm_cache.write().unwrap();
            cache.get_mut(&id).unwrap().status = VmStatus::Hibernated;
        }
        let runtime = test_runtime();
        let initial = get_egress_policy_local(&state, id, "test").unwrap();
        assert_eq!(initial.revision, 1);
        assert!(initial.allowlist.is_empty());

        let updated = runtime
            .block_on(put_egress_policy_local(
                &state,
                id,
                "test",
                1,
                vec!["10.1.2.3/8".into(), "1.1.1.1:443".into()],
                true,
            ))
            .unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(updated.allowlist, vec!["1.1.1.1:443/tcp", "10.0.0.0/8"]);
        assert!(updated.allow_existing);
        assert!(matches!(
            runtime.block_on(put_egress_policy_local(
                &state,
                id,
                "test",
                1,
                vec![],
                false,
            )),
            Err(OrchError::Conflict(_))
        ));
        assert!(matches!(
            runtime.block_on(put_egress_policy_local(
                &state,
                id,
                "test",
                2,
                vec!["169.254.169.254:80".into()],
                false,
            )),
            Err(OrchError::BadRequest(_))
        ));
        assert!(matches!(
            get_egress_policy_local(&state, id, "other-tenant"),
            Err(OrchError::Forbidden(_))
        ));
    }

    fn insert_hibernated_vm(state: &AppState, root: &Path) -> VmRecord {
        use sha2::Digest as _;

        let id = insert_running_vm(state);
        let record = {
            let mut cache = state.vm_cache.write().unwrap();
            let record = cache.get_mut(&id).unwrap();
            record.status = VmStatus::Hibernated;
            record.clone()
        };
        let now = Timestamp::now();
        std::fs::create_dir_all(root).unwrap();
        let snapshot_path = root.join("vm.snap");
        let header = [0_u8; 32];
        let memory = b"hibernated RAM image";
        std::fs::write(&snapshot_path, [&header[..], &memory[..]].concat()).unwrap();
        let manifest = tarit_proto::IntegrityManifest {
            chunk_size: tarit_proto::INTEGRITY_CHUNK_SIZE,
            artifacts: vec![
                tarit_proto::ArtifactIntegrity {
                    kind: tarit_proto::ArtifactKind::SnapshotMetadata,
                    len: header.len() as u64,
                    chunk_hashes: vec![sha2::Sha256::digest(header).into()],
                },
                tarit_proto::ArtifactIntegrity {
                    kind: tarit_proto::ArtifactKind::Ram,
                    len: memory.len() as u64,
                    chunk_hashes: vec![sha2::Sha256::digest(memory).into()],
                },
            ],
            working_set: Vec::new(),
        };
        let manifest_path = PathBuf::from(format!("{}.integrity", snapshot_path.display()));
        std::fs::write(&manifest_path, manifest.encode().unwrap()).unwrap();
        {
            let store = state.store.lock().unwrap();
            store.insert_vm(&record).unwrap();
            store
                .insert_snapshot(&tarit_store::SnapshotRecord {
                    snapshot_id: Uuid::new_v4(),
                    path: snapshot_path.display().to_string(),
                    overlay_path: None,
                    host_id: state.config.host_id.clone(),
                    owner_key: Some("test".into()),
                    api_key_id: None,
                    vm_id: id,
                    ephemeral_owner_vm_id: None,
                    memory_mib: Some(record.memory_mib),
                    vcpus: Some(record.vcpus),
                    kernel_path: Some(record.kernel_path.clone()),
                    rootfs_path: None,
                    rootfs_read_only: None,
                    cmdline: Some(record.cmdline.clone()),
                    content_digest: Some(image::sha256_regular_file(&manifest_path).unwrap()),
                    size_bytes: Some((header.len() + memory.len()) as u64),
                    allocated_bytes: None,
                    created_at: now,
                })
                .unwrap();
            store
                .upsert_hibernation(&tarit_store::HibernationRecord {
                    vm_id: id,
                    owner_key: "test".into(),
                    snapshot_path: snapshot_path.display().to_string(),
                    created_at: now,
                    updated_at: now,
                })
                .unwrap();
        }
        record
    }

    /// A VM whose saved state is damaged does not wake, and keeps all of it:
    /// once the state is whole again the VM can be woken after all.
    #[test]
    fn a_wake_refused_for_damaged_state_removes_nothing() {
        let (state, _writes) = test_state_with_durable_writer();
        let root = PathBuf::from(format!("target/hibernated-damage-{}", Uuid::new_v4()));
        let id = insert_hibernated_vm(&state, &root).id;
        let runtime = test_runtime();
        let ram = root.join("vm.snap");
        let manifest = root.join("vm.snap.integrity");
        for path in [&ram, &manifest] {
            let whole = std::fs::read(path).unwrap();
            for damaged in [Some(&whole[..whole.len() / 2]), None] {
                match damaged {
                    Some(bytes) => std::fs::write(path, bytes).unwrap(),
                    None => std::fs::remove_file(path).unwrap(),
                }
                let error = runtime
                    .block_on(resume_local(&state, id, "test"))
                    .expect_err("damaged state must not start");
                assert!(error.to_string().contains("snapshot"), "{error}");
                let kept = [&ram, &manifest].into_iter().filter(|kept| kept.exists());
                assert_eq!(kept.count(), if damaged.is_some() { 2 } else { 1 });
                assert_eq!(get_local(&state, id).unwrap().status, VmStatus::Hibernated);
                let store = state.store.lock().unwrap();
                assert_eq!(store.get_vm(id).unwrap().status, VmStatus::Hibernated);
                let binding = store.get_hibernation("test", id).unwrap();
                assert!(store
                    .get_snapshot(&binding.snapshot_path)
                    .unwrap()
                    .is_some());
            }
            std::fs::write(path, whole).unwrap();
        }
        let hibernation = state.store.lock().unwrap().get_hibernation("test", id);
        let snapshot =
            verify_snapshot_access(&state, &hibernation.unwrap().snapshot_path, Some("test"))
                .unwrap();
        crate::supervisor::verify_snapshot_integrity(&snapshot).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Owned files for `snapshot`, so that removing them can be seen.
    fn write_snapshot_files(
        state: &AppState,
        snapshot: &tarit_store::SnapshotRecord,
    ) -> [PathBuf; 2] {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = state.config.socket_dir.join("snapshots");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let files = [
            PathBuf::from(&snapshot.path),
            PathBuf::from(format!("{}.integrity", snapshot.path)),
        ];
        for file in &files {
            std::fs::write(file, b"state").unwrap();
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        files
    }

    /// Whether `run` put the store's commits on disk.
    fn syncs(state: &AppState, run: impl FnOnce()) -> bool {
        inject_lifecycle_fault(state, LifecycleFault::CommitSync);
        run();
        !take_lifecycle_fault(state, LifecycleFault::CommitSync)
    }

    /// A host reset must not find a VM asleep without the files it wakes from.
    #[test]
    fn a_wake_image_is_removed_only_once_the_wake_is_on_disk() {
        let (state, _writes) = test_state_with_durable_writer();
        let runtime = test_runtime();
        let id = insert_running_vm(&state);
        let mut image = crate::api::tests::snapshot_fixture(&state, "test", false);
        let store = || state.store.lock().unwrap();
        store().delete_snapshot(&image.path).unwrap();
        image.vm_id = id;
        image.ephemeral_owner_vm_id = Some(id);
        store().insert_snapshot(&image).unwrap();
        let files = write_snapshot_files(&state, &image);
        let use_vm = || {
            runtime
                .block_on(ensure_active_local_for_owner(&state, id, "test"))
                .unwrap()
        };

        // The sync fails: the VM can be used, and its next use tries again.
        assert!(syncs(&state, || {
            use_vm();
        }));
        assert!(files.iter().all(|file| file.exists()));
        assert!(store().get_snapshot(&image.path).unwrap().is_some());
        use_vm();
        assert!(!files.iter().any(|file| file.exists()));
        assert!(store().get_snapshot(&image.path).unwrap().is_none());
        // Nothing is left to remove: using the VM does not sync.
        assert!(!syncs(&state, || {
            use_vm();
        }));
    }

    #[test]
    fn a_snapshot_that_cannot_be_put_on_disk_is_discarded_alone() {
        let (state, _writes) = test_state_with_durable_writer();
        let runtime = test_runtime();
        let id = insert_running_vm(&state);
        let vm = get_local(&state, id).unwrap();
        let take = |name: &str| {
            let snapshot = crate::api::tests::snapshot_fixture(&state, "test", false);
            let files = write_snapshot_files(&state, &snapshot);
            let parent = state
                .store
                .lock()
                .unwrap()
                .record_snapshot_lineage(
                    "test",
                    id,
                    snapshot.snapshot_id,
                    Some(name),
                    Timestamp::now(),
                )
                .unwrap();
            let node = SnapshotNode {
                snapshot,
                parent_snapshot_id: parent,
                name: Some(name.into()),
            };
            (
                files,
                runtime.block_on(keep_snapshot_local(&state, "test", node)),
            )
        };
        let (kept_files, kept) = take("kept");
        let kept = kept.unwrap().snapshot.snapshot_id;

        inject_lifecycle_fault(&state, LifecycleFault::CommitSync);
        let (lost_files, lost) = take("lost");
        assert!(matches!(lost, Err(OrchError::Internal(_))), "{lost:?}");
        assert!(!lost_files.iter().any(|file| file.exists()));
        assert!(kept_files.iter().all(|file| file.exists()));
        let listed = list_snapshots_local(&state, Some("test")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].snapshot_id, kept);
        assert_eq!(snapshot_head_local(&state, &vm).unwrap(), Some(kept));

        // A deleted one leaves its files until that is on disk.
        let delete = || runtime.block_on(delete_snapshot_local(&state, Some("test"), kept));
        assert!(syncs(&state, || assert!(delete().is_err())));
        assert!(kept_files.iter().all(|file| file.exists()));
        assert!(list_snapshots_local(&state, Some("test"))
            .unwrap()
            .is_empty());
        for file in kept_files {
            std::fs::remove_file(file).unwrap();
        }
    }

    /// Deleting a VM waits for the disk only when a host reset could bring it
    /// back able to run, and a batch fork's own snapshot never does.
    #[test]
    fn only_the_delete_of_a_sleeping_vm_waits_for_the_disk() {
        let (state, writes) = test_state_with_durable_writer();
        // No queue: records are stored by the request itself.
        drop(writes);
        let runtime = test_runtime();
        let root = PathBuf::from(format!("target/deleted-asleep-{}", Uuid::new_v4()));
        let asleep = insert_hibernated_vm(&state, &root).id;
        assert!(syncs(&state, || {
            let error = runtime.block_on(stop_local(&state, asleep)).unwrap_err();
            assert!(error.to_string().contains("sync"), "{error}");
        }));
        assert_eq!(vm_get(&state, asleep).unwrap().status, VmStatus::Stopped);
        std::fs::remove_dir_all(root).unwrap();

        let running = insert_running_vm(&state);
        assert!(!syncs(&state, || runtime
            .block_on(stop_local(&state, running))
            .unwrap()));

        let capture = crate::api::tests::snapshot_fixture(&state, "test", false);
        let files = write_snapshot_files(&state, &capture);
        assert!(!syncs(&state, || runtime
            .block_on(discard_snapshot_local(&state, "test", capture.snapshot_id))
            .unwrap()));
        assert!(!files.iter().any(|file| file.exists()));
    }

    #[test]
    fn failed_hibernated_wake_releases_its_boot_reservation() {
        let (state, _writes) = test_state_with_durable_writer();
        let root = PathBuf::from(format!("target/hibernated-wake-failure-{}", Uuid::new_v4()));
        let id = insert_hibernated_vm(&state, &root).id;
        let now = Timestamp::now();
        let volume = tarit_types::VolumeRecord {
            id: Uuid::new_v4(),
            owner_key: "test".into(),
            name: "data".into(),
            provider: "local_block".into(),
            storage_class: tarit_types::VolumeStorageClass::Block,
            size_bytes: 4 * 1024 * 1024,
            status: tarit_types::VolumeStatus::Available,
            capabilities: tarit_types::VolumeCapabilities {
                read_only_many: true,
                read_write_once: true,
                read_write_many: false,
                snapshots: false,
                clones: false,
            },
            host_id: Some(state.config.host_id.clone()),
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
        {
            let store = state.store.lock().unwrap();
            store.insert_volume(&volume).unwrap();
            // The attached volume has no backing device, so runtime preparation
            // fails after the wake has reserved scheduler capacity.
            store
                .bind_vm_volumes(
                    &[VmVolumeAttachmentRecord {
                        vm_id: id,
                        volume_id: volume.id,
                        device_index: 0,
                        owner_key: "test".into(),
                        mode: VolumeAttachmentMode::ReadWrite,
                        volume_generation: volume.generation,
                        created_at: now,
                        backing_key: None,
                    }],
                    true,
                )
                .unwrap();
        }

        let runtime = test_runtime();
        for attempt in 0..2 {
            let error = runtime
                .block_on(resume_local(&state, id, "test"))
                .expect_err("a wake with an unprepared volume must fail");
            assert!(
                matches!(error, OrchError::Internal(_)),
                "wake attempt {attempt} must fail in runtime preparation, not on a leaked reservation: {error}"
            );
            assert!(!state.scheduler.is_reserved(id));
            assert!(!state.supervisor.has_retained_boot(id));
        }
        assert_eq!(vm_get(&state, id).unwrap().status, VmStatus::Hibernated);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn drop_share_during_restore(fail_first: bool) {
        let root = PathBuf::from(format!("target/wake-{}", Uuid::new_v4()));
        // PeerClient constructs a blocking reqwest client outside the daemon runtime.
        let (state, _) = test_state_with_config(|config| {
            config.socket_dir = root.clone();
            config.vmm_bin =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wake_vmm.py");
            config.share_domain = Some("shares.test".into());
        });
        let vm = insert_hibernated_vm(&state, &root);
        test_runtime().block_on(async {
            tokio::time::timeout(
                Duration::from_secs(15),
                exercise_share_disconnect(&state, &vm, fail_first),
            )
            .await
            .expect("disconnected wake and teardown timed out");
        });
        std::fs::remove_dir_all(root).unwrap();
    }

    async fn exercise_share_disconnect(state: &AppState, vm: &VmRecord, fail_first: bool) {
        use axum::{body::Body, http::Request};
        use tokio::{io::AsyncWriteExt, net::UnixListener};
        use tower::ServiceExt as _;

        let id = vm.id;
        let repair = UnixListener::bind(state.config.socket_dir.join("repair.sock")).unwrap();
        let share = tarit_types::ShareRecord {
            id: Uuid::new_v4(),
            slug: "test-wake".into(),
            owner_key: "test".into(),
            vm_id: id,
            guest_port: 80,
            visibility: tarit_types::ShareVisibility::Public,
            token_version: 0,
            revoked_at: None,
            created_at: vm.created_at,
            updated_at: vm.created_at,
        };
        state.shares.insert(&share).await.unwrap();
        let request = Request::builder()
            .uri("/")
            .header("host", "test-wake.shares.test")
            .body(Body::empty())
            .unwrap();
        let mut response = Box::pin(crate::share_gateway::router(state.clone()).oneshot(request));
        let (mut first, _) = tokio::select! {
            response = &mut response => panic!("share returned before restore: {response:?}"),
            connection = repair.accept() => connection.unwrap(),
        };
        assert!(state.scheduler.is_reserved(id));
        drop(response);
        assert!(state.supervisor.has_owned_task(id));
        first
            .write_all(if fail_first { b"-" } else { b"+" })
            .await
            .unwrap();
        // Waiting for the gate does not trigger a second wake.
        drop(activation_gate(state, id).unwrap().lock_owned().await);
        assert!(!state.supervisor.has_owned_task(id));
        assert!(!state.supervisor.has_retained_boot(id));
        if fail_first {
            assert!(!state.scheduler.is_reserved(id));
            assert!(!state.supervisor.is_running(id));
            assert_eq!(get_local(state, id).unwrap().status, VmStatus::Hibernated);
            assert!(state
                .store
                .lock()
                .unwrap()
                .get_hibernation("test", id)
                .is_ok());
            let retry = resume_local(state, id, "test");
            let acknowledge = async {
                let (mut next, _) = repair.accept().await.unwrap();
                next.write_all(b"+").await.unwrap();
            };
            let (record, ()) = tokio::join!(retry, acknowledge);
            assert_eq!(record.unwrap().status, VmStatus::Running);
        }
        assert!(state.supervisor.is_running(id));
        assert_eq!(get_local(state, id).unwrap().status, VmStatus::Running);
        {
            let store = state.store.lock().unwrap();
            assert_eq!(store.get_vm(id).unwrap().status, VmStatus::Running);
            assert!(store.get_hibernation("test", id).is_err());
        }
        let (code, stdout, ..) = exec_local(state, "test", vm, "probe".into(), 1000, None)
            .await
            .unwrap();
        assert_eq!((code, stdout.as_str()), (0, "probe"));
        stop_local(state, id).await.unwrap();
    }

    #[test]
    fn disconnected_share_wake_publishes_reachable_vm() {
        drop_share_during_restore(false);
    }

    #[test]
    fn disconnected_failed_share_wake_releases_reservation_for_retry() {
        drop_share_during_restore(true);
    }

    /// A peer restore names its destination id. When that id already belongs
    /// to a VM (here another tenant's), the restore fails and its cleanup must
    /// leave that VM exactly as it was: a hibernated VM keeps its record and
    /// wake image, a running one its record, lifecycle and reservation.
    #[test]
    fn a_restore_onto_an_existing_vm_id_fails_without_touching_that_vm() {
        use sha2::Digest as _;

        let (state, writes) = test_state_with_durable_writer();
        drop(writes);
        let root = PathBuf::from(format!("target/restore-id-collision-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let snapshot_path = root.join("tenant-a.snap");
        let header = [0_u8; 32];
        let memory = b"tenant-a RAM image";
        std::fs::write(&snapshot_path, [&header[..], &memory[..]].concat()).unwrap();
        let manifest = tarit_proto::IntegrityManifest {
            chunk_size: tarit_proto::INTEGRITY_CHUNK_SIZE,
            artifacts: vec![
                tarit_proto::ArtifactIntegrity {
                    kind: tarit_proto::ArtifactKind::SnapshotMetadata,
                    len: header.len() as u64,
                    chunk_hashes: vec![sha2::Sha256::digest(header).into()],
                },
                tarit_proto::ArtifactIntegrity {
                    kind: tarit_proto::ArtifactKind::Ram,
                    len: memory.len() as u64,
                    chunk_hashes: vec![sha2::Sha256::digest(memory).into()],
                },
            ],
            working_set: Vec::new(),
        };
        let manifest_path = PathBuf::from(format!("{}.integrity", snapshot_path.display()));
        std::fs::write(&manifest_path, manifest.encode().unwrap()).unwrap();
        let now = Timestamp::now();
        let snapshot = |path: String, owner: &str, vm_id: Uuid| tarit_store::SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            path,
            overlay_path: None,
            host_id: state.config.host_id.clone(),
            owner_key: Some(owner.into()),
            api_key_id: None,
            vm_id,
            ephemeral_owner_vm_id: None,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some("kernel".into()),
            rootfs_path: None,
            rootfs_read_only: None,
            cmdline: Some("console=ttyS0".into()),
            content_digest: Some(image::sha256_regular_file(&manifest_path).unwrap()),
            size_bytes: Some((header.len() + memory.len()) as u64),
            allocated_bytes: None,
            created_at: now,
        };
        state
            .store
            .lock()
            .unwrap()
            .insert_snapshot(&snapshot(
                snapshot_path.display().to_string(),
                "tenant-a",
                Uuid::new_v4(),
            ))
            .unwrap();

        // Tenant B's VMs, one hibernated on a wake image and one running.
        let victim = |status: VmStatus| {
            let id = insert_running_vm(&state);
            let mut cache = state.vm_cache.write().unwrap();
            let record = cache.get_mut(&id).unwrap();
            record.owner_key = Some("tenant-b".into());
            record.status = status;
            record.revision = 2;
            record.created_at = now - time::SignedDuration::minutes(5);
            let record = record.clone();
            state.store.lock().unwrap().insert_vm(&record).unwrap();
            record
        };
        let hibernated = victim(VmStatus::Hibernated);
        let wake_path = root.join("tenant-b-wake.snap").display().to_string();
        {
            let store = state.store.lock().unwrap();
            store
                .insert_snapshot(&snapshot(wake_path.clone(), "tenant-b", hibernated.id))
                .unwrap();
            store
                .upsert_hibernation(&tarit_store::HibernationRecord {
                    vm_id: hibernated.id,
                    owner_key: "tenant-b".into(),
                    snapshot_path: wake_path.clone(),
                    created_at: now,
                    updated_at: now,
                })
                .unwrap();
        }
        let running = victim(VmStatus::Running);
        set_lifecycle_state(
            &state,
            running.id,
            LifecycleState::Running {
                record: running.clone(),
            },
        )
        .unwrap();
        state.supervisor.reserve_existing_for_test(running.id);

        let runtime = test_runtime();
        for victim in [&hibernated, &running] {
            runtime
                .block_on(restore_local_with_target(
                    &state,
                    &snapshot_path.display().to_string(),
                    Some(victim.id),
                    Some("tenant-a".into()),
                    Some("key-a".into()),
                    None,
                ))
                .expect_err("a restore onto a taken id must fail");
            assert_eq!(&vm_get(&state, victim.id).unwrap(), victim);
            assert_eq!(
                &state.store.lock().unwrap().get_vm(victim.id).unwrap(),
                victim
            );
        }
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_hibernation("tenant-b", hibernated.id)
                .unwrap()
                .snapshot_path,
            wake_path,
            "the hibernated VM keeps its wake image"
        );
        assert!(lifecycle_state(&state, hibernated.id).unwrap().is_none());
        assert!(matches!(
            lifecycle_state(&state, running.id).unwrap(),
            Some(LifecycleState::Running { record }) if record == running
        ));
        assert!(state.scheduler.is_reserved(running.id));
        assert!(!state.scheduler.is_reserved(hibernated.id));

        // A deleted VM leaves the cache before its durable record is pruned;
        // its id is still taken, and the refused restore leaves no record.
        let deleted = victim(VmStatus::Stopped);
        state.vm_cache.write().unwrap().remove(&deleted.id);
        runtime
            .block_on(restore_local_with_target(
                &state,
                &snapshot_path.display().to_string(),
                Some(deleted.id),
                Some("tenant-a".into()),
                Some("key-a".into()),
                None,
            ))
            .expect_err("a restore onto a retained id must fail");
        assert!(vm_get(&state, deleted.id).is_err());
        assert!(lifecycle_state(&state, deleted.id).unwrap().is_none());
        assert_eq!(
            state.store.lock().unwrap().get_vm(deleted.id).unwrap(),
            deleted
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The pool class of the tests below: 1 vCPU/256 MiB, with this egress.
    fn class_with_egress(egress: &[&str]) -> crate::config::WarmClass {
        crate::config::WarmClass {
            egress: crate::egress_names::normalize_declared(&strings(egress)).unwrap(),
            ..crate::config::WarmClass::learned(1, 256, None, 1, None)
        }
    }

    fn strings(entries: &[&str]) -> Vec<String> {
        entries.iter().map(|entry| entry.to_string()).collect()
    }

    fn create_with_egress(egress: serde_json::Value) -> CreateVmRequest {
        let mut request = serde_json::json!({
            "owner_key": "test", "memory_mib": 256, "vcpus": 1
        });
        if !egress.is_null() {
            request["egress"] = egress;
        }
        serde_json::from_value(request).unwrap()
    }

    /// A node on the fake network host, whose durable writes are stored.
    fn networked_state(
        host: &crate::net::fake_host::FakeHost,
        class: &crate::config::WarmClass,
        runtime: &tokio::runtime::Runtime,
    ) -> AppState {
        let (state, mut writes) = test_state_with_config(|config| {
            config.enable_net = true;
            config.net_state_path = host.state_path();
            config.max_vms = 16;
            config.max_vcpus = 16;
            config.max_memory_mib = 16 * 256;
            config.warm_pool.enabled = true;
            config.warm_pool.classes = vec![class.clone()];
        });
        let store = Arc::clone(&state.store);
        runtime.spawn(async move {
            while let Some(write) = writes.recv().await {
                if let StoreWrite::VmDurable(record, completion) = write {
                    let stored = store.lock().unwrap().insert_vm(&record);
                    let _ = completion.send(stored.map_err(crate::api::store_err));
                }
            }
        });
        state
    }

    /// Everything an API caller sees of a VM's policy, without what differs
    /// between any two VMs.
    fn policy_of(state: &AppState, id: Uuid) -> (u64, Vec<String>, bool) {
        let policy = get_egress_policy_local(state, id, "test").unwrap();
        (policy.revision, policy.allowlist, policy.allow_existing)
    }

    #[test]
    fn a_create_finds_the_egress_of_its_warm_class_in_force() {
        create_finds_the_egress_of_its_class(&["0.0.0.0/0"], &["0.0.0.0/0"]);
        create_finds_the_egress_of_its_class(
            &["203.0.113.0/24", "198.51.100.10:443"],
            &["198.51.100.10:443", "203.0.113.0/24", "198.51.100.10:443"],
        );
    }

    fn create_finds_the_egress_of_its_class(class: &[&str], create: &[&str]) {
        let host = crate::net::fake_host::FakeHost::new();
        let runtime = test_runtime();
        let class = class_with_egress(class);
        let state = networked_state(&host, &class, &runtime);
        runtime.block_on(async {
            let create = create_with_egress(serde_json::json!({ "allowlist": create }));

            // The same create without a class list, as the reference.
            let plain = class_with_egress(&[]);
            let reference = state.supervisor.refill_for_test(plain).await.unwrap();
            host.clear_log();
            assert_eq!(create_local(&state, &create).await.unwrap().id, reference);
            assert!(host.count("nft -f") > 0);

            let waiting = state.supervisor.refill_for_test(class).await.unwrap();
            host.clear_log();
            let record = create_local(&state, &create).await.unwrap();
            assert_eq!(record.id, waiting);
            assert_eq!(record.startup_path, Some(VmStartupPath::Warm));
            for command in ["nft", "ip", "conntrack"] {
                assert_eq!(host.count(command), 0, "the create ran {command}");
            }

            // To the API and on the host it is the same VM.
            assert_eq!(policy_of(&state, waiting), policy_of(&state, reference));
            assert_eq!(policy_of(&state, waiting).0, 2);
            let applied = |id| {
                let policy = state.supervisor.applied_egress(id);
                assert!(policy.is_some());
                policy
            };
            assert_eq!(applied(waiting), applied(reference));
            assert_eq!(host.rules_of(waiting).len(), host.rules_of(reference).len());

            // It is the tenant's to change, from the revision it reads.
            let changed =
                put_egress_policy_local(&state, waiting, "test", 2, strings(&["192.0.2.7"]), false)
                    .await
                    .unwrap();
            assert_eq!(changed.revision, 3);
            assert!(state
                .supervisor
                .enforces_for_test(waiting, &changed.allowlist));
        });
        state.supervisor.stop_all().unwrap();
    }

    #[test]
    fn a_warm_vm_is_cut_back_to_its_create_before_it_is_handed_over() {
        let class_list = ["203.0.113.0/24"];
        let normalized = |entries: &[String]| crate::egress_names::normalize_declared(entries);
        let other = normalized(&strings(&["198.51.100.10:443"])).unwrap();
        for (egress, at_handover, revision) in [
            (serde_json::Value::Null, vec![], 1),
            (serde_json::json!({ "allowlist": [] }), vec![], 2),
            (
                serde_json::json!({ "allowlist": ["198.51.100.10:443"] }),
                other.clone(),
                2,
            ),
            // These are set once the VM runs, as without a class list.
            (
                serde_json::json!({ "allowlist": ["203.0.113.0/24"], "allow_existing": true }),
                vec![],
                2,
            ),
            (
                serde_json::json!({ "allowlist": ["no-such-host.invalid:443"] }),
                vec![],
                2,
            ),
        ] {
            let host = crate::net::fake_host::FakeHost::new();
            let runtime = test_runtime();
            let class = class_with_egress(&class_list);
            let state = networked_state(&host, &class, &runtime);
            runtime.block_on(async {
                let id = state
                    .supervisor
                    .refill_for_test(class.clone())
                    .await
                    .unwrap();
                assert!(state.supervisor.enforces_for_test(id, &class.egress));

                let create = create_with_egress(egress.clone());
                let publication = pause_lifecycle(&state, LifecyclePause::Fleet);
                let request = tokio::spawn({
                    let state = state.clone();
                    let create = create.clone();
                    async move { create_local(&state, &create).await }
                });
                publication.entered.notified().await;
                assert!(
                    state.supervisor.enforces_for_test(id, &at_handover),
                    "{egress}"
                );
                assert!(!host.rules_of(id).concat().contains("203.0.113.0"));
                publication.release.notify_one();

                assert_eq!(request.await.unwrap().unwrap().id, id);
                let requested = create.egress.unwrap_or(EgressUpdateRequest {
                    allowlist: Vec::new(),
                    allow_existing: false,
                });
                assert_eq!(
                    policy_of(&state, id),
                    (
                        revision,
                        normalized(&requested.allowlist).unwrap(),
                        requested.allow_existing
                    ),
                    "{egress}"
                );
            });
            state.supervisor.stop_all().unwrap();
        }
    }

    #[test]
    fn a_claim_leaves_the_network_of_a_class_without_egress_alone() {
        let host = crate::net::fake_host::FakeHost::new();
        let runtime = test_runtime();
        let class = class_with_egress(&[]);
        let state = networked_state(&host, &class, &runtime);
        runtime.block_on(async {
            for contained in [false, true] {
                let id = state
                    .supervisor
                    .refill_for_test(class.clone())
                    .await
                    .unwrap();
                if contained {
                    state.supervisor.contain_for_test(id);
                }
                // Nothing on the host can be changed, and nothing has to be.
                host.fail("nft");
                host.clear_log();
                let create = create_with_egress(serde_json::Value::Null);
                assert_eq!(create_local(&state, &create).await.unwrap().id, id);
                for command in ["nft", "ip", "conntrack"] {
                    assert_eq!(host.count(command), 0, "the create ran {command}");
                }
                host.heal();
                assert_eq!(policy_of(&state, id), (1, Vec::new(), false));
            }
        });
        state.supervisor.stop_all().unwrap();
    }

    #[test]
    fn a_warm_vm_whose_egress_cannot_be_replaced_is_never_handed_over() {
        let host = crate::net::fake_host::FakeHost::new();
        let runtime = test_runtime();
        let class = class_with_egress(&["203.0.113.0/24"]);
        let state = networked_state(&host, &class, &runtime);
        runtime.block_on(async {
            // One that cannot be given its class's list is not parked.
            host.fail("203.0.113.0");
            state
                .supervisor
                .refill_for_test(class.clone())
                .await
                .unwrap_err();
            let shape = VmSpawnConfig::from_warm_class(&state.config, &class);
            assert_eq!(state.supervisor.warm_count(&shape), 0);
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 0);
            host.heal();

            let id = state.supervisor.refill_for_test(class).await.unwrap();
            let tap = state.supervisor.network_for_test(id).unwrap().tap;
            assert_eq!(host.tap(&tap).as_deref(), Some("up"));
            host.fail("nft");
            let create = create_with_egress(serde_json::Value::Null);
            create_local(&state, &create).await.unwrap_err();
            assert_ne!(host.tap(&tap).as_deref(), Some("up"));
            assert!(!state.supervisor.is_running(id));
            assert_eq!(state.supervisor.warm_count(&shape), 0);
            assert!(state.store.lock().unwrap().list_vms().unwrap().is_empty());

            host.heal();
            let supervisor = Arc::clone(&state.supervisor);
            tokio::task::spawn_blocking(move || supervisor.scan_for_exited_processes())
                .await
                .unwrap();
            assert!(host.rules_of(id).is_empty());
            assert_eq!(state.scheduler.local_capacity(1, 1).sandbox_count, 0);
        });
    }

    #[test]
    fn a_failed_registration_leaves_no_record_and_keeps_the_warm_vm() {
        let host = crate::net::fake_host::FakeHost::new();
        let runtime = test_runtime();
        let class = class_with_egress(&["203.0.113.0/24"]);
        let state = networked_state(&host, &class, &runtime);
        runtime.block_on(async {
            let id = state.supervisor.refill_for_test(class).await.unwrap();
            let create = create_with_egress(serde_json::json!({ "allowlist": ["203.0.113.0/24"] }));
            for fault in [LifecycleFault::FleetClaim, LifecycleFault::EgressPolicy] {
                inject_lifecycle_fault(&state, fault);
                create_local(&state, &create).await.unwrap_err();
                assert!(!take_lifecycle_fault(&state, fault), "{fault:?}");
                let store = state.store.lock().unwrap();
                assert!(store.list_vms().unwrap().is_empty(), "{fault:?}");
                assert!(store.read_egress_policy("test", id).unwrap().is_none());
                assert!(store.list_create_operations().unwrap().is_empty());
            }

            // The VM is still the pool's, and serves the next create.
            assert_eq!(create_local(&state, &create).await.unwrap().id, id);
            assert_eq!(policy_of(&state, id).0, 2);
        });
        state.supervisor.stop_all().unwrap();
    }

    /// A pooled VM whose journal entry could not be removed must not serve a
    /// later create: the next start removes the VM of every entry it finds.
    #[test]
    fn a_warm_vm_with_a_stale_journal_entry_serves_no_later_create() {
        let host = crate::net::fake_host::FakeHost::new();
        let runtime = test_runtime();
        let class = class_with_egress(&[]);
        let state = networked_state(&host, &class, &runtime);
        let stale = runtime.block_on(async {
            let stale = state
                .supervisor
                .refill_for_test(class.clone())
                .await
                .unwrap();
            // Only a create with settings journals its VM.
            let plain = create_with_egress(serde_json::Value::Null);
            let labelled = CreateVmRequest {
                labels: [("a".to_string(), "b".to_string())].into(),
                ..plain.clone()
            };
            inject_lifecycle_fault(&state, LifecycleFault::FleetClaim);
            inject_lifecycle_fault(&state, LifecycleFault::JournalClear);
            create_local(&state, &labelled).await.unwrap_err();
            assert!(state.lifecycle_faults.lock().unwrap().is_empty());
            let journal = || state.store.lock().unwrap().list_create_operations();
            assert_eq!(journal().unwrap(), [stale]);

            let fresh = state.supervisor.refill_for_test(class).await.unwrap();
            let served = create_local(&state, &plain).await.unwrap().id;
            assert_eq!(served, fresh, "the create was given the stale entry's VM");

            // Nor may a caller choose the id while the entry is there.
            let reserve = || {
                let expiry = Timestamp::now() + time::SignedDuration::minutes(1);
                let store = state.store.lock().unwrap();
                store.reserve_vm_quota("test", stale, usize::MAX, expiry)
            };
            let refused = tarit_store::VmQuotaReservationOutcome::IdConflict;
            assert_eq!(reserve().unwrap(), refused);
            let now = Timestamp::now();
            let fork = tarit_types::ForkOperationRecord {
                child_vm_id: stale,
                source_vm_id: served,
                owner_key: "test".into(),
                source_host_id: state.config.host_id.clone(),
                target_host_id: state.config.host_id.clone(),
                target_boot_session_id: None,
                status: tarit_types::ForkOperationStatus::Preparing,
                child_created_at: None,
                created_at: now,
                updated_at: now,
            };
            let forked = state
                .store
                .lock()
                .unwrap()
                .claim_fork_operation(&fork, usize::MAX, now);
            assert!(matches!(forked, Err(tarit_store::StoreError::Conflict(_))));

            // The next start removes the entry and no VM.
            remove_interrupted_setups(&state).await.unwrap();
            assert!(journal().unwrap().is_empty());
            assert_ne!(reserve().unwrap(), refused);
            assert_eq!(vm_get(&state, served).unwrap().status, VmStatus::Running);
            stale
        });
        state.supervisor.scan_for_exited_processes();
        assert!(
            state.supervisor.network_for_test(stale).is_none(),
            "the exit scan left the retired VM"
        );
        state.supervisor.stop_all().unwrap();
    }

    /// A create sent to the API: its status, `Retry-After` and body.
    async fn post_create(
        state: &AppState,
        body: serde_json::Value,
    ) -> (u16, Option<String>, serde_json::Value) {
        let app = crate::api::router(state.clone());
        let answer = crate::api::tests::request_json(app, "POST", "/v1/vms", "test-key", body);
        let answer = answer.await;
        let status = answer.status().as_u16();
        let retry = answer.headers().get("retry-after");
        let retry = retry.map(|value| value.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let text = || serde_json::Value::from(String::from_utf8_lossy(&body).into_owned());
        let body = serde_json::from_slice(&body).unwrap_or_else(|_| text());
        (status, retry, body)
    }

    /// A node with a pool of one class (1 vCPU, 256 MiB), whose writes,
    /// audit records included, are stored. An on-demand restore would succeed
    /// and a cold boot would fail.
    fn warm_only_node(
        runtime: &tokio::runtime::Runtime,
        configure: impl FnOnce(&mut Config),
    ) -> AppState {
        let (state, mut writes) = test_state_with_config(|config| {
            config.vmm_bin = PathBuf::from("target/never-created/vmm");
            (config.max_vms, config.max_vcpus) = (32, 32);
            config.max_memory_mib = 32 * 256;
            config.warm_pool.enabled = true;
            config.warm_pool.classes = vec![class_with_egress(&[])];
            config.admission_timeout_ms = 30_000;
            configure(config);
        });
        let (store, metrics) = (Arc::clone(&state.store), state.metrics.clone());
        runtime.spawn(async move {
            while let Some(write) = writes.recv().await {
                crate::write_store_batch(&store, &metrics, vec![write]);
            }
        });
        inject_lifecycle_fault(&state, LifecycleFault::OnDemandRestored);
        state
    }

    /// What a node holds after `created` creates were served and any number
    /// refused: that many VMs, and no trace of the others.
    async fn assert_only_created(state: &AppState, created: usize, parked: usize, what: &str) {
        // Audit records are written behind the answers: wait for those of the
        // served creates, then a little for any that should not come.
        let audited = || {
            let store = state.store.lock().unwrap();
            store.list_unsent_audit(100).unwrap().len()
        };
        for _ in 0..500 {
            if audited() >= created {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let metrics = crate::api::tests::request_json(
            crate::api::router(state.clone()),
            "GET",
            "/metrics",
            "test-key",
            serde_json::json!({}),
        );
        let metrics = axum::body::to_bytes(metrics.await.into_body(), 1 << 22).await;
        let metrics = String::from_utf8(metrics.unwrap().to_vec()).unwrap();
        for line in [
            format!("taritd_vm_create_total {created}"),
            "taritd_vm_create_errors_total 0".into(),
        ] {
            assert!(metrics.lines().any(|had| had == line), "{what}: {line}");
        }
        assert_eq!(state.supervisor.warm_spawn_attempts_for_test(), 0, "{what}");
        assert!(
            take_lifecycle_fault(state, LifecycleFault::OnDemandRestored),
            "{what}: a create restored a VM into the pool"
        );
        inject_lifecycle_fault(state, LifecycleFault::OnDemandRestored);
        assert!(
            state
                .supervisor
                .learned_warm_classes(Duration::MAX)
                .is_empty(),
            "{what}: learned a class"
        );
        assert_eq!(
            state.scheduler.local_capacity(1, 1).sandbox_count,
            created + parked,
            "{what}: slots"
        );
        let store = state.store.lock().unwrap();
        let vms = store.list_vms().unwrap();
        assert_eq!(vms.len(), created, "{what}");
        assert!(vms.iter().all(|vm| vm.status == VmStatus::Running));
        assert!(store.list_create_operations().unwrap().is_empty(), "{what}");
        let audit = store.list_unsent_audit(100).unwrap();
        assert_eq!(audit.len(), created, "{what}: {audit:?}");
        assert!(audit.iter().all(|record| record.outcome == "ok"));
        let events = store.list_vm_events(None, None, 0, 1000).unwrap();
        assert!(
            events
                .iter()
                .all(|event| vms.iter().any(|vm| vm.id == event.vm_id)),
            "{what}: {events:?}"
        );
        // No quota is held beyond the VMs.
        let expiry = Timestamp::now() + time::SignedDuration::milliseconds(1);
        let free = store.reserve_vm_quota("test", Uuid::new_v4(), created + 1, expiry);
        assert_eq!(
            free.unwrap(),
            tarit_store::VmQuotaReservationOutcome::Reserved,
            "{what}"
        );
    }

    #[test]
    fn a_warm_only_create_that_the_pool_cannot_serve_is_refused_and_leaves_nothing() {
        let id = Uuid::new_v4();
        let volumes = serde_json::json!([{"volume_id": Uuid::new_v4(), "mode": "read_write"}]);
        for (reason, extra) in [
            ("keeps no warm pool", serde_json::json!({})),
            ("leave out `id`", serde_json::json!({ "id": id })),
            ("volumes", serde_json::json!({ "volumes": volumes })),
            (
                "leave out `egress_exit`",
                serde_json::json!({"egress_exit": "other"}),
            ),
            (
                "keeps no warm VMs of this shape",
                serde_json::json!({"vcpus": 2}),
            ),
            (
                "keeps no warm VMs of this shape",
                serde_json::json!({"rootfs_path": "elsewhere"}),
            ),
            (
                "taken or still being prepared",
                serde_json::json!({"labels": {"a": "b"}}),
            ),
            ("failed to start", serde_json::json!({})),
            ("cordoned", serde_json::json!({})),
        ] {
            let runtime = test_runtime();
            let state = warm_only_node(&runtime, |config| {
                config.warm_pool.enabled = !reason.contains("no warm pool");
            });
            // A VM of another shape waits throughout, and stays.
            let mut other = class_with_egress(&[]);
            other.memory_mib = 512;
            let other_spec = VmSpawnConfig::from_warm_class(&state.config, &other);
            runtime
                .block_on(state.supervisor.refill_for_test(other))
                .unwrap();
            if reason.contains("failed") {
                let spec = VmSpawnConfig::from_warm_class(&state.config, &class_with_egress(&[]));
                state.supervisor.publish_missing_golden_for_test(spec);
                refill_once(&state).unwrap_err();
            }
            state.supervisor.set_cordoned(reason.contains("cordoned"));
            let mut body = extra;
            body["warm_only"] = true.into();
            let attempts = state.supervisor.warm_spawn_attempts_for_test();
            runtime.block_on(async {
                for _ in 0..2 {
                    let asked = std::time::Instant::now();
                    let (status, retry, answer) = post_create(&state, body.clone()).await;
                    let error = answer["error"].as_str().unwrap_or_default();
                    assert_eq!(status, 429, "{answer}");
                    assert_eq!(answer["code"], "no_warm_vm", "{answer}");
                    assert!(error.starts_with("no warm VM: "), "{answer}");
                    assert!(error.contains(reason), "{answer}");
                    assert_eq!(retry.as_deref(), Some("1"));
                    let admission = Duration::from_millis(state.config.admission_timeout_ms);
                    assert!(asked.elapsed() < admission, "{reason}: waited");
                }
                assert_eq!(state.supervisor.warm_count(&other_spec), 1, "{reason}");
                assert_eq!(state.supervisor.warm_spawn_attempts_for_test(), attempts);
                if attempts == 0 {
                    assert_only_created(&state, 0, 1, reason).await;
                }
                // The id is free for a create without the field.
                let expiry = Timestamp::now() + time::SignedDuration::minutes(1);
                let store = state.store.lock().unwrap();
                assert_eq!(
                    store.reserve_vm_quota("test", id, 9, expiry).unwrap(),
                    tarit_store::VmQuotaReservationOutcome::Reserved
                );
            });
            state.supervisor.stop_all().unwrap();
        }
    }

    #[test]
    fn many_warm_only_creates_at_once_get_the_waiting_vms_and_nothing_else() {
        const WAITING: usize = 4;
        const CREATES: usize = 16;
        let runtime = Log::default().runtime();
        let state = warm_only_node(&runtime, |_| {});
        runtime.block_on(async {
            let class = || class_with_egress(&[]);
            let mut pool = std::collections::HashSet::new();
            for _ in 0..WAITING {
                pool.insert(state.supervisor.refill_for_test(class()).await.unwrap());
            }
            let start = Arc::new(tokio::sync::Barrier::new(CREATES));
            let creates: Vec<_> = (0..CREATES)
                .map(|n| {
                    let (state, start) = (state.clone(), Arc::clone(&start));
                    tokio::spawn(async move {
                        // Every other create has settings, which are journaled.
                        let labels = match n % 2 {
                            0 => serde_json::json!({}),
                            _ => serde_json::json!({ "n": n.to_string() }),
                        };
                        start.wait().await;
                        let body = serde_json::json!({"warm_only": true, "labels": labels});
                        (body.clone(), post_create(&state, body).await)
                    })
                })
                .collect();
            let (mut served, mut refused) = (std::collections::HashSet::new(), Vec::new());
            for create in creates {
                let (body, (status, _, answer)) = create.await.unwrap();
                if status == 201 {
                    assert_eq!(answer["startup_path"], "warm");
                    let id: Uuid = answer["id"].as_str().unwrap().parse().unwrap();
                    assert!(served.insert(id), "{id} was given to two creates");
                } else {
                    assert_eq!((status, &answer["code"]), (429, &"no_warm_vm".into()));
                    refused.push(body);
                }
            }
            assert_eq!(served, pool);
            assert_eq!(refused.len(), CREATES - WAITING);
            assert_only_created(&state, WAITING, 0, "many").await;

            // A refusal is no final answer: the same request again, once a
            // VM waits, gets it.
            let id = state.supervisor.refill_for_test(class()).await.unwrap();
            let (status, _, answer) = post_create(&state, refused.remove(0)).await;
            assert_eq!((status, &answer["id"]), (201, &id.to_string().into()));
            assert_only_created(&state, WAITING + 1, 0, "repeated").await;
        });
        state.supervisor.stop_all().unwrap();
    }

    /// `no_warm_vm` says that no VM was there. A create whose VM was handed
    /// over and then taken back by a shutdown gets another error.
    #[test]
    fn a_warm_only_create_that_loses_its_vm_is_not_told_that_there_was_none() {
        let runtime = Log::default().runtime();
        let state = warm_only_node(&runtime, |_| {});
        runtime.block_on(async {
            let class = class_with_egress(&[]);
            let id = state.supervisor.refill_for_test(class).await.unwrap();
            let publication = pause_lifecycle(&state, LifecyclePause::Fleet);
            let asked = state.clone();
            let create = tokio::spawn(async move {
                post_create(&asked, serde_json::json!({"warm_only": true})).await
            });
            publication.entered.notified().await;
            state.supervisor.begin_shutdown();
            let stopped = state.clone();
            let stop = tokio::spawn(async move { stop_local(&stopped, id).await });
            while !state.supervisor.owned_task_is_cancelled_for_test(id) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            publication.release.notify_one();
            let (status, _, answer) = create.await.unwrap();
            assert_eq!((status, answer.get("code")), (429, None), "{answer}");
            stop.await.unwrap().unwrap();
            assert!(!state.supervisor.is_running(id));
            // It was a VM of the caller's, and is recorded as one.
            let vm = state.store.lock().unwrap().get_vm(id).unwrap();
            assert_eq!(vm.status, VmStatus::Stopped);
        });
        state.supervisor.stop_all().unwrap();
    }

    #[test]
    fn a_refused_warm_only_create_keeps_a_learned_class_in_use() {
        let runtime = test_runtime();
        let state = warm_only_node(&runtime, |_| {});
        let class = crate::config::WarmClass::learned(2, 256, None, 1, None);
        let spec = VmSpawnConfig::from_warm_class(&state.config, &class);
        assert!(state.supervisor.learn_warm_class(spec, class, 4));
        std::thread::sleep(Duration::from_millis(1100));
        let body = serde_json::json!({"warm_only": true, "vcpus": 2});
        let (status, _, answer) = runtime.block_on(post_create(&state, body));
        assert_eq!((status, &answer["code"]), (429, &"no_warm_vm".into()));
        let kept = state
            .supervisor
            .learned_warm_classes(Duration::from_secs(1));
        assert_eq!(kept.len(), 1, "the class was retired");
    }

    /// Labels, environment, egress and recording are set on a pool VM as it
    /// is handed over, so none of them rules one out.
    #[test]
    fn a_warm_only_create_with_settings_is_served_with_them() {
        let host = crate::net::fake_host::FakeHost::new();
        let runtime = test_runtime();
        let class = class_with_egress(&[]);
        let state = networked_state(&host, &class, &runtime);
        runtime.block_on(async {
            let id = state.supervisor.refill_for_test(class).await.unwrap();
            let body = serde_json::json!({
                "warm_only": true, "labels": {"a": "b"}, "env": {"A": "B"}, "record": true,
                "idle_timeout_secs": 60, "egress": {"allowlist": ["203.0.113.0/24"]},
            });
            let (status, _, answer) = post_create(&state, body.clone()).await;
            assert_eq!((status, &answer["id"]), (201, &id.to_string().into()));
            assert_eq!(policy_of(&state, id).1, strings(&["203.0.113.0/24"]));
            let (status, _, answer) = post_create(&state, body).await;
            assert_eq!((status, &answer["code"]), (429, &"no_warm_vm".into()));
        });
        state.supervisor.stop_all().unwrap();
    }

    /// Every way to create a VM on this node, for its own callers and for a
    /// peer's: the answer has the labels stored for that VM, and reading them
    /// back costs no statement. Without labels the answer is as it was.
    #[test]
    fn a_create_answers_with_the_labels_stored_for_its_vm() {
        use crate::supervisor::fake_vmm;
        let runtime = test_runtime();
        let mut vmms = None;
        let state = warm_only_node(&runtime, |config| {
            vmms = Some(fake_vmm::FakeVmms::start(config, fake_vmm::guest(true)));
        });
        // The one the node starts with; the loop below sets its own.
        assert!(take_lifecycle_fault(
            &state,
            LifecycleFault::OnDemandRestored
        ));
        let class = VmSpawnConfig::from_warm_class(&state.config, &class_with_egress(&[]));
        let statements = Arc::new(Mutex::new(Vec::new()));
        let trace = Some(Arc::clone(&statements));
        state.store.lock().unwrap().trace_statements(trace).unwrap();
        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let here = crate::cluster::PeerTarget {
                host_id: state.config.host_id.clone(),
                boot_session_id: state.config.host_session_id,
                rpc_addr: format!("http://{}", listener.local_addr().unwrap()),
                serves_sandbox_routes: true,
            };
            let app = crate::internal::internal_router(state.clone());
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let identity = state.config.api_keys.resolve("test-key").unwrap();
            for (n, (body, way)) in [
                (serde_json::json!({}), "waiting"),
                (serde_json::json!({"warm_only": true}), "waiting"),
                (serde_json::json!({}), "restored"),
                (serde_json::json!({"memory_mib": 128}), "cold"),
                (serde_json::json!({"id": "named"}), "cold"),
            ]
            .into_iter()
            .enumerate()
            {
                for (from_peer, labelled) in
                    [(false, true), (false, false), (true, true), (true, false)]
                {
                    let what =
                        format!("{way} {body}, from a peer: {from_peer}, labels: {labelled}");
                    let mut body = body.clone();
                    if body.get("id").is_some() {
                        body["id"] = Uuid::new_v4().to_string().into();
                    }
                    match way {
                        "waiting" => state
                            .supervisor
                            .seed_warm_for_test(Uuid::new_v4(), class.clone())
                            .unwrap(),
                        "restored" => {
                            inject_lifecycle_fault(&state, LifecycleFault::OnDemandRestored)
                        }
                        _ => {}
                    }
                    let chosen = body.get("id").cloned();
                    let labels = match labelled {
                        true => serde_json::json!({"request": format!("r-{n}-{from_peer}")}),
                        false => serde_json::json!({}),
                    };
                    body["labels"] = labels.clone();
                    statements.lock().unwrap().clear();
                    let answer = if from_peer {
                        let (state, here) = (state.clone(), here.clone());
                        let (identity, request) = (identity.clone(), serde_json::from_value(body));
                        let answer = tokio::task::spawn_blocking(move || {
                            state
                                .peer
                                .create_remote(&here, &request.unwrap(), &identity)
                        });
                        let vm = answer.await.unwrap().unwrap();
                        serde_json::to_value(vm).unwrap()
                    } else {
                        let (status, _, answer) = post_create(&state, body).await;
                        assert_eq!(status, 201, "{what}: {answer}");
                        answer
                    };
                    let ran = std::mem::take(&mut *statements.lock().unwrap());
                    let ran = ran.iter().filter(|sql| sql.contains("vm_labels")).count();
                    assert_eq!(
                        ran,
                        if labelled { 2 } else { 0 },
                        "{what}: one write, one read"
                    );
                    let path = if way == "cold" { "cold" } else { "warm" };
                    assert_eq!(answer["startup_path"], path, "{what}");
                    assert_eq!(answer.get("labels"), labelled.then_some(&labels), "{what}");
                    assert!(chosen.is_none_or(|id| id == answer["id"]), "{what}");
                    let vm = answer["id"].as_str().unwrap().parse().unwrap();
                    let path = format!("/v1/vms/{vm}");
                    let read = crate::api::tests::request_json(
                        crate::api::router(state.clone()),
                        "GET",
                        &path,
                        "test-key",
                        serde_json::json!({}),
                    );
                    let read = axum::body::to_bytes(read.await.into_body(), 1 << 20).await;
                    let read: serde_json::Value = serde_json::from_slice(&read.unwrap()).unwrap();
                    assert_eq!(read.get("labels"), answer.get("labels"), "{what}");
                    if !from_peer {
                        // The rest is as it was. A create may answer before
                        // the last revision of its record.
                        let mut read = read;
                        read["revision"] = answer["revision"].clone();
                        assert_eq!(answer, read, "{what}");
                    }
                    stop_local(&state, vm).await.unwrap();
                }
            }
        });
        state.supervisor.stop_all().unwrap();
    }

    /// In a fleet the answer has the labels of the fleet's row, which every
    /// node reads, or those the peer that runs the VM answered with: never the
    /// request's own. A peer of an earlier release sends none, so there are
    /// none.
    #[test]
    fn a_create_in_a_fleet_answers_with_stored_labels_from_every_exit() {
        use tarit_types::{VolumeCapabilities, VolumeRecord, VolumeStatus, VolumeStorageClass};
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty());
        assert!(
            url.is_some() || std::env::var("TARIT_REQUIRE_TEST_DATABASE").as_deref() != Ok("1"),
            "TARIT_TEST_DATABASE_URL is required for PostgreSQL regressions"
        );
        let Some(url) = url else { return };
        let _guard = crate::api::tests::API_POSTGRES_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let runtime = test_runtime();
        let run = Uuid::new_v4().simple().to_string();
        let mut state = warm_only_node(&runtime, |config| {
            config.host_id = format!("labels-front-{run}");
        });
        let class = VmSpawnConfig::from_warm_class(&state.config, &class_with_egress(&[]));
        // The peer answers with this VM; the labels are what it has stored.
        let theirs = Arc::new(Mutex::new(serde_json::Value::Null));
        let answers = Arc::clone(&theirs);
        let peer = axum::Router::new().fallback(move || {
            let answer = answers.lock().unwrap().clone();
            async move { (axum::http::StatusCode::CREATED, axum::Json(answer)) }
        });
        runtime.block_on(async {
            let fleet = Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(Arc::clone(&fleet));
            let (sql, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .unwrap();
            tokio::spawn(connection);
            // Makes the stored labels of this test differ from the sent ones.
            sql.batch_execute(&format!(
                "CREATE FUNCTION labels_{run}() RETURNS trigger LANGUAGE plpgsql AS
                   $$ BEGIN NEW.labels_json := '{{\"stored\":\"here\"}}'; RETURN NEW; END $$;
                 CREATE TRIGGER labels_{run} BEFORE INSERT ON fleet_vm_labels FOR EACH ROW
                   WHEN (NEW.labels_json LIKE '%{run}%') EXECUTE FUNCTION labels_{run}();"
            ))
            .await
            .unwrap();
            let id = Uuid::new_v4();
            state
                .supervisor
                .seed_warm_for_test(id, class.clone())
                .unwrap();
            let body = serde_json::json!({"labels": {"request": run}});
            let (status, _, answer) = post_create(&state, body.clone()).await;
            sql.batch_execute(&format!("DROP FUNCTION labels_{run} CASCADE"))
                .await
                .unwrap();
            assert_eq!((status, &answer["id"]), (201, &id.to_string().into()));
            assert_eq!(answer["labels"], serde_json::json!({"stored": "here"}));
            let vm = get_local(&state, id).unwrap();
            let read = crate::labels::of_vm(&state, &vm).await.unwrap();
            assert_eq!(serde_json::to_value(read).unwrap(), answer["labels"]);

            // Now the peer: for its room, and for a disk that only it has.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut host = tarit_fleet::host_record_from_capacity(
                &format!("labels-peer-{run}"),
                Uuid::new_v4(),
                None,
                Some(format!("http://{}", listener.local_addr().unwrap())),
                0,
                4,
                4096,
            );
            tokio::spawn(async move { axum::serve(listener, peer).await.unwrap() });
            fleet.upsert_host(&host).await.unwrap();
            let now = Timestamp::now();
            let disk = VolumeRecord {
                id: Uuid::new_v4(),
                owner_key: "test".into(),
                name: format!("labels-{run}"),
                provider: "local_block".into(),
                storage_class: VolumeStorageClass::Block,
                size_bytes: tarit_volume::MIN_BLOCK_VOLUME_BYTES,
                status: VolumeStatus::Available,
                capabilities: VolumeCapabilities {
                    read_only_many: false,
                    read_write_once: true,
                    read_write_many: false,
                    snapshots: true,
                    clones: true,
                },
                host_id: Some(host.host_id.clone()),
                region: Some("local".into()),
                zone: Some("local".into()),
                generation: 1,
                revision: 1,
                last_error: None,
                created_at: now,
                updated_at: now,
                init_fingerprint: None,
                backing_key: None,
            };
            fleet.insert_volume(&disk).await.unwrap();
            state.supervisor.set_cordoned(true);
            let mut with_disk = body.clone();
            with_disk["volumes"] =
                serde_json::json!([{"volume_id": disk.id, "mode": "read_write"}]);
            for body in [body, with_disk] {
                // What an earlier release answers, and what this one does.
                let mut older = serde_json::to_value(&vm).unwrap();
                older["owner_key"] = "test".into();
                older["api_key_id"] = vm.api_key_id.clone().into();
                let mut newer = older.clone();
                newer["labels"] = serde_json::json!({"stored": "there"});
                for answers in [older, newer] {
                    *theirs.lock().unwrap() = answers.clone();
                    let (status, _, answer) = post_create(&state, body.clone()).await;
                    assert_eq!(status, 201, "{body}: {answer}");
                    assert_eq!(answer.get("labels"), answers.get("labels"), "{body}");
                }
            }
            fleet
                .begin_volume_delete("test", disk.id, disk.status, 1, None, now)
                .await
                .unwrap();
            fleet
                .delete_volume_metadata("test", disk.id, 2, None)
                .await
                .unwrap();
            host.healthy = false;
            fleet.upsert_host(&host).await.unwrap();
            fleet.delete_vm(&vm).await.unwrap();
        });
        state.supervisor.stop_all().unwrap();
    }

    /// A request that is wrong on every try is not answered with "not now".
    #[test]
    fn a_warm_only_create_that_is_wrong_gets_the_error_of_any_create() {
        let runtime = test_runtime();
        let state = warm_only_node(&runtime, |_| {});
        runtime.block_on(async {
            for wrong in [
                serde_json::json!({"image": "unknown:1"}),
                serde_json::json!({"labels": {"": ""}}),
                serde_json::json!({"idle_timeout_secs": 1}),
                // What a release that does not know a field answers.
                serde_json::json!({"warm_only_": true}),
            ] {
                let mut warm_only = wrong.clone();
                warm_only["warm_only"] = true.into();
                let vms = || state.store.lock().unwrap().list_vms().unwrap().len();
                let before = vms();
                let refused = post_create(&state, warm_only).await;
                assert_eq!(vms(), before);
                assert!((400..429).contains(&refused.0), "{refused:?}");
                if wrong.get("warm_only_").is_some() {
                    let text = refused.2.as_str().unwrap();
                    assert_eq!(refused.0, 422);
                    assert!(text.contains("unknown field `warm_only_`"), "{text}");
                    continue;
                }
                assert_eq!(post_create(&state, wrong).await, refused);
            }
        });
    }

    #[test]
    fn a_restart_keeps_a_handed_over_network_and_closes_one_without_a_policy() {
        let host = crate::net::fake_host::FakeHost::new();
        let runtime = test_runtime();
        let class = class_with_egress(&["203.0.113.0/24"]);
        let state = networked_state(&host, &class, &runtime);
        runtime.block_on(async {
            let create = create_with_egress(serde_json::json!({ "allowlist": ["203.0.113.0/24"] }));
            let mut taps = Vec::new();
            let mut ids = Vec::new();
            for _ in 0..3 {
                let id = state
                    .supervisor
                    .refill_for_test(class.clone())
                    .await
                    .unwrap();
                if ids.is_empty() {
                    assert_eq!(create_local(&state, &create).await.unwrap().id, id);
                }
                taps.push(state.supervisor.network_for_test(id).unwrap().tap);
                ids.push(id);
            }
            let [handed_over, claimed, waiting] = ids[..] else {
                unreachable!()
            };
            // The second was claimed when taritd was killed, before its
            // policy was stored. The third never had a record.
            let mut vms = state.store.lock().unwrap().list_vms().unwrap();
            let mut creating = vms[0].clone();
            creating.id = claimed;
            state.store.lock().unwrap().insert_vm(&creating).unwrap();
            vms.push(creating);
            let live = [handed_over, claimed];
            let committed = crate::committed_egress(&state.store.lock().unwrap(), &vms, &live);

            host.clear_log();
            let recovered = host.restart_with(&live, &committed).unwrap();
            let allocation = |id| recovered.allocation_for_vm(id).unwrap();
            assert!(recovered.enforces(&allocation(handed_over).unwrap(), &class.egress));
            assert_eq!(host.count(&format!("ip link set {}", taps[0])), 0);
            assert!(recovered.enforces(&allocation(claimed).unwrap(), &[]));
            assert!(!host.rules_of(claimed).concat().contains("203.0.113.0"));
            assert!(allocation(waiting).is_none());
            assert!(host.rules_of(waiting).is_empty());
        });
        state.supervisor.stop_all().unwrap();
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }
}
#[test]
fn legacy_snapshot_null_rootfs_mode_restores_read_only() {
    assert!(restored_rootfs_read_only(None));
    assert!(restored_rootfs_read_only(Some(true)));
    assert!(!restored_rootfs_read_only(Some(false)));
}

// Deterministic in-process regression hook: pause only the actual restore worker.
#[cfg(test)]
pub(crate) struct ActivationRestorePause {
    pub id: Uuid,
    pub entered: tokio::sync::oneshot::Sender<()>,
    pub release: std::sync::mpsc::Receiver<()>,
    pub done: std::sync::mpsc::Sender<()>,
}
#[cfg(test)]
pub(crate) static ACTIVATION_RESTORE_PAUSE: std::sync::Mutex<Option<ActivationRestorePause>> =
    std::sync::Mutex::new(None);
#[cfg(test)]
struct ActivationRestoreDone(std::sync::mpsc::Sender<()>);
#[cfg(test)]
impl Drop for ActivationRestoreDone {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}
#[cfg(test)]
fn pause_activation_restore(id: Uuid) -> Option<ActivationRestoreDone> {
    let probe = {
        let mut slot = ACTIVATION_RESTORE_PAUSE.lock().unwrap();
        if slot.as_ref().is_some_and(|p| p.id == id) {
            slot.take()
        } else {
            None
        }
    }?;
    let _ = probe.entered.send(());
    probe
        .release
        .recv_timeout(std::time::Duration::from_secs(30))
        .unwrap();
    Some(ActivationRestoreDone(probe.done))
}
