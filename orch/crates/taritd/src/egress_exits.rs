//! Named egress exits: source addresses the operator gives a node
//! (`TARIT_EGRESS_EXITS`), so a VM's traffic can leave from a stable,
//! dedicated address that a third party can allowlist.
//!
//! Each exit is an extra IPv4 address on the uplink, checked at startup. A
//! VM on an exit gets `snat to <address>` instead of `masquerade` for its
//! traffic; routing, the uplink and every egress rule stay as they are.
//! Changing a running VM's exit replaces that one rule in a single nft
//! transaction; connections already open keep the address they started
//! with. A new VM, and a fork child, has its exit before it boots, so its
//! first packet leaves from it; a VM whose exit the node no longer has gets
//! no network rather than the default address. The egress proxy opens its
//! upstream connections from the same address, so a VM's direct and
//! credentialed calls come from one IP.

use crate::api::{ensure_vm_access, ApiError, AppState};
use crate::config::ApiIdentity;
use axum::extract::{Path, State};
use axum::{Extension, Json};
use std::net::Ipv4Addr;
use std::sync::Arc;
use tarit_types::{
    audit_action, audit_outcome, EgressExit, EgressExitList, OrchError, Timestamp, VmEgressExit,
    VmStatus,
};
use uuid::Uuid;

/// The address of a configured exit.
pub(crate) fn address(state: &AppState, name: &str) -> Result<Ipv4Addr, OrchError> {
    state.config.egress_exits.get(name).copied().ok_or_else(|| {
        OrchError::BadRequest(format!(
            "no egress exit named {name:?} on this node; see GET /v1/egress-exits"
        ))
    })
}

/// One writer per VM: changes to a VM's exit apply and persist in the order
/// they took this lock.
fn writer(id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
    static WRITERS: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
    > = std::sync::LazyLock::new(Default::default);
    let mut writers = WRITERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    // Drop locks nobody holds or waits for.
    writers.retain(|_, lock| Arc::strong_count(lock) > 1);
    Arc::clone(writers.entry(id).or_default())
}

/// Store a VM's exit and move its traffic there if it runs. The change runs
/// in a task of its own, so a caller that goes away cannot leave the network
/// changed and the store not, or the reverse. If the store refuses (the VM
/// is gone, or another error), the previous exit is put back.
pub(crate) async fn set(
    state: &AppState,
    id: Uuid,
    owner: &str,
    exit: Option<&str>,
) -> Result<(), OrchError> {
    let address = exit.map(|name| address(state, name)).transpose()?;
    let state = state.clone();
    let owner = owner.to_owned();
    let exit = exit.map(str::to_owned);
    tokio::spawn(async move {
        let writer = writer(id);
        let _held = writer.lock().await;
        let previous = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_vm_exit(&owner, id)
            .map_err(|error| OrchError::Internal(format!("store: {error}")))?
            .and_then(|name| state.config.egress_exits.get(&name).copied());
        let supervisor = Arc::clone(&state.supervisor);
        tokio::task::spawn_blocking(move || supervisor.set_exit(id, address))
            .await
            .map_err(|error| OrchError::Internal(format!("join: {error}")))??;
        let stored = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .set_vm_exit(&owner, id, exit.as_deref(), Timestamp::now());
        if let Err(error) = stored {
            let supervisor = Arc::clone(&state.supervisor);
            let restored = tokio::task::spawn_blocking(move || supervisor.set_exit(id, previous))
                .await
                .map_err(|join| OrchError::Internal(format!("join: {join}")))
                .and_then(|restored| restored);
            if let Err(restore) = restored {
                tracing::error!(vm = %id, %restore, "egress exit could not be put back after a failed store");
            }
            return Err(match error {
                tarit_store::StoreError::NotFound => {
                    OrchError::NotFound(format!("VM {id} is gone"))
                }
                error => OrchError::Internal(format!("store: {error}")),
            });
        }
        Ok(())
    })
    .await
    .map_err(|error| OrchError::Internal(format!("join: {error}")))?
}

/// Give the network layer every stored exit, so a VM that wakes or is
/// recovered gets its network set up on the right address. Stored exits
/// that cannot be read fail startup: a VM must not come up on the default
/// address in place of the exit it names.
pub(crate) fn load(state: &AppState) -> Result<(), OrchError> {
    let exits = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_vm_exits()
        .map_err(|error| OrchError::Internal(format!("read stored egress exits: {error}")))?;
    for (vm_id, name) in exits {
        match state.config.egress_exits.get(&name) {
            Some(address) => {
                if let Err(error) = state.supervisor.set_exit(vm_id, Some(*address)) {
                    tracing::warn!(vm = %vm_id, exit = %name, %error, "egress exit not applied");
                }
            }
            None => {
                tracing::warn!(vm = %vm_id, exit = %name,
                    "VM names an egress exit this node no longer has; it gets no network until it is given one");
                state.supervisor.block_exit(vm_id);
            }
        }
    }
    Ok(())
}

/// Give fork children their source's exit before they restore, so their
/// first packet leaves from it.
pub(crate) fn prepare_children(
    state: &AppState,
    source_id: Uuid,
    owner: &str,
    children: &[Uuid],
) -> Result<(), OrchError> {
    let exit = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm_exit(owner, source_id)
        .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
    let Some(name) = exit else {
        return Ok(());
    };
    for child in children {
        // Only for an id no VM here has: preparing a child never touches
        // an existing VM's network, whatever id a request names.
        if crate::ops::get_local_for_delete(state, *child).is_ok() {
            return Err(OrchError::Conflict(format!("VM {child} already exists")));
        }
        let address = state.config.egress_exits.get(&name).copied();
        state.supervisor.prepare_exit(*child, address)?;
    }
    Ok(())
}

/// A fork child on another node does not get its source's exit: exits are
/// node-local, and inheriting one across nodes is not built yet. Such a
/// child would leave from that node's default address instead of the exit
/// its source was granted, so a source with an exit is refused before any
/// snapshot is taken for it.
pub(crate) fn refuse_fork_elsewhere(state: &AppState, source_id: Uuid) -> Result<(), OrchError> {
    let source = crate::ops::get_local(state, source_id)?;
    let Some(owner) = source.owner_key.as_deref() else {
        return Ok(());
    };
    let exit = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm_exit(owner, source_id)
        .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
    match exit {
        Some(name) => Err(OrchError::Conflict(format!(
            "VM {source_id} leaves from egress exit {name:?}, which a fork on another node \
             cannot have yet; fork it through its own node ({}), or give it the default exit \
             first",
            state.config.host_id
        ))),
        None => Ok(()),
    }
}

/// Undo [`prepare_children`] for children that were never made.
pub(crate) fn forget_children(state: &AppState, children: &[Uuid]) {
    for child in children {
        if crate::ops::get_local_for_delete(state, *child).is_err() {
            state.supervisor.forget_exit(*child);
        }
    }
}

/// A fork leaves from the same exit as its source, within the same tenant.
pub(crate) async fn inherit(
    state: &AppState,
    source_id: Uuid,
    source_owner: &str,
    child_id: Uuid,
    child_owner: &str,
) -> Result<(), OrchError> {
    if source_owner != child_owner {
        return Ok(());
    }
    let exit = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm_exit(source_owner, source_id)
        .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
    match exit {
        Some(exit) => set(state, child_id, child_owner, Some(&exit)).await,
        None => Ok(()),
    }
}

/// `GET /v1/egress-exits`.
pub(crate) async fn list(State(state): State<AppState>) -> Json<EgressExitList> {
    Json(EgressExitList {
        exits: state
            .config
            .egress_exits
            .iter()
            .map(|(name, address)| EgressExit {
                name: name.clone(),
                address: *address,
            })
            .collect(),
    })
}

async fn local_vm(
    lookup: fn(&AppState, Uuid) -> Result<tarit_types::VmRecord, OrchError>,
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<(tarit_types::VmRecord, String), OrchError> {
    if let crate::cluster::Owner::Remote(_) = crate::cluster::resolve_owner(state, id).await? {
        return Err(OrchError::Conflict(
            "this VM runs on another node, and egress exit requests are not forwarded between \
             nodes yet; send the request to the node that owns it"
                .into(),
        ));
    }
    let vm = lookup(state, id)?;
    ensure_vm_access(identity, &vm)?;
    let owner = vm
        .owner_key
        .clone()
        .ok_or_else(|| OrchError::BadRequest("an admin-owned VM has no egress exit".into()))?;
    Ok((vm, owner))
}

/// `GET /v1/vms/{id}/egress-exit`.
pub(crate) async fn get_exit(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<VmEgressExit>, ApiError> {
    let (_, owner) = local_vm(crate::ops::get_local_view, &state, &identity, id).await?;
    let exit = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm_exit(&owner, id)
        .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
    Ok(Json(VmEgressExit { exit }))
}

/// `PUT /v1/vms/{id}/egress-exit`.
pub(crate) async fn put_exit(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<VmEgressExit>,
) -> Result<Json<VmEgressExit>, ApiError> {
    let (vm, owner) = local_vm(crate::ops::get_local, &state, &identity, id).await?;
    if !matches!(
        vm.status,
        VmStatus::Running | VmStatus::Hibernated | VmStatus::Paused | VmStatus::Suspended
    ) {
        return Err(OrchError::Conflict(format!("VM {id} is {}", vm.status.as_str())).into());
    }
    set(&state, id, &owner, request.exit.as_deref()).await?;
    crate::audit::record(
        &state,
        &identity,
        audit_action::SET_EGRESS_EXIT,
        Some(id),
        audit_outcome::OK,
        Some(format!(
            "exit={}",
            request.exit.as_deref().unwrap_or("default")
        )),
    );
    Ok(Json(request))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarit_types::VmStatus;

    /// A child on another node would leave from that node's default
    /// address: a source with an exit is refused for it, one without is not.
    #[test]
    fn a_fork_on_another_node_of_a_vm_with_an_exit_is_refused() {
        let mut state = crate::api::tests::test_state();
        state
            .config
            .egress_exits
            .insert("second".into(), "192.0.2.20".parse().unwrap());
        let (with_exit, without) = (Uuid::new_v4(), Uuid::new_v4());
        crate::api::tests::insert_vm(&state, with_exit, "tenant-a", VmStatus::Running);
        crate::api::tests::insert_vm(&state, without, "tenant-a", VmStatus::Running);
        state
            .store
            .lock()
            .unwrap()
            .set_vm_exit("tenant-a", with_exit, Some("second"), Timestamp::now())
            .unwrap();
        match refuse_fork_elsewhere(&state, with_exit) {
            Err(OrchError::Conflict(message)) => {
                assert!(message.contains("\"second\""), "{message}")
            }
            other => panic!("expected a conflict, got {other:?}"),
        }
        assert!(refuse_fork_elsewhere(&state, without).is_ok());
    }

    #[test]
    fn a_fork_child_id_that_names_an_existing_vm_changes_nothing() {
        let mut state = crate::api::tests::test_state();
        state
            .config
            .egress_exits
            .insert("second".into(), "192.0.2.20".parse().unwrap());
        let source = Uuid::new_v4();
        let existing = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, source, "tenant-a", VmStatus::Running);
        crate::api::tests::insert_vm(&state, existing, "tenant-b", VmStatus::Hibernated);
        {
            let store = state.store.lock().unwrap();
            store
                .set_vm_exit("tenant-a", source, Some("second"), Timestamp::now())
                .unwrap();
            store
                .set_vm_exit("tenant-b", existing, Some("second"), Timestamp::now())
                .unwrap();
        }
        // A fork that names another tenant's VM as its child is refused
        // before anything about that VM changes.
        assert!(matches!(
            prepare_children(&state, source, "tenant-a", &[existing]),
            Err(OrchError::Conflict(_))
        ));
        forget_children(&state, &[existing]);
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_vm_exit("tenant-b", existing)
                .unwrap()
                .as_deref(),
            Some("second")
        );
        // A fresh id is prepared, and forgetting it leaves the source alone.
        let fresh = Uuid::new_v4();
        prepare_children(&state, source, "tenant-a", &[fresh]).unwrap();
        forget_children(&state, &[fresh]);
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_vm_exit("tenant-a", source)
                .unwrap()
                .as_deref(),
            Some("second")
        );
    }
}
