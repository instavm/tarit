//! Working with a VM's snapshots as checkpoints: the tree they form, rolling
//! a VM back to one in place, and forking several children from one capture.
//!
//! A snapshot's parent is the snapshot its VM descended from when it was
//! taken, so repeated snapshot, rollback and fork build a tree per tenant.
//! The tree is kept beside the snapshots on the node that stores them
//! (`tarit_store::SnapshotLineage`); see `ops::snapshot_tree_local`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Serialize;
use tarit_types::{
    audit_action, audit_outcome, ForkVmResponse, OrchError, PublicVmRecord, RollbackRequest,
    VmRecord, VmStatus,
};
use uuid::Uuid;

use crate::api::{
    delete_owned_vm, ensure_vm_access, ensure_vm_ancestry_owner, release_vm_quota,
    reserve_vm_quota, ApiError, AppState, PublicSnapshot,
};
use crate::audit;
use crate::cluster::{self, Owner};
use crate::config::ApiIdentity;
use crate::ops;

/// A VM's checkpoints: the snapshots it can be rolled back to.
#[derive(Debug, Serialize)]
pub(crate) struct VmSnapshots {
    vm_id: Uuid,
    /// The snapshot the VM currently descends from: the one it was last
    /// restored from, rolled back to, or snapshotted at.
    #[serde(skip_serializing_if = "Option::is_none")]
    head_snapshot_id: Option<Uuid>,
    /// Newest first.
    snapshots: Vec<PublicSnapshot>,
}

/// Authorize the caller for a VM this node runs. Its snapshots carry the
/// VM's memory and disk, so only the VM's own tenant passes, admins included,
/// as for snapshot, fork and restore.
async fn local_vm(
    state: &AppState,
    id: Uuid,
    identity: &ApiIdentity,
    what: &str,
) -> Result<VmRecord, OrchError> {
    local_vm_with(ops::get_local, state, id, identity, what).await
}

async fn local_vm_with(
    lookup: fn(&AppState, Uuid) -> Result<VmRecord, OrchError>,
    state: &AppState,
    id: Uuid,
    identity: &ApiIdentity,
    what: &str,
) -> Result<VmRecord, OrchError> {
    match cluster::resolve_owner(state, id).await? {
        Owner::Local => {
            let vm = lookup(state, id)?;
            ensure_vm_access(identity, &vm)?;
            ensure_vm_ancestry_owner(&identity.tenant, &vm)?;
            Ok(vm)
        }
        Owner::Remote(peer) if !peer.serves_sandbox_routes => Err(OrchError::Conflict(format!(
            "this VM runs on another node, and {what} is not forwarded between nodes yet; \
             send the request to the node that owns it"
        ))),
        Owner::Remote(_) => Err(OrchError::Conflict(format!(
            "VM ownership changed during the {what}, retry the request"
        ))),
    }
}

/// `GET /v1/vms/{id}/snapshots`.
pub(crate) async fn list_vm_snapshots(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<VmSnapshots>, ApiError> {
    let vm = local_vm_with(
        ops::get_local_view,
        &state,
        id,
        &identity,
        "its snapshot list",
    )
    .await?;
    let (head_snapshot_id, snapshots) = ops::vm_snapshots_local(&state, &vm)?;
    Ok(Json(VmSnapshots {
        vm_id: id,
        head_snapshot_id,
        snapshots: snapshots.into_iter().map(PublicSnapshot::from).collect(),
    }))
}

/// `POST /v1/vms/{id}/rollback`.
pub(crate) async fn rollback_vm(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<RollbackRequest>,
) -> Result<Json<PublicVmRecord>, ApiError> {
    local_vm(&state, id, &identity, "rollback").await?;
    let detail = Some(format!("snapshot_id={}", request.snapshot_id));
    match ops::rollback_local(&state, id, &identity.tenant, request.snapshot_id).await {
        Ok(vm) => {
            audit::record(
                &state,
                &identity,
                audit_action::ROLLBACK,
                Some(id),
                audit_outcome::OK,
                detail,
            );
            Ok(Json(PublicVmRecord::from(vm)))
        }
        Err(error) => {
            // A rollback that got as far as stopping the VM changed it even
            // though the request failed, so the attempt is always recorded.
            audit::record(
                &state,
                &identity,
                audit_action::ROLLBACK,
                Some(id),
                audit_outcome::ERROR,
                detail,
            );
            Err(error.into())
        }
    }
}

/// Fork `count` children from one capture of the source. All of them start
/// from the same instant of the source's memory and disk. Either every child
/// is returned running, or none is left behind.
pub(crate) async fn fork_many(
    state: &AppState,
    identity: &ApiIdentity,
    source_id: Uuid,
    count: u32,
    keep_snapshot: bool,
) -> Result<(StatusCode, Json<ForkVmResponse>), ApiError> {
    // Dropping the HTTP request must not drop inheritance or rollback.
    // The durable journal covers crashes even if this task dies with taritd.
    let state = state.clone();
    let identity = identity.clone();
    tokio::spawn(async move {
        fork_many_owned(&state, &identity, source_id, count, keep_snapshot).await
    })
    .await
    .map_err(|error| OrchError::Internal(format!("batch fork worker: {error}")))?
}

async fn fork_many_owned(
    state: &AppState,
    identity: &ApiIdentity,
    source_id: Uuid,
    count: u32,
    keep_snapshot: bool,
) -> Result<(StatusCode, Json<ForkVmResponse>), ApiError> {
    let source = local_vm(state, source_id, identity, "a fork of several children").await?;
    if source.status != VmStatus::Running {
        return Err(OrchError::Conflict(format!(
            "vm {source_id} must be running to be forked, but it is {}",
            source.status.as_str()
        ))
        .into());
    }
    let children = (0..count).map(|_| Uuid::new_v4()).collect::<Vec<_>>();
    // One reservation per child: the request is admitted only if the tenant
    // has room for all of them.
    let mut reserved = Vec::with_capacity(children.len());
    let mut result = Ok(());
    for &child in &children {
        match reserve_vm_quota(state, identity, child).await {
            Ok(true) => reserved.push(child),
            Ok(false) => {}
            Err(error) => {
                result = Err(error);
                break;
            }
        }
    }
    // The children have the source's exit before they restore; prepared
    // once admitted, and undone for any child the fork did not make.
    let result = match result {
        Ok(()) => match source.owner_key.as_deref() {
            Some(owner) => {
                crate::egress_exits::prepare_children(state, source.id, owner, &children)
            }
            None => Ok(()),
        },
        Err(error) => Err(error),
    };
    let result = match result {
        Ok(()) => fork_many_reserved(state, identity, &source, &children, keep_snapshot).await,
        Err(error) => Err(error),
    };
    if result.is_err() {
        crate::egress_exits::forget_children(state, &children);
    }
    for child in reserved {
        if let Err(error) = release_vm_quota(state, identity, child).await {
            tracing::warn!(vm = %child, tenant = %identity.tenant, %error,
                "failed to release fork quota reservation; TTL cleanup will retry implicitly");
        }
    }
    let (vms, snapshot_id) = result?;
    audit::record(
        state,
        identity,
        audit_action::FORK,
        Some(source_id),
        audit_outcome::OK,
        Some(format!(
            "children={};child_vm_ids={}",
            vms.len(),
            vms.iter()
                .map(|vm| vm.id.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )),
    );
    let vms = vms
        .into_iter()
        .map(PublicVmRecord::from)
        .collect::<Vec<_>>();
    Ok((
        StatusCode::CREATED,
        Json(ForkVmResponse {
            source_vm_id: source_id,
            vm: vms[0].clone(),
            vms,
            snapshot_id,
            metrics: None,
        }),
    ))
}

/// Returns the children and, if it still exists, the snapshot they share.
async fn fork_many_reserved(
    state: &AppState,
    identity: &ApiIdentity,
    source: &VmRecord,
    children: &[Uuid],
    keep_snapshot: bool,
) -> Result<(Vec<VmRecord>, Option<Uuid>), OrchError> {
    // A user snapshot rather than a fork's private capture: it can back any
    // number of restores, each of which copies the disk and maps the memory
    // image privately.
    let capture_id = Uuid::new_v4();
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .begin_batch_fork(
            children,
            tarit_types::Timestamp::now(),
            capture_id,
            &identity.tenant,
        )
        .map_err(crate::api::store_err)?;
    let snapshot = match ops::snapshot_local_named_with_id(
        state,
        source.id,
        &identity.tenant,
        None,
        Some(capture_id),
    )
    .await
    {
        Ok(node) => node.snapshot,
        Err(error) => {
            // Capture may have failed after writing metadata. Retain its
            // journal if we cannot confirm removal.
            if discard_fork_snapshot(state, &identity.tenant, capture_id).await {
                let _ = clear_batch_fork(state, children, capture_id);
            }
            return Err(error);
        }
    };
    let restored = futures_util::future::join_all(children.iter().map(|&child| {
        ops::restore_local(
            state,
            &snapshot.path,
            Some(child),
            Some(identity.tenant.clone()),
            Some(identity.api_key_id.clone()),
        )
    }))
    .await;
    let mut vms = Vec::with_capacity(children.len());
    let mut failure = None;
    for result in restored {
        match result {
            Ok(vm) => vms.push(vm),
            Err(error) => failure = failure.or(Some(error)),
        }
    }
    if failure.is_none() {
        batch_fork_restored_failpoint(&vms).await;
        // A child is its source's copy in everything the source has, or the
        // fork fails and no child is left: the same rule as a single fork.
        for vm in &vms {
            if let Err(error) =
                crate::api::inherit_fork_bindings(state, identity, source, true, vm.id).await
            {
                failure = Some(error);
                break;
            }
        }
    }
    // Delete a temporary capture before committing the fork. As before, if
    // it cannot be removed, a successful fork returns its snapshot id.
    let kept = keep_snapshot
        || failure.is_some()
        || !discard_fork_snapshot(state, &identity.tenant, snapshot.snapshot_id).await;
    if failure.is_none() {
        failure = clear_batch_fork(state, children, snapshot.snapshot_id).err();
    }
    if let Some(error) = failure {
        let mut cleanup_complete = true;
        for &child in children {
            if crate::egress_exits::is_live_here(state, child) {
                if let Err(cleanup) = delete_owned_vm(state, identity, child).await {
                    tracing::error!(vm = %child, source = %source.id, %cleanup,
                        "failed to remove a child of a fork that did not complete");
                    cleanup_complete = false;
                    continue;
                }
            }
            ops::log_clear_pending_setup(state, child);
        }
        if cleanup_complete
            && discard_fork_snapshot(state, &identity.tenant, snapshot.snapshot_id).await
        {
            let _ = clear_batch_fork(state, children, snapshot.snapshot_id);
        }
        return Err(error);
    }
    Ok((vms, kept.then_some(snapshot.snapshot_id)))
}

fn clear_batch_fork(
    state: &AppState,
    children: &[Uuid],
    snapshot_id: Uuid,
) -> Result<(), OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .finish_batch_fork(children, snapshot_id)
        .map_err(crate::api::store_err)
}

#[cfg(feature = "test-failpoints")]
async fn batch_fork_restored_failpoint(vms: &[VmRecord]) {
    if let Some(ms) = std::env::var("TARIT_TEST_BATCH_FORK_PAUSE_MS")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|ms| *ms != 0)
    {
        tracing::info!(
            children = vms.len(),
            "test batch fork paused before inheritance"
        );
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

#[cfg(not(feature = "test-failpoints"))]
async fn batch_fork_restored_failpoint(_vms: &[VmRecord]) {}

/// Whether the snapshot was deleted.
async fn discard_fork_snapshot(state: &AppState, owner: &str, id: Uuid) -> bool {
    match ops::discard_snapshot_local(state, owner, id).await {
        Ok(()) | Err(OrchError::NotFound(_)) => true,
        Err(error) => {
            tracing::warn!(snapshot = %id, %error, "fork snapshot was not deleted; it remains listed");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{
        insert_vm, request_json, response_json, test_runtime, test_state_with_audit,
    };
    use serde_json::json;
    use tarit_types::Timestamp;

    fn insert_snapshot(state: &AppState, vm: Uuid, age_secs: i64) -> Uuid {
        let snapshot_id = Uuid::new_v4();
        state
            .store
            .lock()
            .unwrap()
            .insert_snapshot(&tarit_store::SnapshotRecord {
                snapshot_id,
                path: format!("/private/{snapshot_id}.ram"),
                overlay_path: None,
                host_id: state.config.host_id.clone(),
                owner_key: Some("tenant-a".into()),
                api_key_id: Some("key-a".into()),
                vm_id: vm,
                ephemeral_owner_vm_id: None,
                memory_mib: Some(256),
                vcpus: Some(1),
                kernel_path: None,
                rootfs_path: None,
                rootfs_read_only: None,
                cmdline: None,
                content_digest: None,
                size_bytes: Some(4096),
                // The oldest one was taken before this was measured.
                allocated_bytes: (age_secs < 30).then_some(512),
                created_at: Timestamp::now() - time::SignedDuration::seconds(age_secs),
            })
            .unwrap();
        snapshot_id
    }

    async fn get(app: &axum::Router, uri: &str, key: &str) -> serde_json::Value {
        let response = request_json(app.clone(), "GET", uri, key, json!({})).await;
        assert_eq!(response.status(), StatusCode::OK, "{uri}");
        response_json(response).await
    }

    async fn status(
        app: &axum::Router,
        method: &str,
        uri: &str,
        key: &str,
        body: serde_json::Value,
    ) -> StatusCode {
        request_json(app.clone(), method, uri, key, body)
            .await
            .status()
    }

    fn snapshot_ids(body: &serde_json::Value) -> Vec<String> {
        body["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|snapshot| snapshot["snapshot_id"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn a_vm_lists_its_own_snapshots_and_the_chain_it_descends_from() {
        let (state, _writes) = test_state_with_audit();
        let (vm, fork) = (Uuid::new_v4(), Uuid::new_v4());
        insert_vm(&state, vm, "tenant-a", VmStatus::Running);
        insert_vm(&state, fork, "tenant-a", VmStatus::Running);
        // vm: clean -> second. The fork was restored from `clean` and then
        // took a snapshot of its own.
        let clean = insert_snapshot(&state, vm, 30);
        let second = insert_snapshot(&state, vm, 20);
        let forked = insert_snapshot(&state, fork, 10);
        {
            let store = state.store.lock().unwrap();
            let now = Timestamp::now();
            let record = |vm, snapshot, name| {
                store
                    .record_snapshot_lineage("tenant-a", vm, snapshot, name, now)
                    .unwrap()
            };
            record(vm, clean, Some("clean"));
            record(vm, second, None);
            store
                .set_snapshot_head("tenant-a", fork, Some(clean), now)
                .unwrap();
            record(fork, forked, None);
        }
        let app = crate::api::router(state.clone());
        test_runtime().block_on(async {
            let own = get(&app, &format!("/v1/vms/{vm}/snapshots"), "tenant-a-key").await;
            assert_eq!(own["vm_id"], vm.to_string());
            assert_eq!(own["head_snapshot_id"], second.to_string());
            assert_eq!(snapshot_ids(&own), [second.to_string(), clean.to_string()]);
            assert_eq!(own["snapshots"][0]["parent_snapshot_id"], clean.to_string());
            assert_eq!(own["snapshots"][1]["name"], "clean");
            assert!(own["snapshots"][1].get("parent_snapshot_id").is_none());
            assert_eq!(own["snapshots"][0]["size_bytes"], 4096);
            assert_eq!(own["snapshots"][0]["allocated_bytes"], 512);
            assert_eq!(own["snapshots"][1]["size_bytes"], 4096);
            assert!(own["snapshots"][1].get("allocated_bytes").is_none());

            // The fork sees its own snapshot and the one it came from, but
            // not the snapshot its source took afterwards.
            let child = get(&app, &format!("/v1/vms/{fork}/snapshots"), "tenant-a-key").await;
            assert_eq!(child["head_snapshot_id"], forked.to_string());
            assert_eq!(
                snapshot_ids(&child),
                [forked.to_string(), clean.to_string()]
            );

            // The tenant-wide list carries the same tree.
            let all = get(&app, "/v1/snapshots", "tenant-a-key").await;
            let all = all.as_array().unwrap();
            assert_eq!(all.len(), 3);
            let parent_of = |id: Uuid| {
                all.iter()
                    .find(|snapshot| snapshot["snapshot_id"] == id.to_string())
                    .unwrap()["parent_snapshot_id"]
                    .clone()
            };
            assert_eq!(parent_of(second), clean.to_string());
            assert_eq!(parent_of(forked), clean.to_string());

            // Another tenant sees neither the VM's list nor the tree, and
            // an admin key of another tenant is no exception.
            let uri = format!("/v1/vms/{vm}/snapshots");
            for key in ["tenant-b-key", "admin-key"] {
                assert_eq!(get(&app, "/v1/snapshots", key).await, json!([]));
                assert_eq!(
                    status(&app, "GET", &uri, key, json!({})).await,
                    StatusCode::FORBIDDEN,
                    "{key}"
                );
            }
            let uri = format!("/v1/vms/{}/snapshots", Uuid::new_v4());
            assert_eq!(
                status(&app, "GET", &uri, "tenant-a-key", json!({})).await,
                StatusCode::NOT_FOUND
            );
        });
    }

    #[test]
    fn rollback_and_multi_fork_requests_are_checked_before_any_vm_is_touched() {
        let (state, _writes) = test_state_with_audit();
        let (running, hibernated) = (Uuid::new_v4(), Uuid::new_v4());
        insert_vm(&state, running, "tenant-a", VmStatus::Running);
        insert_vm(&state, hibernated, "tenant-a", VmStatus::Hibernated);
        let snapshot = insert_snapshot(&state, hibernated, 10);
        let app = crate::api::router(state.clone());
        test_runtime().block_on(async {
            let rollback = |vm: Uuid| format!("/v1/vms/{vm}/rollback");
            let body = json!({ "snapshot_id": snapshot });
            for (vm, key, body, expected) in [
                (running, "tenant-b-key", body.clone(), StatusCode::FORBIDDEN),
                // Rollback restores customer state: owner-bound for admins too.
                (running, "admin-key", body.clone(), StatusCode::FORBIDDEN),
                (hibernated, "admin-key", body.clone(), StatusCode::FORBIDDEN),
                // Only a running VM is rolled back; a hibernated one is not
                // woken just to be stopped again.
                (
                    hibernated,
                    "tenant-a-key",
                    body.clone(),
                    StatusCode::CONFLICT,
                ),
                (Uuid::new_v4(), "tenant-a-key", body, StatusCode::NOT_FOUND),
                (
                    running,
                    "tenant-a-key",
                    json!({}),
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
            ] {
                assert_eq!(
                    status(&app, "POST", &rollback(vm), key, body.clone()).await,
                    expected,
                    "rollback of {vm} with {body}"
                );
            }

            let fork = |vm: Uuid| format!("/v1/vms/{vm}/fork");
            let child = Uuid::new_v4();
            for (vm, key, body, expected) in [
                (
                    running,
                    "tenant-a-key",
                    json!({ "count": 0 }),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    running,
                    "tenant-a-key",
                    json!({ "count": tarit_types::MAX_FORK_COUNT + 1 }),
                    StatusCode::BAD_REQUEST,
                ),
                // A caller-chosen id names one child.
                (
                    running,
                    "tenant-a-key",
                    json!({ "count": 2, "id": child }),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    running,
                    "tenant-a-key",
                    json!({ "keep_snapshot": true, "id": child }),
                    StatusCode::BAD_REQUEST,
                ),
                (
                    running,
                    "tenant-b-key",
                    json!({ "count": 2 }),
                    StatusCode::FORBIDDEN,
                ),
                // One capture shared by several children is a snapshot of the
                // source: owner-bound for admins too, before anything runs.
                (
                    running,
                    "admin-key",
                    json!({ "count": 2 }),
                    StatusCode::FORBIDDEN,
                ),
                (
                    running,
                    "admin-key",
                    json!({ "keep_snapshot": true }),
                    StatusCode::FORBIDDEN,
                ),
                (
                    hibernated,
                    "tenant-a-key",
                    json!({ "count": 2 }),
                    StatusCode::CONFLICT,
                ),
                (
                    running,
                    "tenant-a-key",
                    json!({ "children": 2 }),
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
            ] {
                assert_eq!(
                    status(&app, "POST", &fork(vm), key, body.clone()).await,
                    expected,
                    "fork of {vm} with {body}"
                );
            }

            // A named snapshot is a snapshot: owner-bound for every role.
            for key in ["tenant-b-key", "admin-key"] {
                assert_eq!(
                    status(
                        &app,
                        "POST",
                        &format!("/v1/vms/{running}/snapshot"),
                        key,
                        json!({ "name": "before" }),
                    )
                    .await,
                    StatusCode::FORBIDDEN,
                    "{key}"
                );
            }
        });
        // Nothing was created or snapshotted along the way.
        let store = state.store.lock().unwrap();
        assert_eq!(store.list_snapshots().unwrap().len(), 1);
        assert_eq!(store.get_snapshot_head("tenant-a", running).unwrap(), None);
    }
}
