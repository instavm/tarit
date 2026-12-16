//! Scale to zero: hibernate a VM that has gone unused for its idle timeout.
//!
//! A VM with an idle timeout is hibernated once nothing has used it for that
//! long, and wakes on the next request through any of the ways in (exec,
//! files, PTY, SSH, a share). "Use" is what the control plane can see:
//!
//! - a command or file transfer in progress ([`crate::activity`]),
//! - an open PTY or SSH connection (the PTY registry),
//! - share traffic being proxied (the supervisor's network leases),
//! - and the moment of any activation, stamped under the activation gate.
//!
//! A process running inside the guest with none of those open is not use: it
//! is frozen with the VM and continues when the VM wakes.
//!
//! Hibernation rechecks idleness after it holds the VM's activation gate.
//! Every request stamps its use while holding that same gate, so a request
//! either is seen and cancels the hibernation, or waits for it and wakes the
//! VM. It is never served by a VM that is being torn down under it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::{Extension, Json};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tarit_types::{
    audit_action, audit_outcome, OrchError, VmRecord, VmStatus, MAX_IDLE_TIMEOUT_SECS,
    MIN_IDLE_TIMEOUT_SECS,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::api::{ensure_vm_access, ApiError, AppState};
use crate::cluster::{self, Owner};
use crate::config::{ApiIdentity, ApiRole};
use crate::{audit, ops};

/// How often idle VMs are looked for. An idle VM is hibernated within this
/// long after its timeout passes.
const REAP_INTERVAL: Duration = Duration::from_secs(1);
/// Idle VMs hibernated at once. Each hibernation writes guest RAM to disk.
const REAP_CONCURRENCY: usize = 4;
/// How long a VM whose hibernation failed is left alone before a retry.
const REAP_RETRY_AFTER: Duration = Duration::from_secs(60);
/// Ticks between prunes of activity entries for VMs that no longer exist.
const PRUNE_EVERY_TICKS: u64 = 60;

pub(crate) fn validate_idle_timeout(secs: u64) -> Result<(), OrchError> {
    if (MIN_IDLE_TIMEOUT_SECS..=MAX_IDLE_TIMEOUT_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(OrchError::BadRequest(format!(
            "idle_timeout_secs must be between {MIN_IDLE_TIMEOUT_SECS} and {MAX_IDLE_TIMEOUT_SECS}"
        )))
    }
}

/// Whether anything the control plane can see is using the VM right now.
pub(crate) fn in_use(state: &AppState, id: Uuid) -> bool {
    state.activity.in_use(id)
        || state.pty_registry.vm_connections(id) > 0
        || state.supervisor.network_lease_active(id)
}

/// How long the VM has gone unused, or `None` while it is in use or before
/// it has been seen running.
fn idle_for(state: &AppState, id: Uuid) -> Option<Duration> {
    if in_use(state, id) {
        return None;
    }
    state.activity.idle_for(id)
}

/// A VM's idle timeout and where it stands against it.
#[derive(Debug, Serialize)]
pub(crate) struct IdlePolicy {
    vm_id: Uuid,
    /// `null` when the VM is never hibernated for being idle.
    idle_timeout_secs: Option<u64>,
    /// A command, file transfer, PTY, SSH session or share request is open.
    in_use: bool,
    /// Seconds since the VM was last used. `null` while it is in use or not
    /// running.
    idle_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdlePolicyRequest {
    /// `null` turns idle hibernation off.
    idle_timeout_secs: Option<u64>,
}

fn local_policy(state: &AppState, id: Uuid, owner_key: &str) -> Result<IdlePolicy, OrchError> {
    let running = ops::get_local_view(state, id)?.status == VmStatus::Running;
    Ok(IdlePolicy {
        vm_id: id,
        idle_timeout_secs: ops::idle_timeout_local(state, id, owner_key)?,
        in_use: running && in_use(state, id),
        idle_secs: running
            .then(|| idle_for(state, id))
            .flatten()
            .map(|idle| idle.as_secs()),
    })
}

/// Authorize the caller for a VM this node runs and return its owner.
async fn local_owner(
    lookup: fn(&AppState, Uuid) -> Result<VmRecord, OrchError>,
    state: &AppState,
    id: Uuid,
    identity: &ApiIdentity,
) -> Result<String, OrchError> {
    match cluster::resolve_owner(state, id).await? {
        Owner::Local => {
            let vm = lookup(state, id)?;
            ensure_vm_access(identity, &vm)?;
            vm.owner_key
                .ok_or_else(|| OrchError::Conflict(format!("VM {id} has no tenant owner")))
        }
        Owner::Remote(peer) if !peer.serves_sandbox_routes => Err(OrchError::Conflict(
            "this VM runs on another node, and idle policy requests are not forwarded \
             between nodes yet; send the request to the node that owns it"
                .into(),
        )),
        Owner::Remote(_) => Err(OrchError::Conflict(
            "VM ownership changed during the idle policy request, retry the request".into(),
        )),
    }
}

/// `GET /v1/vms/{id}/idle-policy`.
pub(crate) async fn get_idle_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<IdlePolicy>, ApiError> {
    let owner = local_owner(ops::get_local_view, &state, id, &identity).await?;
    Ok(Json(local_policy(&state, id, &owner)?))
}

/// `PUT /v1/vms/{id}/idle-policy`.
pub(crate) async fn put_idle_policy(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<IdlePolicyRequest>,
) -> Result<Json<IdlePolicy>, ApiError> {
    if let Some(secs) = request.idle_timeout_secs {
        validate_idle_timeout(secs)?;
    }
    let owner = local_owner(ops::get_local, &state, id, &identity).await?;
    // The reaper hibernates as the owner, and hibernation is owner-bound for
    // every role, so only the owner may arm it. Checked on the same record
    // the owner was read from.
    if owner != identity.tenant {
        return Err(OrchError::Forbidden("VM belongs to another tenant".into()).into());
    }
    ops::set_idle_timeout_local(&state, id, &owner, request.idle_timeout_secs)?;
    audit::record(
        &state,
        &identity,
        audit_action::UPDATE_IDLE_POLICY,
        Some(id),
        audit_outcome::OK,
        Some(match request.idle_timeout_secs {
            Some(secs) => format!("idle_timeout_secs={secs}"),
            None => "idle_timeout_secs=none".into(),
        }),
    );
    Ok(Json(local_policy(&state, id, &owner)?))
}

/// A fork behaves like its source: give the child the source's idle timeout.
pub(crate) fn inherit_idle_timeout(
    state: &AppState,
    source_id: Uuid,
    source_owner: &str,
    child_id: Uuid,
    child_owner: &str,
) -> Result<(), OrchError> {
    match ops::idle_timeout_local(state, source_id, source_owner)? {
        Some(secs) => ops::set_idle_timeout_local(state, child_id, child_owner, Some(secs)),
        None => Ok(()),
    }
}

/// VMs due for hibernation: `(vm, owner, api key, timeout)`.
fn due(
    state: &AppState,
    retry_after: &mut Vec<(Uuid, Instant)>,
) -> Vec<(Uuid, String, String, u64)> {
    let policies = match state.store.lock() {
        Ok(store) => store.list_idle_timeouts(),
        Err(_) => return Vec::new(),
    };
    let policies = match policies {
        Ok(policies) => policies,
        Err(error) => {
            tracing::warn!(%error, "idle reaper could not list idle policies");
            return Vec::new();
        }
    };
    let now = Instant::now();
    retry_after.retain(|(_, until)| *until > now);
    let mut due = Vec::new();
    for (id, owner, secs) in policies {
        let vm = state
            .vm_cache
            .read()
            .ok()
            .and_then(|cache| cache.get(&id).cloned());
        let Some(vm) = vm.filter(|vm| {
            vm.status == VmStatus::Running && vm.owner_key.as_deref() == Some(owner.as_str())
        }) else {
            // Not running: its clock starts afresh when it next runs.
            state.activity.forget(id);
            continue;
        };
        // PTY and share use is counted elsewhere; carry it onto the clock so
        // the timeout runs from when that use ends.
        if in_use(state, id) {
            state.activity.touch(id);
            continue;
        }
        state.activity.observe(id);
        let idle = state.activity.idle_for(id).unwrap_or_default();
        if idle < Duration::from_secs(secs) || retry_after.iter().any(|(vm, _)| *vm == id) {
            continue;
        }
        let api_key_id = vm.api_key_id.unwrap_or_else(|| "idle-timeout".into());
        due.push((id, owner, api_key_id, secs));
    }
    due
}

/// Hibernate one idle VM. Returns false if it should be left alone a while.
async fn hibernate_idle(
    state: &AppState,
    id: Uuid,
    owner: String,
    api_key_id: String,
    secs: u64,
) -> bool {
    // Hibernation acts for the tenant that owns the VM, never as an admin.
    let identity = ApiIdentity {
        tenant: owner.clone(),
        role: ApiRole::User,
        max_vms: None,
        api_key_id: api_key_id.clone(),
    };
    let check_state = state.clone();
    let still_idle: ops::HibernateCondition = Arc::new(move || {
        idle_for(&check_state, id).is_some_and(|idle| idle >= Duration::from_secs(secs))
    });
    let idle_secs = idle_for(state, id).map_or(secs, |idle| idle.as_secs());
    match ops::hibernate_local_if(state, id, &identity, Some(still_idle)).await {
        Ok(_) => {
            state.activity.forget(id);
            tracing::info!(vm = %id, idle_secs, idle_timeout_secs = secs, "hibernated idle VM");
            audit::record_parts(
                state,
                &api_key_id,
                &owner,
                audit_action::HIBERNATE,
                Some(id),
                audit_outcome::OK,
                Some(format!("idle_secs={idle_secs};idle_timeout_secs={secs}")),
            );
            true
        }
        // It came into use, or stopped running, between the look and the act.
        Err(OrchError::Conflict(_) | OrchError::NotFound(_)) => true,
        Err(error) => {
            tracing::warn!(vm = %id, %error, "could not hibernate idle VM; will retry");
            audit::record_parts(
                state,
                &api_key_id,
                &owner,
                audit_action::HIBERNATE,
                Some(id),
                audit_outcome::ERROR,
                Some(format!(
                    "idle_timeout_secs={secs};{}",
                    crate::api::public_operation_error(&error)
                )),
            );
            false
        }
    }
}

/// One pass: hibernate every VM that is due.
pub(crate) async fn reap_idle(state: &AppState, retry_after: &mut Vec<(Uuid, Instant)>) {
    let failed: Vec<Uuid> = futures_util::stream::iter(due(state, retry_after))
        .map(|(id, owner, api_key_id, secs)| async move {
            (!hibernate_idle(state, id, owner, api_key_id, secs).await).then_some(id)
        })
        .buffer_unordered(REAP_CONCURRENCY)
        .filter_map(|failed| async move { failed })
        .collect()
        .await;
    let until = Instant::now() + REAP_RETRY_AFTER;
    retry_after.extend(failed.into_iter().map(|id| (id, until)));
}

/// Forget activity of VMs that no longer exist on this node.
fn prune(state: &AppState) {
    let Ok(cache) = state.vm_cache.read() else {
        return;
    };
    let gone: Vec<Uuid> = state
        .activity
        .tracked()
        .into_iter()
        .filter(|id| !cache.contains_key(id))
        .collect();
    drop(cache);
    for id in gone {
        state.activity.forget(id);
    }
}

pub(crate) fn spawn_idle_reaper(
    state: AppState,
    mut shutdown_rx: watch::Receiver<Option<&'static str>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(REAP_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut retry_after = Vec::new();
        let mut ticks = 0u64;
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(Option::is_some) => break,
                _ = interval.tick() => {}
            }
            reap_idle(&state, &mut retry_after).await;
            ticks += 1;
            if ticks.is_multiple_of(PRUNE_EVERY_TICKS) {
                prune(&state);
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::{
        insert_vm, request_json, response_json, test_runtime, test_state, test_state_with_audit,
    };
    use crate::api::StoreWrite;
    use axum::http::StatusCode;

    #[test]
    fn idle_timeouts_are_bounded() {
        assert!(validate_idle_timeout(MIN_IDLE_TIMEOUT_SECS).is_ok());
        assert!(validate_idle_timeout(MAX_IDLE_TIMEOUT_SECS).is_ok());
        for bad in [0, MIN_IDLE_TIMEOUT_SECS - 1, MAX_IDLE_TIMEOUT_SECS + 1] {
            assert!(matches!(
                validate_idle_timeout(bad),
                Err(OrchError::BadRequest(_))
            ));
        }
    }

    #[test]
    fn idle_policy_is_read_set_and_cleared_through_the_api() {
        let state = test_state();
        let vm = Uuid::new_v4();
        insert_vm(&state, vm, "tenant-a", VmStatus::Running);
        let uri = format!("/v1/vms/{vm}/idle-policy");
        test_runtime().block_on(async {
            let app = crate::api::router(state.clone());
            let call = |method: &'static str, key: &'static str, body: serde_json::Value| {
                request_json(app.clone(), method, &uri, key, body)
            };
            let none = serde_json::Value::Null;
            let initial = response_json(call("GET", "tenant-a-key", none.clone()).await).await;
            assert_eq!(initial["idle_timeout_secs"], none);
            assert_eq!(initial["vm_id"], vm.to_string());

            let set = call(
                "PUT",
                "tenant-a-key",
                serde_json::json!({ "idle_timeout_secs": 300 }),
            )
            .await;
            assert_eq!(set.status(), StatusCode::OK);
            let set = response_json(set).await;
            assert_eq!(set["idle_timeout_secs"], 300);
            assert_eq!(set["in_use"], false);
            // Setting the policy is itself a use.
            assert_eq!(set["idle_secs"], 0);

            // An open command shows as use, with no idle time.
            let session = state.activity.begin_session(vm).unwrap();
            let busy = response_json(call("GET", "tenant-a-key", none.clone()).await).await;
            assert_eq!(busy["in_use"], true);
            assert_eq!(busy["idle_secs"], none);
            drop(session);

            for bad in [
                serde_json::json!({ "idle_timeout_secs": 1 }),
                serde_json::json!({ "idle_timeout_secs": MAX_IDLE_TIMEOUT_SECS + 1 }),
            ] {
                let response = call("PUT", "tenant-a-key", bad).await;
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            }
            // The reaper hibernates as the owner, so only the owner may arm
            // it; an admin key of another tenant is refused like hibernate.
            for key in ["tenant-b-key", "admin-key"] {
                let foreign =
                    call("PUT", key, serde_json::json!({ "idle_timeout_secs": 60 })).await;
                assert_eq!(foreign.status(), StatusCode::FORBIDDEN, "{key}");
            }
            assert_eq!(
                ops::idle_timeout_local(&state, vm, "tenant-a").unwrap(),
                Some(300)
            );

            let cleared = call(
                "PUT",
                "tenant-a-key",
                serde_json::json!({ "idle_timeout_secs": null }),
            )
            .await;
            assert_eq!(response_json(cleared).await["idle_timeout_secs"], none);
            assert!(state
                .store
                .lock()
                .unwrap()
                .list_idle_timeouts()
                .unwrap()
                .is_empty());
        });
    }

    #[test]
    fn create_stores_the_idle_timeout_and_rejects_an_invalid_one_first() {
        let (mut state, mut writes) = test_state_with_audit();
        state.config.warm_pool.enabled = true;
        let id = Uuid::new_v4();
        let request: tarit_types::CreateVmRequest =
            serde_json::from_value(serde_json::json!({})).unwrap();
        state
            .supervisor
            .seed_warm_for_test(
                id,
                crate::supervisor::VmSpawnConfig::from_defaults(&state.config, &request),
            )
            .unwrap();
        test_runtime().block_on(async {
            tokio::spawn(async move {
                while let Some(write) = writes.recv().await {
                    if let StoreWrite::VmDurable(_, completion) = write {
                        let _ = completion.send(Ok(()));
                    }
                }
            });
            let app = crate::api::router(state.clone());
            let rejected = request_json(
                app.clone(),
                "POST",
                "/v1/vms",
                "tenant-a-key",
                serde_json::json!({ "idle_timeout_secs": 1 }),
            )
            .await;
            assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
            // Nothing was created: the warm VM is still there to be claimed.
            let created = request_json(
                app.clone(),
                "POST",
                "/v1/vms",
                "tenant-a-key",
                serde_json::json!({ "idle_timeout_secs": 120 }),
            )
            .await;
            assert_eq!(created.status(), StatusCode::CREATED);
            assert_eq!(response_json(created).await["id"], id.to_string());
            assert_eq!(
                ops::idle_timeout_local(&state, id, "tenant-a").unwrap(),
                Some(120)
            );
        });
    }

    #[test]
    fn only_running_idle_vms_past_their_timeout_are_due() {
        let state = test_state();
        let idle = Uuid::new_v4();
        let busy = Uuid::new_v4();
        let fresh = Uuid::new_v4();
        let paused = Uuid::new_v4();
        let unlimited = Uuid::new_v4();
        for (id, status) in [
            (idle, VmStatus::Running),
            (busy, VmStatus::Running),
            (fresh, VmStatus::Running),
            (paused, VmStatus::Paused),
            (unlimited, VmStatus::Running),
        ] {
            insert_vm(&state, id, "tenant-a", status);
        }
        for (id, secs) in [(idle, 5), (busy, 5), (paused, 5), (fresh, 3600)] {
            ops::set_idle_timeout_local(&state, id, "tenant-a", Some(secs)).unwrap();
        }
        let mut retry_after = Vec::new();
        // Nothing is due the moment it is first seen.
        assert!(due(&state, &mut retry_after).is_empty());

        // Age every clock past five seconds without sleeping.
        state.activity.age_for_test(Duration::from_secs(6));
        let _session = state.activity.begin_session(busy).unwrap();
        let ids: Vec<Uuid> = due(&state, &mut retry_after)
            .into_iter()
            .map(|(id, ..)| id)
            .collect();
        // Not the busy VM, the one with a long timeout, the paused one, or
        // the one with no timeout at all.
        assert_eq!(ids, vec![idle]);

        // A VM whose hibernation just failed is left alone for a while.
        retry_after.push((idle, Instant::now() + Duration::from_secs(60)));
        assert!(due(&state, &mut retry_after).is_empty());

        // The policy belongs to the tenant that owns the VM.
        retry_after.clear();
        state
            .vm_cache
            .write()
            .unwrap()
            .get_mut(&idle)
            .unwrap()
            .owner_key = Some("tenant-b".into());
        assert!(due(&state, &mut retry_after).is_empty());
    }

    #[test]
    fn open_ptys_count_as_use_and_restart_the_clock() {
        let state = test_state();
        let vm = Uuid::new_v4();
        insert_vm(&state, vm, "tenant-a", VmStatus::Running);
        ops::set_idle_timeout_local(&state, vm, "tenant-a", Some(5)).unwrap();
        let mut retry_after = Vec::new();
        state.activity.age_for_test(Duration::from_secs(6));
        let pty = state
            .pty_registry
            .try_acquire_connection("tenant-a", vm)
            .unwrap();
        assert!(in_use(&state, vm));
        assert!(due(&state, &mut retry_after).is_empty());
        // The timeout runs from when the PTY closed, not from before it.
        drop(pty);
        assert!(!in_use(&state, vm));
        assert!(due(&state, &mut retry_after).is_empty());
        state.activity.age_for_test(Duration::from_secs(6));
        assert_eq!(due(&state, &mut retry_after).len(), 1);
    }
}
