//! Cluster routing + placement.
//!
//! In cluster mode (a Postgres fleet is configured) the fleet map is the
//! authoritative source of VM ownership. This module resolves which node owns a
//! VM (so any node can forward a request to the owner), picks a peer for
//! cross-node placement when the local host is at capacity, and keeps the
//! ownership map in sync. Single-host mode degrades to the local store.

use uuid::Uuid;

use crate::api::AppState;
use tarit_store::HostRecord;
use tarit_types::{OrchError, VmRecord};

#[cfg(test)]
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

/// Where a VM lives relative to this node.
pub enum Owner {
    Local,
    /// The owning peer's identity and advertised RPC base URL (from the fleet
    /// registry). Both are retained so request authentication is bound to the
    /// intended host rather than only to an attacker-controlled URL.
    Remote(PeerTarget),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTarget {
    pub host_id: String,
    pub boot_session_id: Uuid,
    pub rpc_addr: String,
    /// From the same fleet row: the peer serves the owner routes v0.2.0
    /// lacks. Only the senders of those routes consult it.
    pub serves_sandbox_routes: bool,
}

impl std::fmt::Display for PeerTarget {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}@{}", self.host_id, self.rpc_addr)
    }
}

#[cfg(test)]
static TEST_AUTHORITATIVE_OWNERS: OnceLock<Mutex<HashMap<(String, Uuid), PeerTarget>>> =
    OnceLock::new();

#[cfg(test)]
pub(crate) fn set_test_authoritative_owner(
    host_id: &str,
    id: Uuid,
    target_host_id: &str,
    rpc_addr: String,
) {
    TEST_AUTHORITATIVE_OWNERS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .expect("test authoritative owner lock")
        .insert(
            (host_id.to_string(), id),
            PeerTarget {
                host_id: target_host_id.to_string(),
                boot_session_id: Uuid::nil(),
                rpc_addr,
                serves_sandbox_routes: true,
            },
        );
}

pub(crate) const HOOK_PEER_UNAVAILABLE: &str =
    "peer has not advertised enforcement of the required post-fork hook; retry after the peer upgrade";

pub(crate) async fn ensure_peer_repair_policy(
    state: &AppState,
    target: &PeerTarget,
) -> Result<(), OrchError> {
    if !state.config.require_post_fork_hook {
        return Ok(());
    }
    ensure_peer_requires_hook(state, target).await
}

/// Whether every restore on `target` requires the hook, whatever this node's
/// own setting. A peer does not advertise what its warm classes require.
pub(crate) async fn ensure_peer_requires_hook(
    state: &AppState,
    target: &PeerTarget,
) -> Result<(), OrchError> {
    if let Some(fleet) = &state.fleet {
        if fleet_lookup(
            "fleet peer_requires_post_fork_hook",
            fleet.peer_requires_post_fork_hook(&target.host_id, target.boot_session_id),
        )
        .await?
        .map_err(|error| OrchError::Unavailable(format!("peer repair policy lookup: {error}")))?
        {
            return Ok(());
        }
    }
    Err(OrchError::Unavailable(HOOK_PEER_UNAVAILABLE.into()))
}

pub(crate) fn vm_not_found(state: &AppState, id: Uuid) -> OrchError {
    let registry = if state.fleet.is_some() {
        "fleet"
    } else {
        "cluster"
    };
    OrchError::NotFound(format!("vm {id} not found in {registry}"))
}

/// Start of the message of every error that means the fleet store is out of
/// reach, so callers can tell an outage from an owner that is gone.
const FLEET_OUTAGE: &str = "fleet store unavailable";

/// Longest a request waits for one fleet ownership lookup. Socket timeouts
/// in the pool catch a database host that is gone, but not a server that
/// accepts and acknowledges traffic without answering (paused or wedged).
pub(crate) const FLEET_LOOKUP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Map a fleet store error for an API response: an unreachable or silent
/// store is a temporary outage (503), anything else an internal error.
pub(crate) fn fleet_error(context: &str, error: tarit_fleet::FleetError) -> OrchError {
    if error.is_unavailable() {
        OrchError::Unavailable(format!("{FLEET_OUTAGE}: {context}: {error}"))
    } else {
        OrchError::Internal(format!("{context}: {error}"))
    }
}

/// Run one fleet lookup within [`FLEET_LOOKUP_DEADLINE`]. The outer error is
/// the deadline; the inner result is the lookup's own.
pub(crate) async fn fleet_lookup<T>(
    context: &str,
    lookup: impl std::future::Future<Output = Result<T, tarit_fleet::FleetError>>,
) -> Result<Result<T, tarit_fleet::FleetError>, OrchError> {
    fleet_lookup_within(FLEET_LOOKUP_DEADLINE, context, lookup).await
}

pub(crate) async fn fleet_lookup_within<T>(
    deadline: std::time::Duration,
    context: &str,
    lookup: impl std::future::Future<Output = Result<T, tarit_fleet::FleetError>>,
) -> Result<Result<T, tarit_fleet::FleetError>, OrchError> {
    tokio::time::timeout(deadline, lookup).await.map_err(|_| {
        OrchError::Unavailable(format!(
            "{FLEET_OUTAGE}: {context}: no answer within {} ms",
            deadline.as_millis()
        ))
    })
}

/// Retry-After for a fleet outage answer: the store is retried no sooner
/// than a pooled connection could be opened again.
pub(crate) const FLEET_OUTAGE_RETRY_AFTER_SECS: u64 = 5;

/// Whether `error` came from the fleet store being out of reach.
pub(crate) fn is_fleet_outage(error: &OrchError) -> bool {
    matches!(error, OrchError::Unavailable(message) if message.starts_with(FLEET_OUTAGE))
}

/// A URL for a database nothing listens on.
#[cfg(test)]
fn refused_database_url() -> String {
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    format!("postgres://u:p@127.0.0.1:{port}/tarit?sslmode=disable")
}

/// A real fleet error for a database that refuses connections, for tests of
/// how callers map an outage.
#[cfg(test)]
pub(crate) async fn refused_fleet_error() -> tarit_fleet::FleetError {
    let error =
        tarit_fleet::PostgresFleet::connect_with_replication_policy(&refused_database_url(), 1, 1)
            .await
            .err()
            .expect("nothing listens on the port");
    assert!(error.is_unavailable(), "{error:?}");
    error
}

/// A fleet store whose database refuses connections: every call fails as
/// an outage.
#[cfg(test)]
pub(crate) fn unreachable_fleet() -> std::sync::Arc<tarit_fleet::PostgresFleet> {
    std::sync::Arc::new(tarit_fleet::PostgresFleet::unmigrated(&refused_database_url()).unwrap())
}

/// Resolve the owner of `id`. In cluster mode the fleet ownership map is
/// authoritative and unavailable authority fails closed: an unreachable fleet
/// store answers 503 within [`FLEET_LOOKUP_DEADLINE`]. Single-host mode
/// falls back to the local store so the node still answers for VMs it owns.
pub async fn resolve_owner(state: &AppState, id: Uuid) -> Result<Owner, OrchError> {
    if let Some(fleet) = &state.fleet {
        // Bound admission before a command can reach the guest. A table lock
        // must not queue writes behind the longer general store deadline.
        let host_id = fleet_lookup_within(
            std::time::Duration::from_secs(1),
            "fleet get_vm_host",
            fleet.get_vm_host(id),
        )
        .await?
        .map_err(|error| fleet_error("fleet get_vm_host", error))?
        .ok_or_else(|| vm_not_found(state, id))?;
        if host_id == state.config.host_id {
            return Ok(Owner::Local);
        }
        let (now, host) = fleet_lookup("fleet get_host", fleet.get_host_with_clock(&host_id))
            .await?
            .map_err(|error| fleet_error("fleet get_host", error))?
            .ok_or_else(|| {
                OrchError::Unavailable(format!("owner host {host_id} is not registered"))
            })?;
        ensure_routable_host(&host, now, "VM owner")?;
        let boot_session_id = host.boot_session_id.ok_or_else(|| {
            OrchError::Unavailable(format!("owner host {host_id} has no boot session"))
        })?;
        return host
            .rpc_addr
            .map(|rpc_addr| {
                Owner::Remote(PeerTarget {
                    host_id: host_id.clone(),
                    boot_session_id,
                    rpc_addr,
                    serves_sandbox_routes: host.serves_sandbox_routes,
                })
            })
            .ok_or_else(|| {
                OrchError::Unavailable(format!("owner host {host_id} has no RPC address"))
            });
    }
    #[cfg(test)]
    if let Some(target) = TEST_AUTHORITATIVE_OWNERS.get().and_then(|owners| {
        owners
            .lock()
            .ok()?
            .get(&(state.config.host_id.clone(), id))
            .cloned()
    }) {
        return Ok(Owner::Remote(target));
    }

    // Single-node fast path: if the VM is running (or paused) on THIS node it
    // is ours, so skip the mutex-guarded SQLite read.
    if state.supervisor.is_running(id) {
        return Ok(Owner::Local);
    }
    let exists = state
        .vm_cache
        .read()
        .map(|cache| {
            cache
                .get(&id)
                .is_some_and(|vm| vm.status != tarit_types::VmStatus::Stopped)
        })
        .unwrap_or(false);
    if exists {
        Ok(Owner::Local)
    } else {
        Err(vm_not_found(state, id))
    }
}

/// All peers (best-first) that could place a VM of the given shape right now:
/// healthy, fresh heartbeat, advertising free capacity. Least-loaded first
/// (spread), ties broken by most free memory. The caller tries them in order,
/// so placement only fails when NO node in the cluster can take the VM.
pub async fn place_candidates(state: &AppState, vcpus: u8, mem_mib: u64) -> Vec<PeerTarget> {
    let Some(fleet) = state.fleet.as_ref() else {
        return Vec::new();
    };
    let Ok(Ok((now, hosts))) =
        fleet_lookup("fleet list_hosts_with_clock", fleet.list_hosts_with_clock()).await
    else {
        return Vec::new();
    };
    let Ok(Ok(cordoned)) =
        fleet_lookup("fleet unschedulable_hosts", fleet.unschedulable_hosts()).await
    else {
        return Vec::new();
    };
    let mut candidates: Vec<_> = hosts
        .into_iter()
        .filter(|h| {
            h.host_id != state.config.host_id
                && !cordoned.contains(&h.host_id)
                && h.healthy
                && h.rpc_addr.is_some()
                && h.boot_session_id.is_some()
                && tarit_fleet::host_heartbeat_is_fresh(h.last_heartbeat, now)
                && h.free_vcpus >= vcpus as u64
                && h.free_memory_mib >= mem_mib
        })
        .collect();

    candidates.sort_by(|a, b| {
        a.sandbox_count
            .cmp(&b.sandbox_count)
            .then(b.free_memory_mib.cmp(&a.free_memory_mib))
    });
    candidates
        .into_iter()
        .filter_map(|host| {
            let boot_session_id = host.boot_session_id?;
            host.rpc_addr.map(|rpc_addr| PeerTarget {
                host_id: host.host_id,
                boot_session_id,
                rpc_addr,
                serves_sandbox_routes: host.serves_sandbox_routes,
            })
        })
        .collect()
}

/// Resolve a host_id to its advertised peer RPC address (for routing a restore
/// to the node holding the snapshot). `Ok(None)` when running single-host.
pub async fn peer_rpc(state: &AppState, host_id: &str) -> Result<Option<PeerTarget>, OrchError> {
    let Some(fleet) = state.fleet.as_ref() else {
        return Ok(None);
    };
    match fleet_lookup(
        "fleet get_host_with_clock",
        fleet.get_host_with_clock(host_id),
    )
    .await?
    {
        Ok(Some((now, h))) => {
            ensure_routable_host(&h, now, "snapshot owner")?;
            let boot_session_id = h.boot_session_id.ok_or_else(|| {
                OrchError::Unavailable(format!("snapshot owner host {host_id} has no boot session"))
            })?;
            h.rpc_addr
                .map(|rpc_addr| {
                    Some(PeerTarget {
                        host_id: h.host_id,
                        boot_session_id,
                        rpc_addr,
                        serves_sandbox_routes: h.serves_sandbox_routes,
                    })
                })
                .ok_or_else(|| {
                    OrchError::Unavailable(format!(
                        "snapshot owner host {host_id} has no RPC address"
                    ))
                })
        }
        Ok(None) => Err(OrchError::NotFound(format!(
            "snapshot owner host {host_id} not registered in fleet"
        ))),
        Err(e) => Err(fleet_error("fleet get_host", e)),
    }
}

fn ensure_routable_host(
    host: &HostRecord,
    now: tarit_types::Timestamp,
    purpose: &str,
) -> Result<(), OrchError> {
    let fresh = tarit_fleet::host_heartbeat_is_fresh(host.last_heartbeat, now);
    if !host.healthy || !fresh {
        return Err(OrchError::Unavailable(format!(
            "{purpose} host {} is unhealthy or its heartbeat is stale",
            host.host_id
        )));
    }
    Ok(())
}

/// Commit user boot ownership while the boot/shutdown gate is held.
pub async fn record_ownership_required(state: &AppState, vm: &VmRecord) -> Result<(), OrchError> {
    if let Some(fleet) = &state.fleet {
        fleet
            .upsert_vm(vm)
            .await
            .map_err(|e| fleet_error("fleet upsert_vm", e))?;
    }
    Ok(())
}

/// Remove VM ownership from the fleet map on stop/delete so the cluster stops
/// routing to a dead sandbox.
pub async fn clear_ownership(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    if let Some(fleet) = &state.fleet {
        // A bare UUID is not a safe fencing token: the same UUID may have been
        // recreated after this lifecycle began. Use the resource incarnation
        // already persisted in the local record so a stale owner cannot delete a
        // newer fleet claim, even when both incarnations landed on this host.
        let record = state
            .vm_cache
            .read()
            .ok()
            .and_then(|cache| cache.get(&id).cloned())
            .or_else(|| state.store.lock().ok()?.get_vm(id).ok())
            .ok_or_else(|| {
                OrchError::Internal(format!(
                    "refusing unfenced fleet ownership delete for VM {id}: local record missing"
                ))
            })?;
        fleet
            .delete_vm(&record)
            .await
            .map_err(|e| fleet_error("fleet delete_vm", e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_silent_fleet_store_is_a_bounded_outage() {
        let error = fleet_lookup_within(
            std::time::Duration::from_millis(20),
            "fleet get_vm_host",
            std::future::pending::<Result<(), tarit_fleet::FleetError>>(),
        )
        .await
        .expect_err("a lookup that never answers must hit the deadline");
        assert_eq!(error.http_status(), 503);
        assert!(is_fleet_outage(&error), "{error}");

        let answered = fleet_lookup_within(
            std::time::Duration::from_secs(5),
            "fleet get_vm_host",
            async { Ok::<_, tarit_fleet::FleetError>(7) },
        )
        .await
        .expect("an answer within the deadline passes through");
        assert_eq!(answered.unwrap(), 7);
    }

    #[test]
    fn only_an_unreachable_fleet_store_reads_as_an_outage() {
        let rejected = fleet_error(
            "fleet get_vm_host",
            tarit_fleet::FleetError::Config("bad row".into()),
        );
        assert_eq!(rejected.http_status(), 500);
        assert!(!is_fleet_outage(&rejected));
        // A VM's owner being down is Unavailable too, but not a store outage:
        // stale-owner recovery must still run for it.
        assert!(!is_fleet_outage(&OrchError::Unavailable(
            "owner host node-b is not registered".into()
        )));
    }

    fn host(last_heartbeat: tarit_types::Timestamp, healthy: bool) -> HostRecord {
        HostRecord {
            host_id: "node-a".into(),
            boot_session_id: Some(Uuid::nil()),
            peer_certificate_sha256: None,
            rpc_addr: Some("https://node-a.internal".into()),
            sandbox_count: 0,
            free_vcpus: 8,
            free_memory_mib: 8_192,
            healthy,
            last_heartbeat,
            serves_sandbox_routes: true,
        }
    }

    #[test]
    fn routing_rejects_stale_unhealthy_and_far_future_hosts() {
        assert!(ensure_routable_host(
            &host(tarit_types::Timestamp::now(), true),
            tarit_types::Timestamp::now(),
            "owner"
        )
        .is_ok());
        assert!(matches!(
            ensure_routable_host(
                &host(
                    tarit_types::Timestamp::now() - time::SignedDuration::seconds(16),
                    true
                ),
                tarit_types::Timestamp::now(),
                "owner",
            ),
            Err(OrchError::Unavailable(_))
        ));
        assert!(matches!(
            ensure_routable_host(
                &host(tarit_types::Timestamp::now(), false),
                tarit_types::Timestamp::now(),
                "owner"
            ),
            Err(OrchError::Unavailable(_))
        ));
        assert!(matches!(
            ensure_routable_host(
                &host(
                    tarit_types::Timestamp::now() + time::SignedDuration::seconds(6),
                    true
                ),
                tarit_types::Timestamp::now(),
                "owner",
            ),
            Err(OrchError::Unavailable(_))
        ));
    }
}
