//! Egress proxy: adds a tenant's secrets to a VM's HTTPS requests, so the
//! secret never enters the guest.
//!
//! For each running VM bound to secrets (`PUT /v1/vms/{id}/credentials`)
//! taritd listens on the VM's TAP host address, port 443, with the socket
//! bound to that TAP and marked [`EGRESS_PROXY_MARK`]; the TAP's input chain
//! accepts guest connections only to such a socket. taritd writes the guest's
//! `/etc/hosts` so the secrets' host names resolve to that address, and adds
//! the node's egress CA to the guest's CA bundles.
//!
//! The proxy terminates TLS only for a bound host name, with a certificate
//! the egress CA issues for that name. For each request it checks that the
//! request names the same host, removes any header of the secret's name the
//! guest sent, adds the secret, and sends the request to the real host over
//! TLS verified against public roots. The upstream address comes from public
//! DNS and must be a public address outside `TARIT_DENY_EGRESS_CIDRS`.
//! Redirects are returned to the guest, not followed, and the secret's exact
//! value is replaced in response headers and in uncompressed response bodies.
//!
//! A bound host must also be in the VM's egress policy for HTTPS (`host`,
//! `host:443` or `host:443/tcp`); the proxy checks that, the secret's hosts
//! and the VM's binding on every request. A guest that ignores
//! `/etc/hosts` reaches the real host directly, without the secret, and
//! only if its egress policy permits it.

use crate::api::AppState;
use crate::net::{NetAlloc, EGRESS_PROXY_PORT};
use axum::body::Body;
use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use hyper::body::Incoming;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tarit_types::{OrchError, VmStatus};
use uuid::Uuid;
use zeroize::Zeroizing;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);
const GUEST_CONFIG_RETRY: Duration = Duration::from_secs(15);
/// The whole of one guest setup: opening the session, running the script
/// and reading its result.
const GUEST_CONFIG_TIMEOUT: Duration = Duration::from_secs(15);
/// Guest setups the background reconcile runs at once, each for another VM.
const MAX_CONCURRENT_GUEST_SETUPS: usize = 8;
const TLS_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(300);
/// Concurrent proxied connections per VM.
const MAX_CONNECTIONS_PER_VM: usize = 256;
const LEAF_VALIDITY: Duration = Duration::from_secs(7 * 24 * 3600);
const LEAF_RENEW_BEFORE: Duration = Duration::from_secs(24 * 3600);
const LEAF_CACHE_LIMIT: usize = 4096;
const REDACTED: &[u8] = b"[redacted by tarit]";
/// Where the guest finds the egress CA on its own.
pub(crate) const GUEST_CA_PATH: &str = "/etc/tarit/egress-ca.pem";

/// Hop-by-hop headers and the ones the proxy sets itself.
const DROPPED_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "expect",
];

/// Host name to the secret that is sent to it.
pub(crate) type Routes = BTreeMap<String, String>;

#[derive(Default)]
pub(crate) struct EgressProxy {
    vms: Mutex<HashMap<Uuid, VmEntry>>,
    ca: Mutex<Option<Arc<Ca>>>,
    /// One client per source address: the node's default, or an exit.
    clients: Mutex<HashMap<Option<std::net::Ipv4Addr>, reqwest::Client>>,
    /// One reconciliation of a VM at a time, held across its guest setup.
    /// Per VM, so a guest that is slow to answer holds up only its own VM.
    vm_gates: Mutex<HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>,
    /// When to try again to remove the setup of a guest that has no entry.
    cleanup_retry: Mutex<HashMap<Uuid, Instant>>,
    wake: tokio::sync::Notify,
}

struct VmEntry {
    alloc: NetAlloc,
    /// The TAP's interface index when the listener was bound. A TAP made
    /// again under the same name, as on a wake, has a new one, and the old
    /// listener no longer receives anything.
    ifindex: Option<u32>,
    routes: Arc<RwLock<Routes>>,
    listener: tokio::task::JoinHandle<()>,
    /// What the guest was last given, so it is written again only on change.
    guest_config: Option<GuestConfig>,
    retry_at: Option<Instant>,
}

impl Drop for VmEntry {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GuestConfig {
    host_ip: String,
    hosts: Vec<String>,
    ca_pem: String,
}

impl EgressProxy {
    /// Look again soon: a secret changed, or a VM started running again.
    pub(crate) fn secrets_changed(&self) {
        self.wake.notify_one();
    }

    fn vm_gate(&self, id: Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = self
            .vm_gates
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Drop gates nobody holds or waits for.
        gates.retain(|_, gate| Arc::strong_count(gate) > 1);
        Arc::clone(gates.entry(id).or_default())
    }

    fn ca(&self, state: &AppState) -> Result<Arc<Ca>, OrchError> {
        let mut slot = self
            .ca
            .lock()
            .map_err(|_| OrchError::Internal("egress CA lock poisoned".into()))?;
        if let Some(ca) = slot.as_ref() {
            return Ok(Arc::clone(ca));
        }
        let ca = Arc::new(Ca::load_or_create(state)?);
        *slot = Some(Arc::clone(&ca));
        Ok(ca)
    }

    /// The upstream client for traffic leaving from `exit`, so a VM on an
    /// exit sends its credentialed calls from the same address as the rest.
    fn client(
        &self,
        state: &AppState,
        exit: Option<std::net::Ipv4Addr>,
    ) -> Result<reqwest::Client, OrchError> {
        let mut clients = self
            .clients
            .lock()
            .map_err(|_| OrchError::Internal("egress client lock poisoned".into()))?;
        if let Some(client) = clients.get(&exit) {
            return Ok(client.clone());
        }
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(PublicResolver {
                // The TAP's own denies, built-in ones included: the proxy
                // connects from the host, past the TAP's guards.
                denied: crate::net::denied_egress_destinations(&state.config.deny_egress_cidrs),
            }))
            // Bodies arrive as sent, so a compressed one is refused rather
            // than decoded by a client feature enabled elsewhere.
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .read_timeout(UPSTREAM_READ_TIMEOUT)
            .http1_only();
        if let Some(exit) = exit {
            builder = builder.local_address(IpAddr::V4(exit));
        }
        let client = builder
            .build()
            .map_err(|error| OrchError::Internal(format!("egress client: {error}")))?;
        clients.insert(exit, client.clone());
        Ok(client)
    }

    /// Change a running VM's bindings so that no new credential is served
    /// before the guest is set up for it. Under the VM's gate, so no other
    /// reconcile of it runs in between:
    ///
    /// 1. the guest is set up for `staged` (the old and the new hosts) while
    ///    the store still binds the old secrets, so the proxy refuses every
    ///    new one;
    /// 2. `commit` writes the store, comparing with what the change started
    ///    from; until then nothing new is authorized;
    /// 3. the guest is set up for what is stored, dropping removed hosts.
    ///
    /// If step 1 fails, nothing was stored and the guest is put back to the
    /// stored bindings. If `commit` finds another change got there first, it
    /// returns `false` and this fails with a conflict. A failure in step 3
    /// leaves only hosts the proxy refuses, and the background reconcile
    /// removes them.
    pub(crate) async fn change_bindings(
        &self,
        state: &AppState,
        id: Uuid,
        staged: Routes,
        commit: impl FnOnce() -> Result<bool, OrchError>,
    ) -> Result<(), OrchError> {
        let gate = self.vm_gate(id);
        let _gate = gate.lock().await;
        if let Ok(mut vms) = self.vms.lock() {
            if let Some(entry) = vms.get_mut(&id) {
                entry.retry_at = None;
            }
        }
        if let Err(error) = self.reconcile_one(state, id, staged).await {
            if let Ok(mut vms) = self.vms.lock() {
                if let Some(entry) = vms.get_mut(&id) {
                    entry.retry_at = None;
                }
            }
            let restored = match desired_for(state, id) {
                Ok(routes) => self.reconcile_one(state, id, routes).await,
                Err(error) => Err(error),
            };
            if let Err(restore) = restored {
                tracing::warn!(vm = %id, %restore,
                    "guest not yet set back to its stored secret bindings; the proxy serves only those");
            }
            return Err(error);
        }
        let committed = commit();
        let trimmed = match desired_for(state, id) {
            Ok(routes) => self.reconcile_one(state, id, routes).await,
            Err(error) => Err(error),
        };
        if let Err(error) = trimmed {
            tracing::warn!(vm = %id, %error,
                "guest still lists hosts of removed secret bindings; the proxy refuses them");
        }
        match committed? {
            true => Ok(()),
            false => Err(OrchError::Conflict(
                "the VM's secret bindings changed while this change was being set up; read \
                 them and try again"
                    .into(),
            )),
        }
    }

    /// Bring every VM that has bindings, an entry, or a guest set up for
    /// the proxy in line with what is stored. Each VM is reconciled under its
    /// own gate, a bounded number at once, with what is stored read under
    /// that gate, so a binding change that ran meanwhile is not undone.
    async fn reconcile_all(&self, state: &AppState) {
        let listed = match state.store.lock() {
            Ok(store) => store
                .list_vm_credentials()
                .and_then(|bound| Ok((bound, store.list_proxy_guest_setups()?))),
            Err(_) => return,
        };
        let (bound, set_up) = match listed {
            Ok(listed) => listed,
            Err(error) => {
                tracing::warn!(%error, "egress proxy could not list VM credentials");
                return;
            }
        };
        let mut ids = bound.into_iter().map(|(id, _, _)| id).collect::<Vec<_>>();
        ids.extend(set_up);
        if let Ok(vms) = self.vms.lock() {
            ids.extend(vms.keys().copied());
        }
        ids.sort_unstable();
        ids.dedup();
        futures_util::stream::iter(ids)
            .for_each_concurrent(MAX_CONCURRENT_GUEST_SETUPS, |id| async move {
                let gate = self.vm_gate(id);
                let _gate = gate.lock().await;
                let result = match desired_for(state, id) {
                    Ok(routes) => self.reconcile_one(state, id, routes).await,
                    // A VM that is gone gets its listener closed.
                    Err(OrchError::NotFound(_)) => {
                        self.reconcile_one(state, id, Routes::new()).await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    tracing::warn!(vm = %id, %error, "egress proxy is not serving this VM");
                }
            })
            .await;
    }

    /// Whether the store records that this VM's guest was given the
    /// proxy's hosts and CA and not cleaned since.
    fn guest_set_up(&self, state: &AppState, id: Uuid) -> Result<bool, OrchError> {
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .has_proxy_guest_setup(id)
            .map_err(|error| OrchError::Internal(format!("store: {error}")))
    }

    /// Remove the proxy's hosts entries and CA from a running guest, then
    /// the record that it has them. A failure is tried again after a pause.
    async fn remove_guest_setup(
        &self,
        state: &AppState,
        id: Uuid,
        host_ip: &str,
    ) -> Result<(), OrchError> {
        let due = self
            .cleanup_retry
            .lock()
            .map(|retry| retry.get(&id).is_none_or(|at| *at <= Instant::now()))
            .unwrap_or(true);
        if !due {
            return Ok(());
        }
        let result = write_guest_config(state, id, host_ip, &[], "").await;
        if let Ok(mut retry) = self.cleanup_retry.lock() {
            match &result {
                Ok(()) => retry.remove(&id),
                Err(_) => retry.insert(id, Instant::now() + GUEST_CONFIG_RETRY),
            };
        }
        result?;
        state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .clear_proxy_guest_setup(id)
            .map_err(|error| OrchError::Internal(format!("store: {error}")))
    }

    async fn reconcile_one(
        &self,
        state: &AppState,
        id: Uuid,
        routes: Routes,
    ) -> Result<(), OrchError> {
        let alloc = state.supervisor.net_alloc(id);
        let running =
            crate::ops::get_local(state, id).is_ok_and(|vm| vm.status == VmStatus::Running);
        if routes.is_empty() || alloc.is_none() || !running {
            let entry = self.vms.lock().ok().and_then(|mut vms| vms.remove(&id));
            // A running VM whose last binding went away gets its hosts entries
            // and CA removed. A stopped or hibernated one keeps them, and
            // the store keeps the record that it has them, so they are
            // removed when it runs again, even after a restart.
            if let (Some(alloc), true) = (alloc.as_ref(), running) {
                let entry_set_up = entry
                    .as_ref()
                    .is_some_and(|entry| entry.guest_config.is_some());
                if routes.is_empty() && (entry_set_up || self.guest_set_up(state, id)?) {
                    self.remove_guest_setup(state, id, &alloc.host_ip).await?;
                }
            }
            if !routes.is_empty() && running {
                return Err(OrchError::BadRequest(
                    "VM has no orchestrator-provisioned network for the egress proxy".into(),
                ));
            }
            return Ok(());
        }
        let alloc = alloc.expect("checked above");
        let ca = self.ca(state)?;
        let ifindex = tap_ifindex(&alloc.tap);
        let same_network = self
            .vms
            .lock()
            .map_err(|_| OrchError::Internal("egress proxy lock poisoned".into()))?
            .get(&id)
            .is_some_and(|entry| entry.alloc == alloc && entry.ifindex == ifindex);
        if !same_network {
            let supervisor = Arc::clone(&state.supervisor);
            let check = alloc.clone();
            let has_rule =
                tokio::task::spawn_blocking(move || supervisor.has_egress_proxy_rule(&check))
                    .await
                    .map_err(|error| OrchError::Internal(format!("join: {error}")))??;
            if !has_rule {
                return Err(OrchError::Conflict(
                    "this VM's network was set up by an older taritd without the egress proxy; \
                     hibernate and resume the VM to set it up again"
                        .into(),
                ));
            }
            let listener = bind_listener(&alloc).map_err(|error| {
                OrchError::Internal(format!(
                    "egress proxy cannot listen on {}:{EGRESS_PROXY_PORT} ({}): {error}",
                    alloc.host_ip, alloc.tap
                ))
            })?;
            let shared = Arc::new(RwLock::new(routes.clone()));
            let context = Arc::new(ListenerContext {
                state: state.clone(),
                vm_id: id,
                guest_ip: alloc.guest_ip.parse().map_err(|_| {
                    OrchError::Internal(format!("bad guest address {}", alloc.guest_ip))
                })?,
                routes: Arc::clone(&shared),
                ca: Arc::clone(&ca),
            });
            let task = tokio::spawn(serve(listener, context));
            // A TAP made again for the same addresses leaves the guest's
            // configuration as it was.
            let carried = self.vms.lock().ok().and_then(|mut vms| {
                vms.remove(&id)
                    .filter(|old| old.alloc == alloc)
                    .and_then(|old| old.guest_config.clone())
            });
            tracing::info!(vm = %id, address = %alloc.host_ip, "egress proxy listening");
            self.vms
                .lock()
                .map_err(|_| OrchError::Internal("egress proxy lock poisoned".into()))?
                .insert(
                    id,
                    VmEntry {
                        alloc: alloc.clone(),
                        ifindex,
                        routes: shared,
                        listener: task,
                        guest_config: carried,
                        retry_at: None,
                    },
                );
        }
        let wanted = GuestConfig {
            host_ip: alloc.host_ip.clone(),
            hosts: routes.keys().cloned().collect(),
            ca_pem: ca.cert_pem.clone(),
        };
        let write = {
            let mut vms = self
                .vms
                .lock()
                .map_err(|_| OrchError::Internal("egress proxy lock poisoned".into()))?;
            let entry = vms.get_mut(&id).expect("inserted above");
            *entry
                .routes
                .write()
                .map_err(|_| OrchError::Internal("egress routes lock poisoned".into()))? = routes;
            entry.guest_config.as_ref() != Some(&wanted)
                && entry.retry_at.is_none_or(|at| at <= Instant::now())
        };
        if write {
            // Recorded before the guest is written: a guest that may have the
            // hosts and CA always has a record that it does.
            let result = match mark_guest_set_up(state, id) {
                Ok(()) => {
                    write_guest_config(state, id, &wanted.host_ip, &wanted.hosts, &wanted.ca_pem)
                        .await
                }
                Err(error) => Err(error),
            };
            let mut vms = self
                .vms
                .lock()
                .map_err(|_| OrchError::Internal("egress proxy lock poisoned".into()))?;
            if let Some(entry) = vms.get_mut(&id) {
                match &result {
                    Ok(()) => {
                        entry.guest_config = Some(wanted);
                        entry.retry_at = None;
                    }
                    Err(_) => entry.retry_at = Some(Instant::now() + GUEST_CONFIG_RETRY),
                }
            }
            result?;
        }
        Ok(())
    }
}

/// Keep every VM's proxy in line with its bindings: on each tick, and soon
/// after a secret changes.
pub(crate) fn spawn_reconciler(
    state: AppState,
    mut shutdown_rx: tokio::sync::watch::Receiver<Option<&'static str>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if !state.vault.is_enabled() || !state.config.enable_net {
            return;
        }
        let proxy = Arc::clone(&state.egress_proxy);
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(Option::is_some) => break,
                _ = tokio::time::sleep(RECONCILE_INTERVAL) => {}
                _ = proxy.wake.notified() => {}
            }
            proxy.reconcile_all(&state).await;
        }
    })
}

/// A fork may use what its source could, within the same tenant.
pub(crate) fn inherit_credentials(
    state: &AppState,
    source_id: Uuid,
    source_owner: &str,
    child_id: Uuid,
    child_owner: &str,
) -> Result<(), OrchError> {
    if source_owner != child_owner {
        return Ok(());
    }
    #[cfg(feature = "test-failpoints")]
    if std::env::var_os("TARIT_TEST_FORK_INHERIT_FAIL").is_some() {
        return Err(OrchError::Internal(
            "test failpoint: the fork child's secret bindings were not stored".into(),
        ));
    }
    let child = crate::ops::get_local(state, child_id)?;
    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
    let names = store
        .get_vm_credentials(source_owner, source_id)
        .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
    if !names.is_empty() {
        store
            .set_vm_credentials(
                child_owner,
                child_id,
                child.created_at,
                &names,
                tarit_types::Timestamp::now(),
            )
            .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
        state.egress_proxy.secrets_changed();
    }
    Ok(())
}

fn desired_for(state: &AppState, id: Uuid) -> Result<Routes, OrchError> {
    let vm = crate::ops::get_local(state, id)?;
    if vm.status != VmStatus::Running {
        return Ok(Routes::new());
    }
    let Some(owner) = vm.owner_key else {
        return Ok(Routes::new());
    };
    let names = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm_credentials(&owner, id)
        .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
    routes_for(state, &owner, &names)
}

/// Hosts of the named secrets that still exist. A deleted secret's hosts are
/// no longer served.
pub(crate) fn routes_for(
    state: &AppState,
    owner: &str,
    names: &[String],
) -> Result<Routes, OrchError> {
    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
    let mut routes = Routes::new();
    let mut ambiguous = std::collections::BTreeSet::new();
    for name in names {
        let secret = store
            .get_secret(owner, name)
            .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
        if let Some(secret) = secret {
            for host in secret.spec.hosts {
                if routes.insert(host.clone(), name.clone()).is_some() {
                    ambiguous.insert(host);
                }
            }
        }
    }
    // Writes refuse two secrets for one host. Should a VM still have that,
    // its host is served by neither rather than by an arbitrary one.
    for host in ambiguous {
        tracing::warn!(%host, "two bound secrets name one host; the proxy serves neither");
        routes.remove(&host);
    }
    Ok(routes)
}

/// Record that a VM's guest is being given the proxy's hosts and CA.
fn mark_guest_set_up(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .mark_proxy_guest_setup(id, tarit_types::Timestamp::now())
        .map_err(|error| OrchError::Internal(format!("store: {error}")))
}

/// Write the guest's hosts entries and CA bundles. Empty `hosts` and
/// `ca_pem` remove what an earlier call wrote. One deadline covers opening
/// the session, running the script and reading its result.
async fn write_guest_config(
    state: &AppState,
    id: Uuid,
    host_ip: &str,
    hosts: &[String],
    ca_pem: &str,
) -> Result<(), OrchError> {
    use crate::agent_session::{spawn_exec, AgentSession, ExecEvent, ExecSpec};
    let vm = crate::ops::get_local(state, id)?;
    let host_lines = hosts
        .iter()
        .map(|host| format!("{host_ip} {host}"))
        .collect::<Vec<_>>()
        .join("\n");
    let spec = ExecSpec {
        argv: vec!["/bin/sh".into(), "-c".into(), GUEST_CONFIG_SCRIPT.into()],
        env: vec![
            ("TARIT_EGRESS_CA".into(), ca_pem.trim().to_owned()),
            ("TARIT_EGRESS_HOSTS".into(), host_lines),
            ("TARIT_EGRESS_CA_PATH".into(), GUEST_CA_PATH.into()),
            ("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into()),
        ],
        ..ExecSpec::default()
    };
    let deadline = tokio::time::Instant::now() + GUEST_CONFIG_TIMEOUT;
    let timed_out =
        || OrchError::Unprocessable("setting up the guest for the egress proxy timed out".into());
    let session = tokio::time::timeout_at(deadline, AgentSession::open(state, &vm, spec.to_open()))
        .await
        .map_err(|_| timed_out())??;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let mut events = spawn_exec(session, &spec, remaining);
    let mut stderr = Vec::new();
    loop {
        let Ok(event) = tokio::time::timeout_at(deadline, events.recv()).await else {
            return Err(timed_out());
        };
        let Some(event) = event else {
            break;
        };
        match event {
            ExecEvent::Exited { exit_code: 0, .. } => return Ok(()),
            ExecEvent::Exited { exit_code, .. } => {
                return Err(OrchError::Unprocessable(format!(
                    "could not set up the guest for the egress proxy (exit {exit_code}): {}",
                    String::from_utf8_lossy(&stderr).trim()
                )))
            }
            ExecEvent::Stderr(bytes) if stderr.len() < 4096 => stderr.extend(bytes),
            ExecEvent::TimedOut { .. } => {
                return Err(OrchError::Unprocessable(
                    "setting up the guest for the egress proxy timed out".into(),
                ))
            }
            ExecEvent::Failed(error) => return Err(error),
            _ => {}
        }
    }
    Err(OrchError::Vmm(
        "the guest agent ended the session early".into(),
    ))
}

/// Replaces a marked block in each file, in place so a symbolic link keeps
/// pointing where it did. Written for a POSIX shell and sed.
const GUEST_CONFIG_SCRIPT: &str = r#"set -eu
replace_block() {
  file=$1 tag=$2 content=$3
  [ -f "$file" ] || return 0
  tmp="$file.tarit-tmp"
  sed "/^# $tag begin\$/,/^# $tag end\$/d" "$file" > "$tmp"
  if [ -n "$content" ]; then
    printf '# %s begin\n%s\n# %s end\n' "$tag" "$content" "$tag" >> "$tmp"
  fi
  cat "$tmp" > "$file"
  rm -f "$tmp"
}
if [ -n "$TARIT_EGRESS_CA" ]; then
  mkdir -p "$(dirname "$TARIT_EGRESS_CA_PATH")"
  printf '%s\n' "$TARIT_EGRESS_CA" > "$TARIT_EGRESS_CA_PATH"
  if [ -d /usr/local/share/ca-certificates ]; then
    printf '%s\n' "$TARIT_EGRESS_CA" > /usr/local/share/ca-certificates/tarit-egress-ca.crt
  fi
else
  rm -f "$TARIT_EGRESS_CA_PATH" /usr/local/share/ca-certificates/tarit-egress-ca.crt
fi
for bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
              /etc/ssl/cert.pem /etc/ssl/ca-bundle.pem; do
  replace_block "$bundle" tarit-egress-ca "$TARIT_EGRESS_CA"
done
[ -f /etc/hosts ] || : > /etc/hosts
replace_block /etc/hosts tarit-egress "$TARIT_EGRESS_HOSTS"
"#;

/// The node's egress CA. Its key is sealed with the vault key in the store,
/// so every taritd on this node issues certificates the guests already trust.
struct Ca {
    cert_pem: String,
    cert_der: rustls_pki_types::CertificateDer<'static>,
    issuer: rcgen::Certificate,
    issuer_key: rcgen::KeyPair,
    leaf_key: rcgen::KeyPair,
    leaves: Mutex<HashMap<String, (Arc<rustls::ServerConfig>, Instant)>>,
}

impl Ca {
    fn load_or_create(state: &AppState) -> Result<Self, OrchError> {
        let stored = state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_egress_ca()
            .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
        let (cert_pem, sealed) = match stored {
            Some(stored) => stored,
            None => {
                let key = rcgen::KeyPair::generate()
                    .map_err(|error| OrchError::Internal(format!("egress CA key: {error}")))?;
                let der = Zeroizing::new(key.serialize_der());
                let cert = ca_params(&key, true)?.self_signed(&key).map_err(|error| {
                    OrchError::Internal(format!("egress CA certificate: {error}"))
                })?;
                let sealed = state.vault.seal_ca_key(&der)?;
                state
                    .store
                    .lock()
                    .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
                    .insert_egress_ca(&cert.pem(), &sealed, tarit_types::Timestamp::now())
                    .map_err(|error| OrchError::Internal(format!("store: {error}")))?
            }
        };
        let der = state.vault.open_ca_key(&sealed)?;
        let issuer_key = rcgen::KeyPair::try_from(der.as_slice())
            .map_err(|error| OrchError::Internal(format!("egress CA key: {error}")))?;
        // Signing needs the issuer's name and key identifier, both of which
        // follow from the key, not the stored certificate's bytes.
        let issuer = ca_params(&issuer_key, false)?
            .self_signed(&issuer_key)
            .map_err(|error| OrchError::Internal(format!("egress CA certificate: {error}")))?;
        let cert_der = pem_to_der(&cert_pem)?;
        let leaf_key = rcgen::KeyPair::generate()
            .map_err(|error| OrchError::Internal(format!("egress leaf key: {error}")))?;
        Ok(Self {
            cert_pem,
            cert_der,
            issuer,
            issuer_key,
            leaf_key,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// A TLS server configuration presenting a certificate for `host`.
    fn server_config(&self, host: &str) -> Result<Arc<rustls::ServerConfig>, OrchError> {
        let mut leaves = self
            .leaves
            .lock()
            .map_err(|_| OrchError::Internal("egress leaf cache lock poisoned".into()))?;
        if let Some((config, renew_at)) = leaves.get(host) {
            if *renew_at > Instant::now() {
                return Ok(Arc::clone(config));
            }
        }
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()])
            .map_err(|error| OrchError::Internal(format!("egress leaf for {host}: {error}")))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, host);
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.serial_number = Some(random_serial()?);
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + time::Duration::seconds(LEAF_VALIDITY.as_secs() as i64);
        let leaf = params
            .signed_by(&self.leaf_key, &self.issuer, &self.issuer_key)
            .map_err(|error| OrchError::Internal(format!("egress leaf for {host}: {error}")))?;
        let key = rustls_pki_types::PrivateKeyDer::Pkcs8(
            rustls_pki_types::PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()),
        );
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| OrchError::Internal(format!("egress TLS: {error}")))?
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone(), self.cert_der.clone()], key)
        .map_err(|error| OrchError::Internal(format!("egress TLS: {error}")))?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        if leaves.len() >= LEAF_CACHE_LIMIT {
            leaves.clear();
        }
        leaves.insert(
            host.to_owned(),
            (
                Arc::clone(&config),
                Instant::now() + (LEAF_VALIDITY - LEAF_RENEW_BEFORE),
            ),
        );
        Ok(config)
    }
}

/// The CA's parameters follow from its key: the name carries a fingerprint
/// of the public key, so CAs of different nodes have different names.
fn ca_params(key: &rcgen::KeyPair, fresh: bool) -> Result<rcgen::CertificateParams, OrchError> {
    use sha2::Digest as _;
    let fingerprint = sha2::Sha256::digest(key.public_key_der());
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "Tarit");
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!(
            "Tarit egress CA {:02x}{:02x}{:02x}{:02x}",
            fingerprint[0], fingerprint[1], fingerprint[2], fingerprint[3]
        ),
    );
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    if fresh {
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(3650);
        params.serial_number = Some(random_serial()?);
    }
    Ok(params)
}

fn random_serial() -> Result<rcgen::SerialNumber, OrchError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| OrchError::Internal("no randomness for a certificate serial".into()))?;
    bytes[0] &= 0x7f;
    Ok(rcgen::SerialNumber::from_slice(&bytes))
}

fn pem_to_der(pem: &str) -> Result<rustls_pki_types::CertificateDer<'static>, OrchError> {
    use base64::Engine as _;
    let body = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map(rustls_pki_types::CertificateDer::from)
        .map_err(|error| OrchError::Internal(format!("stored egress CA certificate: {error}")))
}

/// Resolves upstream names through the host's resolver, keeping only public
/// IPv4 addresses outside the operator's denied ranges.
struct PublicResolver {
    denied: Vec<ipnet::Ipv4Net>,
}

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let denied = self.denied.clone();
        let name = name.as_str().to_owned();
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name.as_str(), EGRESS_PROXY_PORT))
                .await?
                .filter(|address| allowed_upstream(address.ip(), &denied))
                .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err(format!("{name} has no public IPv4 address the proxy may use").into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn allowed_upstream(address: IpAddr, denied: &[ipnet::Ipv4Net]) -> bool {
    match address {
        IpAddr::V4(address) => {
            crate::egress_names::is_public(address)
                && !denied.iter().any(|net| net.contains(&address))
        }
        IpAddr::V6(_) => false,
    }
}

fn tap_ifindex(tap: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{tap}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(target_os = "linux")]
fn bind_listener(alloc: &NetAlloc) -> std::io::Result<tokio::net::TcpListener> {
    use crate::net::EGRESS_PROXY_MARK;
    use std::net::Ipv4Addr;
    use std::os::fd::{FromRawFd, OwnedFd};
    let address: Ipv4Addr = alloc
        .host_ip
        .parse()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad host address"))?;
    let check = |result: libc::c_int| {
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(result)
        }
    };
    // SAFETY: plain socket syscalls on a descriptor this function owns.
    unsafe {
        let fd = check(libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        ))?;
        let owned = OwnedFd::from_raw_fd(fd);
        let one: libc::c_int = 1;
        let set = |level, option, value: *const libc::c_void, len: usize| {
            check(libc::setsockopt(
                fd,
                level,
                option,
                value,
                len as libc::socklen_t,
            ))
        };
        set(
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>(),
        )?;
        set(
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            alloc.tap.as_ptr().cast(),
            alloc.tap.len(),
        )?;
        let mark: u32 = EGRESS_PROXY_MARK;
        set(
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast(),
            std::mem::size_of::<u32>(),
        )?;
        let sockaddr = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: EGRESS_PROXY_PORT.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(address).to_be(),
            },
            sin_zero: [0; 8],
        };
        check(libc::bind(
            fd,
            (&sockaddr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ))?;
        check(libc::listen(fd, 128))?;
        let listener = std::net::TcpListener::from(owned);
        tokio::net::TcpListener::from_std(listener)
    }
}

#[cfg(not(target_os = "linux"))]
fn bind_listener(_alloc: &NetAlloc) -> std::io::Result<tokio::net::TcpListener> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the egress proxy needs Linux",
    ))
}

struct ListenerContext {
    state: AppState,
    vm_id: Uuid,
    guest_ip: IpAddr,
    routes: Arc<RwLock<Routes>>,
    ca: Arc<Ca>,
}

async fn serve(listener: tokio::net::TcpListener, context: Arc<ListenerContext>) {
    let permits = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS_PER_VM));
    // Dropping the set, when this task is aborted, ends every connection.
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::warn!(vm = %context.vm_id, %error, "egress proxy accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                if peer.ip() != context.guest_ip {
                    continue;
                }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    continue;
                };
                let context = Arc::clone(&context);
                connections.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = serve_connection(stream, peer, context.clone()).await {
                        tracing::debug!(vm = %context.vm_id, %error, "egress proxy connection ended");
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn serve_connection(
    stream: tokio::net::TcpStream,
    _peer: SocketAddr,
    context: Arc<ListenerContext>,
) -> Result<(), String> {
    let start = tokio::time::timeout(
        TLS_ACCEPT_TIMEOUT,
        tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
    )
    .await
    .map_err(|_| "TLS client hello timed out".to_owned())?
    .map_err(|error| format!("TLS client hello: {error}"))?;
    let host = start
        .client_hello()
        .server_name()
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .ok_or("TLS client hello without a server name")?;
    if !context
        .routes
        .read()
        .map_err(|_| "routes lock poisoned")?
        .contains_key(&host)
    {
        return Err(format!("{host} has no secret bound for this VM"));
    }
    let config = context
        .ca
        .server_config(&host)
        .map_err(|error| error.to_string())?;
    let tls = tokio::time::timeout(TLS_ACCEPT_TIMEOUT, start.into_stream(config))
        .await
        .map_err(|_| "TLS handshake timed out".to_owned())?
        .map_err(|error| format!("TLS handshake: {error}"))?;
    let host = Arc::new(host);
    let service = hyper::service::service_fn(move |request| {
        let context = Arc::clone(&context);
        let host = Arc::clone(&host);
        async move { Ok::<_, std::convert::Infallible>(handle(&context, &host, request).await) }
    });
    hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
        .await
        .map_err(|error| format!("HTTP: {error}"))
}

fn refusal(status: StatusCode, message: &str) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("tarit egress proxy: {message}\n")));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// The host a request names, without the default port.
fn request_host(request: &Request<Incoming>) -> Option<String> {
    let authority = request
        .uri()
        .authority()
        .map(|authority| authority.as_str().to_owned())
        .or_else(|| {
            request
                .headers()
                .get(hyper::header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        })?;
    let host = authority.to_ascii_lowercase();
    let host = host.strip_suffix(":443").unwrap_or(&host);
    Some(host.trim_end_matches('.').to_owned())
}

async fn handle(
    context: &ListenerContext,
    host: &str,
    request: Request<Incoming>,
) -> Response<Body> {
    if request.method() == hyper::Method::CONNECT
        || request.headers().contains_key(hyper::header::UPGRADE)
    {
        return refusal(
            StatusCode::NOT_IMPLEMENTED,
            "protocol upgrades (such as WebSocket) are not proxied with a secret",
        );
    }
    if request_host(&request).as_deref() != Some(host) {
        return refusal(
            StatusCode::MISDIRECTED_REQUEST,
            "the request names a different host than the TLS connection",
        );
    }
    let name = match context.routes.read() {
        Ok(routes) => routes.get(host).cloned(),
        Err(_) => None,
    };
    let Some(name) = name else {
        return refusal(StatusCode::FORBIDDEN, "no secret is bound for this host");
    };
    let Some(owner) = crate::ops::get_local(&context.state, context.vm_id)
        .ok()
        .and_then(|vm| vm.owner_key)
    else {
        return refusal(StatusCode::FORBIDDEN, "the VM is gone");
    };
    // Decide on what is stored now, not on the cached routes: a secret
    // rotated to drop this host, an unbinding, or an egress policy change
    // must stop the next request, before any new value is sent.
    let current = context
        .state
        .store
        .lock()
        .map_err(|_| ())
        .and_then(|store| {
            let secret = store.get_secret(&owner, &name).map_err(|_| ())?;
            let bound = store
                .get_vm_credentials(&owner, context.vm_id)
                .map_err(|_| ())?;
            let allowlist = store
                .get_egress_policy(&owner, context.vm_id)
                .map_err(|_| ())?
                .map(|policy| crate::net::CommittedEgress::enforceable(&policy).allowlist)
                .unwrap_or_default();
            Ok((secret, bound, allowlist))
        });
    let Ok((Some(secret), bound, allowlist)) = current else {
        return refusal(StatusCode::FORBIDDEN, "the bound secret no longer exists");
    };
    if let Err(why) = authorize(host, &name, &secret.spec.hosts, &bound, &allowlist) {
        return refusal(StatusCode::FORBIDDEN, why);
    }
    let value = match context.state.vault.open_secret(&secret) {
        Ok(value) => value,
        Err(error) => {
            tracing::error!(vm = %context.vm_id, secret = %name, %error, "egress proxy cannot open a secret");
            return refusal(StatusCode::BAD_GATEWAY, "the secret could not be read");
        }
    };
    let header_text = Zeroizing::new(secret.spec.format.replacen(
        crate::vault::VALUE_PLACEHOLDER,
        &String::from_utf8_lossy(&value),
        1,
    ));
    let (Ok(header_name), Ok(mut header_value)) = (
        HeaderName::from_bytes(secret.spec.header.as_bytes()),
        HeaderValue::from_bytes(header_text.as_bytes()),
    ) else {
        return refusal(
            StatusCode::BAD_GATEWAY,
            "the secret does not form a valid header",
        );
    };
    header_value.set_sensitive(true);

    let (parts, body) = request.into_parts();
    let head_request = parts.method == hyper::Method::HEAD;
    let headers = upstream_headers(&parts.headers, header_name, header_value);
    let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    let Some(url) = upstream_url(host, path) else {
        return refusal(
            StatusCode::BAD_REQUEST,
            "the request does not name its host",
        );
    };
    // From the VM's exit when it has one, as its direct traffic is.
    let exit = context.state.supervisor.applied_exit(context.vm_id);
    let client = match context.state.egress_proxy.client(&context.state, exit) {
        Ok(client) => client,
        Err(error) => {
            tracing::error!(vm = %context.vm_id, %error, "egress proxy has no upstream client");
            return refusal(StatusCode::BAD_GATEWAY, "no upstream client");
        }
    };
    let mut upstream = client.request(parts.method, url).headers(headers);
    if !hyper::body::Body::is_end_stream(&body) {
        upstream = upstream.body(reqwest::Body::wrap_stream(
            Body::new(body).into_data_stream(),
        ));
    }
    let response = match upstream.send().await {
        Ok(response) => response,
        Err(error) => {
            tracing::info!(vm = %context.vm_id, %host, %error, "egress proxy upstream failed");
            return refusal(
                StatusCode::BAD_GATEWAY,
                &format!("{host} could not be reached"),
            );
        }
    };
    // The request asked for identity. A compressed body would carry the
    // secret past redaction, so one that comes anyway is not passed on. The
    // upstream's own headers decide, before any are filtered.
    if !inspectable(response.headers()) {
        tracing::info!(vm = %context.vm_id, %host, "egress proxy refused an encoded response");
        return refusal(
            StatusCode::BAD_GATEWAY,
            &format!("{host} sent an encoded response the proxy cannot check for the secret"),
        );
    }
    let needle = Arc::new(value);
    let status = response.status();
    let mut headers = forwardable_headers(response.headers());
    redact_headers(&mut headers, &needle);
    let stream = response.bytes_stream();
    // Redaction can change the length; the body is sent without one.
    if !head_request {
        headers.remove(hyper::header::CONTENT_LENGTH);
    }
    let body = Body::from_stream(Redact::new(stream, needle));
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

/// Whether `secret` may be sent to `host` for this VM right now: the secret
/// still lists the host, the VM is still bound to it, and the VM's egress
/// policy names the host for HTTPS.
fn authorize(
    host: &str,
    secret: &str,
    secret_hosts: &[String],
    bound: &[String],
    allowlist: &[String],
) -> Result<(), &'static str> {
    if !secret_hosts.iter().any(|allowed| allowed == host) {
        return Err("the secret is no longer for this host");
    }
    if !bound.iter().any(|name| name == secret) {
        return Err("the secret is no longer bound to this VM");
    }
    let allowed = crate::egress_names::domain_rules(allowlist)
        .iter()
        .any(|rule| {
            rule.name == host
                && rule
                    .port
                    .is_none_or(|(port, proto)| port == 443 && proto == "tcp")
        });
    if !allowed {
        return Err("the VM's egress policy does not allow this host on port 443");
    }
    Ok(())
}

/// The request headers sent upstream: the guest's forwardable headers, the
/// secret's header in place of any the guest sent, and identity encoding,
/// so the response can be checked for the secret.
fn upstream_headers(guest: &HeaderMap, name: HeaderName, value: HeaderValue) -> HeaderMap {
    let mut headers = forwardable_headers(guest);
    headers.remove(&name);
    headers.insert(name, value);
    headers.insert(
        hyper::header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    headers
}

/// Whether a response body, as the upstream sent it, can be searched for the
/// secret: no content coding but identity, and no transfer coding but
/// chunked, which the HTTP client removes.
fn inspectable(headers: &HeaderMap) -> bool {
    let codings = |name, allowed: &[&str]| {
        headers.get_all(name).iter().all(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .all(|coding| allowed.iter().any(|ok| coding.eq_ignore_ascii_case(ok)))
            })
        })
    };
    codings(hyper::header::CONTENT_ENCODING, &["identity"])
        && codings(hyper::header::TRANSFER_ENCODING, &["chunked", "identity"])
}

/// The upstream URL for `host`, only if the parsed URL still names that DNS
/// name. A URL parser can turn some host spellings into an IPv4 literal,
/// which would bypass the resolver's public-address check.
fn upstream_url(host: &str, path: &str) -> Option<reqwest::Url> {
    let url = reqwest::Url::parse(&format!("https://{host}{path}")).ok()?;
    (url.domain() == Some(host)).then_some(url)
}

/// Headers that may cross the proxy: no hop-by-hop header, none the
/// `Connection` header names, and no `Host`.
fn forwardable_headers(headers: &HeaderMap) -> HeaderMap {
    let named = headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.as_str();
        if DROPPED_HEADERS.contains(&lower) || named.iter().any(|named| named == lower) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn redact_headers(headers: &mut HeaderMap, needle: &[u8]) {
    for value in headers.values_mut() {
        if find(value.as_bytes(), needle).is_some() {
            let (redacted, _) = redact_step(value.as_bytes(), needle, true);
            if let Ok(replacement) = HeaderValue::from_bytes(&redacted) {
                *value = replacement;
            }
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Replace every whole `needle` in `buffer`. Unless `last`, also hold back
/// the longest tail that could begin a `needle` split across chunks.
fn redact_step(buffer: &[u8], needle: &[u8], last: bool) -> (Vec<u8>, Vec<u8>) {
    let mut out = Vec::with_capacity(buffer.len());
    let mut at = 0;
    while let Some(position) = find(&buffer[at..], needle) {
        out.extend_from_slice(&buffer[at..at + position]);
        out.extend_from_slice(REDACTED);
        at += position + needle.len();
    }
    let rest = &buffer[at..];
    let hold = if last {
        0
    } else {
        (1..needle.len().min(rest.len() + 1))
            .rev()
            .find(|&len| rest.ends_with(&needle[..len]))
            .unwrap_or(0)
    };
    out.extend_from_slice(&rest[..rest.len() - hold]);
    (out, rest[rest.len() - hold..].to_vec())
}

/// A response body with every occurrence of the secret replaced.
struct Redact<S> {
    inner: S,
    needle: Arc<Zeroizing<Vec<u8>>>,
    carry: Vec<u8>,
    done: bool,
}

impl<S> Redact<S> {
    fn new(inner: S, needle: Arc<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            inner,
            needle,
            carry: Vec::new(),
            done: false,
        }
    }
}

impl<S, E> Stream for Redact<S>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::error::Error + Send + Sync + 'static,
{
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            match std::task::ready!(this.inner.poll_next_unpin(cx)) {
                Some(Ok(chunk)) => {
                    this.carry.extend_from_slice(&chunk);
                    let (out, keep) = redact_step(&this.carry, &this.needle, false);
                    this.carry = keep;
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Bytes::from(out))));
                    }
                }
                Some(Err(error)) => return Poll::Ready(Some(Err(std::io::Error::other(error)))),
                None => {
                    this.done = true;
                    let (out, _) = redact_step(&this.carry, &this.needle, true);
                    this.carry.clear();
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Bytes::from(out))));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_finds_the_secret_across_chunk_boundaries() {
        let needle = b"sk-abcdef";
        for split in 0..=18 {
            let body = b"xx sk-abcdef yy sk-abc";
            let (first, second) = body.split_at(split.min(body.len()));
            let (mut out, keep) = redact_step(first, needle, false);
            let mut joined = keep;
            joined.extend_from_slice(second);
            let (tail, _) = redact_step(&joined, needle, true);
            out.extend(tail);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "xx [redacted by tarit] yy sk-abc",
                "split at {split}"
            );
        }
    }

    #[tokio::test]
    async fn a_redacted_stream_never_yields_the_secret() {
        let secret = Arc::new(Zeroizing::new(b"TOKEN123".to_vec()));
        let chunks = ["a TOK", "EN1", "23 b TOKEN", "123", " c TO"]
            .into_iter()
            .map(|chunk| Ok::<_, std::io::Error>(Bytes::from(chunk)));
        let out = Redact::new(futures_util::stream::iter(chunks), secret)
            .map(|chunk| chunk.unwrap())
            .collect::<Vec<_>>()
            .await
            .concat();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "a [redacted by tarit] b [redacted by tarit] c TO"
        );
    }

    #[test]
    fn a_secret_goes_only_where_it_is_listed_bound_and_allowed() {
        let hosts = vec!["api.example.com".to_owned()];
        let bound = vec!["llm".to_owned()];
        let names = |rules: &[&str]| {
            rules
                .iter()
                .map(|rule| (*rule).to_owned())
                .collect::<Vec<_>>()
        };
        for rules in [
            &["api.example.com"][..],
            &["api.example.com:443"],
            &["api.example.com:443/tcp"],
        ] {
            assert_eq!(
                authorize("api.example.com", "llm", &hosts, &bound, &names(rules)),
                Ok(())
            );
        }
        // Rotated to other hosts, unbound, or not in the egress policy.
        assert!(authorize(
            "api.example.com",
            "llm",
            &["other.example.com".into()],
            &bound,
            &names(&["api.example.com"])
        )
        .is_err());
        assert!(authorize(
            "api.example.com",
            "llm",
            &hosts,
            &[],
            &names(&["api.example.com"])
        )
        .is_err());
        for rules in [
            &[][..],
            &["api.example.com:80"],
            &["api.example.com:443/udp"],
            &["other.example.com"],
            &["0.0.0.0/0:443"],
        ] {
            assert!(
                authorize("api.example.com", "llm", &hosts, &bound, &names(rules)).is_err(),
                "{rules:?}"
            );
        }
    }

    #[test]
    fn the_upstream_is_asked_for_identity_and_sent_only_the_secret_header() {
        let mut guest = HeaderMap::new();
        guest.insert("accept-encoding", HeaderValue::from_static("gzip, br"));
        guest.insert("authorization", HeaderValue::from_static("guest-made"));
        guest.insert("x-trace", HeaderValue::from_static("1"));
        let sent = upstream_headers(
            &guest,
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer real"),
        );
        assert_eq!(sent["accept-encoding"], "identity");
        assert_eq!(sent.get_all("authorization").iter().count(), 1);
        assert_eq!(sent["authorization"], "Bearer real");
        assert_eq!(sent["x-trace"], "1");
    }

    #[test]
    fn only_an_unencoded_response_is_passed_on() {
        let with = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append("content-encoding", HeaderValue::from_static(value));
            }
            inspectable(&headers)
        };
        assert!(with(&[]));
        assert!(with(&["identity"]));
        assert!(with(&["Identity "]));
        assert!(!with(&["gzip"]));
        assert!(!with(&["br"]));
        assert!(!with(&["identity", "gzip"]));
        assert!(!with(&["identity, gzip"]));
        let transfer = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert("transfer-encoding", HeaderValue::from_static(value));
            inspectable(&headers)
        };
        assert!(transfer("chunked"));
        assert!(!transfer("gzip, chunked"));
        assert!(!transfer("deflate"));
    }

    #[test]
    fn a_host_the_url_parser_turns_into_an_address_is_refused() {
        assert_eq!(
            upstream_url("api.example.com", "/v1?a=b").map(|url| url.to_string()),
            Some("https://api.example.com/v1?a=b".to_owned())
        );
        for host in [
            "127.0.0.1",
            "0x7f.1",
            "2130706433",
            "127.1",
            "evil.com@api.example.com",
        ] {
            assert!(upstream_url(host, "/").is_none(), "{host}");
        }
    }

    #[test]
    fn hop_by_hop_and_connection_named_headers_do_not_cross() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("connection", "keep-alive, x-private"),
            ("keep-alive", "timeout=5"),
            ("x-private", "1"),
            ("transfer-encoding", "chunked"),
            ("host", "api.example.com"),
            ("content-type", "application/json"),
            ("authorization", "Bearer guest"),
        ] {
            headers.append(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        let out = forwardable_headers(&headers);
        let names = out.keys().map(HeaderName::as_str).collect::<Vec<_>>();
        assert_eq!(names, ["content-type", "authorization"]);
    }

    #[test]
    fn header_values_carrying_the_secret_are_redacted() {
        let mut headers = HeaderMap::new();
        headers.insert("x-echo", HeaderValue::from_static("Bearer sk-1 seen"));
        headers.insert("x-other", HeaderValue::from_static("fine"));
        redact_headers(&mut headers, b"sk-1");
        assert_eq!(headers["x-echo"], "Bearer [redacted by tarit] seen");
        assert_eq!(headers["x-other"], "fine");
    }

    #[test]
    fn upstreams_are_public_ipv4_outside_denied_ranges() {
        // The built-in denies apply even with no operator list.
        let builtin = crate::net::denied_egress_destinations(&[]);
        assert!(!allowed_upstream(
            "168.63.129.16".parse().unwrap(),
            &builtin
        ));
        let denied = vec![
            "203.0.113.0/24".parse().unwrap(),
            "8.8.0.0/16".parse().unwrap(),
        ];
        assert!(allowed_upstream("1.1.1.1".parse().unwrap(), &denied));
        for blocked in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "8.8.8.8",
            "::1",
        ] {
            assert!(
                !allowed_upstream(blocked.parse().unwrap(), &denied),
                "{blocked}"
            );
        }
    }

    #[test]
    fn issued_certificates_chain_to_the_ca_and_name_the_host() {
        let key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params(&key, true).unwrap().self_signed(&key).unwrap();
        // Recreated from the key alone, as after a restart.
        let issuer = ca_params(&key, false).unwrap().self_signed(&key).unwrap();
        let ca = Ca {
            cert_pem: ca_cert.pem(),
            cert_der: pem_to_der(&ca_cert.pem()).unwrap(),
            issuer,
            issuer_key: key,
            leaf_key: rcgen::KeyPair::generate().unwrap(),
            leaves: Mutex::new(HashMap::new()),
        };
        assert_eq!(ca.cert_der.as_ref(), ca_cert.der().as_ref());
        let config = ca.server_config("api.example.com").unwrap();
        assert_eq!(
            config.alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert!(Arc::ptr_eq(
            &config,
            &ca.server_config("api.example.com").unwrap()
        ));

        // A client trusting only the CA accepts the leaf for that name.
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der.clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();
        // Signed by the issuer recreated from the key, verified against the
        // CA certificate the guests were given.
        let chain = issued_chain(&ca, "api.example.com");
        use rustls::client::danger::ServerCertVerifier as _;
        let now = rustls_pki_types::UnixTime::now();
        verifier
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &rustls_pki_types::ServerName::try_from("api.example.com").unwrap(),
                &[],
                now,
            )
            .unwrap();
        assert!(verifier
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &rustls_pki_types::ServerName::try_from("other.example.com").unwrap(),
                &[],
                now,
            )
            .is_err());
    }

    fn issued_chain(ca: &Ca, host: &str) -> Vec<rustls_pki_types::CertificateDer<'static>> {
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        params.use_authority_key_identifier_extension = true;
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = params
            .signed_by(&ca.leaf_key, &ca.issuer, &ca.issuer_key)
            .unwrap();
        vec![leaf.der().clone(), ca.cert_der.clone()]
    }
}
