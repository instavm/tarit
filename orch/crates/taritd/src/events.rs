//! `GET /v1/events`: the statuses a tenant's VMs take, in order.
//!
//! The store records an event in the same statement that changes a VM's
//! status (see `tarit-store`), so the feed holds every change exactly once.
//! Each event has a cursor; a client reads on from the last cursor it saw,
//! as JSON with an optional wait or as a server-sent event stream it can
//! resume with `Last-Event-ID`. Events are kept for [`RETENTION`] and at most
//! [`MAX_EVENTS`] per node. Each node has its own feed.

use crate::api::{ApiError, AppState};
use crate::config::ApiIdentity;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use std::convert::Infallible;
use std::time::Duration;
use tarit_store::VmEvent;
use tarit_types::{OrchError, Timestamp, VmEventInfo, VmEventPage};
use uuid::Uuid;

pub(crate) const RETENTION: Duration = Duration::from_secs(7 * 24 * 3600);
pub(crate) const MAX_EVENTS: u64 = 1_000_000;
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1000;
const MAX_WAIT_SECS: u64 = 30;
const WATCH_INTERVAL: Duration = Duration::from_millis(200);
const PRUNE_INTERVAL: Duration = Duration::from_secs(600);
const EVENT_TYPE: &str = "vm.status";

/// The newest cursor, so waiting readers wake when it moves.
pub(crate) struct EventFeed {
    newest: tokio::sync::watch::Sender<u64>,
}

impl Default for EventFeed {
    fn default() -> Self {
        Self {
            newest: tokio::sync::watch::channel(0).0,
        }
    }
}

/// Follow the newest cursor and drop events past retention.
pub(crate) fn spawn_watcher(
    state: AppState,
    mut shutdown_rx: tokio::sync::watch::Receiver<Option<&'static str>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_prune: Option<tokio::time::Instant> = None;
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(Option::is_some) => break,
                _ = tokio::time::sleep(WATCH_INTERVAL) => {}
            }
            let prune = last_prune.is_none_or(|at| at.elapsed() >= PRUNE_INTERVAL);
            let Ok(store) = state.store.lock() else {
                continue;
            };
            if prune {
                last_prune = Some(tokio::time::Instant::now());
                let cutoff = Timestamp::now()
                    .checked_sub(time::SignedDuration::seconds(RETENTION.as_secs() as i64))
                    .unwrap_or(Timestamp::MIN);
                if let Err(error) = store.prune_vm_events(cutoff, MAX_EVENTS) {
                    tracing::warn!(%error, "event prune failed");
                }
            }
            if let Ok(newest) = store.newest_vm_event() {
                state.events.newest.send_if_modified(|current| {
                    let changed = *current != newest;
                    *current = newest;
                    changed
                });
            }
        }
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EventsQuery {
    after: Option<u64>,
    vm_id: Option<Uuid>,
    limit: Option<usize>,
    wait_secs: Option<u64>,
    /// The node the caller's cursor came from.
    node: Option<String>,
}

fn info(event: VmEvent) -> VmEventInfo {
    VmEventInfo {
        cursor: event.cursor,
        event_type: EVENT_TYPE.into(),
        vm_id: event.vm_id,
        status: event.status,
        previous_status: event.previous_status,
        at: event.at,
    }
}

struct Reader {
    state: AppState,
    owner: Option<String>,
    vm_id: Option<Uuid>,
}

impl Reader {
    fn read(&self, after: u64, limit: usize) -> Result<Vec<VmEvent>, OrchError> {
        self.state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .list_vm_events(self.owner.as_deref(), self.vm_id, after, limit)
            .map_err(|error| OrchError::Internal(format!("store: {error}")))
    }

    fn bounds(&self) -> Result<(u64, u64), OrchError> {
        self.state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .vm_event_bounds()
            .map_err(|error| OrchError::Internal(format!("store: {error}")))
    }

    /// A page after `after` and, when retention dropped events after
    /// `after`, the cursor just before the oldest event still held, where a
    /// reader resumes once told. Both come from one look at the store, so
    /// pruning cannot fall between them.
    fn page(&self, after: u64, limit: usize) -> Result<(Vec<VmEvent>, Option<u64>), OrchError> {
        let store = self
            .state
            .store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
        let (_, oldest) = store
            .vm_event_bounds()
            .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
        let events = store
            .list_vm_events(self.owner.as_deref(), self.vm_id, after, limit)
            .map_err(|error| OrchError::Internal(format!("store: {error}")))?;
        Ok((events, gap(after, oldest)))
    }
}

/// When events after `after` were dropped (the oldest held is past the next
/// one), the cursor just before the oldest held.
fn gap(after: u64, oldest: u64) -> Option<u64> {
    (oldest > 0 && after.saturating_add(1) < oldest).then(|| oldest - 1)
}

/// Cursors are stored as SQLite integers.
fn cursor(value: u64, name: &str) -> Result<u64, OrchError> {
    if value > i64::MAX as u64 {
        return Err(OrchError::BadRequest(format!("{name} is not a cursor")));
    }
    Ok(value)
}

/// `GET /v1/events`.
pub(crate) async fn list_events(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Result<Response, ApiError> {
    if let Some(node) = &query.node {
        if *node != state.config.host_id {
            return Err(OrchError::Conflict(format!(
                "this cursor belongs to node {node:?}'s feed and this is {:?}; send the request to \
                 that node, or start again without a cursor",
                state.config.host_id
            ))
            .into());
        }
    }
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
    if limit == 0 || limit > MAX_LIMIT {
        return Err(OrchError::BadRequest(format!("limit must be 1-{MAX_LIMIT}")).into());
    }
    let stream = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/event-stream"));
    let resume = headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .map(|value| {
            value
                .trim()
                .parse::<u64>()
                .map_err(|_| OrchError::BadRequest("Last-Event-ID must be a cursor".into()))
        })
        .transpose()?;
    let reader = Reader {
        state: state.clone(),
        // An admin key reads every tenant's VMs, as it lists them.
        owner: (!identity.is_admin()).then(|| identity.tenant.clone()),
        vm_id: query.vm_id,
    };
    let resume = resume
        .map(|value| cursor(value, "Last-Event-ID"))
        .transpose()?;
    let after = query
        .after
        .map(|value| cursor(value, "after"))
        .transpose()?;
    // Without a cursor the feed starts now.
    let after = match resume.or(after) {
        Some(after) => after,
        None => reader.bounds()?.0,
    };
    if stream {
        return Ok(event_stream(reader, after).into_response());
    }
    let wait = Duration::from_secs(query.wait_secs.unwrap_or(0).min(MAX_WAIT_SECS)).min(
        Duration::from_millis(state.config.api_request_timeout_ms)
            .saturating_sub(Duration::from_secs(5)),
    );
    // Subscribed before the first read, so an event that lands between the
    // read and the wait still wakes it.
    let mut newest = state.events.newest.subscribe();
    let (mut events, mut dropped) = reader.page(after, limit)?;
    if events.is_empty() && dropped.is_none() && !wait.is_zero() {
        let _ = tokio::time::timeout(wait, async {
            loop {
                if newest.changed().await.is_err() {
                    break;
                }
                match reader.read(after, limit) {
                    Ok(found) if !found.is_empty() => break,
                    _ => {}
                }
            }
        })
        .await;
        (events, dropped) = reader.page(after, limit)?;
    }
    let truncated = dropped.is_some();
    // Past the gap, so a reader told of it can go on from here.
    let cursor = events
        .last()
        .map(|event| event.cursor)
        .or(dropped)
        .unwrap_or(after);
    Ok(Json(VmEventPage {
        events: events.into_iter().map(info).collect(),
        cursor,
        truncated,
        node: state.config.host_id.clone(),
    })
    .into_response())
}

fn event_stream(
    reader: Reader,
    after: u64,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    struct Cursor {
        reader: Reader,
        after: u64,
        newest: tokio::sync::watch::Receiver<u64>,
        pending: std::collections::VecDeque<VmEvent>,
    }
    let newest = reader.state.events.newest.subscribe();
    let start = Cursor {
        reader,
        after,
        newest,
        pending: Default::default(),
    };
    let stream = futures_util::stream::unfold(start, |mut cursor| async move {
        loop {
            if let Some(event) = cursor.pending.pop_front() {
                cursor.after = event.cursor;
                let id = event.cursor.to_string();
                let data = serde_json::to_string(&info(event)).unwrap_or_default();
                let event = Event::default().id(id).event(EVENT_TYPE).data(data);
                return Some((Ok(event), cursor));
            }
            // Every refill checks for a gap, so a reader that fell behind
            // retention hears of it before the events past the gap.
            match cursor.reader.page(cursor.after, MAX_LIMIT) {
                Ok((found, Some(resume))) => {
                    // Report once, then go on from past the gap.
                    cursor.after = resume;
                    cursor.pending.extend(found);
                    let event = Event::default()
                        .event("truncated")
                        .data("events after the given cursor were dropped by retention");
                    return Some((Ok(event), cursor));
                }
                Ok((found, None)) if !found.is_empty() => cursor.pending.extend(found),
                Ok(_) => {
                    // The feed moved, or a slow poll to cover a missed wakeup.
                    let _ =
                        tokio::time::timeout(Duration::from_secs(5), cursor.newest.changed()).await;
                }
                Err(error) => {
                    tracing::warn!(%error, "event stream read failed");
                    return None;
                }
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ApiRole;
    use tarit_types::{VmRecord, VmStartupPath, VmStatus};

    fn identity(tenant: &str, role: ApiRole) -> ApiIdentity {
        ApiIdentity {
            tenant: tenant.into(),
            role,
            max_vms: None,
            api_key_id: format!("key-{tenant}"),
        }
    }

    fn vm(owner: &str) -> VmRecord {
        let now = Timestamp::now();
        VmRecord {
            id: Uuid::new_v4(),
            host_id: "host-a".into(),
            owner_key: Some(owner.into()),
            api_key_id: None,
            status: VmStatus::Creating,
            revision: 1,
            startup_path: Some(VmStartupPath::Cold),
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "/kernel".into(),
            rootfs_path: None,
            rootfs_read_only: false,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        }
    }

    fn set_status(state: &AppState, vm: &mut VmRecord, status: VmStatus) {
        vm.status = status;
        vm.revision += 1;
        state.store.lock().unwrap().update_vm(vm).unwrap();
    }

    fn parse(query: &str) -> EventsQuery {
        let mut parsed = EventsQuery {
            after: None,
            vm_id: None,
            limit: None,
            wait_secs: None,
            node: None,
        };
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap();
            match name {
                "after" => parsed.after = Some(value.parse().unwrap()),
                "vm_id" => parsed.vm_id = Some(value.parse().unwrap()),
                "limit" => parsed.limit = Some(value.parse().unwrap()),
                "wait_secs" => parsed.wait_secs = Some(value.parse().unwrap()),
                "node" => parsed.node = Some(value.to_owned()),
                other => panic!("unknown query {other}"),
            }
        }
        parsed
    }

    async fn page(state: &AppState, who: &ApiIdentity, query: &str) -> VmEventPage {
        let query = parse(query);
        let response = list_events(
            State(state.clone()),
            Extension(who.clone()),
            HeaderMap::new(),
            Query(query),
        )
        .await
        .unwrap_or_else(|_| panic!("events request failed"));
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn tenants_read_their_own_events_from_a_cursor_and_admins_read_all() {
        let state = crate::api::tests::test_state();
        crate::api::tests::test_runtime().block_on(async {
            let tenant = identity("tenant-a", ApiRole::User);
            let start = page(&state, &tenant, "").await;
            assert!(start.events.is_empty());

            let mut mine = vm("tenant-a");
            state.store.lock().unwrap().insert_vm(&mine).unwrap();
            set_status(&state, &mut mine, VmStatus::Running);
            let theirs = vm("tenant-b");
            state.store.lock().unwrap().insert_vm(&theirs).unwrap();

            let read = page(&state, &tenant, &format!("after={}", start.cursor)).await;
            let seen = read
                .events
                .iter()
                .map(|event| {
                    (
                        event.vm_id,
                        event.status.as_str(),
                        event.event_type.as_str(),
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(
                seen,
                [
                    (mine.id, "creating", "vm.status"),
                    (mine.id, "running", "vm.status")
                ]
            );
            assert_eq!(read.events[1].previous_status.as_deref(), Some("creating"));
            assert_eq!(read.cursor, read.events[1].cursor);
            assert!(!read.truncated);
            // Nothing new after the last cursor; a page of one; one VM only.
            assert!(page(&state, &tenant, &format!("after={}", read.cursor))
                .await
                .events
                .is_empty());
            assert_eq!(
                page(&state, &tenant, "after=0&limit=1").await.events.len(),
                1
            );
            let admin = identity("ops", ApiRole::Admin);
            assert_eq!(page(&state, &admin, "after=0").await.events.len(), 3);
            assert_eq!(
                page(&state, &admin, &format!("after=0&vm_id={}", theirs.id))
                    .await
                    .events
                    .len(),
                1
            );
        });
    }

    #[test]
    fn a_wait_returns_as_soon_as_an_event_arrives() {
        let mut state = crate::api::tests::test_state();
        // A wait stays 5 s under the request deadline.
        state.config.api_request_timeout_ms = 60_000;
        crate::api::tests::test_runtime().block_on(async {
            let tenant = identity("tenant-a", ApiRole::User);
            let watcher = {
                let (_tx, rx) = tokio::sync::watch::channel(None);
                // The watcher would exit at once on a dropped sender; keep it.
                std::mem::forget(_tx);
                spawn_watcher(state.clone(), rx)
            };
            let waiting = {
                let state = state.clone();
                let tenant = tenant.clone();
                tokio::spawn(async move { page(&state, &tenant, "after=0&wait_secs=10").await })
            };
            tokio::time::sleep(Duration::from_millis(300)).await;
            state
                .store
                .lock()
                .unwrap()
                .insert_vm(&vm("tenant-a"))
                .unwrap();
            let started = std::time::Instant::now();
            let read = waiting.await.unwrap();
            assert_eq!(read.events.len(), 1);
            assert!(started.elapsed() < Duration::from_secs(5));
            watcher.abort();
        });
    }

    #[test]
    fn a_stream_behind_retention_is_told_before_the_events_past_the_gap() {
        use futures_util::StreamExt;
        let state = crate::api::tests::test_state();
        crate::api::tests::test_runtime().block_on(async {
            let mut one = vm("tenant-a");
            state.store.lock().unwrap().insert_vm(&one).unwrap();
            set_status(&state, &mut one, VmStatus::Running);
            set_status(&state, &mut one, VmStatus::Hibernated);
            state
                .store
                .lock()
                .unwrap()
                .prune_vm_events(Timestamp::MIN, 1)
                .unwrap();
            let newest = state.store.lock().unwrap().newest_vm_event().unwrap();
            let reader = Reader {
                state: state.clone(),
                owner: Some("tenant-a".into()),
                vm_id: None,
            };
            let mut body = event_stream(reader, 0)
                .into_response()
                .into_body()
                .into_data_stream();
            let mut text = String::new();
            while !text.contains(&format!("id: {newest}")) {
                let frame = tokio::time::timeout(Duration::from_secs(5), body.next())
                    .await
                    .expect("the stream sends what it holds")
                    .expect("the stream stays open")
                    .unwrap();
                text.push_str(&String::from_utf8_lossy(&frame));
            }
            let truncated = text.find("event: truncated").expect("the gap is reported");
            let held = text.find(&format!("id: {newest}")).unwrap();
            assert!(truncated < held, "{text}");
            assert_eq!(text.matches("event: truncated").count(), 1, "{text}");
        });
    }

    #[test]
    fn a_cursor_older_than_retention_is_reported_and_bad_input_refused() {
        let state = crate::api::tests::test_state();
        crate::api::tests::test_runtime().block_on(async {
            let tenant = identity("tenant-a", ApiRole::User);
            let mut one = vm("tenant-a");
            state.store.lock().unwrap().insert_vm(&one).unwrap();
            set_status(&state, &mut one, VmStatus::Running);
            set_status(&state, &mut one, VmStatus::Hibernated);
            state
                .store
                .lock()
                .unwrap()
                .prune_vm_events(Timestamp::MIN, 1)
                .unwrap();
            let read = page(&state, &tenant, "after=0").await;
            assert!(read.truncated);
            assert_eq!(read.events.len(), 1);
            assert_eq!(read.events[0].status, "hibernated");
            assert!(!read.node.is_empty());
            // Once told, a reader goes on from past the gap.
            let next = page(&state, &tenant, &format!("after={}", read.cursor)).await;
            assert!(!next.truncated);
            // Retention can drop every event; a reader behind is still told,
            // and a new one starts at the newest cursor ever issued.
            state
                .store
                .lock()
                .unwrap()
                .prune_vm_events(Timestamp::now() + time::SignedDuration::seconds(1), 100)
                .unwrap();
            let emptied = page(&state, &tenant, "after=1").await;
            assert!(emptied.truncated);
            assert!(emptied.events.is_empty());
            assert_eq!(emptied.cursor, read.cursor);
            let fresh = page(&state, &tenant, "").await;
            assert!(!fresh.truncated);
            assert_eq!(fresh.cursor, read.cursor);
            for bad in [
                "limit=0",
                "limit=1001",
                "node=some-other-node",
                "after=9223372036854775808",
            ] {
                let query = parse(bad);
                assert!(list_events(
                    State(state.clone()),
                    Extension(tenant.clone()),
                    HeaderMap::new(),
                    Query(query)
                )
                .await
                .is_err());
            }
        });
    }
}
