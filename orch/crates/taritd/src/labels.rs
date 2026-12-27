//! Labels: short key/value pairs a caller puts on a VM to find it again,
//! for example the user or session it belongs to. `GET /v1/vms?label=k=v`
//! lists the VMs that carry them, and a fork gets its source's labels.
//! Labels are kept with the VM's record on the node that runs it and, in a
//! fleet, in the fleet database, so listings, wakes on another node and
//! forks of a source on another node see the same labels.

use crate::api::{ensure_vm_access, ApiError, AppState};
use crate::config::ApiIdentity;
use axum::extract::{Path, State};
use axum::{Extension, Json};
use std::collections::BTreeMap;
use tarit_types::{audit_action, audit_outcome, OrchError, Timestamp, VmLabels, VmRecord};
use uuid::Uuid;

pub(crate) const MAX_LABELS: usize = 16;
const MAX_KEY_LEN: usize = 63;
const MAX_VALUE_LEN: usize = 255;

pub(crate) type Labels = BTreeMap<String, String>;

/// A new VM's record with the labels stored for it, which the record itself
/// does not hold. A peer answers a create with it: a node that does not know
/// `labels` ignores them, and one that does not send them has none here.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct LabelledVm {
    #[serde(flatten)]
    pub(crate) record: VmRecord,
    #[serde(default, skip_serializing_if = "Labels::is_empty")]
    pub(crate) labels: Labels,
}

fn valid_key(key: &str) -> bool {
    key.len() <= MAX_KEY_LEN
        && key
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._/-".contains(&b))
}

fn valid_value(value: &str) -> bool {
    value.len() <= MAX_VALUE_LEN && value.chars().all(|c| !c.is_control())
}

/// Keys are lower-case letters, digits and `._/-`, starting with a letter or
/// digit, at most 63 bytes; values at most 255 bytes without control
/// characters.
pub(crate) fn validate(labels: &Labels) -> Result<(), OrchError> {
    if labels.len() > MAX_LABELS {
        return Err(OrchError::BadRequest(format!(
            "a VM can have at most {MAX_LABELS} labels"
        )));
    }
    for (key, value) in labels {
        if !valid_key(key) {
            return Err(OrchError::BadRequest(format!(
                "bad label key {key:?}: use 1-{MAX_KEY_LEN} lower-case letters, digits, '.', '_', '/' or '-', starting with a letter or digit"
            )));
        }
        if !valid_value(value) {
            return Err(OrchError::BadRequest(format!(
                "label {key} has a value over {MAX_VALUE_LEN} bytes or with control characters"
            )));
        }
    }
    Ok(())
}

/// A `label` query value: `key=value` matches that value, `key` any value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selector {
    key: String,
    value: Option<String>,
}

impl Selector {
    pub(crate) fn parse(text: &str) -> Result<Self, OrchError> {
        let (key, value) = match text.split_once('=') {
            Some((key, value)) => (key, Some(value)),
            None => (text, None),
        };
        if !valid_key(key) || value.is_some_and(|value| !valid_value(value)) {
            return Err(OrchError::BadRequest(format!(
                "bad label selector {text:?}: use key=value or key"
            )));
        }
        Ok(Self {
            key: key.to_owned(),
            value: value.map(str::to_owned),
        })
    }

    fn matches(&self, labels: &Labels) -> bool {
        match (&self.value, labels.get(&self.key)) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(wanted), Some(value)) => wanted == value,
        }
    }
}

/// The `label` selectors of a raw query string, all of which must match.
pub(crate) fn selectors(query: Option<&str>) -> Result<Vec<Selector>, OrchError> {
    let mut selectors = Vec::new();
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "label" {
            return Err(OrchError::BadRequest(format!(
                "unknown query parameter {name:?}; filter with label=key=value"
            )));
        }
        let value = percent_decode(value)
            .ok_or_else(|| OrchError::BadRequest("label selector is not valid UTF-8".into()))?;
        selectors.push(Selector::parse(&value)?);
    }
    Ok(selectors)
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let hex = text.get(at + 1..at + 3)?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                at += 3;
            }
            b'+' => {
                out.push(b' ');
                at += 1;
            }
            byte => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

pub(crate) fn matches_all(selectors: &[Selector], labels: &Labels) -> bool {
    selectors.iter().all(|selector| selector.matches(labels))
}

fn store_error(error: tarit_store::StoreError) -> OrchError {
    OrchError::Internal(format!("store: {error}"))
}

/// Labels of every VM the caller may list: from the fleet when there is
/// one, so every node answers the same, else from this node.
pub(crate) async fn all_visible(
    state: &AppState,
    identity: &ApiIdentity,
) -> Result<std::collections::HashMap<Uuid, Labels>, OrchError> {
    let owner = (!identity.is_admin()).then_some(identity.tenant.as_str());
    if let Some(fleet) = &state.fleet {
        return crate::cluster::fleet_lookup("fleet list_vm_labels", fleet.list_vm_labels(owner))
            .await?
            .map_err(|error| crate::cluster::fleet_error("fleet labels", error));
    }
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .list_vm_labels(owner)
        .map_err(store_error)
}

/// A VM's labels. In a fleet the fleet's copy is authoritative, since the
/// VM may have been relabelled while it ran on another node; this node's copy
/// serves when there is no fleet or the fleet has none.
pub(crate) async fn of_vm(state: &AppState, vm: &VmRecord) -> Result<Labels, OrchError> {
    let Some(owner) = vm.owner_key.as_deref() else {
        return Ok(Labels::new());
    };
    lookup(state, owner, vm.id).await
}

async fn lookup(state: &AppState, owner: &str, id: Uuid) -> Result<Labels, OrchError> {
    if let Some(fleet) = &state.fleet {
        let labels =
            crate::cluster::fleet_lookup("fleet get_vm_labels", fleet.get_vm_labels(owner, id))
                .await?
                .map_err(|error| crate::cluster::fleet_error("fleet labels", error))?;
        if let Some(labels) = labels {
            return Ok(labels);
        }
    }
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm_labels(owner, id)
        .map_err(store_error)
}

/// Publish the labels this node holds for its VMs that the fleet has none
/// for, so VMs labelled before labels were kept in the fleet list the same
/// from every node.
pub(crate) async fn seed_fleet(
    fleet: &tarit_fleet::PostgresFleet,
    store: &std::sync::Mutex<tarit_store::Store>,
    vms: &[VmRecord],
) -> anyhow::Result<()> {
    let local = store
        .lock()
        .map_err(|_| anyhow::anyhow!("store lock poisoned"))?
        .list_vm_labels(None)?;
    for vm in vms {
        let (Some(owner), Some(labels)) = (vm.owner_key.as_deref(), local.get(&vm.id)) else {
            continue;
        };
        fleet.seed_vm_labels(owner, vm.id, labels).await?;
    }
    Ok(())
}

/// Store a VM's labels on this node and, in a fleet, for every node. Returns
/// what is stored now, as [`of_vm`] would read it: the writes give it back, so
/// that costs no query.
pub(crate) async fn set(
    state: &AppState,
    id: Uuid,
    owner: &str,
    labels: &Labels,
) -> Result<Labels, OrchError> {
    validate(labels)?;
    let mut in_fleet = None;
    if let Some(fleet) = &state.fleet {
        let stored = crate::cluster::fleet_lookup(
            "fleet set_vm_labels",
            fleet.set_vm_labels(owner, id, labels),
        )
        .await?
        .map_err(|error| match error {
            tarit_fleet::FleetError::Conflict(message) => OrchError::Conflict(message),
            other => crate::cluster::fleet_error("fleet labels", other),
        })?;
        in_fleet = Some(stored);
    }
    let here = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .set_vm_labels(owner, id, labels, Timestamp::now())
        .map_err(store_error)?;
    Ok(in_fleet.unwrap_or(here))
}

/// A fork has its source's labels, within the same tenant, wherever the
/// source runs.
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
    let labels = lookup(state, source_owner, source_id).await?;
    if labels.is_empty() {
        return Ok(());
    }
    set(state, child_id, child_owner, &labels).await?;
    Ok(())
}

async fn local_vm(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<(VmRecord, String), OrchError> {
    if let crate::cluster::Owner::Remote(_) = crate::cluster::resolve_owner(state, id).await? {
        return Err(OrchError::Conflict(
            "this VM runs on another node, and label requests are not forwarded between nodes \
             yet; send the request to the node that owns it"
                .into(),
        ));
    }
    // Labels are durable data, never live VM state: like the VM's other
    // stored settings they stay readable and writable while it hibernates.
    let vm = crate::ops::get_local_view(state, id)?;
    ensure_vm_access(identity, &vm)?;
    let owner = vm
        .owner_key
        .clone()
        .ok_or_else(|| OrchError::BadRequest("an admin-owned VM has no labels".into()))?;
    Ok((vm, owner))
}

/// `GET /v1/vms/{id}/labels`.
pub(crate) async fn get_labels(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<VmLabels>, ApiError> {
    let (vm, _) = local_vm(&state, &identity, id).await?;
    Ok(Json(VmLabels {
        labels: of_vm(&state, &vm).await?,
    }))
}

/// `PUT /v1/vms/{id}/labels`.
pub(crate) async fn put_labels(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<VmLabels>,
) -> Result<Json<VmLabels>, ApiError> {
    let (_, owner) = local_vm(&state, &identity, id).await?;
    set(&state, id, &owner, &request.labels).await?;
    crate::audit::record(
        &state,
        &identity,
        audit_action::SET_VM_LABELS,
        Some(id),
        audit_outcome::OK,
        Some(format!(
            "keys={}",
            request.labels.keys().cloned().collect::<Vec<_>>().join(",")
        )),
    );
    Ok(Json(request))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> Labels {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn keys_and_values_are_checked() {
        assert!(validate(&labels(&[
            ("user", "u-1"),
            ("app.example/session", "s 1"),
            ("v", "")
        ]))
        .is_ok());
        for bad in [
            ("User", "x"),
            ("-x", "x"),
            ("", "x"),
            ("a b", "x"),
            ("k", "line\nbreak"),
        ] {
            assert!(validate(&labels(&[bad])).is_err(), "{bad:?}");
        }
        assert!(validate(&labels(&[(&"k".repeat(64), "x")])).is_err());
        assert!(validate(&labels(&[("k", &"v".repeat(256))])).is_err());
        let many = (0..=MAX_LABELS)
            .map(|i| (format!("k{i}"), String::new()))
            .collect();
        assert!(validate(&many).is_err());
    }

    #[test]
    fn selectors_match_a_value_or_any_value_and_all_must_hold() {
        let vm = labels(&[("user", "u 1"), ("tier", "free")]);
        let all = |query| selectors(Some(query)).unwrap();
        assert!(matches_all(&all("label=user=u%201"), &vm));
        assert!(matches_all(&all("label=user=u+1&label=tier"), &vm));
        assert!(!matches_all(&all("label=user=u%201&label=tier=paid"), &vm));
        assert!(!matches_all(&all("label=missing"), &vm));
        assert!(matches_all(&selectors(None).unwrap(), &vm));
        for bad in ["status=running", "label=Bad=x", "label=k=%ZZ", "label="] {
            assert!(selectors(Some(bad)).is_err(), "{bad}");
        }
    }
}
