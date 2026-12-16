//! Environment variables of a VM: given to every command run through
//! `POST /v1/vms/{id}/exec` and to every PTY and SSH shell.
//!
//! taritd keeps them and adds them to each request; nothing is written into
//! the guest. A command's own `env` wins over the VM's. A shell gets them as
//! `export` statements ahead of the shell it would have run, which the guest
//! agent runs with `sh -c`, so the PTY path of the VMM is unchanged. That
//! shell line is limited in size, hence [`MAX_ENV_BYTES`].
//!
//! The variables are not secret: the guest can read them, and the API
//! returns them.
//!
//! They are kept with the VM's record on the node that runs it and, in a
//! fleet, in the fleet database, so a VM that wakes on another node and a
//! fork of a source on another node have them.

use crate::api::{ensure_vm_access, ApiError, AppState};
use crate::config::ApiIdentity;
use axum::extract::{Path, State};
use axum::{Extension, Json};
use std::collections::BTreeMap;
use tarit_types::{audit_action, audit_outcome, OrchError, Timestamp, VmEnv, VmRecord};
use uuid::Uuid;

pub(crate) const MAX_ENV_ENTRIES: usize = 64;
/// Length of the `export` statements a shell gets, quoting included. Keeps
/// the shell line for a PTY under the 4096-byte limit of a PTY shell, with
/// room for the shell itself.
pub(crate) const MAX_ENV_BYTES: usize = 3 * 1024;

pub(crate) type Env = BTreeMap<String, String>;

/// Names are shell identifiers; values hold no NUL.
pub(crate) fn validate(env: &Env) -> Result<(), OrchError> {
    if env.len() > MAX_ENV_ENTRIES {
        return Err(OrchError::BadRequest(format!(
            "a VM can have at most {MAX_ENV_ENTRIES} environment variables"
        )));
    }
    for (name, value) in env {
        let valid_name = name
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_name {
            return Err(OrchError::BadRequest(format!(
                "bad environment variable name {name:?}: use letters, digits and '_', not starting with a digit"
            )));
        }
        if value.contains('\0') {
            return Err(OrchError::BadRequest(format!(
                "environment variable {name} contains NUL"
            )));
        }
    }
    if exports(env).len() > MAX_ENV_BYTES {
        return Err(OrchError::BadRequest(format!(
            "a VM's environment variables total at most {MAX_ENV_BYTES} bytes"
        )));
    }
    Ok(())
}

/// The VM's variables, or none for an admin-owned VM. In a fleet the
/// fleet's copy is authoritative, since the VM may have been given new
/// variables while it ran on another node; this node's copy serves when
/// there is no fleet or the fleet has none.
pub(crate) async fn of_vm(state: &AppState, vm: &VmRecord) -> Result<Env, OrchError> {
    let Some(owner) = vm.owner_key.as_deref() else {
        return Ok(Env::new());
    };
    match lookup(state, owner, vm.id).await {
        Err(error)
            if crate::cluster::is_fleet_outage(&error)
                && crate::ops::serving_without_fleet(state, vm.id) =>
        {
            crate::ops::ensure_authorised_incarnation(state, vm)?;
            local_env(state, owner, vm.id)
        }
        result => result,
    }
}

async fn lookup(state: &AppState, owner: &str, id: Uuid) -> Result<Env, OrchError> {
    if let Some(fleet) = &state.fleet {
        let env = crate::cluster::fleet_lookup_within(
            std::time::Duration::from_millis(500),
            "fleet VM environment",
            fleet.get_vm_env(owner, id),
        )
        .await?
        .map_err(|error| crate::cluster::fleet_error("fleet VM environment", error))?;
        if let Some(env) = env {
            return Ok(env);
        }
    }
    local_env(state, owner, id)
}

fn local_env(state: &AppState, owner: &str, id: Uuid) -> Result<Env, OrchError> {
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .get_vm_env(owner, id)
        .map_err(|error| OrchError::Internal(format!("store: {error}")))
}

/// Publish the variables this node holds for its VMs that the fleet has
/// none for, so VMs given variables before they were kept in the fleet keep
/// them when they wake on another node.
pub(crate) async fn seed_fleet(
    fleet: &tarit_fleet::PostgresFleet,
    store: &std::sync::Mutex<tarit_store::Store>,
    vms: &[VmRecord],
) -> anyhow::Result<()> {
    for vm in vms {
        let Some(owner) = vm.owner_key.as_deref() else {
            continue;
        };
        let env = store
            .lock()
            .map_err(|_| anyhow::anyhow!("store lock poisoned"))?
            .get_vm_env(owner, vm.id)?;
        if !env.is_empty() {
            fleet.seed_vm_env(owner, vm.id, &env).await?;
        }
    }
    Ok(())
}

/// A command's environment: the VM's variables, then the command's own.
pub(crate) fn merge(vm: Env, command: &[(String, String)]) -> Vec<(String, String)> {
    let mut merged = vm;
    for (name, value) in command {
        merged.insert(name.clone(), value.clone());
    }
    merged.into_iter().collect()
}

fn exports(env: &Env) -> String {
    env.iter()
        .map(|(name, value)| format!("export {name}={}; ", quote(value)))
        .collect()
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// The PTY shell line that sets `env` and then runs what the guest agent
/// would have run for `shell`: a command line as given, a program by path,
/// or the guest's default shell. `None` when there is nothing to set.
pub(crate) fn shell_line(env: &Env, shell: Option<&str>) -> Option<String> {
    if env.is_empty() {
        return None;
    }
    let mut line = exports(env);
    match shell.filter(|shell| !shell.is_empty()) {
        // The agent runs a command line, one with shell syntax, through sh -c.
        Some(shell) if shell.contains(|c: char| " \t;|&<>()$`\"'*?[]{}~#\\".contains(c)) => {
            line.push_str(shell)
        }
        Some(program) => {
            line.push_str("exec ");
            line.push_str(&quote(program));
        }
        None => line.push_str(
            r#"if [ -n "$SHELL" ]; then exec "$SHELL"; elif [ -x /bin/bash ]; then exec /bin/bash; else exec /bin/sh; fi"#,
        ),
    }
    Some(line)
}

fn local_vm(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<(VmRecord, String), OrchError> {
    let vm = crate::ops::get_local(state, id)?;
    ensure_vm_access(identity, &vm)?;
    let owner = vm
        .owner_key
        .clone()
        .ok_or_else(|| OrchError::BadRequest("an admin-owned VM has no environment".into()))?;
    Ok((vm, owner))
}

async fn require_local(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    match crate::cluster::resolve_owner(state, id).await? {
        crate::cluster::Owner::Local => Ok(()),
        crate::cluster::Owner::Remote(_) => Err(OrchError::Conflict(
            "this VM runs on another node, and env requests are not forwarded between nodes \
             yet; send the request to the node that owns it"
                .into(),
        )),
    }
}

/// Store a VM's variables on this node and, in a fleet, for every node.
/// Only for this incarnation of the VM, while it has not stopped: the node's
/// copy is checked first, so a write that lost a race with deletion reaches
/// neither store.
pub(crate) async fn set(state: &AppState, vm: &VmRecord, env: &Env) -> Result<(), OrchError> {
    validate(env)?;
    let id = vm.id;
    let owner = vm
        .owner_key
        .as_deref()
        .ok_or_else(|| OrchError::BadRequest("an admin-owned VM has no environment".into()))?;
    let gone = || OrchError::NotFound(format!("VM {id} is gone"));
    state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
        .set_vm_env(owner, id, vm.created_at, env, Timestamp::now())
        .map_err(|error| match error {
            tarit_store::StoreError::NotFound => gone(),
            error => OrchError::Internal(format!("store: {error}")),
        })?;
    if let Some(fleet) = &state.fleet {
        crate::cluster::fleet_lookup("fleet set_vm_env", fleet.set_vm_env(owner, id, env))
            .await?
            .map_err(|error| match error {
                tarit_fleet::FleetError::NotFound => gone(),
                tarit_fleet::FleetError::Conflict(message) => OrchError::Conflict(message),
                other => crate::cluster::fleet_error("fleet VM environment", other),
            })?;
    }
    Ok(())
}

/// A fork has its source's variables, within the same tenant, wherever the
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
    let env = lookup(state, source_owner, source_id).await?;
    if env.is_empty() {
        return Ok(());
    }
    let child = crate::ops::get_local(state, child_id)?;
    set(state, &child, &env).await
}

/// `GET /v1/vms/{id}/env`.
pub(crate) async fn get_env(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<VmEnv>, ApiError> {
    require_local(&state, id).await?;
    let (vm, _) = local_vm(&state, &identity, id)?;
    Ok(Json(VmEnv {
        env: of_vm(&state, &vm).await?,
    }))
}

/// `PUT /v1/vms/{id}/env`: replace the VM's variables. Commands and shells
/// started afterwards get them; running ones keep what they had.
pub(crate) async fn put_env(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<VmEnv>,
) -> Result<Json<VmEnv>, ApiError> {
    require_local(&state, id).await?;
    let (vm, _) = local_vm(&state, &identity, id)?;
    set(&state, &vm, &request.env).await?;
    crate::audit::record(
        &state,
        &identity,
        audit_action::SET_VM_ENV,
        Some(id),
        audit_outcome::OK,
        Some(format!(
            "names={}",
            request.env.keys().cloned().collect::<Vec<_>>().join(",")
        )),
    );
    Ok(Json(request))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn names_values_and_sizes_are_checked() {
        assert!(validate(&env(&[("PATH_EXTRA", "/opt/bin"), ("_X1", "")])).is_ok());
        for bad in [
            ("1A", "x"),
            ("A-B", "x"),
            ("", "x"),
            ("A B", "x"),
            ("A", "nul\0"),
        ] {
            assert!(validate(&env(&[bad])).is_err(), "{bad:?}");
        }
        let many = (0..=MAX_ENV_ENTRIES)
            .map(|i| (format!("V{i}"), String::new()))
            .collect::<Env>();
        assert!(validate(&many).is_err());
        assert!(validate(&env(&[("BIG", &"x".repeat(MAX_ENV_BYTES))])).is_err());
        // Quotes count as they will be sent.
        assert!(validate(&env(&[("Q", &"'".repeat(MAX_ENV_BYTES / 3))])).is_err());
    }

    #[test]
    fn a_command_overrides_the_vm_and_keeps_the_rest() {
        let merged = merge(
            env(&[("A", "vm"), ("B", "vm")]),
            &[
                ("B".into(), "command".into()),
                ("C".into(), "command".into()),
            ],
        );
        assert_eq!(
            merged,
            [
                ("A".to_owned(), "vm".to_owned()),
                ("B".to_owned(), "command".to_owned()),
                ("C".to_owned(), "command".to_owned())
            ]
        );
    }

    #[test]
    fn shell_lines_quote_every_value_and_keep_the_chosen_shell() {
        let vars = env(&[("A", "it's $HOME; rm -rf /"), ("B", "x")]);
        assert_eq!(shell_line(&Env::new(), Some("/bin/bash")), None);
        let program = shell_line(&vars, Some("/bin/zsh")).unwrap();
        assert_eq!(
            program,
            r#"export A='it'\''s $HOME; rm -rf /'; export B='x'; exec '/bin/zsh'"#
        );
        let command = shell_line(&vars, Some("tmux new -A -s main")).unwrap();
        assert!(
            command.ends_with("export B='x'; tmux new -A -s main"),
            "{command}"
        );
        let default = shell_line(&vars, None).unwrap();
        assert!(default.ends_with("else exec /bin/sh; fi"), "{default}");
        // The agent treats the line as a command line because it has a space.
        assert!(default.contains(' '));
    }

    #[test]
    fn the_shell_line_runs_in_sh_and_sets_exactly_the_values() {
        let vars = env(&[("A", "it's \"$HOME\" `x` \\ ;"), ("B", "")]);
        let line = shell_line(&vars, Some(r#"printf '%s|%s' "$A" "$B""#)).unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&line)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            "it's \"$HOME\" `x` \\ ;|"
        );
    }
}
