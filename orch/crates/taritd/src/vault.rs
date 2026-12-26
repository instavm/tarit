//! Tenant secrets for the egress proxy.
//!
//! A secret is stored only as AES-256-GCM ciphertext. The key comes from the
//! file named by `TARIT_SECRETS_KEY_FILE`, never from the database, so a copy
//! of the database or a backup does not reveal a secret. Each ciphertext is
//! bound to its tenant, name and version, so a row cannot be moved to another
//! tenant or replayed as another version. taritd holds the key and decrypts a
//! secret only to add it to an outgoing request; anyone who controls the
//! taritd process or host can read secrets, and this module does not try to
//! prevent that.
//!
//! No API response contains a secret's value, and audit events name secrets
//! without their values.

use crate::api::{ensure_vm_access, ApiError, AppState};
use crate::config::ApiIdentity;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use std::path::Path as FsPath;
use tarit_store::{SealedValue, SecretSpec, StoreError, StoredSecret};
use tarit_types::{
    audit_action, audit_outcome, OrchError, PutSecretRequest, SecretInfo, SecretList, Timestamp,
    VmSecrets,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Env var naming the file that holds the vault key.
pub(crate) const KEY_FILE_ENV: &str = "TARIT_SECRETS_KEY_FILE";
const MAX_NAME_LEN: usize = 64;
const MAX_HOSTS: usize = 8;
const MAX_VALUE_LEN: usize = 8 * 1024;
const MAX_FORMAT_LEN: usize = 256;
const MAX_HEADER_LEN: usize = 64;
/// Secrets one VM may be bound to.
pub(crate) const MAX_VM_SECRETS: usize = 16;
pub(crate) const VALUE_PLACEHOLDER: &str = "{value}";
/// Headers the proxy owns or that change how a message is framed or routed.
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
];

/// The vault key, or nothing when secrets are not enabled on this node.
#[derive(Default)]
pub(crate) struct Vault {
    keys: Option<Keys>,
}

struct Keys {
    secrets: LessSafeKey,
    ca: LessSafeKey,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("enabled", &self.keys.is_some())
            .finish()
    }
}

impl Vault {
    /// Load the key named by `TARIT_SECRETS_KEY_FILE`. Secrets stay disabled
    /// when it is unset; a set but unusable file is an error.
    pub(crate) fn from_env() -> anyhow::Result<Self> {
        match std::env::var_os(KEY_FILE_ENV) {
            None => Ok(Self::default()),
            Some(path) if path.is_empty() => Ok(Self::default()),
            Some(path) => Self::from_key_file(FsPath::new(&path)),
        }
    }

    /// The file holds 32 bytes: raw, 64 hex digits, or base64. It must not
    /// be readable by group or others.
    pub(crate) fn from_key_file(path: &FsPath) -> anyhow::Result<Self> {
        use anyhow::{bail, Context};
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .with_context(|| format!("{KEY_FILE_ENV}: stat {}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                bail!(
                    "{KEY_FILE_ENV}: {} is readable by group or others (mode {:o}); chmod 600 it",
                    path.display(),
                    mode & 0o777
                );
            }
        }
        let raw = Zeroizing::new(
            std::fs::read(path)
                .with_context(|| format!("{KEY_FILE_ENV}: read {}", path.display()))?,
        );
        let master = decode_key(&raw).with_context(|| {
            format!(
                "{KEY_FILE_ENV}: {} does not hold a 32-byte key",
                path.display()
            )
        })?;
        Ok(Self::from_master(&master))
    }

    fn from_master(master: &[u8; 32]) -> Self {
        Self {
            keys: Some(Keys {
                secrets: derive_key(master, b"tarit vault: tenant secrets v1"),
                ca: derive_key(master, b"tarit vault: egress CA key v1"),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_tests() -> Self {
        Self::from_master(&[7; 32])
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.keys.is_some()
    }

    fn keys(&self) -> Result<&Keys, OrchError> {
        self.keys.as_ref().ok_or_else(|| {
            OrchError::Unprocessable(format!(
                "secrets are not enabled on this node: set {KEY_FILE_ENV}"
            ))
        })
    }

    pub(crate) fn seal_secret(
        &self,
        owner_key: &str,
        name: &str,
        version: u64,
        value: &[u8],
    ) -> Result<SealedValue, OrchError> {
        seal(
            &self.keys()?.secrets,
            &secret_aad(owner_key, name, version),
            value,
        )
    }

    pub(crate) fn open_secret(
        &self,
        secret: &StoredSecret,
    ) -> Result<Zeroizing<Vec<u8>>, OrchError> {
        open(
            &self.keys()?.secrets,
            &secret_aad(&secret.owner_key, &secret.name, secret.version),
            &secret.sealed,
        )
    }

    pub(crate) fn seal_ca_key(&self, der: &[u8]) -> Result<SealedValue, OrchError> {
        seal(&self.keys()?.ca, b"tarit egress CA private key", der)
    }

    pub(crate) fn open_ca_key(
        &self,
        sealed: &SealedValue,
    ) -> Result<Zeroizing<Vec<u8>>, OrchError> {
        open(&self.keys()?.ca, b"tarit egress CA private key", sealed)
    }
}

fn decode_key(raw: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    use base64::Engine as _;
    let mut key = Zeroizing::new([0u8; 32]);
    if raw.len() == 32 {
        key.copy_from_slice(raw);
        return Some(key);
    }
    let text = std::str::from_utf8(raw).ok()?.trim();
    let decoded = Zeroizing::new(
        if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            (0..32)
                .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()?
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .ok()?
        },
    );
    (decoded.len() == 32).then(|| {
        key.copy_from_slice(&decoded);
        key
    })
}

/// One key per use, so the secrets key never encrypts anything else.
fn derive_key(master: &[u8; 32], info: &'static [u8]) -> LessSafeKey {
    struct Len;
    impl ring::hkdf::KeyType for Len {
        fn len(&self) -> usize {
            32
        }
    }
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, b"tarit vault").extract(master);
    let mut bytes = Zeroizing::new([0u8; 32]);
    prk.expand(&[info], Len)
        .and_then(|okm| okm.fill(bytes.as_mut()))
        .expect("HKDF-SHA256 yields 32 bytes");
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, bytes.as_ref()).expect("AES-256 takes 32 bytes"))
}

fn secret_aad(owner_key: &str, name: &str, version: u64) -> Vec<u8> {
    let mut aad = b"tarit secret v1\0".to_vec();
    aad.extend_from_slice(owner_key.as_bytes());
    aad.push(0);
    aad.extend_from_slice(name.as_bytes());
    aad.push(0);
    aad.extend_from_slice(version.to_string().as_bytes());
    aad
}

fn seal(key: &LessSafeKey, aad: &[u8], plaintext: &[u8]) -> Result<SealedValue, OrchError> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| OrchError::Internal("vault: no randomness for a nonce".into()))?;
    let mut buffer = plaintext.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut buffer,
    )
    .map_err(|_| OrchError::Internal("vault: encryption failed".into()))?;
    Ok(SealedValue {
        nonce: nonce.to_vec(),
        ciphertext: buffer,
    })
}

fn open(
    key: &LessSafeKey,
    aad: &[u8],
    sealed: &SealedValue,
) -> Result<Zeroizing<Vec<u8>>, OrchError> {
    let nonce: [u8; NONCE_LEN] = sealed
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| OrchError::Internal("vault: stored nonce has the wrong length".into()))?;
    let mut buffer = Zeroizing::new(sealed.ciphertext.clone());
    let len = key
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), buffer.as_mut_slice())
        .map_err(|_| {
            OrchError::Internal(
                "vault: a stored value does not decrypt; the key file differs from the one it was written with".into(),
            )
        })?
        .len();
    buffer.truncate(len);
    Ok(buffer)
}

/// A secret name: letters, digits, `_`, `-` and `.`, starting with a letter or
/// digit, at most 64 bytes.
pub(crate) fn validate_name(name: &str) -> Result<(), OrchError> {
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(OrchError::BadRequest(format!(
            "bad secret name {name:?}: use 1-{MAX_NAME_LEN} letters, digits, '_', '-' or '.', starting with a letter or digit"
        )))
    }
}

/// A DNS host name, lower-cased: no IP address, port or wildcard.
pub(crate) fn normalize_host(host: &str) -> Result<String, OrchError> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels = host.split('.').collect::<Vec<_>>();
    let valid = host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // A numeric last label would make an IPv4 address a host name.
        && !labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
    if valid {
        Ok(host)
    } else {
        Err(OrchError::BadRequest(format!(
            "bad secret host {host:?}: give a DNS name such as api.example.com, without scheme, port or wildcard"
        )))
    }
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Bytes a header value may hold: visible ASCII, space and tab.
pub(crate) fn is_header_value_text(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
}

/// Check a request, returning the stored form of its policy.
pub(crate) fn validate_put(request: &PutSecretRequest) -> Result<SecretSpec, OrchError> {
    if request.value.is_empty() || request.value.len() > MAX_VALUE_LEN {
        return Err(OrchError::BadRequest(format!(
            "secret value must be 1-{MAX_VALUE_LEN} bytes"
        )));
    }
    if !is_header_value_text(request.value.as_bytes()) {
        return Err(OrchError::BadRequest(
            "secret value must be printable ASCII: it is sent in an HTTP header".into(),
        ));
    }
    if request.hosts.is_empty() || request.hosts.len() > MAX_HOSTS {
        return Err(OrchError::BadRequest(format!(
            "a secret needs 1-{MAX_HOSTS} hosts"
        )));
    }
    let mut hosts = request
        .hosts
        .iter()
        .map(|host| normalize_host(host))
        .collect::<Result<Vec<_>, _>>()?;
    hosts.sort_unstable();
    hosts.dedup();
    let header = request
        .header
        .as_deref()
        .unwrap_or("authorization")
        .to_ascii_lowercase();
    if header.is_empty() || header.len() > MAX_HEADER_LEN || !header.bytes().all(is_token_byte) {
        return Err(OrchError::BadRequest(format!("bad header name {header:?}")));
    }
    if RESERVED_HEADERS.contains(&header.as_str()) {
        return Err(OrchError::BadRequest(format!(
            "header {header:?} cannot carry a secret"
        )));
    }
    let format = request.format.clone().unwrap_or_else(|| {
        if header == "authorization" {
            format!("Bearer {VALUE_PLACEHOLDER}")
        } else {
            VALUE_PLACEHOLDER.to_owned()
        }
    });
    if format.len() > MAX_FORMAT_LEN
        || format.matches(VALUE_PLACEHOLDER).count() != 1
        || !is_header_value_text(format.as_bytes())
    {
        return Err(OrchError::BadRequest(format!(
            "format must be printable ASCII of at most {MAX_FORMAT_LEN} bytes with exactly one {VALUE_PLACEHOLDER}"
        )));
    }
    Ok(SecretSpec {
        hosts,
        header,
        format,
    })
}

pub(crate) fn info(secret: &StoredSecret) -> SecretInfo {
    SecretInfo {
        name: secret.name.clone(),
        version: secret.version,
        hosts: secret.spec.hosts.clone(),
        header: secret.spec.header.clone(),
        format: secret.spec.format.clone(),
        created_at: secret.created_at,
        updated_at: secret.updated_at,
    }
}

fn store_error(error: StoreError) -> OrchError {
    match error {
        StoreError::NotFound => OrchError::NotFound("secret not found".into()),
        StoreError::Conflict(message) => OrchError::Conflict(message),
        other => OrchError::Internal(format!("store: {other}")),
    }
}

fn with_store<T>(
    state: &AppState,
    f: impl FnOnce(&tarit_store::Store) -> Result<T, StoreError>,
) -> Result<T, OrchError> {
    let store = state
        .store
        .lock()
        .map_err(|_| OrchError::Internal("store lock poisoned".into()))?;
    f(&store).map_err(store_error)
}

/// `PUT /v1/secrets/{name}`.
pub(crate) async fn put_secret(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(name): Path<String>,
    Json(request): Json<PutSecretRequest>,
) -> Result<Json<SecretInfo>, ApiError> {
    validate_name(&name)?;
    let spec = validate_put(&request)?;
    let vault = &state.vault;
    vault.keys()?;
    let value = Zeroizing::new(request.value.into_bytes());
    let owner = identity.tenant.clone();
    let stored = with_store(&state, |store| {
        store.put_secret(&owner, &name, &spec, Timestamp::now(), |version| {
            vault
                .seal_secret(&owner, &name, version, &value)
                .map_err(|error| error.to_string())
        })
    })?;
    crate::audit::record(
        &state,
        &identity,
        audit_action::PUT_SECRET,
        None,
        audit_outcome::OK,
        Some(format!("secret={name} version={}", stored.version)),
    );
    state.egress_proxy.secrets_changed();
    // If this fails the new version stays in use.
    crate::ops::sync_commits(&state).await?;
    Ok(Json(info(&stored)))
}

/// `GET /v1/secrets`.
pub(crate) async fn list_secrets(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
) -> Result<Json<SecretList>, ApiError> {
    let secrets = with_store(&state, |store| store.list_secrets(&identity.tenant))?;
    Ok(Json(SecretList {
        secrets: secrets.iter().map(info).collect(),
    }))
}

/// `GET /v1/secrets/{name}`.
pub(crate) async fn get_secret(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(name): Path<String>,
) -> Result<Json<SecretInfo>, ApiError> {
    validate_name(&name)?;
    let secret = with_store(&state, |store| store.get_secret(&identity.tenant, &name))?
        .ok_or_else(|| OrchError::NotFound(format!("secret {name:?} not found")))?;
    Ok(Json(info(&secret)))
}

/// `DELETE /v1/secrets/{name}`. A VM bound to it keeps the name and stops
/// receiving the secret.
pub(crate) async fn delete_secret(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    validate_name(&name)?;
    with_store(&state, |store| store.delete_secret(&identity.tenant, &name)).map_err(|error| {
        match error {
            OrchError::NotFound(_) => OrchError::NotFound(format!("secret {name:?} not found")),
            other => other,
        }
    })?;
    crate::audit::record(
        &state,
        &identity,
        audit_action::DELETE_SECRET,
        None,
        audit_outcome::OK,
        Some(format!("secret={name}")),
    );
    state.egress_proxy.secrets_changed();
    crate::ops::sync_commits(&state).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn require_local(state: &AppState, id: Uuid) -> Result<(), OrchError> {
    match crate::cluster::resolve_owner(state, id).await? {
        crate::cluster::Owner::Local => Ok(()),
        crate::cluster::Owner::Remote(_) => Err(OrchError::Conflict(
            "this VM runs on another node, and credential requests are not forwarded between \
             nodes yet; send the request to the node that owns it"
                .into(),
        )),
    }
}

fn local_vm_for_secrets(
    state: &AppState,
    identity: &ApiIdentity,
    id: Uuid,
) -> Result<(tarit_types::VmRecord, String), OrchError> {
    let vm = crate::ops::get_local(state, id)?;
    ensure_vm_access(identity, &vm)?;
    let owner = vm
        .owner_key
        .clone()
        .ok_or_else(|| OrchError::BadRequest("an admin-owned VM has no tenant secrets".into()))?;
    if owner != identity.tenant {
        return Err(OrchError::Forbidden(
            "a VM can use only the secrets of its own tenant; use that tenant's key".into(),
        ));
    }
    Ok((vm, owner))
}

/// Check a VM's requested bindings: the names exist for `owner`, and no two
/// secrets share a host. Returns them sorted and deduplicated.
pub(crate) fn check_bindings(
    state: &AppState,
    owner: &str,
    requested: &[String],
) -> Result<Vec<String>, OrchError> {
    if requested.len() > MAX_VM_SECRETS {
        return Err(OrchError::BadRequest(format!(
            "a VM can be bound to at most {MAX_VM_SECRETS} secrets"
        )));
    }
    let mut names = requested.to_vec();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return Ok(names);
    }
    for name in &names {
        validate_name(name)?;
    }
    state.vault.keys()?;
    if !state.config.enable_net {
        return Err(OrchError::BadRequest(
            "secrets need orchestrator networking (TARIT_ENABLE_NET=1)".into(),
        ));
    }
    let secrets = with_store(state, |store| {
        names
            .iter()
            .map(|name| store.get_secret(owner, name))
            .collect::<Result<Vec<_>, _>>()
    })?;
    let mut hosts = std::collections::BTreeMap::<&str, &str>::new();
    for (name, secret) in names.iter().zip(&secrets) {
        let secret = secret
            .as_ref()
            .ok_or_else(|| OrchError::BadRequest(format!("secret {name:?} not found")))?;
        for host in &secret.spec.hosts {
            if let Some(other) = hosts.insert(host, name) {
                return Err(OrchError::BadRequest(format!(
                    "secrets {other:?} and {name:?} are both for host {host:?}; bind one of them"
                )));
            }
        }
    }
    Ok(names)
}

/// A fork child on another node does not get its source's secret bindings:
/// secrets live in each node's vault, and binding them across nodes is not
/// built. Rather than make a child that silently lacks them, a source with
/// bindings is refused before any snapshot is taken for it.
pub(crate) fn refuse_fork_elsewhere(state: &AppState, source_id: Uuid) -> Result<(), OrchError> {
    let source = crate::ops::get_local(state, source_id)?;
    let Some(owner) = source.owner_key.as_deref() else {
        return Ok(());
    };
    let bound = with_store(state, |store| store.get_vm_credentials(owner, source_id))?;
    if bound.is_empty() {
        return Ok(());
    }
    Err(OrchError::Conflict(format!(
        "VM {source_id} has secrets bound ({}), which a fork on another node cannot have; fork \
         it through its own node ({}), or unbind them first",
        bound.join(", "),
        state.config.host_id
    )))
}

/// One binding change at a time per VM.
fn binding_writer(id: Uuid) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static WRITERS: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<Uuid, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    > = std::sync::LazyLock::new(Default::default);
    let mut writers = WRITERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    writers.retain(|_, lock| std::sync::Arc::strong_count(lock) > 1);
    std::sync::Arc::clone(writers.entry(id).or_default())
}

/// Store a VM's bindings and, for a running VM, return once they work. The
/// proxy authorizes each request against the stored bindings, and they are
/// stored only after the running guest is set up, so a new secret is never
/// served before then and a change that fails stores nothing: there is no
/// rollback to race with. The write compares with the bindings this change
/// started from, so it never replaces a change another writer made.
pub(crate) async fn bind(
    state: &AppState,
    id: Uuid,
    owner: &str,
    requested: &[String],
) -> Result<Vec<String>, OrchError> {
    let names = check_bindings(state, owner, requested)?;
    let writer = binding_writer(id);
    let _held = writer.lock().await;
    let vm = crate::ops::get_local(state, id)?;
    let previous = with_store(state, |store| store.get_vm_credentials(owner, id))?;
    let commit = || {
        with_store(state, |store| {
            store.replace_vm_credentials(
                owner,
                id,
                vm.created_at,
                &previous,
                &names,
                Timestamp::now(),
            )
        })
        .map_err(|error| match error {
            OrchError::NotFound(_) => OrchError::NotFound(format!("VM {id} is gone")),
            error => error,
        })
    };
    if vm.status == tarit_types::VmStatus::Running {
        // The guest is set up for the old and the new hosts while only the
        // old secrets are bound.
        let mut staged = crate::egress_proxy::routes_for(state, owner, &previous)?;
        staged.extend(crate::egress_proxy::routes_for(state, owner, &names)?);
        state
            .egress_proxy
            .change_bindings(state, id, staged, commit)
            .await?;
    } else if !commit()? {
        return Err(OrchError::Conflict(
            "the VM's secret bindings changed during this change; read them and try again".into(),
        ));
    }
    Ok(names)
}

/// `GET /v1/vms/{id}/secrets`.
pub(crate) async fn get_vm_secrets(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
) -> Result<Json<VmSecrets>, ApiError> {
    require_local(&state, id).await?;
    let (_, owner) = local_vm_for_secrets(&state, &identity, id)?;
    let secrets = with_store(&state, |store| store.get_vm_credentials(&owner, id))?;
    Ok(Json(VmSecrets { secrets }))
}

/// `PUT /v1/vms/{id}/secrets`: replace the secrets the egress proxy adds to
/// this VM's requests.
pub(crate) async fn put_vm_secrets(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(request): Json<VmSecrets>,
) -> Result<Json<VmSecrets>, ApiError> {
    require_local(&state, id).await?;
    let (_, owner) = local_vm_for_secrets(&state, &identity, id)?;
    let secrets = bind(&state, id, &owner, &request.secrets).await?;
    crate::audit::record(
        &state,
        &identity,
        audit_action::SET_VM_SECRETS,
        Some(id),
        audit_outcome::OK,
        Some(format!("secrets={}", secrets.join(","))),
    );
    crate::ops::sync_commits(&state).await?;
    Ok(Json(VmSecrets { secrets }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn request(
        value: &str,
        hosts: &[&str],
        header: &str,
        format: Option<&str>,
    ) -> PutSecretRequest {
        PutSecretRequest {
            value: value.into(),
            hosts: hosts.iter().map(|host| (*host).into()).collect(),
            header: (!header.is_empty()).then(|| header.into()),
            format: format.map(Into::into),
        }
    }

    /// A test node with the vault on and orchestrator networking enabled,
    /// and secrets `llm` and `git` for tenant-a on different hosts.
    fn secrets_state() -> AppState {
        let mut state = crate::api::tests::test_state();
        state.vault = Arc::new(Vault::for_tests());
        state.config.enable_net = true;
        for (name, host) in [("llm", "api.example.com"), ("git", "git.example.com")] {
            let spec = SecretSpec {
                hosts: vec![host.into()],
                header: "authorization".into(),
                format: "Bearer {value}".into(),
            };
            let vault = Arc::clone(&state.vault);
            state
                .store
                .lock()
                .unwrap()
                .put_secret("tenant-a", name, &spec, Timestamp::now(), |version| {
                    vault
                        .seal_secret("tenant-a", name, version, b"sk-test")
                        .map_err(|error| error.to_string())
                })
                .unwrap();
        }
        state
    }

    #[test]
    fn a_binding_a_running_vm_cannot_take_is_not_stored() {
        let state = secrets_state();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", tarit_types::VmStatus::Running);
        let vm = crate::ops::get_local(&state, id).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .set_vm_credentials(
                "tenant-a",
                id,
                vm.created_at,
                &["llm".into()],
                Timestamp::now(),
            )
            .unwrap();
        // The test VM has no network, so setting it up for the proxy fails.
        let result = crate::api::tests::test_runtime().block_on(bind(
            &state,
            id,
            "tenant-a",
            &["llm".into(), "git".into()],
        ));
        assert!(result.is_err());
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .get_vm_credentials("tenant-a", id)
                .unwrap(),
            ["llm"]
        );
    }

    /// The store is written only after the guest is set up: a setup that
    /// fails never reaches the write, so the proxy, which authorizes against
    /// the store, never serves the new secret, not even for a moment.
    #[test]
    fn a_binding_is_stored_only_after_the_guest_is_set_up() {
        let state = secrets_state();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", tarit_types::VmStatus::Running);
        let committed = std::sync::atomic::AtomicBool::new(false);
        let staged = crate::egress_proxy::routes_for(&state, "tenant-a", &["git".into()]).unwrap();
        // The test VM has no network, so setting it up fails.
        let result = crate::api::tests::test_runtime().block_on(
            state.egress_proxy.change_bindings(&state, id, staged, || {
                committed.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(true)
            }),
        );
        assert!(result.is_err());
        assert!(!committed.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// A change that finds the bindings moved on since it started reports a
    /// conflict instead of claiming success or overwriting them.
    #[test]
    fn a_binding_change_that_lost_the_race_is_a_conflict() {
        let state = secrets_state();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", tarit_types::VmStatus::Running);
        let result = crate::api::tests::test_runtime().block_on(
            state
                .egress_proxy
                .change_bindings(&state, id, Default::default(), || Ok(false)),
        );
        assert!(matches!(result, Err(OrchError::Conflict(_))), "{result:?}");
    }

    #[test]
    fn a_fork_on_another_node_of_a_vm_with_secrets_is_refused() {
        let state = secrets_state();
        let (bound, unbound) = (Uuid::new_v4(), Uuid::new_v4());
        crate::api::tests::insert_vm(&state, bound, "tenant-a", tarit_types::VmStatus::Running);
        crate::api::tests::insert_vm(&state, unbound, "tenant-a", tarit_types::VmStatus::Running);
        let vm = crate::ops::get_local(&state, bound).unwrap();
        state
            .store
            .lock()
            .unwrap()
            .set_vm_credentials(
                "tenant-a",
                bound,
                vm.created_at,
                &["llm".into()],
                Timestamp::now(),
            )
            .unwrap();
        assert!(matches!(
            refuse_fork_elsewhere(&state, bound),
            Err(OrchError::Conflict(message)) if message.contains("llm")
        ));
        assert!(refuse_fork_elsewhere(&state, unbound).is_ok());
    }

    #[test]
    fn a_host_two_bound_secrets_name_is_served_by_neither() {
        let state = secrets_state();
        let spec = SecretSpec {
            hosts: vec!["api.example.com".into(), "only.example.com".into()],
            header: "authorization".into(),
            format: "{value}".into(),
        };
        let vault = Arc::clone(&state.vault);
        state
            .store
            .lock()
            .unwrap()
            .put_secret("tenant-a", "other", &spec, Timestamp::now(), |version| {
                vault
                    .seal_secret("tenant-a", "other", version, b"sk-other")
                    .map_err(|error| error.to_string())
            })
            .unwrap();
        let routes =
            crate::egress_proxy::routes_for(&state, "tenant-a", &["llm".into(), "other".into()])
                .unwrap();
        assert!(!routes.contains_key("api.example.com"));
        assert_eq!(
            routes.get("only.example.com").map(String::as_str),
            Some("other")
        );
    }

    #[test]
    fn sealed_values_open_only_under_their_own_tenant_name_and_version() {
        let vault = Vault::for_tests();
        let sealed = vault
            .seal_secret("tenant-a", "openai", 3, b"sk-test")
            .unwrap();
        assert!(!sealed.ciphertext.windows(7).any(|w| w == b"sk-test"));
        let stored = |owner: &str, name: &str, version| StoredSecret {
            owner_key: owner.into(),
            name: name.into(),
            version,
            sealed: sealed.clone(),
            spec: SecretSpec {
                hosts: vec!["api.openai.com".into()],
                header: "authorization".into(),
                format: "Bearer {value}".into(),
            },
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        assert_eq!(
            vault
                .open_secret(&stored("tenant-a", "openai", 3))
                .unwrap()
                .as_slice(),
            b"sk-test"
        );
        for moved in [
            stored("tenant-b", "openai", 3),
            stored("tenant-a", "other", 3),
            stored("tenant-a", "openai", 2),
        ] {
            assert!(vault.open_secret(&moved).is_err());
        }
        let other_key = Vault::from_master(&[8; 32]);
        assert!(other_key
            .open_secret(&stored("tenant-a", "openai", 3))
            .is_err());
        // The CA key is sealed under a different derived key.
        let ca = vault.seal_ca_key(b"der").unwrap();
        assert!(vault
            .open_secret(&StoredSecret {
                sealed: ca.clone(),
                ..stored("tenant-a", "openai", 3)
            })
            .is_err());
        assert_eq!(vault.open_ca_key(&ca).unwrap().as_slice(), b"der");
    }

    #[test]
    fn a_disabled_vault_refuses_to_seal() {
        let error = Vault::default().seal_secret("t", "n", 1, b"v").unwrap_err();
        assert!(
            matches!(error, OrchError::Unprocessable(message) if message.contains(KEY_FILE_ENV))
        );
    }

    #[test]
    fn key_files_hold_32_bytes_in_one_of_three_encodings() {
        use base64::Engine as _;
        let key = [0xabu8; 32];
        assert_eq!(*decode_key(&key).unwrap(), key);
        assert_eq!(*decode_key("ab".repeat(32).as_bytes()).unwrap(), key);
        let b64 = base64::engine::general_purpose::STANDARD.encode(key) + "\n";
        assert_eq!(*decode_key(b64.as_bytes()).unwrap(), key);
        assert!(decode_key(b"short").is_none());
        assert!(decode_key("ab".repeat(31).as_bytes()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("tarit-vault-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("key");
        std::fs::write(&path, "cd".repeat(32)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = Vault::from_key_file(&path).unwrap_err().to_string();
        assert!(error.contains("chmod 600"), "{error}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Vault::from_key_file(&path).unwrap().is_enabled());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn requests_are_normalized_and_bad_ones_refused() {
        let spec = validate_put(&request(
            "sk-1",
            &["API.OpenAI.com.", "api.openai.com"],
            "Authorization",
            Some("Bearer {value}"),
        ))
        .unwrap();
        assert_eq!(spec.hosts, ["api.openai.com"]);
        assert_eq!(spec.header, "authorization");
        assert_eq!(
            validate_put(&request("k", &["x.example.com"], "x-api-key", None))
                .unwrap()
                .format,
            "{value}"
        );
        // Without a header: a bearer token in Authorization.
        let default = validate_put(&request("k", &["x.example.com"], "", None)).unwrap();
        assert_eq!(
            (default.header.as_str(), default.format.as_str()),
            ("authorization", "Bearer {value}")
        );
        for bad in [
            request("", &["a.example.com"], "x-key", None),
            request("line\nbreak", &["a.example.com"], "x-key", None),
            request("k", &[], "x-key", None),
            request("k", &["1.2.3.4"], "x-key", None),
            request("k", &["*.example.com"], "x-key", None),
            request("k", &["example.com:443"], "x-key", None),
            request("k", &["localhost"], "x-key", None),
            request("k", &["a.example.com"], "Host", None),
            request("k", &["a.example.com"], "transfer-encoding", None),
            request("k", &["a.example.com"], "bad header", None),
            request("k", &["a.example.com"], "x-key", Some("no placeholder")),
            request("k", &["a.example.com"], "x-key", Some("{value}{value}")),
        ] {
            assert!(validate_put(&bad).is_err(), "{bad:?} was accepted");
        }
        assert!(validate_name("openai-prod.v2").is_ok());
        for bad in ["", "-x", "a/b", &"x".repeat(65)] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_put_request_never_prints_its_value() {
        let printed = format!(
            "{:?}",
            request("sk-secret", &["a.example.com"], "x-key", None)
        );
        assert!(!printed.contains("sk-secret"), "{printed}");
    }
}
