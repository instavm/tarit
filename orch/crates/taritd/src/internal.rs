//! Internal peer-facing routes authenticated with short-lived, target-bound
//! request HMACs. The shared cluster key is never transmitted.
//!
//! These are the "execute on THIS node" endpoints that a public handler on
//! another node forwards to when it does not own the target VM (or is placing a
//! new VM here). They call the same node-local `ops` as the public API, so
//! behavior is identical whether a request arrives from a client or a peer.

use axum::{
    body::{to_bytes, Body},
    extract::{DefaultBodyLimit, Extension, Path, State},
    http::{header::CONTENT_LENGTH, HeaderMap, HeaderValue, Request, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{any, get, patch, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::OpenOptions,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tarit_store::HostRecord;
use tarit_types::Timestamp;
use tarit_types::{
    ArtifactReplicaStatus, ArtifactStatus, CreateVmRequest, EgressPolicyRecord,
    EgressUpdateRequest, PeerSnapshotResponse, PutEgressPolicyRequest, VmRecord,
};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::{
    api::{
        enforce_api_traffic, enforce_create_path_policy, ensure_vm_access, ApiError,
        ApiTrafficLimits, AppState,
    },
    cluster::{self, Owner},
    share_gateway::{self, resolve_share_owner, share_peer_identity_id, GatewayError},
};

const IDENTITY_SIGNATURE_VERSION: &str = "tarit-peer-identity-v1";
const REQUEST_SIGNATURE_VERSION: &str = "tarit-peer-request-v2";
const STREAMING_PAYLOAD: &str = "STREAMING-UNSIGNED-PAYLOAD";
// Timestamps are accepted inclusively within +/-10 whole seconds. A request
// first seen ten seconds in the future remains valid for almost 21 seconds
// after receipt. Retain its nonce for that entire interval, including rounding.
const MAX_PEER_IDENTITY_AGE_SECS: u64 = 10;
const PEER_NONCE_RETENTION_SECS: u64 = 2 * MAX_PEER_IDENTITY_AGE_SECS + 1;
// Keep the existing memory bounds. Saturation rejects new authentication;
// it must never evict a still-valid nonce to make room.
const MAX_PEER_SOURCE_LEN: usize = 128;
const MAX_TRACKED_NONCES_PER_SOURCE: usize = 65_536;
const MAX_TRACKED_NONCES_TOTAL: usize = 262_144;
const MAX_TRACKED_PEER_SOURCES: usize = 1_024;
static USED_PEER_IDENTITY_NONCES: OnceLock<Mutex<ReplayCache>> = OnceLock::new();
static USED_PEER_REQUEST_NONCES: OnceLock<Mutex<ReplayCache>> = OnceLock::new();

/// SHA-256 identity of the leaf certificate authenticated by rustls for this
/// concrete connection. The peer server inserts it after the TLS handshake.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedPeerCertificate(pub String);

#[derive(Default)]
struct ReplayCache {
    sources: HashMap<String, HashSet<Uuid>>,
    expirations: VecDeque<(Instant, String, Uuid)>,
    tracked: usize,
}

#[derive(Clone, Copy)]
struct ReplayLimits {
    per_source: usize,
    total: usize,
    sources: usize,
}

#[derive(Clone)]
pub(crate) struct VerifiedPeerSource(String);
use crate::config::{ApiIdentity, ApiRole};
use crate::labels::Labels;
use crate::ops;

#[derive(serde::Serialize)]
struct InternalVmRecord {
    #[serde(flatten)]
    record: VmRecord,
    owner_key: Option<String>,
    api_key_id: Option<String>,
    /// Only in the answer to a create; see [`crate::labels::LabelledVm`].
    #[serde(skip_serializing_if = "Labels::is_empty")]
    labels: Labels,
}

impl From<VmRecord> for InternalVmRecord {
    fn from(record: VmRecord) -> Self {
        let owner_key = record.owner_key.clone();
        let api_key_id = record.api_key_id.clone();
        Self {
            record,
            owner_key,
            api_key_id,
            labels: Labels::new(),
        }
    }
}

#[derive(Deserialize)]
pub struct InternalExecBody {
    pub command: String,
    pub timeout_ms: u64,
}

#[derive(Deserialize)]
pub struct InternalSnapshotBody {
    #[serde(default)]
    pub diff: bool,
    #[serde(default)]
    pub fork_child_id: Option<Uuid>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize)]
struct InternalRestoreRequest {
    #[serde(default)]
    target_memory_mib: Option<u64>,
    snapshot_path: String,
    id: Uuid,
    owner_key: String,
    api_key_id: String,
}

async fn require_sandbox_identity(request: Request<Body>, next: Next) -> Response {
    if request.extensions().get::<ApiIdentity>().is_none() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

async fn internal_fork_many(
    State(state): State<AppState>,
    Extension(identity): Extension<ApiIdentity>,
    Path(id): Path<Uuid>,
    Json(body): Json<tarit_types::ForkVmRequest>,
) -> Result<(StatusCode, Json<tarit_types::ForkVmResponse>), ApiError> {
    let count = body.count.unwrap_or(1);
    if !(1..=tarit_types::MAX_FORK_COUNT).contains(&count) || body.id.is_some() {
        return Err(tarit_types::OrchError::BadRequest("invalid multi-fork request".into()).into());
    }
    // The signed identity carries no VM limit, and the forwarding worker
    // holds none. This node reserves the children under its own limit for
    // the signed key, as for a multi-fork sent here directly. A key it does
    // not have is refused, never taken as unlimited.
    let mut identity = identity;
    identity.max_vms = state
        .config
        .api_keys
        .configured_max_vms(&identity)
        .ok_or_else(|| {
            tarit_types::OrchError::Unavailable(
                "the worker running this VM does not have the caller's API key".into(),
            )
        })?;
    crate::checkpoints::fork_many(&state, &identity, id, count, body.keep_snapshot).await
}

pub fn internal_router(state: AppState) -> Router {
    let traffic_limits = ApiTrafficLimits::new_peer(&state.config);
    let max_body_bytes = state.config.api_max_body_bytes;
    let mut router = Router::new();
    if state.config.require_post_fork_hook {
        router = router.route(
            crate::peer::RESTORE_REQUIRE_HOOK_PATH,
            post(internal_restore),
        );
    }
    router
        .nest(
            "/internal/sandbox",
            crate::api::owner_routes()
                .route("/v1/volumes", post(crate::api::create_volume))
                .route(
                    "/v1/volumes/{id}/rollback",
                    post(crate::api::rollback_volume),
                )
                .route("/v1/vms/{id}", axum::routing::delete(crate::api::delete_vm))
                .route("/v1/vms/{id}/fork-many", post(internal_fork_many))
                .route_layer(axum::middleware::from_fn(require_sandbox_identity)),
        )
        .route(
            "/internal/v1/pty/{id}/{pty_id}",
            get(crate::pty::connect_local_ws),
        )
        .route("/internal/v1/vms", post(internal_create))
        .route(crate::peer::CREATE_WITH_EGRESS_PATH, post(internal_create))
        .route("/internal/v1/snapshots", get(internal_list_snapshots))
        .route(
            "/internal/v1/snapshots/{id}",
            axum::routing::delete(internal_delete_snapshot),
        )
        .route("/internal/v1/restore", post(internal_restore))
        .route("/internal/v1/restore-memory-target", post(internal_restore))
        .route(
            "/internal/v1/vms/{id}",
            get(internal_get).delete(internal_stop),
        )
        .route(
            "/internal/v1/volumes/{id}",
            axum::routing::delete(internal_delete_volume),
        )
        .route("/internal/v1/vms/{id}/status", get(internal_status))
        .route(
            "/internal/v1/vms/{id}/balloon",
            get(internal_get_balloon).post(internal_set_balloon),
        )
        .route("/internal/v1/vms/{id}/exec", post(internal_exec))
        .route("/internal/v1/vms/{id}/pause", post(internal_pause))
        .route("/internal/v1/vms/{id}/suspend", post(internal_suspend))
        .route("/internal/v1/vms/{id}/hibernate", post(internal_hibernate))
        .route("/internal/v1/vms/{id}/resume", post(internal_resume))
        .route("/internal/v1/vms/{id}/snapshot", post(internal_snapshot))
        .route(
            "/internal/v1/artifacts/{id}",
            get(internal_artifact_descriptor).post(internal_localize_artifact),
        )
        .route(
            "/internal/v1/artifacts/{id}/{component}",
            get(internal_artifact_component),
        )
        .route("/internal/v1/vms/{id}/egress", patch(internal_egress))
        .route(
            "/internal/v1/vms/{id}/egress-policy",
            get(internal_get_egress_policy).put(internal_put_egress_policy),
        )
        .route("/internal/v1/shares/{id}", any(internal_share_proxy_root))
        .route(
            "/internal/v1/shares/{id}/{*path}",
            any(internal_share_proxy),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_peer_signature,
        ))
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(axum::middleware::from_fn_with_state(
            traffic_limits,
            enforce_api_traffic,
        ))
        .with_state(state)
}

async fn internal_artifact_component(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path((artifact_id, component)): Path<(Uuid, String)>,
) -> Result<Response, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|identity| &identity.0))?;
    let (_artifact, snapshot) = local_artifact_export(&state, identity, artifact_id)?;
    let path = artifact_component_path(&snapshot, &component)?;
    let (file, length) = if matches!(component.as_str(), "kernel" | "rootfs") {
        open_immutable_boot_component(&path)?
    } else {
        open_private_artifact_component(&path)?
    };
    let file = tokio::fs::File::from_std(file);
    let stream = futures_util::stream::try_unfold(file, |mut file| async move {
        let mut chunk = vec![0u8; 64 * 1024];
        let read = file.read(&mut chunk).await?;
        if read == 0 {
            Ok::<_, std::io::Error>(None)
        } else {
            chunk.truncate(read);
            Ok::<_, std::io::Error>(Some((chunk, file)))
        }
    });
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&length.to_string()).map_err(|_| {
            tarit_types::OrchError::Internal("artifact length header overflow".into())
        })?,
    );
    Ok(response)
}

async fn internal_artifact_descriptor(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(artifact_id): Path<Uuid>,
) -> Result<Json<crate::peer::ArtifactTransferDescriptor>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|identity| &identity.0))?;
    let (artifact, snapshot) = local_artifact_export(&state, identity, artifact_id)?;
    let (_, ram_bytes) = open_private_artifact_component(&PathBuf::from(&snapshot.path))?;
    let overlay_bytes = match snapshot.overlay_path.as_deref() {
        Some(path) => open_private_artifact_component(&PathBuf::from(path))?.1,
        None => 0,
    };
    let (_, integrity_bytes) =
        open_private_artifact_component(&PathBuf::from(format!("{}.integrity", snapshot.path)))?;
    let memory_mib = snapshot.memory_mib.ok_or_else(|| {
        tarit_types::OrchError::Unprocessable("artifact is missing memory metadata".into())
    })?;
    let vcpus = snapshot.vcpus.ok_or_else(|| {
        tarit_types::OrchError::Unprocessable("artifact is missing vCPU metadata".into())
    })?;
    let cmdline = snapshot.cmdline.ok_or_else(|| {
        tarit_types::OrchError::Unprocessable("artifact is missing command-line metadata".into())
    })?;
    let kernel_path = snapshot.kernel_path.as_deref().ok_or_else(|| {
        tarit_types::OrchError::Unprocessable("artifact is missing kernel metadata".into())
    })?;
    let rootfs_path = snapshot.rootfs_path.as_deref().ok_or_else(|| {
        tarit_types::OrchError::Unprocessable("artifact is missing rootfs metadata".into())
    })?;
    let (_, kernel_bytes) = open_immutable_boot_component(&PathBuf::from(kernel_path))?;
    let (_, rootfs_bytes) = open_immutable_boot_component(&PathBuf::from(rootfs_path))?;
    let kernel_digest = crate::image::sha256_regular_file(std::path::Path::new(kernel_path))
        .map_err(|error| {
            tarit_types::OrchError::Unavailable(format!(
                "artifact kernel failed immutable verification: {error}"
            ))
        })?;
    let image = state
        .store
        .lock()
        .map_err(|_| tarit_types::OrchError::Internal("store lock poisoned".into()))?
        .get_image_by_source_digest(&artifact.immutable_image_digest)
        .map_err(crate::api::store_err)?
        .filter(|image| image.rootfs_path == rootfs_path)
        .ok_or_else(|| {
            tarit_types::OrchError::Unavailable(
                "artifact immutable image admission record is missing".into(),
            )
        })?;
    crate::image::verify_admitted_image_async(&image, &state.config.image_admission_policy)
        .await
        .map_err(|error| {
            tarit_types::OrchError::Unavailable(format!(
                "artifact immutable image failed admission: {error}"
            ))
        })?;
    let rootfs_digest = image.rootfs_digest.clone().ok_or_else(|| {
        tarit_types::OrchError::Unavailable("artifact image rootfs digest is missing".into())
    })?;
    if image.size_bytes != rootfs_bytes
        || image.agent_digest.as_deref() != Some(artifact.agent_digest.as_str())
    {
        return Err(tarit_types::OrchError::Unavailable(
            "artifact image lineage does not match immutable metadata".into(),
        )
        .into());
    }
    let source_vm_id = artifact.source_vm_id.ok_or_else(|| {
        tarit_types::OrchError::Unprocessable("artifact is missing source VM lineage".into())
    })?;
    let boot_metadata = tarit_types::ArtifactBootMetadata {
        version: tarit_types::ArtifactBootMetadata::VERSION,
        kernel_digest: kernel_digest.clone(),
        immutable_image_digest: artifact.immutable_image_digest.clone(),
        rootfs_digest: rootfs_digest.clone(),
        agent_digest: artifact.agent_digest.clone(),
        memory_mib,
        vcpus,
        cmdline: cmdline.clone(),
        rootfs_read_only: snapshot.rootfs_read_only.unwrap_or(true),
    };
    if boot_metadata.digest().map_err(|error| {
        tarit_types::OrchError::Internal(format!("encode artifact boot metadata: {error}"))
    })? != artifact.boot_manifest_digest
    {
        return Err(tarit_types::OrchError::Unavailable(
            "artifact boot metadata failed immutable verification".into(),
        )
        .into());
    }
    if ram_bytes.checked_add(overlay_bytes) != Some(artifact.size_bytes) {
        return Err(tarit_types::OrchError::Unavailable(
            "artifact component sizes do not match immutable metadata".into(),
        )
        .into());
    }
    Ok(Json(crate::peer::ArtifactTransferDescriptor {
        artifact_id,
        content_digest: artifact.content_digest,
        size_bytes: artifact.size_bytes,
        immutable_image_digest: artifact.immutable_image_digest,
        agent_digest: artifact.agent_digest,
        boot_manifest_digest: artifact.boot_manifest_digest,
        kernel_digest,
        kernel_bytes,
        rootfs_digest,
        rootfs_bytes,
        image_source_ref: image.source_ref,
        provenance_key_digest: image.provenance_key_digest,
        provenance_verified_at: image.provenance_verified_at,
        creation_revision: artifact.creation_revision,
        integrity_manifest_digest: artifact.integrity_manifest_digest,
        chunk_size_bytes: artifact.chunk_size_bytes,
        chunk_count: artifact.chunk_count,
        source_vm_id,
        memory_mib,
        vcpus,
        cmdline,
        rootfs_read_only: snapshot.rootfs_read_only.unwrap_or(true),
        has_overlay: snapshot.overlay_path.is_some(),
        ram_bytes,
        overlay_bytes,
        integrity_bytes,
    }))
}

async fn internal_localize_artifact(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(artifact_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|identity| &identity.0))?;
    let fleet = state
        .fleet
        .as_ref()
        .ok_or_else(|| tarit_types::OrchError::Unavailable("fleet storage is disabled".into()))?;
    let artifact = crate::cluster::fleet_lookup(
        "fleet get_artifact",
        fleet.get_artifact(&identity.tenant, artifact_id),
    )
    .await?
    .map_err(|error| match error {
        tarit_fleet::FleetError::NotFound => {
            tarit_types::OrchError::NotFound("artifact not found".into())
        }
        error => crate::cluster::fleet_error("fleet artifact", error),
    })?;
    ops::localize_branch_artifact(&state, &artifact, identity, true).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn local_artifact_export(
    state: &AppState,
    identity: &ApiIdentity,
    artifact_id: Uuid,
) -> Result<(tarit_types::ArtifactRecord, tarit_store::SnapshotRecord), ApiError> {
    let (artifact, snapshot, replicas) = {
        let store = state
            .store
            .lock()
            .map_err(|_| tarit_types::OrchError::Internal("store lock poisoned".into()))?;
        let artifact = store
            .get_artifact(&identity.tenant, artifact_id)
            .map_err(crate::api::store_err)?;
        let snapshot = store
            .get_snapshot_by_id(artifact_id)
            .map_err(crate::api::store_err)?
            .ok_or_else(|| tarit_types::OrchError::NotFound("artifact not found".into()))?;
        let replicas = store
            .list_artifact_replicas(&identity.tenant, artifact_id)
            .map_err(crate::api::store_err)?;
        (artifact, snapshot, replicas)
    };
    let local_replica_ready = replicas.iter().any(|replica| {
        replica.host_id == state.config.host_id
            && replica.storage_locator == artifact.storage_locator
            && replica.status == ArtifactReplicaStatus::Available
            && replica.verified_at.is_some()
    });
    if artifact.status != ArtifactStatus::Available
        || artifact.host_id != state.config.host_id
        || artifact.storage_locator != snapshot.path
        || snapshot.owner_key.as_deref() != Some(identity.tenant.as_str())
        || !local_replica_ready
    {
        return Err(tarit_types::OrchError::NotFound("artifact not found".into()).into());
    }
    Ok((artifact, snapshot))
}

fn artifact_component_path(
    snapshot: &tarit_store::SnapshotRecord,
    component: &str,
) -> Result<PathBuf, ApiError> {
    let path = match component {
        "ram" => PathBuf::from(&snapshot.path),
        "overlay" => snapshot
            .overlay_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| {
                tarit_types::OrchError::NotFound("artifact component not found".into())
            })?,
        "integrity" => PathBuf::from(format!("{}.integrity", snapshot.path)),
        "kernel" => snapshot
            .kernel_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| {
                tarit_types::OrchError::NotFound("artifact component not found".into())
            })?,
        "rootfs" => snapshot
            .rootfs_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| {
                tarit_types::OrchError::NotFound("artifact component not found".into())
            })?,
        _ => {
            return Err(
                tarit_types::OrchError::NotFound("artifact component not found".into()).into(),
            )
        }
    };
    Ok(path)
}

fn open_private_artifact_component(path: &PathBuf) -> Result<(std::fs::File, u64), ApiError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| tarit_types::OrchError::NotFound("artifact component not found".into()))?;
    let metadata = file
        .metadata()
        .map_err(|error| tarit_types::OrchError::Internal(format!("stat artifact: {error}")))?;
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(tarit_types::OrchError::Unavailable(
            "artifact component failed private-file validation".into(),
        )
        .into());
    }
    let length = metadata.len();
    Ok((file, length))
}

fn open_immutable_boot_component(path: &PathBuf) -> Result<(std::fs::File, u64), ApiError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| tarit_types::OrchError::NotFound("artifact component not found".into()))?;
    let metadata = file
        .metadata()
        .map_err(|error| tarit_types::OrchError::Internal(format!("stat boot input: {error}")))?;
    if !metadata.file_type().is_file() {
        return Err(tarit_types::OrchError::Unavailable(
            "artifact boot input is not a regular file".into(),
        )
        .into());
    }
    Ok((file, metadata.len()))
}

async fn require_peer_signature(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let share_request = request.uri().path().starts_with("/internal/v1/shares/");
    match verify_peer_request(request, &state).await {
        Ok(Some(mut request)) => {
            let source = request
                .extensions()
                .get::<VerifiedPeerSource>()
                .map(|source| source.0.clone());
            if let Some(identity) = source.as_deref().and_then(|source| {
                peer_identity_from_headers(request.headers(), &state.config.peer_secret, source)
            }) {
                request.extensions_mut().insert(identity);
            }
            next.run(request).await
        }
        Ok(None) | Err(_) if share_request => GatewayError::Unavailable.into_response(),
        Ok(None) => StatusCode::UNAUTHORIZED.into_response(),
        // The registry could not be read: a temporary outage, not a bad
        // credential, so the peer retries instead of giving up on this node.
        Err(error) => ApiError::from(error).into_response(),
    }
}

/// The parts of a signed peer request the registry check needs.
struct SignedPeer {
    source: String,
    source_session: Uuid,
    nonce: Uuid,
}

/// Verify a signed peer request. `Ok(None)` rejects it (401). `Err` means the
/// signature is valid but the fleet registry, which says whether the source
/// is a current host, could not be read (503). Only a caller holding the peer
/// secret reaches the registry, so the difference discloses nothing to
/// anyone else.
async fn verify_peer_request(
    request: Request<Body>,
    state: &AppState,
) -> Result<Option<Request<Body>>, tarit_types::OrchError> {
    let Some((mut request, signed)) = verify_peer_signature(request, state).await else {
        return Ok(None);
    };
    let SignedPeer {
        source,
        source_session,
        nonce,
    } = signed;
    if let Some(fleet) = state.fleet.as_ref() {
        const CONTEXT: &str = "fleet get_host for peer authentication";
        let (registry_now, current_source) =
            match cluster::fleet_lookup(CONTEXT, fleet.get_host_with_clock(&source)).await? {
                Ok(Some(found)) => found,
                Ok(None) => return Ok(None),
                Err(error) if error.is_unavailable() => {
                    return Err(cluster::fleet_error(CONTEXT, error));
                }
                Err(error) => {
                    tracing::warn!(%source, %error, "peer registration lookup failed");
                    return Ok(None);
                }
            };
        let authenticated = match request.extensions().get::<VerifiedPeerCertificate>() {
            Some(certificate) => current_peer_source(
                &current_source,
                &source,
                source_session,
                &certificate.0,
                registry_now,
            ),
            // The dedicated listener is plaintext only in this explicitly
            // configured development mode. Production configuration requires
            // TLS, and combining this flag with TLS is rejected at startup.
            None if state.config.allow_insecure_peer_http && state.config.peer_tls.is_none() => {
                current_peer_source_session(&current_source, &source, source_session, registry_now)
            }
            None => false,
        };
        if !authenticated {
            return Ok(None);
        }
    }
    if consume_nonce(&USED_PEER_REQUEST_NONCES, &source, nonce).is_none() {
        return Ok(None);
    }
    request.extensions_mut().insert(VerifiedPeerSource(source));
    Ok(Some(request))
}

/// Check the request's headers, body hash and signature: everything that
/// does not need the fleet registry.
async fn verify_peer_signature(
    mut request: Request<Body>,
    state: &AppState,
) -> Option<(Request<Body>, SignedPeer)> {
    let headers = request.headers();
    if headers.contains_key("x-peer-secret")
        || single_header(headers, "X-Tarit-Peer-Version")? != REQUEST_SIGNATURE_VERSION
    {
        return None;
    }
    let source = single_header(headers, "X-Tarit-Peer-Source")
        .filter(|v| !v.is_empty() && v.len() <= MAX_PEER_SOURCE_LEN)?
        .to_string();
    let target = single_header(headers, "X-Tarit-Peer-Target")?.to_string();
    if target != state.config.host_id {
        return None;
    }
    let source_session = single_header(headers, "X-Tarit-Peer-Source-Session")
        .and_then(|value| Uuid::parse_str(value).ok())?;
    let target_session = single_header(headers, "X-Tarit-Peer-Target-Session")
        .and_then(|value| Uuid::parse_str(value).ok())?;
    if target_session != state.config.host_session_id {
        return None;
    }
    let issued_at = single_header(headers, "X-Tarit-Peer-Timestamp")
        .and_then(|value| value.parse::<i64>().ok())?;
    if Timestamp::now().unix_timestamp().abs_diff(issued_at) > MAX_PEER_IDENTITY_AGE_SECS {
        return None;
    }
    let nonce = single_header(headers, "X-Tarit-Peer-Nonce")
        .and_then(|value| Uuid::parse_str(value).ok())?;
    let claimed_payload_hash = single_header(headers, "X-Tarit-Peer-Body-SHA256")?.to_string();
    let signature = single_header(headers, "X-Tarit-Peer-Signature")
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())?;
    // The request signature binds the forwarded identity envelope (empty when
    // absent) so a signed request cannot be spliced together with an identity
    // captured from a different request by the same source host.
    let identity_binding = if headers
        .get_all("X-Tarit-Identity-Signature")
        .iter()
        .next()
        .is_none()
    {
        String::new()
    } else {
        single_header(headers, "X-Tarit-Identity-Signature")?.to_string()
    };

    let is_share = request.uri().path().starts_with("/internal/v1/shares/");
    let actual_payload_hash = if claimed_payload_hash == STREAMING_PAYLOAD {
        if !is_share && !crate::peer::is_sandbox_upload(request.method(), request.uri().path()) {
            return None;
        }
        STREAMING_PAYLOAD.to_string()
    } else {
        let (parts, body) = request.into_parts();
        let bytes = to_bytes(body, state.config.api_max_body_bytes).await.ok()?;
        let actual = URL_SAFE_NO_PAD.encode(Sha256::digest(&bytes));
        request = Request::from_parts(parts, Body::from(bytes));
        actual
    };
    if claimed_payload_hash != actual_payload_hash {
        return None;
    }

    let canonical_path = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or(request.uri().path());
    let issued_at_string = issued_at.to_string();
    let nonce_string = nonce.to_string();
    let source_session_string = source_session.to_string();
    let target_session_string = target_session.to_string();
    let mut mac = Hmac::<Sha256>::new_from_slice(state.config.peer_secret.as_bytes()).ok()?;
    for component in [
        REQUEST_SIGNATURE_VERSION,
        request.method().as_str(),
        canonical_path,
        claimed_payload_hash.as_str(),
        issued_at_string.as_str(),
        nonce_string.as_str(),
        source.as_str(),
        target.as_str(),
        source_session_string.as_str(),
        target_session_string.as_str(),
        identity_binding.as_str(),
    ] {
        mac.update(component.as_bytes());
        mac.update(b"\n");
    }
    mac.verify_slice(&signature).ok()?;
    Some((
        request,
        SignedPeer {
            source,
            source_session,
            nonce,
        },
    ))
}

fn current_peer_source(
    host: &HostRecord,
    source: &str,
    session: Uuid,
    peer_certificate_sha256: &str,
    now: tarit_types::Timestamp,
) -> bool {
    host.peer_certificate_sha256.as_deref() == Some(peer_certificate_sha256)
        && current_peer_source_session(host, source, session, now)
}

fn current_peer_source_session(
    host: &HostRecord,
    source: &str,
    session: Uuid,
    now: tarit_types::Timestamp,
) -> bool {
    host.host_id == source
        && host.boot_session_id == Some(session)
        && host.healthy
        && tarit_fleet::host_heartbeat_is_fresh(host.last_heartbeat, now)
}

async fn internal_share_proxy_root(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
    request: Request<Body>,
) -> Response {
    internal_share_proxy_impl(state, identity.map(|identity| identity.0), id, request).await
}

async fn internal_share_proxy(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path((id, _path)): Path<(Uuid, String)>,
    request: Request<Body>,
) -> Response {
    internal_share_proxy_impl(state, identity.map(|identity| identity.0), id, request).await
}

async fn internal_share_proxy_impl(
    state: AppState,
    identity: Option<ApiIdentity>,
    id: Uuid,
    request: Request<Body>,
) -> Response {
    let result = async {
        let identity = require_peer_identity(identity.as_ref())?;
        let share = state
            .shares
            .get(id)
            .await?
            .filter(|share| share.revoked_at.is_none())
            .ok_or_else(|| tarit_types::OrchError::NotFound("share not found".into()))?;
        if !identity.is_admin()
            && (identity.tenant != share.owner_key
                || identity.api_key_id != share_peer_identity_id(&share))
        {
            return Err(tarit_types::OrchError::Forbidden(
                "share does not belong to forwarded tenant".into(),
            ));
        }
        if !state.supervisor.is_running(share.vm_id)
            || !matches!(
                resolve_share_owner(&state, share.vm_id).await?,
                Owner::Local
            )
        {
            return Err(tarit_types::OrchError::Internal(
                "share VM is not owned locally".into(),
            ));
        }
        let request = rewrite_share_request_uri(request, id)?;
        share_gateway::proxy_authoritative_local_share(&state, &share, request)
            .await
            .map_err(|error| match error {
                GatewayError::Overloaded => tarit_types::OrchError::Overloaded {
                    message: "too many share requests".into(),
                    retry_after_secs: 1,
                },
                _ => tarit_types::OrchError::Internal("share proxy unavailable".into()),
            })
    }
    .await;

    match result {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(share_id = %id, %error, "internal share proxy rejected");
            if matches!(error, tarit_types::OrchError::Overloaded { .. }) {
                GatewayError::Overloaded.into_response()
            } else {
                GatewayError::Unavailable.into_response()
            }
        }
    }
}

fn rewrite_share_request_uri(
    request: Request<Body>,
    id: Uuid,
) -> Result<Request<Body>, tarit_types::OrchError> {
    let (mut parts, body) = request.into_parts();
    let prefix = format!("/internal/v1/shares/{id}");
    let path = parts
        .uri
        .path()
        .strip_prefix(&prefix)
        .filter(|path| path.is_empty() || path.starts_with('/'))
        .ok_or_else(|| tarit_types::OrchError::BadRequest("invalid internal share path".into()))?;
    let path = if path.is_empty() { "/" } else { path };
    let target = match parts.uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    parts.uri = target
        .parse::<Uri>()
        .map_err(|_| tarit_types::OrchError::BadRequest("invalid share request URI".into()))?;
    Ok(Request::from_parts(parts, body))
}

fn peer_identity_from_headers(
    headers: &HeaderMap,
    peer_secret: &str,
    source: &str,
) -> Option<ApiIdentity> {
    let tenant = single_header(headers, "X-Tarit-Tenant").filter(|value| !value.is_empty())?;
    let role =
        single_header(headers, "X-Tarit-Role").and_then(|value| value.parse::<ApiRole>().ok())?;
    let api_key_id = single_header(headers, "X-Tarit-Api-Key-Id")?;
    let issued_at = single_header(headers, "X-Tarit-Identity-Timestamp")
        .and_then(|value| value.parse::<i64>().ok())?;
    if Timestamp::now().unix_timestamp().abs_diff(issued_at) > MAX_PEER_IDENTITY_AGE_SECS {
        return None;
    }
    let nonce = single_header(headers, "X-Tarit-Identity-Nonce")
        .and_then(|value| Uuid::parse_str(value).ok())?;
    let signature = single_header(headers, "X-Tarit-Identity-Signature")
        .and_then(|value| URL_SAFE_NO_PAD.decode(value).ok())?;
    let mut mac = Hmac::<Sha256>::new_from_slice(peer_secret.as_bytes()).ok()?;
    mac.update(IDENTITY_SIGNATURE_VERSION.as_bytes());
    mac.update(b"\n");
    mac.update(source.as_bytes());
    mac.update(b"\n");
    mac.update(issued_at.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(nonce.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(tenant.as_bytes());
    mac.update(b"\n");
    mac.update(role.as_str().as_bytes());
    mac.update(b"\n");
    mac.update(api_key_id.as_bytes());
    mac.verify_slice(&signature).ok()?;
    consume_nonce(&USED_PEER_IDENTITY_NONCES, source, nonce)?;
    Some(ApiIdentity {
        tenant: tenant.to_string(),
        role,
        max_vms: None,
        api_key_id: api_key_id.to_string(),
    })
}

fn consume_nonce(cache: &OnceLock<Mutex<ReplayCache>>, source: &str, nonce: Uuid) -> Option<()> {
    let now = Instant::now();
    let mut cache = cache
        .get_or_init(|| Mutex::new(ReplayCache::default()))
        .lock()
        .ok()?;
    cache.consume_at(
        source,
        nonce,
        now,
        Duration::from_secs(PEER_NONCE_RETENTION_SECS),
    )
}

impl ReplayCache {
    fn consume_at(&mut self, source: &str, nonce: Uuid, now: Instant, ttl: Duration) -> Option<()> {
        self.consume_at_with_limits(
            source,
            nonce,
            now,
            ttl,
            ReplayLimits {
                per_source: MAX_TRACKED_NONCES_PER_SOURCE,
                total: MAX_TRACKED_NONCES_TOTAL,
                sources: MAX_TRACKED_PEER_SOURCES,
            },
        )
    }

    fn consume_at_with_limits(
        &mut self,
        source: &str,
        nonce: Uuid,
        now: Instant,
        ttl: Duration,
        limits: ReplayLimits,
    ) -> Option<()> {
        while self
            .expirations
            .front()
            .is_some_and(|(expires_at, _, _)| *expires_at <= now)
        {
            let Some((_, expired_source, expired_nonce)) = self.expirations.pop_front() else {
                break;
            };
            if let Some(nonces) = self.sources.get_mut(&expired_source) {
                if nonces.remove(&expired_nonce) {
                    self.tracked = self.tracked.saturating_sub(1);
                }
                if nonces.is_empty() {
                    self.sources.remove(&expired_source);
                }
            }
        }

        if source.is_empty() || source.len() > MAX_PEER_SOURCE_LEN {
            return None;
        }
        if !self.sources.contains_key(source) && self.sources.len() >= limits.sources {
            return None;
        }
        let source_size = self.sources.get(source).map_or(0, HashSet::len);
        if source_size >= limits.per_source || self.tracked >= limits.total {
            return None;
        }
        let nonces = self.sources.entry(source.to_string()).or_default();
        if !nonces.insert(nonce) {
            return None;
        }
        self.tracked += 1;
        self.expirations
            .push_back((now + ttl, source.to_string(), nonce));
        Some(())
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let values = headers.get_all(name);
    (values.iter().count() == 1)
        .then(|| values.iter().next())
        .flatten()
        .and_then(|value| value.to_str().ok())
}

/// Resolve the peer-forwarded caller identity, failing closed if the signed
/// identity headers were absent. Every internal route that acts on a tenant's
/// behalf must know who the caller is; a valid peer request HMAC alone is not
/// enough to skip tenant authorization.
fn require_peer_identity(
    identity: Option<&ApiIdentity>,
) -> Result<&ApiIdentity, tarit_types::OrchError> {
    identity.ok_or(tarit_types::OrchError::Unauthorized)
}

fn enforce_peer_vm_access(
    state: &AppState,
    id: Uuid,
    identity: Option<&ApiIdentity>,
) -> Result<tarit_types::VmRecord, tarit_types::OrchError> {
    let identity = require_peer_identity(identity)?;
    let vm = ops::get_local(state, id)?;
    ensure_vm_access(identity, &vm)?;
    Ok(vm)
}

async fn internal_create(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Json(mut req): Json<CreateVmRequest>,
) -> Result<(StatusCode, Json<InternalVmRecord>), ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    // Bind the created VM to the authenticated caller. Admins may create on
    // behalf of another tenant (owner_key carried in the request); everyone
    // else can only create VMs owned by their own tenant.
    if identity.role == ApiRole::Admin {
        if !req.volumes.is_empty()
            && req
                .owner_key
                .as_ref()
                .is_some_and(|owner| owner != &identity.tenant)
        {
            return Err(tarit_types::OrchError::Forbidden(
                "volume attachment requires the caller's own tenant".into(),
            )
            .into());
        }
        if req.owner_key.is_none() {
            req.owner_key = Some(identity.tenant.clone());
            req.api_key_id = Some(identity.api_key_id.clone());
        }
    } else {
        enforce_create_path_policy(identity, &req)?;
        crate::api::enforce_image_admission_policy(
            identity,
            &req,
            &state.config.image_admission_policy,
        )?;
        if let Some(owner) = req.owner_key.as_deref() {
            if owner != identity.tenant {
                return Err(tarit_types::OrchError::Forbidden(
                    "cannot create a VM owned by another tenant".into(),
                )
                .into());
            }
        }
        req.owner_key = Some(identity.tenant.clone());
        req.api_key_id = Some(identity.api_key_id.clone());
    }
    let (vm, _) = ops::create_local_with_handover(&state, &req).await?;
    Ok((
        StatusCode::CREATED,
        Json(InternalVmRecord {
            labels: vm.labels,
            ..vm.record.into()
        }),
    ))
}

async fn internal_delete_volume(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|value| &value.0))?;
    crate::api::delete_volume_local(&state, identity, id).await
}

async fn internal_get_balloon(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<crate::api::PublicBalloonState>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|value| &value.0))?;
    enforce_peer_vm_access(&state, id, Some(identity))?;
    Ok(Json(crate::api::public_balloon(
        ops::balloon_local(&state, id).await?,
    )))
}

async fn internal_set_balloon(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
    Json(request): Json<crate::api::BalloonTargetRequest>,
) -> Result<Json<crate::api::PublicBalloonState>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|value| &value.0))?;
    enforce_peer_vm_access(&state, id, Some(identity))?;
    Ok(Json(crate::api::public_balloon(
        ops::set_balloon_local(&state, id, request.target_mib).await?,
    )))
}

async fn internal_restore(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Json(req): Json<InternalRestoreRequest>,
) -> Result<(StatusCode, Json<InternalVmRecord>), ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    let (owner_key, api_key_id) =
        peer_restore_attribution(identity, req.owner_key, req.api_key_id)?;
    // Exits are node-local and a restore here starts on this node's default.
    crate::egress_exits::start_on_default(&state, req.id)?;
    let rec = ops::restore_local_with_target(
        &state,
        &req.snapshot_path,
        Some(req.id),
        Some(owner_key),
        Some(api_key_id),
        req.target_memory_mib,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(rec.into())))
}

fn peer_restore_attribution(
    identity: &ApiIdentity,
    owner_key: String,
    api_key_id: String,
) -> Result<(String, String), tarit_types::OrchError> {
    if owner_key != identity.tenant || api_key_id != identity.api_key_id {
        return Err(tarit_types::OrchError::Forbidden(
            "restore attribution must match the forwarded caller".into(),
        ));
    }
    Ok((identity.tenant.clone(), identity.api_key_id.clone()))
}

async fn internal_exec(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<InternalExecBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    state.config.api_keys.ensure_native_shell(identity)?;
    let vm = ops::get_local_view(&state, id)?;
    ensure_vm_access(identity, &vm)?;
    // The peer waits on this request, so it is bound by the same deadline.
    let gate_deadline = ops::exec_gate_deadline(&state.config, body.timeout_ms);
    let (code, stdout, stderr, duration_ms) = ops::exec_local(
        &state,
        &identity.tenant,
        &vm,
        body.command,
        body.timeout_ms,
        Some(gate_deadline),
    )
    .await?;
    Ok(Json(serde_json::json!({
        "exit_code": code,
        "stdout": stdout,
        "stderr": stderr,
        "duration_ms": duration_ms,
    })))
}

async fn internal_stop(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|value| &value.0))?;
    let vm = ops::get_local_for_delete(&state, id)?;
    ensure_vm_access(identity, &vm)?;
    ops::stop_local(&state, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn internal_get(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<InternalVmRecord>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    let vm = ops::get_local_view(&state, id)?;
    ensure_vm_access(identity, &vm)?;
    Ok(Json(vm.into()))
}

async fn internal_status(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let vm = enforce_peer_vm_access(&state, id, identity.as_ref().map(|i| &i.0))?;
    Ok(Json(ops::status_local(&state, &vm).await?))
}

async fn internal_pause(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<InternalVmRecord>, ApiError> {
    enforce_peer_vm_access(&state, id, identity.as_ref().map(|i| &i.0))?;
    Ok(Json(ops::pause_local(&state, id).await?.into()))
}

async fn internal_suspend(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<InternalVmRecord>, ApiError> {
    enforce_peer_vm_access(&state, id, identity.as_ref().map(|i| &i.0))?;
    Ok(Json(ops::suspend_local(&state, id).await?.into()))
}

async fn internal_hibernate(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<InternalVmRecord>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|identity| &identity.0))?;
    enforce_peer_vm_access(&state, id, Some(identity))?;
    Ok(Json(
        ops::hibernate_local(&state, id, identity).await?.into(),
    ))
}

async fn internal_resume(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<InternalVmRecord>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    ensure_vm_access(identity, &ops::get_local_view(&state, id)?)?;
    Ok(Json(
        ops::resume_local(&state, id, &identity.tenant)
            .await?
            .into(),
    ))
}

async fn internal_snapshot(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<InternalSnapshotBody>,
) -> Result<Json<PeerSnapshotResponse>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    let Some(child_id) = body.fork_child_id else {
        let node = ops::snapshot_local_named(&state, id, &identity.tenant, body.name).await?;
        return Ok(Json(PeerSnapshotResponse {
            snapshot_id: node.snapshot.snapshot_id,
            live_snapshot: None,
            parent_snapshot_id: node.parent_snapshot_id,
            name: node.name,
        }));
    };
    if body.diff {
        return Err(tarit_types::OrchError::Unprocessable(
            "fork snapshots must be full snapshots".into(),
        )
        .into());
    }
    // This snapshot is for a child on another node, which cannot have this
    // VM's exit or secret bindings yet: refused here, before anything is
    // captured or booted.
    crate::egress_exits::refuse_fork_elsewhere(&state, id)?;
    crate::vault::refuse_fork_elsewhere(&state, id)?;
    let fork = ops::snapshot_local_for_fork(&state, id, &identity.tenant, child_id).await?;
    let snapshot = state
        .store
        .lock()
        .map_err(|_| tarit_types::OrchError::Internal("store lock poisoned".into()))?
        .get_snapshot(&fork.path)
        .map_err(crate::api::store_err)?
        .ok_or_else(|| tarit_types::OrchError::Internal("snapshot publication missing".into()))?;
    Ok(Json(PeerSnapshotResponse {
        snapshot_id: snapshot.snapshot_id,
        live_snapshot: fork
            .live_stats
            .map(crate::api::public_fork_snapshot_metrics),
        parent_snapshot_id: None,
        name: None,
    }))
}

async fn internal_egress(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<EgressUpdateRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    enforce_peer_vm_access(&state, id, identity.as_ref().map(|i| &i.0))?;
    let rules = ops::egress_local(&state, id, body.allowlist, body.allow_existing).await?;
    ops::sync_commits(&state).await?;
    Ok(Json(serde_json::json!({ "rules_applied": rules })))
}

async fn internal_list_snapshots(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
) -> Result<Json<Vec<crate::api::PublicSnapshot>>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|identity| &identity.0))?;
    Ok(Json(crate::api::public_snapshots_local(&state, identity)?))
}

async fn internal_delete_snapshot(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|identity| &identity.0))?;
    // Admins are scoped to their own tenant here too (owner decision,
    // 2026-11-13); a foreign snapshot answers exactly like a missing one.
    ops::delete_snapshot_local(&state, Some(identity.tenant.as_str()), id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn internal_get_egress_policy(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
) -> Result<Json<EgressPolicyRecord>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    let vm = ops::get_local_view(&state, id)?;
    ensure_vm_access(identity, &vm)?;
    let owner = vm.owner_key.ok_or_else(|| {
        tarit_types::OrchError::BadRequest("admin-owned VM has no durable tenant policy".into())
    })?;
    Ok(Json(ops::get_egress_policy_local(&state, id, &owner)?))
}

async fn internal_put_egress_policy(
    State(state): State<AppState>,
    identity: Option<Extension<ApiIdentity>>,
    Path(id): Path<Uuid>,
    Json(body): Json<PutEgressPolicyRequest>,
) -> Result<Json<EgressPolicyRecord>, ApiError> {
    let identity = require_peer_identity(identity.as_ref().map(|i| &i.0))?;
    let vm = ops::get_local(&state, id)?;
    ensure_vm_access(identity, &vm)?;
    let owner = vm.owner_key.ok_or_else(|| {
        tarit_types::OrchError::BadRequest("admin-owned VM has no durable tenant policy".into())
    })?;
    let policy = ops::put_egress_policy_local(
        &state,
        id,
        &owner,
        body.expected_revision,
        body.allowlist,
        body.allow_existing,
    )
    .await?;
    ops::sync_commits(&state).await?;
    Ok(Json(policy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tarit_types::Timestamp;
    use tarit_types::VmStatus;

    #[test]
    fn peer_restore_attribution_is_bound_for_every_role() {
        for role in [ApiRole::User, ApiRole::Admin] {
            let identity = ApiIdentity {
                tenant: "owner".into(),
                api_key_id: "key-id".into(),
                role,
                max_vms: None,
            };
            assert!(peer_restore_attribution(&identity, "owner".into(), "key-id".into()).is_ok());
            for (owner, key) in [("other", "key-id"), ("owner", "other"), ("", "")] {
                assert!(matches!(
                    peer_restore_attribution(&identity, owner.into(), key.into()),
                    Err(tarit_types::OrchError::Forbidden(_))
                ));
            }
        }
    }

    #[test]
    fn a_policy_changed_for_a_peer_stays_when_it_cannot_be_put_on_disk() {
        let state = crate::api::tests::test_state();
        let vm = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, vm, "tenant-a", VmStatus::Hibernated);
        let identity = || {
            Some(Extension(ApiIdentity {
                tenant: "tenant-a".into(),
                api_key_id: "key-id".into(),
                role: ApiRole::User,
                max_vms: None,
            }))
        };
        let revision = || {
            ops::get_egress_policy_local(&state, vm, "tenant-a")
                .unwrap()
                .revision
        };
        let fail_next_sync = || {
            let mut faults = state.lifecycle_faults.lock().unwrap();
            assert!(faults.is_empty(), "the last sync was never reached");
            faults.push(crate::api::LifecycleFault::CommitSync);
        };
        crate::api::tests::test_runtime().block_on(async {
            fail_next_sync();
            let body = serde_json::from_value(serde_json::json!({
                "expected_revision": 1, "allowlist": ["1.1.1.1"], "allow_existing": false,
            }));
            internal_put_egress_policy(
                State(state.clone()),
                identity(),
                Path(vm),
                Json(body.unwrap()),
            )
            .await
            .unwrap_err();
            assert_eq!(revision(), 2);
            fail_next_sync();
            let body = serde_json::from_value(serde_json::json!({
                "allowlist": [], "allow_existing": false,
            }));
            internal_egress(
                State(state.clone()),
                identity(),
                Path(vm),
                Json(body.unwrap()),
            )
            .await
            .unwrap_err();
            assert_eq!(revision(), 3);
        });
        assert!(state.lifecycle_faults.lock().unwrap().is_empty());
    }

    #[test]
    fn signed_service_requests_enforce_ownership_shell_and_image_policy_on_the_peer() {
        use tower::ServiceExt;
        let mut state = crate::api::tests::test_state();
        state.config.image_admission_policy.require_signature = true;
        let own = Uuid::new_v4();
        let foreign = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, own, "tenant-a", VmStatus::Running);
        crate::api::tests::insert_vm(&state, foreign, "tenant-b", VmStatus::Hibernated);
        let app = internal_router(state.clone());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                for (method, path, body, expected) in [
                    ("GET", format!("/internal/v1/vms/{own}"), "", StatusCode::OK),
                    (
                        "GET",
                        format!("/internal/v1/vms/{foreign}"),
                        "",
                        StatusCode::FORBIDDEN,
                    ),
                    (
                        "POST",
                        format!("/internal/v1/vms/{foreign}/resume"),
                        "",
                        StatusCode::FORBIDDEN,
                    ),
                    (
                        "POST",
                        format!("/internal/v1/vms/{own}/exec"),
                        r#"{"command":"id","timeout_ms":1000}"#,
                        StatusCode::FORBIDDEN,
                    ),
                    (
                        "POST",
                        "/internal/v1/vms".into(),
                        r#"{"rootfs_path":"/tmp/host-file"}"#,
                        StatusCode::FORBIDDEN,
                    ),
                    (
                        "POST",
                        "/internal/v1/vms".into(),
                        "{}",
                        StatusCode::UNPROCESSABLE_ENTITY,
                    ),
                ] {
                    let request = signed_router_request(
                        &state,
                        method,
                        &path,
                        "service",
                        body.into(),
                        "unused",
                        false,
                    );
                    let response = app.clone().oneshot(request).await.unwrap();
                    assert_eq!(response.status(), expected, "{method} {path}");
                }
            });
    }

    fn signed_test_request(
        state: &AppState,
        source: &str,
        session: Uuid,
        nonce: Uuid,
    ) -> Request<Body> {
        let path = "/internal/v1/vms/00000000-0000-0000-0000-000000000000";
        let payload_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(b""));
        let timestamp = Timestamp::now().unix_timestamp().to_string();
        let session = session.to_string();
        let target_session = state.config.host_session_id.to_string();
        let nonce = nonce.to_string();
        let mut mac = Hmac::<Sha256>::new_from_slice(state.config.peer_secret.as_bytes()).unwrap();
        for value in [
            REQUEST_SIGNATURE_VERSION,
            "GET",
            path,
            &payload_hash,
            &timestamp,
            &nonce,
            source,
            &state.config.host_id,
            &session,
            &target_session,
            "",
        ] {
            mac.update(value.as_bytes());
            mac.update(b"\n");
        }
        let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Request::builder()
            .uri(path)
            .header("X-Tarit-Peer-Version", REQUEST_SIGNATURE_VERSION)
            .header("X-Tarit-Peer-Source", source)
            .header("X-Tarit-Peer-Target", &state.config.host_id)
            .header("X-Tarit-Peer-Source-Session", session)
            .header("X-Tarit-Peer-Target-Session", target_session)
            .header("X-Tarit-Peer-Timestamp", timestamp)
            .header("X-Tarit-Peer-Nonce", nonce)
            .header("X-Tarit-Peer-Body-SHA256", payload_hash)
            .header("X-Tarit-Peer-Signature", signature)
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn explicit_http_fleet_auth_preserves_signatures_sessions_replay_and_tls_defaults() {
        let url = std::env::var("TARIT_TEST_DATABASE_URL")
            .ok()
            .filter(|s| !s.is_empty());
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
        let mut state = crate::api::tests::test_state();
        state.config.allow_insecure_peer_http = true;
        state.config.peer_tls = None;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let fleet =
                std::sync::Arc::new(tarit_fleet::PostgresFleet::connect(&url).await.unwrap());
            state.fleet = Some(fleet.clone());
            let source = format!("http-auth-test-{}", Uuid::new_v4());
            let session = Uuid::new_v4();
            let mut host = tarit_fleet::host_record_from_capacity(
                &source,
                session,
                None,
                Some("http://127.0.0.1:1".into()),
                0,
                4,
                4096,
            );
            fleet.upsert_host(&host).await.unwrap();
            let nonce = Uuid::new_v4();
            assert!(verify_peer_request(
                signed_test_request(&state, &source, session, nonce),
                &state
            )
            .await
            .unwrap()
            .is_some());
            assert!(
                verify_peer_request(signed_test_request(&state, &source, session, nonce), &state)
                    .await
                    .unwrap()
                    .is_none(),
                "request replay is still rejected"
            );
            assert!(
                verify_peer_request(
                    signed_test_request(&state, &source, Uuid::new_v4(), Uuid::new_v4()),
                    &state
                )
                .await
                .unwrap()
                .is_none(),
                "old process cannot use current host registration"
            );
            let mut tampered = signed_test_request(&state, &source, session, Uuid::new_v4());
            *tampered.body_mut() = Body::from("tampered");
            assert!(verify_peer_request(tampered, &state)
                .await
                .unwrap()
                .is_none());
            let mut unsigned = signed_test_request(&state, &source, session, Uuid::new_v4());
            unsigned.headers_mut().remove("X-Tarit-Peer-Signature");
            assert!(verify_peer_request(unsigned, &state)
                .await
                .unwrap()
                .is_none());
            state.config.allow_insecure_peer_http = false;
            assert!(
                verify_peer_request(
                    signed_test_request(&state, &source, session, Uuid::new_v4()),
                    &state
                )
                .await
                .unwrap()
                .is_none(),
                "default mode requires connection certificate"
            );
            state.config.allow_insecure_peer_http = true;
            state.config.peer_tls = Some(crate::config::PeerTlsConfig {
                certificate_chain: "unused.pem".into(),
                private_key: "unused-key.pem".into(),
                client_ca_bundle: "unused-ca.pem".into(),
            });
            assert!(
                verify_peer_request(
                    signed_test_request(&state, &source, session, Uuid::new_v4()),
                    &state
                )
                .await
                .unwrap()
                .is_none(),
                "TLS configuration never falls back to plaintext"
            );
            state.config.peer_tls = None;
            host.peer_certificate_sha256 = Some("certificate-a".into());
            fleet.upsert_host(&host).await.unwrap();
            let mut bad_certificate = signed_test_request(&state, &source, session, Uuid::new_v4());
            bad_certificate
                .extensions_mut()
                .insert(VerifiedPeerCertificate("certificate-b".into()));
            assert!(
                verify_peer_request(bad_certificate, &state)
                    .await
                    .unwrap()
                    .is_none(),
                "present certificate must match even in development mode"
            );
            host.healthy = false;
            fleet.upsert_host(&host).await.unwrap();
            assert!(
                verify_peer_request(
                    signed_test_request(&state, &source, session, Uuid::new_v4()),
                    &state
                )
                .await
                .unwrap()
                .is_none(),
                "unhealthy registration remains fenced"
            );
        });
    }

    fn signed_router_request(
        state: &AppState,
        method: &str,
        path: &str,
        role: &str,
        body: String,
        key: &str,
        tamper: bool,
    ) -> Request<Body> {
        let source = Uuid::new_v4().to_string();
        let timestamp = Timestamp::now().unix_timestamp().to_string();
        let identity_nonce = Uuid::new_v4().to_string();
        let nonce = Uuid::new_v4().to_string();
        let source_session = Uuid::new_v4().to_string();
        let target_session = state.config.host_session_id.to_string();
        let mut identity_mac =
            Hmac::<Sha256>::new_from_slice(state.config.peer_secret.as_bytes()).unwrap();
        identity_mac.update(format!("{IDENTITY_SIGNATURE_VERSION}\n{source}\n{timestamp}\n{identity_nonce}\ntenant-a\n{role}\ntest-key-id").as_bytes());
        let identity_signature = URL_SAFE_NO_PAD.encode(identity_mac.finalize().into_bytes());
        let payload = URL_SAFE_NO_PAD.encode(Sha256::digest(body.as_bytes()));
        let mut request_mac =
            Hmac::<Sha256>::new_from_slice(state.config.peer_secret.as_bytes()).unwrap();
        for component in [
            REQUEST_SIGNATURE_VERSION,
            method,
            path,
            &payload,
            &timestamp,
            &nonce,
            &source,
            &state.config.host_id,
            &source_session,
            &target_session,
            &identity_signature,
        ] {
            request_mac.update(component.as_bytes());
            request_mac.update(b"\n");
        }
        let signature = URL_SAFE_NO_PAD.encode(request_mac.finalize().into_bytes());
        Request::builder()
            .method(method)
            .uri(path)
            .header("Content-Type", "application/json")
            .header("X-API-Key", key)
            .header("X-Tarit-Peer-Version", REQUEST_SIGNATURE_VERSION)
            .header("X-Tarit-Peer-Source", source)
            .header("X-Tarit-Peer-Target", &state.config.host_id)
            .header("X-Tarit-Peer-Source-Session", source_session)
            .header("X-Tarit-Peer-Target-Session", target_session)
            .header("X-Tarit-Peer-Timestamp", &timestamp)
            .header("X-Tarit-Peer-Nonce", nonce)
            .header("X-Tarit-Peer-Body-SHA256", payload)
            .header(
                "X-Tarit-Peer-Signature",
                if tamper { "invalid" } else { &signature },
            )
            .header("X-Tarit-Tenant", "tenant-a")
            .header("X-Tarit-Role", role)
            .header("X-Tarit-Api-Key-Id", "test-key-id")
            .header("X-Tarit-Identity-Timestamp", timestamp)
            .header("X-Tarit-Identity-Nonce", identity_nonce)
            .header("X-Tarit-Identity-Signature", identity_signature)
            .body(Body::from(body))
            .unwrap()
    }

    #[test]
    fn configured_egress_peer_route_authenticates_and_validates_before_creating() {
        use tower::ServiceExt;
        let state = crate::api::tests::test_state();
        let id = Uuid::new_v4();
        let body = serde_json::json!({"id": id, "egress": {"allowlist": ["*"]}}).to_string();
        let app = internal_router(state.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let path = crate::peer::CREATE_WITH_EGRESS_PATH;
            for (tamper, expected) in [
                (true, StatusCode::UNAUTHORIZED),
                (false, StatusCode::BAD_REQUEST),
            ] {
                let request = signed_router_request(
                    &state,
                    "POST",
                    path,
                    "admin",
                    body.clone(),
                    "unused",
                    tamper,
                );
                assert_eq!(
                    app.clone().oneshot(request).await.unwrap().status(),
                    expected
                );
            }
            let store = state.store.lock().unwrap();
            assert!(matches!(
                store.get_vm(id),
                Err(tarit_store::StoreError::NotFound)
            ));
        });
    }

    #[test]
    fn an_unreadable_peer_registry_is_503_and_a_bad_signature_is_still_401() {
        use tower::ServiceExt;
        let mut state = crate::api::tests::test_state();
        state.fleet = Some(crate::cluster::unreachable_fleet());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let path = format!("/internal/v1/vms/{}", Uuid::new_v4());
            let request = signed_router_request(
                &state,
                "GET",
                &path,
                "admin",
                String::new(),
                "unused",
                false,
            );
            let response = internal_router(state.clone())
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(response
                .headers()
                .contains_key(axum::http::header::RETRY_AFTER));

            let request =
                signed_router_request(&state, "GET", &path, "admin", String::new(), "unused", true);
            let response = internal_router(state.clone())
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "the registry is never read for a bad signature"
            );
        });
    }

    #[test]
    fn signed_restore_routes_validate_attribution_before_creating_a_vm() {
        use tower::ServiceExt;
        let mut state = crate::api::tests::test_state();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let strict_path = crate::peer::RESTORE_REQUIRE_HOOK_PATH;
            let request = signed_router_request(&state, "POST", strict_path, "user", "{}".into(), "unused", false);
            assert_eq!(internal_router(state.clone()).oneshot(request).await.unwrap().status(), StatusCode::NOT_FOUND);
            state.config.require_post_fork_hook = true;
            let body = serde_json::json!({"owner_key":"other","volumes":[{"volume_id":Uuid::new_v4(),"mode":"read_write"}]}).to_string();
            let request = signed_router_request(&state, "POST", "/internal/v1/vms", "admin", body, "unused", false);
            assert_eq!(internal_router(state.clone()).oneshot(request).await.unwrap().status(), StatusCode::FORBIDDEN);
            for path in ["/internal/v1/restore", "/internal/v1/restore-memory-target", strict_path] {
                for (role, owner, key, expected) in [
                    ("admin", "foreign", "test-key-id", StatusCode::FORBIDDEN),
                    ("admin", "tenant-a", "foreign-key", StatusCode::FORBIDDEN),
                    ("user", "foreign", "test-key-id", StatusCode::FORBIDDEN),
                    ("user", "tenant-a", "foreign-key", StatusCode::FORBIDDEN),
                    ("service", "foreign", "test-key-id", StatusCode::FORBIDDEN),
                    ("service", "tenant-a", "foreign-key", StatusCode::FORBIDDEN),
                ] {
                    let id = Uuid::new_v4();
                    let body = serde_json::json!({"id":id,"snapshot_path":"missing","owner_key":owner,"api_key_id":key}).to_string();
                    let request = signed_router_request(&state, "POST", path, role, body, "unused", false);
                    let response = internal_router(state.clone()).oneshot(request).await.unwrap();
                    assert_eq!(response.status(), expected);
                    let store = state.store.lock().unwrap();
                    assert!(matches!(store.get_vm(id), Err(tarit_store::StoreError::NotFound)));
                    assert!(store.get_billing_watermark(id).unwrap().is_none());
                }
            }
        });
    }

    #[test]
    fn signed_peer_requests_use_global_admission_and_reject_tampering() {
        use tower::ServiceExt;
        let mut state = crate::api::tests::test_state();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", VmStatus::Running);
        let path = format!("/internal/v1/vms/{id}");
        let signed_request = |key: &str, tamper: bool| {
            signed_router_request(&state, "GET", &path, "user", String::new(), key, tamper)
        };
        let valid = signed_request("junk", false);
        let exhausted = signed_request("tenant-b-key", false);
        let tampered = signed_request("tenant-a-key", true);
        state.config.api_requests_per_second = 1;
        let app = internal_router(state.clone());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert_eq!(
                app.clone().oneshot(valid).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(
                app.oneshot(exhausted).await.unwrap().status(),
                StatusCode::TOO_MANY_REQUESTS
            );
            assert_eq!(
                internal_router(state)
                    .oneshot(tampered)
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
        });
    }

    #[test]
    fn snapshot_peer_handlers_require_identity_and_enforce_tenant_visibility() {
        let state = crate::api::tests::test_state();
        let snapshot = crate::api::tests::snapshot_fixture(&state, "tenant-a", true);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let owner = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let foreign = state.config.api_keys.resolve("tenant-b-key").unwrap();
        let admin = state.config.api_keys.resolve("admin-key").unwrap();
        runtime.block_on(async {
            // An admin identity forwarded to the owner is scoped to its own
            // tenant like any other (owner decision, 2026-11-13), and a
            // foreign snapshot answers exactly like a missing one.
            assert!(
                internal_list_snapshots(State(state.clone()), Some(Extension(admin.clone())))
                    .await
                    .unwrap_or_else(|error| panic!("{}", error.0))
                    .0
                    .is_empty()
            );
            let delete_as_admin = |id| {
                let state = state.clone();
                let admin = admin.clone();
                async move {
                    crate::api::tests::snapshot_error_response(
                        internal_delete_snapshot(State(state), Some(Extension(admin)), Path(id))
                            .await
                            .err()
                            .unwrap(),
                    )
                    .await
                }
            };
            let missing_id = Uuid::new_v4();
            let missing = delete_as_admin(missing_id).await;
            assert_eq!(missing.0, StatusCode::NOT_FOUND);
            let foreign_as_admin = delete_as_admin(snapshot.snapshot_id).await;
            assert_eq!(foreign_as_admin.0, missing.0);
            assert_eq!(
                foreign_as_admin.1,
                missing
                    .1
                    .replace(&missing_id.to_string(), &snapshot.snapshot_id.to_string()),
                "the requested id is echoed, nothing else differs"
            );
            assert_eq!(
                internal_list_snapshots(State(state.clone()), None)
                    .await
                    .err()
                    .unwrap()
                    .into_response()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                internal_delete_snapshot(State(state.clone()), None, Path(snapshot.snapshot_id))
                    .await
                    .err()
                    .unwrap()
                    .into_response()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            assert!(internal_list_snapshots(
                State(state.clone()),
                Some(Extension(foreign.clone()))
            )
            .await
            .unwrap_or_else(|error| panic!("{}", error.0))
            .0
            .is_empty());
            assert_eq!(
                internal_delete_snapshot(
                    State(state.clone()),
                    Some(Extension(foreign)),
                    Path(snapshot.snapshot_id)
                )
                .await
                .err()
                .unwrap()
                .into_response()
                .status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                internal_delete_snapshot(
                    State(state.clone()),
                    Some(Extension(owner)),
                    Path(snapshot.snapshot_id)
                )
                .await
                .err()
                .unwrap()
                .into_response()
                .status(),
                StatusCode::CONFLICT
            );
        });
        assert!(state
            .store
            .lock()
            .unwrap()
            .get_snapshot_by_id(snapshot.snapshot_id)
            .unwrap()
            .is_some());
    }

    #[test]
    fn peer_delete_retries_pending_hibernation_without_bypassing_tenant_identity() {
        let state = crate::api::tests::test_state();
        let id = Uuid::new_v4();
        crate::api::tests::insert_vm(&state, id, "tenant-a", VmStatus::Running);
        let mut record = state.vm_cache.read().unwrap().get(&id).unwrap().clone();
        record.status = VmStatus::Hibernated;
        record.revision += 1;
        state.lifecycle.lock().unwrap().insert(
            id,
            crate::api::LifecycleState::Hibernating {
                record,
                stopped_at: None,
            },
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let foreign = state.config.api_keys.resolve("tenant-b-key").unwrap();
        let owner = state.config.api_keys.resolve("tenant-a-key").unwrap();
        let missing_identity =
            runtime.block_on(internal_stop(State(state.clone()), None, Path(id)));
        assert_eq!(
            missing_identity.err().unwrap().into_response().status(),
            StatusCode::UNAUTHORIZED
        );
        let denied = runtime.block_on(internal_stop(
            State(state.clone()),
            Some(Extension(foreign)),
            Path(id),
        ));
        assert_eq!(
            denied.err().unwrap().into_response().status(),
            StatusCode::FORBIDDEN
        );
        assert!(matches!(
            state.lifecycle.lock().unwrap().get(&id),
            Some(crate::api::LifecycleState::Hibernating { .. })
        ));
        let deleted = runtime
            .block_on(internal_stop(
                State(state.clone()),
                Some(Extension(owner)),
                Path(id),
            ))
            .map_err(|error| error.0)
            .unwrap();
        assert_eq!(deleted, StatusCode::NO_CONTENT);
        assert_eq!(
            state.store.lock().unwrap().get_vm(id).unwrap().status,
            VmStatus::Stopped
        );
    }

    #[test]
    fn artifact_export_opens_only_private_regular_nonsymlink_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("tarit-artifact-export-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("artifact.ram");
        std::fs::write(&file, b"verified bytes").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let Ok((_, size)) = open_private_artifact_component(&file) else {
            panic!("private regular artifact must open");
        };
        assert_eq!(size, 14);

        let link = dir.join("artifact-link.ram");
        symlink(&file, &link).unwrap();
        assert!(open_private_artifact_component(&link).is_err());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open_private_artifact_component(&file).is_err());
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    fn sample_record() -> VmRecord {
        VmRecord {
            id: Uuid::new_v4(),
            host_id: "node-a".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: Some("key-1".into()),
            status: VmStatus::Running,
            revision: 1,
            startup_path: Some(tarit_types::VmStartupPath::Cold),
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "/tmp/vmlinux".into(),
            rootfs_path: Some("/tmp/rootfs.ext4".into()),
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: Some("/run/taritd/vm.sock".into()),
            pid: Some(42),
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        }
    }

    #[test]
    fn internal_record_transmits_owner_key_to_peers() {
        let record = sample_record();
        let value = serde_json::to_value(InternalVmRecord::from(record.clone())).unwrap();
        assert_eq!(value["owner_key"], serde_json::json!("tenant-a"));
        assert_eq!(value["api_key_id"], serde_json::json!("key-1"));

        // A node that does not know the labels in the answer to a create reads
        // the rest as before.
        assert!(value.get("labels").is_none());
        let mut value = value;
        value["labels"] = serde_json::json!({"team": "a"});
        let decoded: VmRecord = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.owner_key.as_deref(), Some("tenant-a"));
        assert_eq!(decoded.api_key_id.as_deref(), Some("key-1"));
    }

    #[test]
    fn public_record_still_hides_owner_key() {
        let value = serde_json::to_value(sample_record()).unwrap();
        assert!(value.get("owner_key").is_none());
        assert!(value.get("api_key_id").is_none());
    }

    #[test]
    fn peer_source_session_must_match_the_current_healthy_heartbeat() {
        let now = Timestamp::now();
        let session = Uuid::new_v4();
        let mut host = HostRecord {
            host_id: "node-a".into(),
            boot_session_id: Some(session),
            peer_certificate_sha256: Some("certificate-a".into()),
            rpc_addr: Some("https://node-a.internal:8443".into()),
            sandbox_count: 0,
            free_vcpus: 4,
            free_memory_mib: 4096,
            healthy: true,
            last_heartbeat: now,
            serves_sandbox_routes: true,
        };
        assert!(current_peer_source(
            &host,
            "node-a",
            session,
            "certificate-a",
            now
        ));
        assert!(!current_peer_source(
            &host,
            "node-a",
            Uuid::new_v4(),
            "certificate-a",
            now
        ));
        assert!(!current_peer_source(
            &host,
            "node-a",
            session,
            "certificate-b",
            now
        ));
        host.healthy = false;
        assert!(!current_peer_source(
            &host,
            "node-a",
            session,
            "certificate-a",
            now
        ));
        host.healthy = true;
        host.last_heartbeat = now - time::SignedDuration::seconds(16);
        assert!(!current_peer_source(
            &host,
            "node-a",
            session,
            "certificate-a",
            now
        ));
        host.last_heartbeat = now + time::SignedDuration::seconds(6);
        assert!(!current_peer_source(
            &host,
            "node-a",
            session,
            "certificate-a",
            now
        ));
    }

    #[test]
    fn replay_cache_is_bounded_per_source_and_globally() {
        let now = Instant::now();
        let ttl = Duration::from_secs(10);
        let mut cache = ReplayCache::default();
        let a1 = Uuid::new_v4();
        let a2 = Uuid::new_v4();
        let b1 = Uuid::new_v4();
        let limits = ReplayLimits {
            per_source: 2,
            total: 3,
            sources: 2,
        };

        assert!(cache
            .consume_at_with_limits("node-a", a1, now, ttl, limits)
            .is_some());
        assert!(cache
            .consume_at_with_limits("node-a", a2, now, ttl, limits)
            .is_some());
        assert!(cache
            .consume_at_with_limits("node-a", Uuid::new_v4(), now, ttl, limits)
            .is_none());
        assert!(cache
            .consume_at_with_limits("node-b", b1, now, ttl, limits)
            .is_some());
        assert!(cache
            .consume_at_with_limits("node-c", Uuid::new_v4(), now, ttl, limits)
            .is_none());
        assert_eq!(cache.tracked, 3);
    }

    #[test]
    fn future_timestamp_nonce_survives_the_entire_inclusive_acceptance_window() {
        let received = Instant::now();
        let wall_received = 100_i64;
        let issued_at = wall_received + MAX_PEER_IDENTITY_AGE_SECS as i64;
        let ttl = Duration::from_secs(PEER_NONCE_RETENTION_SECS);
        let nonce = Uuid::new_v4();
        let mut cache = ReplayCache::default();
        assert!(cache.consume_at("peer", nonce, received, ttl).is_some());
        // Both HMAC envelope types use this cache policy. The old ten-second
        // TTL forgot this nonce while its signed timestamp was still valid.
        for elapsed_ms in [10_000, 10_001, 20_000, 20_999] {
            let wall_now = wall_received + elapsed_ms / 1000;
            assert!(wall_now.abs_diff(issued_at) <= MAX_PEER_IDENTITY_AGE_SECS);
            assert!(cache
                .consume_at(
                    "peer",
                    nonce,
                    received + Duration::from_millis(elapsed_ms as u64),
                    ttl
                )
                .is_none());
        }
        assert!(
            (wall_received + PEER_NONCE_RETENTION_SECS as i64).abs_diff(issued_at)
                > MAX_PEER_IDENTITY_AGE_SECS
        );
        assert!(cache
            .consume_at("peer", nonce, received + ttl, ttl)
            .is_some());
    }

    #[test]
    fn replay_cache_rejects_reuse_then_reclaims_expired_capacity() {
        let now = Instant::now();
        let ttl = Duration::from_millis(10);
        let nonce = Uuid::new_v4();
        let mut cache = ReplayCache::default();
        let limits = ReplayLimits {
            per_source: 1,
            total: 1,
            sources: 1,
        };

        assert!(cache
            .consume_at_with_limits("node-a", nonce, now, ttl, limits)
            .is_some());
        assert!(cache
            .consume_at_with_limits("node-a", nonce, now, ttl, limits)
            .is_none());
        assert!(cache
            .consume_at_with_limits("node-b", Uuid::new_v4(), now + ttl, ttl, limits)
            .is_some());
        assert_eq!(cache.tracked, 1);
        assert!(!cache.sources.contains_key("node-a"));
    }
}
