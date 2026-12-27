use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
use std::io::{BufReader, Read};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use tarit_store::{ImageRecord, SnapshotRecord, Store, StoreError};
use tarit_types::Timestamp;
use tarit_types::{CreateVmRequest, OrchError, VmRecord, VmStatus};
use time::SignedDuration as Duration;

use crate::config::{expand_path, load_warm_pool_config, Config, WarmPoolConfig};
use crate::verified_files;

pub const DEFAULT_IMAGE_TAG: &str = "latest";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageRef {
    pub name: String,
    pub tag: String,
}

impl ImageRef {
    pub fn label(&self) -> String {
        format!("{}:{}", self.name, self.tag)
    }
}

pub fn parse_image_ref(raw: &str) -> Result<ImageRef> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("image reference must not be empty");
    }
    let mut parts = trimmed.split(':');
    let name = parts.next().unwrap_or_default();
    let tag = parts.next().unwrap_or(DEFAULT_IMAGE_TAG);
    if parts.next().is_some() {
        bail!("image reference must be name[:tag]");
    }
    validate_image_name(name)?;
    validate_image_tag(tag)?;
    Ok(ImageRef {
        name: name.to_string(),
        tag: tag.to_string(),
    })
}

pub struct LocalImageConfig {
    pub vmm_bin: PathBuf,
    pub vmm_agent: PathBuf,
    pub db_path: PathBuf,
    pub images_dir: PathBuf,
    pub admission_policy: ImageAdmissionPolicy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageAdmissionPolicy {
    pub require_signature: bool,
    pub cosign_key: Option<PathBuf>,
}

impl ImageAdmissionPolicy {
    pub fn from_env() -> Result<Self> {
        let require_signature = match env::var("TARIT_IMAGE_REQUIRE_SIGNATURE") {
            Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => bail!("TARIT_IMAGE_REQUIRE_SIGNATURE must be a boolean"),
            },
            Err(_) => false,
        };
        let cosign_key = env::var("TARIT_IMAGE_COSIGN_KEY")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| expand_path(&value));
        if require_signature && cosign_key.is_none() {
            bail!("TARIT_IMAGE_REQUIRE_SIGNATURE requires TARIT_IMAGE_COSIGN_KEY");
        }
        Ok(Self {
            require_signature,
            cosign_key,
        })
    }

    pub(crate) fn trusted_key_digest(&self) -> Result<Option<String>> {
        self.cosign_key
            .as_deref()
            .map(sha256_regular_file)
            .transpose()
    }
}

/// Find the guest agent next to either a source build or an installed Tarit
/// prefix. Packaged installations place it in `libexec/tarit`, because it runs
/// in guests and is not a host command.
fn default_vmm_agent(vmm_bin: &Path) -> PathBuf {
    let source_build = vmm_bin
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map(|root| root.join("guest/agent/vmm-agent"));
    if let Some(path) = source_build.as_ref().filter(|path| path.is_file()) {
        return path.clone();
    }

    let installed = vmm_bin
        .parent()
        .and_then(|bin| bin.parent())
        .map(|prefix| prefix.join("libexec/tarit/vmm-agent"));
    if let Some(path) = installed.as_ref().filter(|path| path.is_file()) {
        return path.clone();
    }

    [
        PathBuf::from("/usr/local/libexec/tarit/vmm-agent"),
        PathBuf::from("/usr/libexec/tarit/vmm-agent"),
    ]
    .into_iter()
    .find(|path| path.is_file())
    .or(installed)
    .or(source_build)
    .unwrap_or_else(|| PathBuf::from("guest/agent/vmm-agent"))
}

impl LocalImageConfig {
    pub fn from_env() -> Result<Self> {
        let vmm_bin = expand_path(&env::var("TARIT_VMM_BIN").unwrap_or_else(|_| "vmm".into()));
        let vmm_agent = env::var("TARIT_VMM_AGENT")
            .map(|s| expand_path(&s))
            .unwrap_or_else(|_| default_vmm_agent(&vmm_bin));
        Ok(Self {
            vmm_bin,
            vmm_agent,
            db_path: expand_path(
                &env::var("TARIT_DB").unwrap_or_else(|_| "~/.taritd/fleet.db".into()),
            ),
            images_dir: expand_path(
                &env::var("TARIT_IMAGES_DIR").unwrap_or_else(|_| "~/.taritd/images".into()),
            ),
            admission_policy: ImageAdmissionPolicy::from_env()?,
        })
    }
}

pub struct BuildImageOptions {
    pub systemd: bool,
    pub oci_ref: String,
    pub size_mib: u64,
    pub image_ref: ImageRef,
    pub vmm_bin: PathBuf,
    pub vmm_agent: PathBuf,
    pub db_path: PathBuf,
    pub images_dir: PathBuf,
    pub admission_policy: ImageAdmissionPolicy,
    /// Stored with the image for its warm pool (see `ImageRecord::prewarm`).
    pub prewarm: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct SkopeoInspect {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Digest")]
    digest: String,
}

pub fn build_image(opts: BuildImageOptions) -> Result<ImageRecord> {
    std::fs::create_dir_all(&opts.images_dir)
        .with_context(|| format!("create images dir {}", opts.images_dir.display()))?;
    let store = Store::open(&opts.db_path)
        .with_context(|| format!("open store {}", opts.db_path.display()))?;
    if store
        .get_image(&opts.image_ref.name, &opts.image_ref.tag)
        .is_ok()
    {
        bail!(
            "image {} already exists; remove it or use a new tag",
            opts.image_ref.label()
        );
    }

    let final_path = opts.images_dir.join(image_filename(&opts.image_ref));
    if final_path.exists() {
        bail!(
            "image output already exists at {}; remove it or use a new tag",
            final_path.display()
        );
    }

    let temp_path = opts.images_dir.join(format!(
        ".build-{}-{}-{}.ext4",
        sanitize_component(&opts.image_ref.name),
        std::process::id(),
        Timestamp::now().unix_timestamp_nanos()
    ));
    let result = build_image_inner(&opts, &store, &temp_path, &final_path);
    if result.is_err() {
        remove_file_if_exists(&temp_path);
        remove_file_if_exists(&final_path);
    }
    result
}

fn build_image_inner(
    opts: &BuildImageOptions,
    store: &Store,
    temp_path: &Path,
    final_path: &Path,
) -> Result<ImageRecord> {
    // `vmm pull --output <ext4> --agent <agent-binary> <docker://ref>`.
    // The OCI ref needs a transport scheme (default docker://) and the agent
    // binary is injected as init so app images (e.g. node:20) boot to the exec
    // agent.
    let oci_ref = if opts.oci_ref.contains("://") {
        opts.oci_ref.clone()
    } else {
        format!("docker://{}", opts.oci_ref)
    };
    let resolved = resolve_oci_reference(&oci_ref)?;
    let provenance_key_digest = verify_oci_provenance(&resolved, &opts.admission_policy)?;
    let agent_digest = sha256_regular_file(&opts.vmm_agent)
        .with_context(|| format!("digest guest agent {}", opts.vmm_agent.display()))?;
    let status = Command::new(&opts.vmm_bin)
        .arg("pull")
        .arg("--output")
        .arg(temp_path)
        .arg("--agent")
        .arg(&opts.vmm_agent)
        .args(opts.systemd.then_some("--systemd"))
        .arg("--size")
        .arg(opts.size_mib.to_string())
        .arg(&resolved.pinned_ref)
        .status()
        .with_context(|| format!("run {}", opts.vmm_bin.display()))?;
    if !status.success() {
        bail!("vmm pull failed with status {status}");
    }

    let status = Command::new("e2fsck")
        .arg("-fy")
        .arg(temp_path)
        .status()
        .context("run e2fsck -fy")?;
    match status.code() {
        Some(0 | 1) => {}
        _ => bail!("e2fsck -fy failed with status {status}"),
    }

    let rootfs_digest = sha256_regular_file(temp_path)
        .with_context(|| format!("digest admitted rootfs {}", temp_path.display()))?;

    std::fs::rename(temp_path, final_path).with_context(|| {
        format!(
            "move image {} to {}",
            temp_path.display(),
            final_path.display()
        )
    })?;
    #[cfg(unix)]
    std::fs::set_permissions(final_path, std::fs::Permissions::from_mode(0o444))?;
    let size_bytes = std::fs::metadata(final_path)
        .with_context(|| format!("stat {}", final_path.display()))?
        .len();
    let image = ImageRecord {
        name: opts.image_ref.name.clone(),
        tag: opts.image_ref.tag.clone(),
        rootfs_path: final_path.display().to_string(),
        created_at: Timestamp::now(),
        size_bytes,
        source_ref: resolved.pinned_ref,
        source_digest: Some(resolved.digest),
        rootfs_digest: Some(rootfs_digest),
        agent_digest: Some(agent_digest),
        provenance_key_digest,
        provenance_verified_at: opts
            .admission_policy
            .cosign_key
            .as_ref()
            .map(|_| Timestamp::now()),
        operator_base: true,
        golden_snapshot_path: None,
        prewarm: opts.prewarm.clone(),
    };
    store.upsert_image(&image).context("register image")?;
    Ok(image)
}

pub fn resolve_warm_pool_images(config: &mut Config, store: &Store) -> Result<()> {
    let policy = config.image_admission_policy.clone();
    resolve_warm_pool_image_refs_with_policy(&mut config.warm_pool, store, Some(&policy))
}

pub fn resolve_warm_pool_image_refs(warm_pool: &mut WarmPoolConfig, store: &Store) -> Result<()> {
    resolve_warm_pool_image_refs_with_policy(warm_pool, store, None)
}

fn resolve_warm_pool_image_refs_with_policy(
    warm_pool: &mut WarmPoolConfig,
    store: &Store,
    policy: Option<&ImageAdmissionPolicy>,
) -> Result<()> {
    for class in &mut warm_pool.classes {
        let Some(raw) = class.image.as_deref() else {
            continue;
        };
        let image_ref = parse_image_ref(raw)?;
        let image = store
            .get_image(&image_ref.name, &image_ref.tag)
            .with_context(|| format!("resolve warm-pool image {}", image_ref.label()))?;
        anyhow::ensure!(
            image.operator_base,
            "warm class image is not an operator-built base"
        );
        if let Some(policy) = policy {
            verify_admitted_image(&image, policy)
                .with_context(|| format!("admit warm-pool image {}", image_ref.label()))?;
        }
        class.rootfs = Some(PathBuf::from(image.rootfs_path));
        // A class of its own beats the image's learned class, so it must not
        // be colder than that one.
        if class.prewarm.is_none() {
            class.prewarm = image.prewarm;
        }
    }
    Ok(())
}

/// File admission can read an entire rootfs. Keep it off async workers and
/// outside the shared store mutex, then fence concurrent registration changes.
pub async fn resolve_request_image(
    store: &std::sync::Arc<std::sync::Mutex<Store>>,
    req: &CreateVmRequest,
    policy: &ImageAdmissionPolicy,
) -> Result<CreateVmRequest, OrchError> {
    resolve_request_image_using(store, req, policy, verify_admitted_image).await
}

async fn resolve_request_image_using(
    store: &std::sync::Arc<std::sync::Mutex<Store>>,
    req: &CreateVmRequest,
    policy: &ImageAdmissionPolicy,
    verify: impl FnOnce(&ImageRecord, &ImageAdmissionPolicy) -> Result<()> + Send + 'static,
) -> Result<CreateVmRequest, OrchError> {
    let store = std::sync::Arc::clone(store);
    let req = req.clone();
    let policy = policy.clone();
    tokio::task::spawn_blocking(move || resolve_request_image_with(&store, &req, &policy, verify))
        .await
        .map_err(|error| OrchError::Internal(format!("image admission task: {error}")))?
}

fn resolve_request_image_with(
    store: &std::sync::Mutex<Store>,
    req: &CreateVmRequest,
    policy: &ImageAdmissionPolicy,
    verify: impl FnOnce(&ImageRecord, &ImageAdmissionPolicy) -> Result<()>,
) -> Result<CreateVmRequest, OrchError> {
    if req.image.is_some() && req.rootfs_path.is_some() {
        return Err(OrchError::BadRequest(
            "set either image or rootfs_path, not both".into(),
        ));
    }
    let Some(raw) = req.image.as_deref() else {
        return Ok(req.clone());
    };
    let image_ref =
        parse_image_ref(raw).map_err(|e| OrchError::BadRequest(format!("invalid image: {e}")))?;
    let lookup = || {
        store
            .lock()
            .map_err(|_| OrchError::Internal("store lock poisoned".into()))?
            .get_image(&image_ref.name, &image_ref.tag)
            .map_err(|error| match error {
                StoreError::NotFound => {
                    OrchError::NotFound(format!("image {} not found", image_ref.label()))
                }
                error => OrchError::Internal(format!("image lookup: {error}")),
            })
    };
    let image = lookup()?;
    if !image.operator_base {
        return Err(OrchError::Forbidden(
            "image is not an operator-built base".into(),
        ));
    }
    /* lookup returns owned metadata and drops the guard before verification. */
    verify(&image, policy).map_err(|error| {
        OrchError::Unprocessable(format!(
            "image {} failed immutable admission: {error}",
            image_ref.label()
        ))
    })?;
    if lookup()? != image {
        return Err(OrchError::Conflict(format!(
            "image {} changed during admission; retry",
            image_ref.label()
        )));
    }
    let mut resolved = req.clone();
    resolved.rootfs_path = Some(image.rootfs_path);
    resolved.image = None;
    Ok(resolved)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedOciReference {
    pinned_ref: String,
    cosign_ref: String,
    digest: String,
}

fn resolve_oci_reference(reference: &str) -> Result<ResolvedOciReference> {
    let output = match Command::new("skopeo")
        .arg("inspect")
        .arg(reference)
        .output()
    {
        Ok(output) => output,
        // Hosts with Docker or Podman but no skopeo resolve the digest through
        // the engine, which also uses its own registry credentials.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return resolve_with_engine(reference)
        }
        Err(error) => {
            return Err(error).context("run skopeo inspect to resolve immutable OCI digest")
        }
    };
    if !output.status.success() {
        bail!(
            "skopeo inspect failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    resolved_reference_from_inspect(&output.stdout)
}

/// Resolve a `docker://` reference to an immutable digest with a local
/// container engine: pull it, then read the registry digest it was pulled at.
fn resolve_with_engine(reference: &str) -> Result<ResolvedOciReference> {
    let name = reference.strip_prefix("docker://").context(
        "skopeo is not installed; only docker:// references resolve through Docker or Podman",
    )?;
    if name.is_empty() || name.starts_with('-') {
        bail!("invalid image reference {name:?}");
    }
    let engine = ["docker", "podman"]
        .into_iter()
        .find(|engine| {
            Command::new(engine)
                .arg("version")
                .output()
                .is_ok_and(|output| output.status.success())
        })
        .context(
            "neither skopeo nor a running Docker/Podman is available to resolve the image digest",
        )?;
    let pulled = Command::new(engine)
        .args(["pull", "-q", name])
        .output()
        .with_context(|| format!("run {engine} pull"))?;
    if !pulled.status.success() {
        bail!(
            "{engine} pull failed: {}",
            String::from_utf8_lossy(&pulled.stderr).trim()
        );
    }
    let inspected = Command::new(engine)
        .args([
            "image",
            "inspect",
            "--format",
            "{{json .RepoDigests}}",
            name,
        ])
        .output()
        .with_context(|| format!("run {engine} image inspect"))?;
    if !inspected.status.success() {
        bail!(
            "{engine} image inspect failed: {}",
            String::from_utf8_lossy(&inspected.stderr).trim()
        );
    }
    let digests: Vec<String> = serde_json::from_slice(&inspected.stdout)
        .with_context(|| format!("parse {engine} RepoDigests"))?;
    resolved_reference_from_repo_digests(name, &digests)
}

/// Pick the digest recorded for `reference`'s repository and pin it under the
/// fully qualified registry name skopeo would report.
fn resolved_reference_from_repo_digests(
    reference: &str,
    digests: &[String],
) -> Result<ResolvedOciReference> {
    let repo = qualified_repository(reference);
    let digest = digests
        .iter()
        .filter_map(|entry| entry.split_once('@'))
        .find(|(name, _)| qualified_repository(name) == repo)
        .map(|(_, digest)| digest.to_string())
        .with_context(|| format!("no registry digest recorded for {repo}"))?;
    validate_registry_name(&repo)?;
    validate_sha256_digest(&digest)?;
    let cosign_ref = format!("{repo}@{digest}");
    Ok(ResolvedOciReference {
        pinned_ref: format!("docker://{cosign_ref}"),
        cosign_ref,
        digest,
    })
}

/// `python:3.12` -> `docker.io/library/python`, `ghcr.io/o/i:t` -> `ghcr.io/o/i`.
fn qualified_repository(reference: &str) -> String {
    let without_digest = reference.split('@').next().unwrap_or(reference);
    let last_slash = without_digest.rfind('/').map_or(0, |index| index + 1);
    let without_tag = match without_digest[last_slash..].rfind(':') {
        Some(colon) => &without_digest[..last_slash + colon],
        None => without_digest,
    };
    let first = without_tag.split('/').next().unwrap_or_default();
    let has_registry = without_tag.contains('/')
        && (first.contains('.') || first.contains(':') || first == "localhost");
    if has_registry {
        without_tag.to_string()
    } else if without_tag.contains('/') {
        format!("docker.io/{without_tag}")
    } else {
        format!("docker.io/library/{without_tag}")
    }
}

fn resolved_reference_from_inspect(bytes: &[u8]) -> Result<ResolvedOciReference> {
    let inspect: SkopeoInspect =
        serde_json::from_slice(bytes).context("parse skopeo inspect output")?;
    validate_registry_name(&inspect.name)?;
    validate_sha256_digest(&inspect.digest)?;
    let cosign_ref = format!("{}@{}", inspect.name, inspect.digest);
    Ok(ResolvedOciReference {
        pinned_ref: format!("docker://{cosign_ref}"),
        cosign_ref,
        digest: inspect.digest,
    })
}

fn verify_oci_provenance(
    resolved: &ResolvedOciReference,
    policy: &ImageAdmissionPolicy,
) -> Result<Option<String>> {
    let Some(key) = policy.cosign_key.as_deref() else {
        if policy.require_signature {
            bail!("image signature is required but no trusted cosign key is configured");
        }
        return Ok(None);
    };
    let key_digest = sha256_regular_file(key)
        .with_context(|| format!("read trusted cosign key {}", key.display()))?;
    let output = Command::new("cosign")
        .arg("verify")
        .arg("--key")
        .arg(key)
        .arg(&resolved.cosign_ref)
        .output()
        .context("run cosign verify")?;
    if !output.status.success() {
        bail!(
            "cosign verification failed for {}: {}",
            resolved.cosign_ref,
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(Some(key_digest))
}

/// Hashing a cold root image can take longer than a fleet heartbeat interval.
/// Keep verification off the async workers that service peer requests.
pub(crate) async fn verify_admitted_image_async(
    image: &ImageRecord,
    policy: &ImageAdmissionPolicy,
) -> Result<()> {
    let image = image.clone();
    let policy = policy.clone();
    tokio::task::spawn_blocking(move || verify_admitted_image(&image, &policy))
        .await
        .context("join image verification")?
}

pub(crate) fn verify_admitted_image(
    image: &ImageRecord,
    policy: &ImageAdmissionPolicy,
) -> Result<()> {
    verify_admitted_image_in_steps(image, policy, || Ok(()))
}

/// [`verify_admitted_image`], with `step` as in [`sha256_regular_file_in_steps`].
pub(crate) fn verify_admitted_image_in_steps(
    image: &ImageRecord,
    policy: &ImageAdmissionPolicy,
    step: impl FnMut() -> Result<()>,
) -> Result<()> {
    let source_digest = image
        .source_digest
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("legacy record has no resolved source digest"))?;
    validate_sha256_digest(source_digest)?;
    if !image.source_ref.ends_with(source_digest) || !image.source_ref.contains('@') {
        bail!("stored source reference is not pinned to its admitted digest");
    }
    let expected_rootfs = image
        .rootfs_digest
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("legacy record has no rootfs digest"))?;
    validate_sha256_digest(expected_rootfs)?;
    let actual_rootfs = sha256_regular_file_in_steps(Path::new(&image.rootfs_path), step)?;
    if actual_rootfs != expected_rootfs {
        bail!("rootfs content digest mismatch");
    }
    let size = std::fs::metadata(&image.rootfs_path)?.len();
    if size != image.size_bytes {
        bail!("rootfs size mismatch");
    }
    let agent_digest = image
        .agent_digest
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("legacy record has no injected-agent digest"))?;
    validate_sha256_digest(agent_digest)?;

    if policy.require_signature {
        let expected_key = policy
            .trusted_key_digest()?
            .ok_or_else(|| anyhow::anyhow!("no trusted provenance key configured"))?;
        if image.provenance_key_digest.as_deref() != Some(expected_key.as_str())
            || image.provenance_verified_at.is_none()
        {
            bail!("image was not verified by the currently trusted provenance key");
        }
    }
    Ok(())
}

fn validate_registry_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains("..")
        || !name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
    {
        bail!("skopeo returned an unsafe registry image name");
    }
    Ok(())
}

fn validate_sha256_digest(digest: &str) -> Result<()> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        bail!("digest must use sha256");
    };
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid sha256 digest");
    }
    Ok(())
}

/// Identity of a file's contents as far as the kernel reports it. Any write
/// moves mtime and ctime, and ctime cannot be set from userspace without
/// changing the clock (root, who can defeat any check here anyway).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileIdentity {
    pub(crate) fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }

    pub(crate) fn inode(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }

    /// Timestamps come from a coarse clock, so a write in the same tick as the
    /// last change would leave them unchanged. Only files that have been
    /// quiet for longer than any tick are safe to remember.
    pub(crate) fn settled(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or(0);
        now.saturating_sub(self.ctime.0) >= DIGEST_CACHE_SETTLE_SECS
    }
}

const DIGEST_CACHE_SETTLE_SECS: i64 = 2;
const DIGEST_CACHE_ENTRIES: usize = 256;

type DigestCache = std::sync::Mutex<std::collections::HashMap<(u64, u64), (FileIdentity, String)>>;

fn digest_cache() -> &'static DigestCache {
    static CACHE: std::sync::OnceLock<DigestCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// Let `sha256_regular_file` answer `digest` for as long as the file is as `identity` says.
pub(crate) fn keep_digest(identity: FileIdentity, digest: String) {
    let mut cache = digest_cache().lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= DIGEST_CACHE_ENTRIES {
        cache.clear();
    }
    cache.insert(identity.inode(), (identity, digest));
}

/// Whether `sha256_regular_file` answers without reading the file.
#[cfg(test)]
pub(crate) fn has_digest(path: &Path) -> bool {
    let identity = FileIdentity::of(&std::fs::metadata(path).unwrap());
    let cache = digest_cache().lock().unwrap_or_else(|e| e.into_inner());
    cache
        .get(&identity.inode())
        .is_some_and(|(seen, _)| *seen == identity)
}

/// SHA-256 of a regular file's contents.
///
/// Admitted images and kernels are re-verified on every snapshot and restore;
/// hashing a 1 GiB rootfs each time made a checkpoint cost half a second. A
/// digest is reused only while the file keeps the exact identity (device,
/// inode, size, mtime, ctime) it had before and after it was hashed, and only
/// once it has been unchanged for longer than the timestamp clock's tick.
pub(crate) fn sha256_regular_file(path: &Path) -> Result<String> {
    sha256_regular_file_in_steps(path, || Ok(()))
}

/// [`sha256_regular_file`], with `step` called before each MiB is read. Its
/// error ends the reading, of which nothing is kept.
pub(crate) fn sha256_regular_file_in_steps(
    path: &Path,
    mut step: impl FnMut() -> Result<()>,
) -> Result<String> {
    let metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = options.open(path)?;
    let before = file.metadata()?;
    if !before.file_type().is_file() {
        bail!("{} changed type while opening", path.display());
    }
    let identity = FileIdentity::of(&before);
    let key = (identity.dev, identity.ino);
    if identity.settled() {
        let cache = digest_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached, digest)) = cache.get(&key) {
            if *cached == identity {
                ensure_file_unchanged(&file, path, identity)?;
                return Ok(digest.clone());
            }
        }
    }
    let mut reader = BufReader::with_capacity(1024 * 1024, &file);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        step()?;
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = format!("sha256:{:x}", hasher.finalize());
    ensure_file_unchanged(&file, path, identity)?;
    if identity.settled() {
        keep_digest(identity, digest.clone());
        verified_files::remember(verified_files::Kind::File, path, identity, &digest);
    }
    Ok(digest)
}

/// Do not return or cache a digest of changing bytes or a replaced pathname.
fn ensure_file_unchanged(file: &std::fs::File, path: &Path, identity: FileIdentity) -> Result<()> {
    let current = std::fs::symlink_metadata(path)?;
    if !current.file_type().is_file()
        || FileIdentity::of(&current) != identity
        || FileIdentity::of(&file.metadata()?) != identity
    {
        bail!("{} changed while hashing", path.display());
    }
    Ok(())
}

pub fn remove_image(config: &LocalImageConfig, image_ref: &ImageRef) -> Result<ImageRecord> {
    let store = Store::open(&config.db_path)
        .with_context(|| format!("open store {}", config.db_path.display()))?;
    let image = store
        .get_image(&image_ref.name, &image_ref.tag)
        .with_context(|| format!("lookup image {}", image_ref.label()))?;
    let protected = protected_paths(&store)?;
    if protected.contains(&image.rootfs_path) {
        bail!(
            "image {} is referenced by a warm-pool class, VM, or snapshot",
            image_ref.label()
        );
    }
    let deleted = store
        .delete_image(&image_ref.name, &image_ref.tag)
        .with_context(|| format!("delete image {}", image_ref.label()))?;
    remove_registered_file(&config.images_dir, &deleted.rootfs_path);
    Ok(deleted)
}

pub fn list_images(config: &LocalImageConfig) -> Result<Vec<ImageRecord>> {
    let store = Store::open(&config.db_path)
        .with_context(|| format!("open store {}", config.db_path.display()))?;
    store.list_images().context("list images")
}

pub fn verify_registered_image(
    config: &LocalImageConfig,
    image_ref: &ImageRef,
) -> Result<ImageRecord> {
    let store = Store::open(&config.db_path)
        .with_context(|| format!("open store {}", config.db_path.display()))?;
    let image = store
        .get_image(&image_ref.name, &image_ref.tag)
        .with_context(|| format!("lookup image {}", image_ref.label()))?;
    verify_admitted_image(&image, &config.admission_policy)
        .with_context(|| format!("verify image {}", image_ref.label()))?;
    Ok(image)
}

pub struct GcPlan {
    pub candidates: Vec<ImageRecord>,
}

pub fn gc_images(
    config: &LocalImageConfig,
    older_than_days: u64,
    pattern: Option<&str>,
    dry_run: bool,
) -> Result<GcPlan> {
    let store = Store::open(&config.db_path)
        .with_context(|| format!("open store {}", config.db_path.display()))?;
    let images = store.list_images().context("list images")?;
    let protected = protected_paths(&store)?;
    let candidates = select_gc_candidates(
        &images,
        &protected,
        Timestamp::now(),
        Duration::seconds(
            i64::try_from(older_than_days)
                .ok()
                .and_then(|days| days.checked_mul(86_400))
                .context("image retention exceeds supported duration")?,
        ),
        pattern,
    );
    if !dry_run {
        for image in &candidates {
            let _ = store.delete_image(&image.name, &image.tag)?;
            remove_registered_file(&config.images_dir, &image.rootfs_path);
        }
    }
    Ok(GcPlan { candidates })
}

pub fn select_gc_candidates(
    images: &[ImageRecord],
    protected_paths: &HashSet<String>,
    now: Timestamp,
    min_age: Duration,
    pattern: Option<&str>,
) -> Vec<ImageRecord> {
    images
        .iter()
        .filter(|image| !protected_paths.contains(&image.rootfs_path))
        .filter(|image| (now - image.created_at) >= min_age)
        .filter(|image| {
            pattern
                .map(|p| wildcard_match(p, &format!("{}:{}", image.name, image.tag)))
                .unwrap_or(true)
        })
        .cloned()
        .collect()
}

/// Base rootfs paths that durable records still boot from: every VM that can
/// run again (a Hibernated VM restores over its original base) and every
/// snapshot, whose restore boots from the base recorded at capture time.
fn record_rootfs_paths(vms: &[VmRecord], snapshots: &[SnapshotRecord]) -> HashSet<String> {
    let vm_paths = vms
        .iter()
        .filter(|vm| {
            matches!(
                vm.status,
                VmStatus::Creating
                    | VmStatus::Running
                    | VmStatus::Paused
                    | VmStatus::Suspended
                    | VmStatus::Hibernated
            )
        })
        .filter_map(|vm| vm.rootfs_path.clone());
    let snapshot_paths = snapshots
        .iter()
        .filter_map(|snapshot| snapshot.rootfs_path.clone());
    vm_paths.chain(snapshot_paths).collect()
}

fn protected_paths(store: &Store) -> Result<HashSet<String>> {
    let mut protected = record_rootfs_paths(
        &store.list_vms().context("list VMs for image GC")?,
        &store
            .list_snapshots()
            .context("list snapshots for image GC")?,
    );

    let mut warm_pool = load_warm_pool_config()?;
    for class in &warm_pool.classes {
        if let Some(rootfs) = &class.rootfs {
            protected.insert(rootfs.display().to_string());
        }
    }
    resolve_warm_pool_image_refs(&mut warm_pool, store)?;
    for class in &warm_pool.classes {
        if let Some(rootfs) = &class.rootfs {
            protected.insert(rootfs.display().to_string());
        }
    }
    Ok(protected)
}

fn image_filename(image_ref: &ImageRef) -> String {
    format!(
        "{}__{}.ext4",
        sanitize_component(&image_ref.name),
        sanitize_component(&image_ref.tag)
    )
}

fn validate_image_name(name: &str) -> Result<()> {
    validate_component(name, "image name", true)
}

fn validate_image_tag(tag: &str) -> Result<()> {
    validate_component(tag, "image tag", false)
}

fn validate_component(raw: &str, label: &str, allow_slash: bool) -> Result<()> {
    if raw.is_empty() {
        bail!("{label} must not be empty");
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        bail!("{label} must not contain '..'");
    }
    let ok = raw.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') || (allow_slash && b == b'/')
    });
    if !ok {
        bail!(
            "{label} may only contain ASCII letters, digits, '.', '_', '-'{}",
            if allow_slash { ", or '/'" } else { "" }
        );
    }
    Ok(())
}

fn sanitize_component(raw: &str) -> String {
    raw.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == text;
    }
    let starts_with_star = pattern.starts_with('*');
    let ends_with_star = pattern.ends_with('*');
    let parts = pattern
        .split('*')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.is_empty() {
        return true;
    }

    let mut rest = text;
    for (idx, part) in parts.iter().enumerate() {
        let Some(pos) = rest.find(part) else {
            return false;
        };
        if idx == 0 && !starts_with_star && pos != 0 {
            return false;
        }
        rest = &rest[pos + part.len()..];
    }
    if !ends_with_star {
        if let Some(last) = parts.last() {
            return text.ends_with(last);
        }
    }
    true
}

fn remove_file_if_exists(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => tracing::warn!(path = %path.display(), "failed to remove image file: {e}"),
    }
}

fn remove_registered_file(images_dir: &Path, rootfs_path: &str) {
    let path = Path::new(rootfs_path);
    if path.starts_with(images_dir) {
        remove_file_if_exists(path);
    } else {
        tracing::warn!(
            path = %path.display(),
            images_dir = %images_dir.display(),
            "registered image file is outside images dir; leaving file in place"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn cold_admission_releases_store_and_async_worker_and_fences_registration_races() {
        use std::sync::{Arc, Mutex};
        for change in ["none", "replace", "delete", "tamper"] {
            let dir = std::env::temp_dir()
                .join(format!("tarit-unlocked-admission-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("image.ext4");
            let bytes = b"cold immutable rootfs";
            std::fs::write(&path, bytes).unwrap();
            let digest = format!("sha256:{:x}", Sha256::digest(bytes));
            let source = format!("sha256:{}", "a".repeat(64));
            let record = ImageRecord {
                name: "test".into(),
                tag: "latest".into(),
                rootfs_path: path.display().to_string(),
                created_at: Timestamp::now(),
                size_bytes: bytes.len() as u64,
                source_ref: format!("docker://test@{source}"),
                source_digest: Some(source),
                rootfs_digest: Some(digest),
                agent_digest: Some(format!("sha256:{}", "b".repeat(64))),
                provenance_key_digest: None,
                provenance_verified_at: None,
                operator_base: true,
                golden_snapshot_path: None,
                prewarm: None,
            };
            let store = Arc::new(Mutex::new(Store::open(dir.join("store.db")).unwrap()));
            store.lock().unwrap().upsert_image(&record).unwrap();
            let req: CreateVmRequest =
                serde_json::from_value(serde_json::json!({"image":"test"})).unwrap();
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let resolver_store = store.clone();
            let task = tokio::spawn(async move {
                resolve_request_image_using(
                    &resolver_store,
                    &req,
                    &ImageAdmissionPolicy::default(),
                    move |image, policy| {
                        entered_tx.send(()).unwrap();
                        release_rx
                            .recv_timeout(std::time::Duration::from_secs(5))
                            .unwrap();
                        // Real verification of a unique, cold file, not a stubbed success.
                        verify_admitted_image(image, policy)
                    },
                )
                .await
            });
            // This runs on the sole async worker while admission is paused.
            tokio::time::timeout(std::time::Duration::from_secs(2), entered_rx)
                .await
                .unwrap()
                .unwrap();
            {
                let guard = store
                    .try_lock()
                    .expect("hashing must not hold the shared store");
                match change {
                    "replace" => {
                        let mut replacement = record.clone();
                        replacement.rootfs_digest = Some(format!("sha256:{}", "c".repeat(64)));
                        guard.upsert_image(&replacement).unwrap();
                    }
                    "delete" => {
                        guard.delete_image("test", "latest").unwrap();
                    }
                    "tamper" => {
                        std::fs::write(&path, b"tampered rootfs bytes").unwrap();
                    }
                    _ => {}
                }
            }
            release_tx.send(()).unwrap();
            let result = task.await.unwrap();
            match change {
                "none" => assert_eq!(
                    result.unwrap().rootfs_path.as_deref(),
                    Some(record.rootfs_path.as_str())
                ),
                "replace" => assert!(matches!(result, Err(OrchError::Conflict(_)))),
                "delete" => assert!(matches!(result, Err(OrchError::NotFound(_)))),
                "tamper" => assert!(matches!(result, Err(OrchError::Unprocessable(_)))),
                _ => unreachable!(),
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn hash_identity_fence_rejects_replacement_and_in_place_writes() {
        let dir = std::env::temp_dir().join(format!("tarit-hash-fence-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image");
        std::fs::write(&path, b"first").unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let identity = FileIdentity::of(&file.metadata().unwrap());
        ensure_file_unchanged(&file, &path, identity).unwrap();
        std::fs::write(&path, b"modified in place").unwrap();
        assert!(ensure_file_unchanged(&file, &path, identity).is_err());
        let identity = FileIdentity::of(&file.metadata().unwrap());
        let replacement = dir.join("replacement");
        std::fs::write(&replacement, b"modified in place").unwrap();
        std::fs::rename(replacement, &path).unwrap();
        assert!(ensure_file_unchanged(&file, &path, identity).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn file_digests_are_reused_only_while_the_file_is_unchanged() {
        let dir = std::env::temp_dir().join(format!("tarit-digest-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image.ext4");
        std::fs::write(&path, b"first contents").unwrap();
        let fresh = sha256_regular_file(&path).unwrap();
        assert_eq!(
            fresh,
            format!("sha256:{:x}", Sha256::digest(b"first contents"))
        );
        // A just-written file is never remembered; wait until it has settled.
        std::thread::sleep(std::time::Duration::from_millis(
            DIGEST_CACHE_SETTLE_SECS as u64 * 1000 + 200,
        ));
        assert_eq!(sha256_regular_file(&path).unwrap(), fresh);
        let identity = FileIdentity::of(&std::fs::metadata(&path).unwrap());
        assert!(digest_cache()
            .lock()
            .unwrap()
            .get(&(identity.dev, identity.ino))
            .is_some_and(|(cached, digest)| *cached == identity && *digest == fresh));

        // Rewriting the same inode changes its identity, so the old digest is
        // never served for the new contents.
        std::fs::write(&path, b"other contents!").unwrap();
        assert_eq!(
            sha256_regular_file(&path).unwrap(),
            format!("sha256:{:x}", Sha256::digest(b"other contents!"))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_digest_is_kept_only_of_a_file_that_was_read_to_its_end_unchanged() {
        let dir = std::env::temp_dir().join(format!("tarit-steps-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("image.ext4");
        std::fs::write(&path, vec![7u8; 3 * 1024 * 1024]).unwrap();
        let known = || has_digest(&path);
        let settle = || {
            std::thread::sleep(std::time::Duration::from_millis(
                DIGEST_CACHE_SETTLE_SECS as u64 * 1000 + 1200,
            ));
        };
        // Too new.
        sha256_regular_file(&path).unwrap();
        assert!(!known());
        settle();
        // Given up in the middle.
        let mut steps = 0;
        let error = sha256_regular_file_in_steps(&path, || {
            steps += 1;
            anyhow::ensure!(steps < 3, "stopping");
            Ok(())
        })
        .unwrap_err();
        assert!(error.to_string().contains("stopping"));
        assert!(!known());
        // Written to in the middle, behind what was read already.
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        let mut steps = 0;
        let error = sha256_regular_file_in_steps(&path, || {
            steps += 1;
            if steps == 3 {
                std::os::unix::fs::FileExt::write_all_at(&file, b"new", 0)?;
            }
            Ok(())
        })
        .unwrap_err();
        assert!(error.to_string().contains("changed while hashing"));
        assert!(!known());
        settle();
        sha256_regular_file(&path).unwrap();
        assert!(known());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn installed_agent_is_derived_from_vmm_prefix() {
        assert_eq!(
            default_vmm_agent(Path::new("/opt/tarit/bin/vmm")),
            PathBuf::from("/opt/tarit/libexec/tarit/vmm-agent")
        );
    }

    #[test]
    fn source_build_agent_wins_when_present() {
        let root = std::env::temp_dir().join(format!(
            "tarit-image-agent-path-{}-{}",
            std::process::id(),
            Timestamp::now().unix_timestamp_nanos()
        ));
        let vmm = root.join("vmm/target/release/vmm");
        let agent = root.join("vmm/guest/agent/vmm-agent");
        std::fs::create_dir_all(vmm.parent().unwrap()).unwrap();
        std::fs::create_dir_all(agent.parent().unwrap()).unwrap();
        std::fs::write(&vmm, []).unwrap();
        std::fs::write(&agent, []).unwrap();

        assert_eq!(default_vmm_agent(&vmm), agent);

        std::fs::remove_dir_all(root).unwrap();
    }

    fn image(name: &str, tag: &str, path: &str, created_at: Timestamp) -> ImageRecord {
        ImageRecord {
            name: name.into(),
            tag: tag.into(),
            rootfs_path: path.into(),
            created_at,
            size_bytes: 1,
            source_ref: format!("{name}:{tag}"),
            source_digest: None,
            rootfs_digest: None,
            agent_digest: None,
            provenance_key_digest: None,
            provenance_verified_at: None,
            operator_base: true,
            golden_snapshot_path: None,
            prewarm: None,
        }
    }

    #[test]
    fn parses_name_tag_with_latest_default() {
        assert_eq!(
            parse_image_ref("node20").unwrap(),
            ImageRef {
                name: "node20".into(),
                tag: "latest".into()
            }
        );
        assert_eq!(
            parse_image_ref("node:20").unwrap(),
            ImageRef {
                name: "node".into(),
                tag: "20".into()
            }
        );
        assert!(parse_image_ref("node:").is_err());
        assert!(parse_image_ref("node:20:extra").is_err());
    }

    #[test]
    fn a_class_for_an_image_takes_its_prewarm_unless_it_sets_one() {
        let store = Store::open(":memory:").unwrap();
        let mut record = image("node", "22", "/images/node.ext4", Timestamp::now());
        record.prewarm = Some("node -v".into());
        store.upsert_image(&record).unwrap();
        let class = |prewarm: Option<&str>| {
            let mut class = crate::config::WarmClass::learned(1, 256, None, 1, None);
            class.image = Some("node:22".into());
            class.prewarm = prewarm.map(str::to_owned);
            class
        };
        let mut pool = WarmPoolConfig {
            classes: vec![class(None), class(Some("node -e 0"))],
            ..WarmPoolConfig::default()
        };
        resolve_warm_pool_image_refs(&mut pool, &store).unwrap();
        let prewarms = pool.classes.iter().map(|class| class.prewarm.as_deref());
        assert_eq!(
            prewarms.collect::<Vec<_>>(),
            [Some("node -v"), Some("node -e 0")]
        );
    }

    #[test]
    fn engine_repo_digests_pin_the_qualified_repository() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let resolved =
            resolved_reference_from_repo_digests("python:3.12-slim", &[format!("python@{digest}")])
                .unwrap();
        assert_eq!(
            resolved.cosign_ref,
            format!("docker.io/library/python@{digest}")
        );
        assert_eq!(
            resolved.pinned_ref,
            format!("docker://docker.io/library/python@{digest}")
        );
        assert_eq!(qualified_repository("ghcr.io/o/img:v1"), "ghcr.io/o/img");
        assert_eq!(
            qualified_repository("localhost:5000/app"),
            "localhost:5000/app"
        );
        assert_eq!(qualified_repository("org/app:1"), "docker.io/org/app");
        assert!(resolved_reference_from_repo_digests("python:3", &[]).is_err());
        assert!(
            resolved_reference_from_repo_digests("python:3", &["python@sha256:short".into()])
                .is_err()
        );
    }

    #[test]
    fn skopeo_result_is_pinned_to_one_valid_manifest_digest() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let json = serde_json::json!({
            "Name": "docker.io/library/ubuntu",
            "Digest": digest,
        });
        let resolved = resolved_reference_from_inspect(json.to_string().as_bytes()).unwrap();
        assert_eq!(
            resolved.pinned_ref,
            format!("docker://docker.io/library/ubuntu@{digest}")
        );
        assert_eq!(
            resolved.cosign_ref,
            format!("docker.io/library/ubuntu@{digest}")
        );

        for bad in [
            serde_json::json!({"Name":"../../etc/passwd","Digest":digest}),
            serde_json::json!({"Name":"docker.io/library/ubuntu","Digest":"sha256:abcd"}),
            serde_json::json!({"Name":"docker.io/library/ubuntu","Digest":format!("sha512:{}", "a".repeat(128))}),
        ] {
            assert!(resolved_reference_from_inspect(bad.to_string().as_bytes()).is_err());
        }
    }

    #[test]
    fn immutable_admission_rejects_tamper_legacy_and_policy_rotation() {
        let root = std::env::temp_dir().join(format!(
            "tarit-image-admission-{}-{}",
            std::process::id(),
            Timestamp::now().unix_timestamp_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let rootfs = root.join("ubuntu.ext4");
        let trusted_key = root.join("trusted.pub");
        let rotated_key = root.join("rotated.pub");
        std::fs::write(&rootfs, b"immutable ubuntu rootfs").unwrap();
        std::fs::write(&trusted_key, b"trusted key v1").unwrap();
        std::fs::write(&rotated_key, b"trusted key v2").unwrap();
        let source_digest = format!("sha256:{}", "b".repeat(64));
        let mut record = ImageRecord {
            name: "ubuntu".into(),
            tag: "24.04".into(),
            rootfs_path: rootfs.display().to_string(),
            created_at: Timestamp::now(),
            size_bytes: std::fs::metadata(&rootfs).unwrap().len(),
            source_ref: format!("docker://docker.io/library/ubuntu@{source_digest}"),
            source_digest: Some(source_digest),
            rootfs_digest: Some(sha256_regular_file(&rootfs).unwrap()),
            agent_digest: Some(format!("sha256:{}", "c".repeat(64))),
            provenance_key_digest: Some(sha256_regular_file(&trusted_key).unwrap()),
            provenance_verified_at: Some(Timestamp::now()),
            operator_base: true,
            golden_snapshot_path: None,
            prewarm: None,
        };
        let signed_policy = ImageAdmissionPolicy {
            require_signature: true,
            cosign_key: Some(trusted_key),
        };
        verify_admitted_image(&record, &signed_policy).unwrap();

        let rotated_policy = ImageAdmissionPolicy {
            require_signature: true,
            cosign_key: Some(rotated_key),
        };
        assert!(verify_admitted_image(&record, &rotated_policy)
            .unwrap_err()
            .to_string()
            .contains("currently trusted"));

        std::fs::write(&rootfs, b"mutated rootfs").unwrap();
        assert!(verify_admitted_image(&record, &signed_policy)
            .unwrap_err()
            .to_string()
            .contains("digest mismatch"));
        std::fs::write(&rootfs, b"immutable ubuntu rootfs").unwrap();

        record.source_digest = None;
        assert!(
            verify_admitted_image(&record, &ImageAdmissionPolicy::default())
                .unwrap_err()
                .to_string()
                .contains("legacy record")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn gc_candidates_skip_protected_and_apply_age_and_pattern() {
        let now = Timestamp::now();
        let images = vec![
            image(
                "node",
                "18",
                "/images/node18.ext4",
                now - Duration::days(10),
            ),
            image(
                "node",
                "20",
                "/images/node20.ext4",
                now - Duration::days(10),
            ),
            image(
                "busybox",
                "latest",
                "/images/busybox.ext4",
                now - Duration::days(1),
            ),
        ];
        let protected = HashSet::from(["/images/node20.ext4".to_string()]);

        let selected =
            select_gc_candidates(&images, &protected, now, Duration::days(7), Some("node:*"));

        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].label(), "node:18");
    }

    #[test]
    fn hibernated_vms_and_snapshots_protect_their_base_rootfs() {
        let now = Timestamp::now();
        let vm = |status: VmStatus, rootfs: &str| VmRecord {
            id: uuid::Uuid::new_v4(),
            host_id: "host-a".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: None,
            status,
            revision: 1,
            startup_path: None,
            memory_mib: 256,
            vcpus: 1,
            kernel_path: "kernel".into(),
            rootfs_path: Some(rootfs.into()),
            rootfs_read_only: true,
            cmdline: "console=ttyS0".into(),
            runtime_layout: None,
            socket_path: None,
            pid: None,
            created_at: now,
            updated_at: now,
        };
        let vms = vec![
            vm(VmStatus::Running, "/images/running.ext4"),
            vm(VmStatus::Hibernated, "/images/hibernated.ext4"),
            vm(VmStatus::Stopped, "/images/stopped.ext4"),
            vm(VmStatus::Error, "/images/error.ext4"),
        ];
        let snapshot = SnapshotRecord {
            snapshot_id: uuid::Uuid::new_v4(),
            path: "/snapshots/vm.snap".into(),
            overlay_path: Some("/snapshots/vm.overlay".into()),
            host_id: "host-a".into(),
            owner_key: Some("tenant-a".into()),
            api_key_id: None,
            vm_id: vms[2].id,
            ephemeral_owner_vm_id: None,
            memory_mib: Some(256),
            vcpus: Some(1),
            kernel_path: Some("kernel".into()),
            rootfs_path: Some("/images/snapshotted.ext4".into()),
            rootfs_read_only: Some(true),
            cmdline: Some("console=ttyS0".into()),
            content_digest: None,
            size_bytes: None,
            allocated_bytes: None,
            created_at: now,
        };
        let rootless_snapshot = SnapshotRecord {
            rootfs_path: None,
            ..snapshot.clone()
        };

        let protected = record_rootfs_paths(&vms, &[snapshot, rootless_snapshot]);

        assert_eq!(
            protected,
            HashSet::from([
                "/images/running.ext4".to_string(),
                "/images/hibernated.ext4".to_string(),
                "/images/snapshotted.ext4".to_string(),
            ])
        );
    }

    trait ImageRecordExt {
        fn label(&self) -> String;
    }

    impl ImageRecordExt for ImageRecord {
        fn label(&self) -> String {
            format!("{}:{}", self.name, self.tag)
        }
    }
}
