use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ipnet::{IpNet, Ipv4Net};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;
use tarit_types::{OrchError, Timestamp};
use uuid::Uuid;

/// One warm-pool VM class: a (vcpus, memory) shape kept pre-booted and ready.
#[derive(Debug, Clone)]
pub struct WarmClass {
    pub vcpus: u8,
    pub memory_mib: u64,
    /// Emergency minimum; refill is urgent below this depth.
    pub hard_floor: usize,
    /// Refill starts only when depth falls below this watermark.
    pub low_watermark: usize,
    /// How many idle VMs of this class to keep ready.
    pub target: usize,
    /// Safety ceiling; refill never intentionally grows past this depth.
    pub high_watermark: usize,
    /// Restore replenishment from a golden pre-booted snapshot instead of
    /// cold-booting every warm VM.
    pub restore: bool,
    /// Rootfs for this class; falls back to the host default when unset.
    pub rootfs: Option<PathBuf>,
    /// Registered image reference (`name[:tag]`) to resolve before warm refill.
    pub image: Option<String>,
    /// Command the golden VM runs before its snapshot, so every clone starts
    /// with what it read in the page cache. Without one the golden runs
    /// `true`, which warms the shell every command starts through.
    pub prewarm: Option<String>,
    /// Egress allowlist this class's waiting VMs have in force, normalized,
    /// addresses only. Empty is deny all. Not part of what a create is matched
    /// by: one that asks for anything else has it replaced before it gets the
    /// VM (`VmmSupervisor::fit_warm_egress`).
    pub egress: Vec<String>,
    /// Pool a restored VM only after the guest's post-fork hook succeeded, even
    /// where the node does not require one. Like `egress`, not part of what a
    /// create is matched by.
    pub require_post_fork_hook: bool,
    /// Pool a restored VM only with the text its hook left for the create that
    /// gets the VM (`crate::handover`).
    pub handover: bool,
}

impl WarmClass {
    /// A restore class for VMs of this shape, as taritd adds for shapes that
    /// creates ask for. Watermarks derive from `target`.
    pub fn learned(
        vcpus: u8,
        memory_mib: u64,
        rootfs: Option<PathBuf>,
        target: usize,
        prewarm: Option<String>,
    ) -> Self {
        let (hard_floor, low_watermark, high_watermark) = derive_watermarks(target);
        Self {
            vcpus,
            memory_mib,
            hard_floor,
            low_watermark,
            target,
            high_watermark,
            restore: true,
            rootfs,
            image: None,
            prewarm,
            egress: Vec::new(),
            require_post_fork_hook: false,
            handover: false,
        }
    }

    fn from_spec(spec: WarmClassSpec) -> Result<Self> {
        let (default_hard_floor, default_low_watermark, default_high_watermark) =
            derive_watermarks(spec.target);
        let class = Self {
            vcpus: spec.vcpus,
            memory_mib: spec.memory_mib,
            hard_floor: spec.hard_floor.unwrap_or(default_hard_floor),
            low_watermark: spec.low_watermark.unwrap_or(default_low_watermark),
            target: spec.target,
            high_watermark: spec.high_watermark.unwrap_or(default_high_watermark),
            restore: spec.restore,
            rootfs: spec.rootfs,
            image: spec.image,
            prewarm: spec.prewarm,
            egress: normalize_class_egress(&spec.egress).with_context(|| {
                format!(
                    "egress of the warm-pool class for {} vCPU/{} MiB",
                    spec.vcpus, spec.memory_mib
                )
            })?,
            require_post_fork_hook: spec.require_post_fork_hook,
            handover: spec.handover,
        };
        class.validate_watermarks()?;
        class.validate_image_rootfs()?;
        class.validate_hook()?;
        Ok(class)
    }

    fn validate_watermarks(&self) -> Result<()> {
        if self.hard_floor <= self.low_watermark
            && self.low_watermark <= self.target
            && self.target <= self.high_watermark
        {
            return Ok(());
        }
        bail!(
            "warm-pool watermarks for {} vCPU/{} MiB must satisfy hard_floor <= low_watermark <= target <= high_watermark (got {} <= {} <= {} <= {})",
            self.vcpus,
            self.memory_mib,
            self.hard_floor,
            self.low_watermark,
            self.target,
            self.high_watermark
        );
    }

    fn validate_image_rootfs(&self) -> Result<()> {
        if self.image.is_some() && self.rootfs.is_some() {
            bail!(
                "warm-pool class for {} vCPU/{} MiB cannot set both image and rootfs",
                self.vcpus,
                self.memory_mib
            );
        }
        Ok(())
    }

    /// The hook runs when a VM is restored. A class that boots each VM would
    /// promise a hook that never ran.
    fn validate_hook(&self) -> Result<()> {
        if self.require_post_fork_hook && !self.restore {
            bail!(
                "warm-pool class for {} vCPU/{} MiB cannot set require_post_fork_hook with restore = false: the hook runs only in restored VMs",
                self.vcpus,
                self.memory_mib
            );
        }
        if self.handover && !self.require_post_fork_hook {
            bail!(
                "warm-pool class for {} vCPU/{} MiB cannot set handover without require_post_fork_hook = true: the hook writes the handover",
                self.vcpus,
                self.memory_mib
            );
        }
        Ok(())
    }

    pub fn refill_needed(&self, depth: usize) -> usize {
        refill_needed_for_depth(
            depth,
            self.hard_floor,
            self.low_watermark,
            self.target,
            self.high_watermark,
        )
    }

    /// How many VMs a replenisher round should start. A refill starts once
    /// depth falls below the low watermark and continues across rounds until
    /// the pool is back at target; `filling` carries that between rounds.
    /// Rounds start a bounded number of VMs each, so without it a refill
    /// stopped as soon as it crossed the low watermark.
    pub fn refill_round(&self, depth: usize, filling: &mut bool) -> usize {
        let target = self.target.min(self.high_watermark);
        if depth < self.low_watermark {
            *filling = true;
        }
        if depth >= target {
            *filling = false;
        }
        if *filling {
            target - depth
        } else {
            0
        }
    }
}

/// The allowlist of a warm-pool class, validated as a create's is. Host names
/// are refused: taritd keeps their addresses current through the policy of the
/// tenant that owns the VM, and a waiting VM has neither.
fn normalize_class_egress(entries: &[String]) -> Result<Vec<String>> {
    let allowlist = crate::egress_names::normalize_declared(entries)?;
    if let Some(name) = crate::egress_names::domain_rules(&allowlist).first() {
        bail!(
            "{:?} is a host name; a warm-pool class takes IPv4 addresses and CIDRs only",
            name.name
        );
    }
    Ok(allowlist)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefillCgroupConfig {
    /// Absolute cgroup v2 path that receives refill VMM children. Unset disables
    /// cgroup placement so non-cgroup hosts keep working.
    pub path: Option<PathBuf>,
    /// cgroup v2 cpu.weight value for refill children. Default cgroup weight is
    /// 100; the default here is intentionally low so live work wins contention.
    pub cpu_weight: u64,
}

impl Default for RefillCgroupConfig {
    fn default() -> Self {
        Self {
            path: None,
            cpu_weight: 10,
        }
    }
}

/// Warm-pool policy: keep a buffer of pre-booted VMs so create() can hand one
/// out instantly instead of paying cold-boot latency, replenishing in the
/// background and cold-starting when the take rate outpaces replenishment.
#[derive(Debug, Clone)]
pub struct WarmPoolConfig {
    pub enabled: bool,
    /// CPU overcommit ratio (e.g. 4.0 = 400%): informs the effective vCPU
    /// ceiling used for placement when not pinned by TARIT_MAX_VCPUS.
    pub cpu_overcommit: f64,
    /// Max warm VMs to spawn concurrently while replenishing.
    pub replenish_concurrency: usize,
    /// Also run a class's prewarm command in each clone before it is parked.
    /// The golden's run leaves the command's files in the clone's page cache,
    /// but the clone still faults every page in on first use. Off by default:
    /// the command must be safe to run again in a guest that has run it.
    pub prewarm_clones: bool,
    /// Optional low-priority cgroup for background refill VMM children.
    pub refill_cgroup: RefillCgroupConfig,
    pub classes: Vec<WarmClass>,
    /// Classes taritd adds on its own for shapes that creates ask for.
    pub learn: LearnedWarmConfig,
}

/// How taritd keeps warm VMs for images and shapes no configured class
/// covers: each registered image, and each shape creates ask for, gets a
/// golden snapshot and a pool of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedWarmConfig {
    /// Most learned classes kept at once; 0 turns learning off.
    pub max_classes: usize,
    /// Warm VMs kept ready for each learned class.
    pub target: usize,
    /// A learned class nobody asks for this long is retired.
    pub idle: Duration,
}

impl Default for LearnedWarmConfig {
    fn default() -> Self {
        Self {
            max_classes: 4,
            target: 8,
            idle: Duration::from_secs(30 * 60),
        }
    }
}

impl Default for WarmPoolConfig {
    fn default() -> Self {
        // On by default: one class of 1 vCPU / 256 MiB clones restored from a
        // golden snapshot, with 400% CPU overcommit.
        Self {
            enabled: true,
            cpu_overcommit: 4.0,
            replenish_concurrency: 4,
            prewarm_clones: false,
            refill_cgroup: RefillCgroupConfig::default(),
            classes: vec![WarmClassSpec::default_class()
                .finish()
                .expect("default warm-pool watermarks are valid")],
            learn: LearnedWarmConfig::default(),
        }
    }
}

impl WarmPoolConfig {
    pub fn total_target(&self) -> usize {
        self.classes.iter().map(|c| c.target).sum()
    }
}

fn derive_watermarks(target: usize) -> (usize, usize, usize) {
    if target == 0 {
        return (0, 0, 0);
    }
    let buffer = (target / 4).max(1);
    let low_watermark = target.saturating_sub(buffer).max(1);
    let hard_floor = low_watermark.saturating_sub(buffer);
    let high_watermark = target.saturating_add(buffer);
    (hard_floor, low_watermark, high_watermark)
}

pub(crate) fn refill_needed_for_depth(
    depth: usize,
    hard_floor: usize,
    low_watermark: usize,
    target: usize,
    high_watermark: usize,
) -> usize {
    debug_assert!(hard_floor <= low_watermark);
    debug_assert!(low_watermark <= target);
    debug_assert!(target <= high_watermark);
    if depth < low_watermark {
        target.min(high_watermark).saturating_sub(depth)
    } else {
        0
    }
}

/// Fleet autoscaling policy. A single leader-elected node runs the control loop
/// and actuates scaling through a pluggable provider command (per-cloud logic
/// lives in that script/webhook), so taritd stays cloud-SDK-free.
#[derive(Debug, Clone)]
pub struct AutoscaleConfig {
    pub enabled: bool,
    pub min_nodes: usize,
    pub max_nodes: usize,
    /// Scale OUT when the cluster's aggregate free vCPUs drop below this.
    pub scale_out_free_vcpus: u64,
    /// Scale IN when aggregate free vCPUs stay above this for the cooldown.
    pub scale_in_free_vcpus: u64,
    /// Command that actuates scaling; receives a JSON decision as argv[1].
    /// `None` = log-only (noop). This is the cross-cloud seam (EC2 ASG / GCP
    /// MIG / Terraform live behind it).
    pub provider_cmd: Option<String>,
}

impl Default for AutoscaleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_nodes: 1,
            max_nodes: 10,
            scale_out_free_vcpus: 2,
            scale_in_free_vcpus: 64,
            provider_cmd: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApiRole {
    Admin,
    User,
    /// A trusted backend acting for one tenant per request. The key's
    /// configured tenant is a namespace: each request names a tenant inside it
    /// in `X-Tarit-On-Behalf-Of` and is then checked exactly like that
    /// tenant's own non-admin key. It never has admin rights.
    Service,
}

impl ApiRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::User => "user",
            Self::Service => "service",
        }
    }
}

impl FromStr for ApiRole {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok(Self::Admin),
            "user" => Ok(Self::User),
            "service" => Ok(Self::Service),
            _ => bail!("API key role must be 'admin', 'user' or 'service'"),
        }
    }
}

/// Request header with which a service key names the tenant it acts for.
pub const ON_BEHALF_OF_HEADER: &str = "x-tarit-on-behalf-of";

/// Longest tenant id, in bytes, a service key may assert. Configured tenants
/// are operator-chosen, but an asserted one is client-chosen and ends up in
/// bounded places: private-share tokens (claims JSON of at most 177 bytes plus
/// the id, base64url, plus a 43-byte signature, within the 4,096-byte token
/// limit: up to 2,862 bytes), and fleet PostgreSQL B-tree entries (at most
/// 2,704 bytes each), such as `(api_key_id, created_at)` with an api_key_id of
/// `service:<64 hex>/<tenant>` or `(owner_key, name)` with a 128-byte name:
/// roughly 2,550 bytes. 256 stays an order of magnitude below all of them.
pub const MAX_ASSERTED_TENANT_LEN: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiIdentity {
    pub tenant: String,
    pub role: ApiRole,
    pub max_vms: Option<usize>,
    /// Stable, non-secret id of the API key (hex of its hash). Used to attribute
    /// usage stats and audit events to the key that acted.
    pub api_key_id: String,
}

impl ApiIdentity {
    pub fn is_admin(&self) -> bool {
        self.role == ApiRole::Admin
    }

    pub fn is_service(&self) -> bool {
        self.role == ApiRole::Service
    }
}

#[derive(Clone)]
struct ApiKeyEntry {
    key_hash: [u8; 32],
    identity: ApiIdentity,
}

#[derive(Clone, Default)]
pub struct ApiKeyRegistry {
    entries: Vec<ApiKeyEntry>,
    /// Whether tenants acting through a service key may use native shells:
    /// `/v1/execute*`, PTY sessions, SSH key registration and the SSH
    /// gateway. Env TARIT_SERVICE_SHELL_ACCESS; default false.
    service_shell_access: bool,
}

impl fmt::Debug for ApiKeyRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyRegistry")
            .field("keys", &self.entries.len())
            .finish()
    }
}

impl ApiKeyRegistry {
    pub fn from_plaintext_entries(
        entries: impl IntoIterator<Item = (String, String, ApiRole, usize)>,
    ) -> Result<Self> {
        let mut registry = Self::default();
        for (key, tenant, role, max_vms) in entries {
            registry.push_plaintext_key(&key, tenant, role, max_vms)?;
        }
        if registry.entries.is_empty() {
            bail!("at least one API key must be configured");
        }
        registry.validate_service_namespaces()?;
        Ok(registry)
    }

    pub(crate) fn with_service_shell_access(mut self, allowed: bool) -> Self {
        self.service_shell_access = allowed;
        self
    }

    pub(crate) fn tenants(&self) -> impl Iterator<Item = &str> {
        self.entries
            .iter()
            .map(|entry| entry.identity.tenant.as_str())
    }

    pub fn resolve(&self, provided_key: &str) -> Option<ApiIdentity> {
        let provided_hash = hash_api_key(provided_key);
        let mut found = None;
        for entry in &self.entries {
            if constant_time_eq(&provided_hash, &entry.key_hash) {
                found = Some(entry.identity.clone());
            }
        }
        found
    }

    /// Resolve the identity a request acts as. Admin and user keys act as
    /// themselves regardless of the assertion header. A service key must name
    /// exactly one tenant inside its namespace and then acts as that tenant
    /// with the service role, the tenant quota, and
    /// a key id scoped to that tenant for usage and audit.
    pub fn resolve_acting(
        &self,
        provided_key: &str,
        on_behalf_of: &[&[u8]],
    ) -> Result<ApiIdentity, OrchError> {
        let identity = self.resolve(provided_key).ok_or(OrchError::Unauthorized)?;
        if identity.role != ApiRole::Service {
            return Ok(identity);
        }
        let tenant = match on_behalf_of {
            [] => {
                return Err(OrchError::Forbidden(format!(
                    "a service key must name a tenant in {ON_BEHALF_OF_HEADER}"
                )))
            }
            [value] => std::str::from_utf8(value)
                .ok()
                .filter(|tenant| tenant.len() <= MAX_ASSERTED_TENANT_LEN)
                .filter(|tenant| validate_tenant_id(tenant).is_ok())
                .ok_or_else(|| {
                    OrchError::BadRequest(format!("{ON_BEHALF_OF_HEADER} is not a valid tenant id"))
                })?,
            _ => {
                return Err(OrchError::BadRequest(format!(
                    "{ON_BEHALF_OF_HEADER} must be sent once"
                )))
            }
        };
        if namespace_member(&identity.tenant, tenant).is_none() {
            return Err(OrchError::Forbidden(format!(
                "tenant is outside this service key's namespace '{}.'",
                identity.tenant
            )));
        }
        Ok(ApiIdentity {
            max_vms: self.delegated_max_vms(&identity, tenant),
            api_key_id: format!("service:{}/{tenant}", identity.api_key_id),
            tenant: tenant.to_string(),
            ..identity
        })
    }

    /// Direct keys for one tenant may have different limits. Delegation
    /// uses the tightest configured tenant quota. An unprovisioned tenant
    /// inherits the service credential's limit.
    fn delegated_max_vms(&self, service: &ApiIdentity, tenant: &str) -> Option<usize> {
        self.entries
            .iter()
            .map(|entry| &entry.identity)
            .filter(|key| key.role == ApiRole::User && key.tenant == tenant)
            .min_by_key(|key| key.max_vms.unwrap_or(usize::MAX))
            .map_or(service.max_vms, |key| key.max_vms)
    }

    /// The VM limit this node's own keys give an identity another worker
    /// authenticated and signed: that of the key its id names, for its
    /// tenant and role, as `resolve_acting` would give it here. `None` when
    /// this node does not have that key.
    pub(crate) fn configured_max_vms(&self, identity: &ApiIdentity) -> Option<Option<usize>> {
        let keys = || self.entries.iter().map(|entry| &entry.identity);
        let Some(delegated) = identity.api_key_id.strip_prefix("service:") else {
            return keys()
                .find(|key| {
                    key.api_key_id == identity.api_key_id
                        && key.tenant == identity.tenant
                        && key.role == identity.role
                        && key.role != ApiRole::Service
                })
                .map(|key| key.max_vms);
        };
        let (service_key_id, tenant) = delegated.split_once('/')?;
        if identity.role != ApiRole::Service || tenant != identity.tenant {
            return None;
        }
        let service = keys().find(|key| {
            key.role == ApiRole::Service
                && key.api_key_id == service_key_id
                && namespace_member(&key.tenant, tenant).is_some()
        })?;
        Some(self.delegated_max_vms(service, tenant))
    }

    /// The service namespace a tenant belongs to, if any.
    pub(crate) fn service_namespace(&self, tenant: &str) -> Option<&str> {
        self.entries
            .iter()
            .filter(|entry| entry.identity.role == ApiRole::Service)
            .map(|entry| entry.identity.tenant.as_str())
            .find(|namespace| namespace_member(namespace, tenant).is_some())
    }

    /// Refuse native shell entry points (exec, PTY, SSH key registration) to
    /// a service-asserted identity unless the operator enabled them.
    pub(crate) fn ensure_native_shell(&self, identity: &ApiIdentity) -> Result<(), OrchError> {
        if identity.is_service() && !self.service_shell_access {
            return Err(OrchError::Forbidden(
                "native exec, PTY and SSH are disabled for service tenants".into(),
            ));
        }
        Ok(())
    }

    /// Whether `owner`'s VM, attributed to `vm_key_id`, is reached through a
    /// service key: the owner lies in a service namespace, or the VM was
    /// created by a service request.
    pub(crate) fn involves_service(&self, owner: &str, vm_key_id: Option<&str>) -> bool {
        // The persisted attribution also covers VMs created before service
        // key removal, or routed to a gateway without the creating key.
        self.service_namespace(owner).is_some()
            || vm_key_id.is_some_and(|id| id.starts_with("service:"))
    }

    /// Whether the SSH gateway may serve a VM owned by `owner`.
    pub(crate) fn native_shell_allowed_for_owner(
        &self,
        owner: &str,
        vm_key_id: Option<&str>,
    ) -> bool {
        // A tenant with its own user key can already exec and open PTYs on
        // every VM it owns, so its VMs stay reachable unless a service request
        // created them.
        self.service_shell_access
            || !self.involves_service(owner, vm_key_id)
            || (!vm_key_id.is_some_and(|id| id.starts_with("service:"))
                && self.entries.iter().any(|entry| {
                    entry.identity.role == ApiRole::User && entry.identity.tenant == owner
                }))
    }

    /// Keep admin tenants and other services outside the delegation boundary.
    fn validate_service_namespaces(&self) -> Result<()> {
        for service in self
            .entries
            .iter()
            .filter(|entry| entry.identity.role == ApiRole::Service)
        {
            let namespace = service.identity.tenant.as_str();
            for other in &self.entries {
                let tenant = other.identity.tenant.as_str();
                let inside = namespace_member(namespace, tenant).is_some();
                if other.identity.role == ApiRole::Service {
                    if inside || namespace_member(tenant, namespace).is_some() {
                        bail!("service key namespaces '{namespace}' and '{tenant}' must not nest");
                    }
                } else if tenant == namespace || (inside && other.identity.is_admin()) {
                    bail!(
                        "API key tenant '{tenant}' lies inside service key namespace '{namespace}'"
                    );
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn push_plaintext_key(
        &mut self,
        key: &str,
        tenant: String,
        role: ApiRole,
        max_vms: usize,
    ) -> Result<()> {
        if key.is_empty() {
            bail!("API keys must not be empty");
        }
        validate_tenant_id(&tenant)?;
        let key_hash = hash_api_key(key);
        if self
            .entries
            .iter()
            .any(|entry| constant_time_eq(&key_hash, &entry.key_hash))
        {
            bail!("duplicate API key configured");
        }
        self.entries.push(ApiKeyEntry {
            key_hash,
            identity: ApiIdentity {
                tenant,
                role,
                max_vms: quota_from_config(max_vms),
                api_key_id: hex_key_id(&key_hash),
            },
        });
        Ok(())
    }
}

/// TOML shape for the optional on-disk config file (see `WarmPoolConfig`).
#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    #[serde(default)]
    warm_pool: Option<WarmPoolFile>,
    #[serde(default)]
    api_keys: HashMap<String, ApiKeyFile>,
}

#[derive(Debug, Deserialize)]
struct ApiKeyFile {
    tenant: String,
    role: ApiRole,
    #[serde(default)]
    max_vms: usize,
}

#[derive(Debug, Deserialize)]
struct WarmPoolFile {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    cpu_overcommit: Option<f64>,
    #[serde(default)]
    replenish_concurrency: Option<usize>,
    #[serde(default)]
    prewarm_clones: Option<bool>,
    #[serde(default)]
    refill_cgroup: Option<String>,
    #[serde(default)]
    refill_cpu_weight: Option<u64>,
    #[serde(default)]
    learn_classes: Option<usize>,
    #[serde(default)]
    learn_target: Option<usize>,
    #[serde(default)]
    learn_idle_secs: Option<u64>,
    #[serde(default)]
    class: Vec<WarmClassFile>,
}

#[derive(Debug, Deserialize)]
struct WarmClassFile {
    vcpus: u8,
    memory_mib: u64,
    target: usize,
    #[serde(default)]
    hard_floor: Option<usize>,
    #[serde(default)]
    low_watermark: Option<usize>,
    #[serde(default)]
    high_watermark: Option<usize>,
    #[serde(default)]
    restore: Option<bool>,
    #[serde(default)]
    rootfs: Option<String>,
    #[serde(default)]
    image: Option<String>,
    #[serde(default)]
    prewarm: Option<String>,
    #[serde(default)]
    egress: Vec<String>,
    #[serde(default)]
    require_post_fork_hook: bool,
    #[serde(default)]
    handover: bool,
}

/// Another node may answer a create, and nodes do not send each other the text.
fn refuse_handover_in_fleet(warm_pool: &WarmPoolConfig, fleet: bool) -> Result<()> {
    if fleet && warm_pool.classes.iter().any(|class| class.handover) {
        bail!("handover = true of a warm-pool class is not supported in a fleet: remove it or TARIT_DATABASE_URL");
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct WarmClassSpec {
    vcpus: u8,
    memory_mib: u64,
    target: usize,
    hard_floor: Option<usize>,
    low_watermark: Option<usize>,
    high_watermark: Option<usize>,
    restore: bool,
    rootfs: Option<PathBuf>,
    image: Option<String>,
    prewarm: Option<String>,
    egress: Vec<String>,
    require_post_fork_hook: bool,
    handover: bool,
}

impl WarmClassSpec {
    fn default_class() -> Self {
        Self {
            vcpus: 1,
            memory_mib: 256,
            target: 8,
            hard_floor: None,
            low_watermark: None,
            high_watermark: None,
            restore: true,
            rootfs: None,
            image: None,
            prewarm: None,
            egress: Vec::new(),
            require_post_fork_hook: false,
            handover: false,
        }
    }

    fn from_file(file: &WarmClassFile) -> Self {
        Self {
            vcpus: file.vcpus,
            memory_mib: file.memory_mib,
            target: file.target,
            hard_floor: file.hard_floor,
            low_watermark: file.low_watermark,
            high_watermark: file.high_watermark,
            restore: file.restore.unwrap_or(true),
            rootfs: file.rootfs.as_ref().map(|s| expand_path(s)),
            image: file.image.clone(),
            prewarm: file.prewarm.clone(),
            egress: file.egress.clone(),
            require_post_fork_hook: file.require_post_fork_hook,
            handover: file.handover,
        }
    }

    fn finish(self) -> Result<WarmClass> {
        WarmClass::from_spec(self)
    }
}

#[derive(Debug, Clone)]
struct WarmPoolDraft {
    enabled: bool,
    cpu_overcommit: f64,
    replenish_concurrency: usize,
    prewarm_clones: bool,
    refill_cgroup: RefillCgroupConfig,
    classes: Vec<WarmClassSpec>,
    learn: LearnedWarmConfig,
}

impl Default for WarmPoolDraft {
    fn default() -> Self {
        Self {
            enabled: true,
            cpu_overcommit: 4.0,
            replenish_concurrency: 4,
            prewarm_clones: false,
            refill_cgroup: RefillCgroupConfig::default(),
            classes: vec![WarmClassSpec::default_class()],
            learn: LearnedWarmConfig::default(),
        }
    }
}

impl WarmPoolDraft {
    fn finish(self) -> Result<WarmPoolConfig> {
        let classes = self
            .classes
            .into_iter()
            .map(WarmClassSpec::finish)
            .collect::<Result<Vec<_>>>()?;
        Ok(WarmPoolConfig {
            enabled: self.enabled,
            cpu_overcommit: self.cpu_overcommit,
            replenish_concurrency: self.replenish_concurrency,
            prewarm_clones: self.prewarm_clones,
            refill_cgroup: self.refill_cgroup,
            classes,
            learn: self.learn,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmJailConfig {
    /// Parent directory for per-VM jail roots.
    pub base_dir: PathBuf,
    /// First non-root uid reserved for per-VM jail identities.
    pub uid_base: u32,
    /// First non-root gid reserved for per-VM jail identities.
    pub gid_base: u32,
    /// Number of unique uid/gid pairs available.
    pub id_count: u32,
    /// Versioned jail profile whose supported namespace set is explicit.
    pub profile: String,
    /// Per-thread seccomp is mandatory for jailed production VMMs.
    pub seccomp: bool,
    /// Run the VMM child as PID 1 in a dedicated PID namespace.
    pub pid_namespace: bool,
    /// Run the VMM process in a dedicated empty network namespace.
    pub network_namespace: bool,
}

pub const SUPPORTED_VM_JAIL_PROFILE: &str = "chroot-mount-uts-ipc-v1";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmIoQuotaConfig {
    pub read_bps_max: Option<u64>,
    pub write_bps_max: Option<u64>,
    pub read_iops_max: Option<u64>,
    pub write_iops_max: Option<u64>,
}

impl VmIoQuotaConfig {
    pub fn is_configured(&self) -> bool {
        self.read_bps_max.is_some()
            || self.write_bps_max.is_some()
            || self.read_iops_max.is_some()
            || self.write_iops_max.is_some()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VmNetQuotaConfig {
    pub ingress_bps_max: Option<u64>,
    pub egress_bps_max: Option<u64>,
}

impl VmNetQuotaConfig {
    pub fn is_configured(&self) -> bool {
        self.ingress_bps_max.is_some() || self.egress_bps_max.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskPressureConfig {
    /// Filesystem-used byte watermark that enters pressure.
    pub bytes_high: Option<u64>,
    /// Filesystem-used byte watermark below which pressure clears.
    pub bytes_low: Option<u64>,
    /// Filesystem-used inode watermark that enters pressure.
    pub inodes_high: Option<u64>,
    /// Filesystem-used inode watermark below which pressure clears.
    pub inodes_low: Option<u64>,
    pub sweep_interval_secs: u64,
    pub artifact_min_age_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTlsConfig {
    pub certificate_chain: PathBuf,
    pub private_key: PathBuf,
    /// PEM bundle of trusted peer certificate authorities. Multiple active CA
    /// certificates permit a bounded overlap window during rotation.
    pub client_ca_bundle: PathBuf,
}

impl Default for DiskPressureConfig {
    fn default() -> Self {
        Self {
            bytes_high: None,
            bytes_low: None,
            inodes_high: None,
            inodes_low: None,
            sweep_interval_secs: 30,
            artifact_min_age_secs: 300,
        }
    }
}

impl DiskPressureConfig {
    pub fn is_configured(&self) -> bool {
        self.bytes_high.is_some() || self.inodes_high.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedBlockProviderKind {
    NfsV4_1,
}

impl SharedBlockProviderKind {
    pub fn provider_name(self) -> &'static str {
        match self {
            Self::NfsV4_1 => "nfs_v4_1_block",
        }
    }
}

#[derive(Clone)]
pub struct SharedBlockConfig {
    pub kind: SharedBlockProviderKind,
    pub security: tarit_volume::NfsSecurityFlavor,
    pub endpoint: String,
    pub export: String,
    pub mount_root: PathBuf,
    pub max_size_bytes: u64,
    pub operation_timeout_ms: u64,
}

impl fmt::Debug for SharedBlockConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SharedBlockConfig")
            .field("kind", &self.kind)
            .field("security", &self.security)
            .field("endpoint", &"[REDACTED]")
            .field("export", &"[REDACTED]")
            .field("mount_root", &self.mount_root)
            .field("max_size_bytes", &self.max_size_bytes)
            .field("operation_timeout_ms", &self.operation_timeout_ms)
            .finish()
    }
}

#[derive(Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub api_keys: ApiKeyRegistry,
    pub host_id: String,
    /// Random per-process boot identity used to fence stale peer requests.
    pub host_session_id: Uuid,
    pub vmm_bin: PathBuf,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub socket_dir: PathBuf,
    pub db_path: PathBuf,
    /// Persistent per-VM network slot state. Env TARIT_NET_STATE; defaults next
    /// to TARIT_DB so restarts recover tap/IP ownership before allocating.
    pub net_state_path: PathBuf,
    pub images_dir: PathBuf,
    /// Optional shared NFS-backed raw block provider. Endpoint and export are
    /// private host configuration and never enter public volume records.
    pub shared_block: Option<SharedBlockConfig>,
    /// Immutable OCI admission and signature policy captured at startup.
    pub image_admission_policy: crate::image::ImageAdmissionPolicy,
    /// Max concurrent sandboxes on this host (placement guard).
    pub max_vms: usize,
    pub max_vcpus: u64,
    pub max_memory_mib: u64,
    pub peer_secret: String,
    /// Dedicated internal RPC listener. Internal routes are never installed on
    /// the public control listener.
    pub peer_listen: Option<SocketAddr>,
    pub peer_tls: Option<PeerTlsConfig>,
    /// Optional Postgres URL for global fleet sync (`tokio-postgres`, MIT/Apache-2.0).
    pub database_url: Option<String>,
    /// HTTPS origin advertised to fleet peers. Plain HTTP is available only
    /// through the explicit development escape hatch below.
    pub rpc_addr: String,
    /// Explicit development escape hatch for plaintext peer RPC. Fleet mode is
    /// HTTPS-only by default because signed caller identity and request metadata
    /// otherwise cross the network in cleartext. The shared key itself is never
    /// transmitted.
    pub allow_insecure_peer_http: bool,
    /// Provision per-VM host networking (tap + /30 + NAT). Requires
    /// CAP_NET_ADMIN (run taritd as root). Off by default.
    pub enable_net: bool,
    /// Resolvers given to networked guests (`TARIT_GUEST_DNS`), at boot and
    /// whenever a restored or forked guest's network is repaired. Egress to
    /// them still needs an allowlist entry like any other destination.
    pub guest_dns: Vec<String>,
    /// Infrastructure ranges no guest may reach (`TARIT_DENY_EGRESS_CIDRS`):
    /// the worker VNet, peered networks, management and storage endpoints.
    /// Every TAP drops them, with the built-in guards, before routing or DNAT
    /// and whatever the VM's egress allowlist says.
    pub deny_egress_cidrs: Vec<Ipv4Net>,
    /// Named egress exits (`TARIT_EGRESS_EXITS`, `name=address,...`): extra
    /// IPv4 addresses on the uplink that a VM's traffic can leave from.
    pub egress_exits: std::collections::BTreeMap<String, std::net::Ipv4Addr>,
    /// Request read-only guest mount semantics (`ro` kernel cmdline). The host
    /// always opens the base image immutably and gives each VM a private CoW
    /// overlay, regardless of this setting. Env TARIT_ROOTFS_READONLY.
    pub rootfs_read_only: bool,
    /// Fail restore if the guest cannot confirm running its post-fork hook.
    pub require_post_fork_hook: bool,
    /// Expose raw tenant names and VM ids as labels on the authenticated
    /// `/metrics` endpoint. Off by default: tenant and vm_id labels are replaced
    /// with a stable short hash so scraping cannot enumerate tenant or VM
    /// identities. Only enable this when `/metrics` is bound to a trusted
    /// private network. Env TARIT_METRICS_EXPOSE_TENANT_LABELS.
    pub metrics_expose_tenant_labels: bool,
    /// Public API load-shedding and request envelope limits.
    pub api_max_in_flight: usize,
    pub(crate) async_execution_limits: AsyncExecutionLimits,
    /// Per configured tenant, with a separate shared unauthenticated budget.
    pub api_requests_per_second: u64,
    pub api_request_timeout_ms: u64,
    pub api_max_body_bytes: usize,
    /// Finished output retention; zero retains indefinitely.
    pub execution_retention_hours: u64,
    /// Snapshots (and fork snapshots) captured at once on this host. Each
    /// writes and syncs guest RAM; past this many the device is shared so
    /// thinly that every one of them overruns its live pre-copy budget.
    /// Env TARIT_MAX_CONCURRENT_SNAPSHOTS (default: half the host's CPUs,
    /// at least 2).
    pub max_concurrent_snapshots: usize,
    /// Parent cgroup v2 path under which taritd places a per-VM cgroup for each
    /// `vmm serve` child (memory + PID limits), e.g. `/sys/fs/cgroup/tarit`.
    /// When unset, no per-VM cgroup is applied (host must be cgroup v2 and
    /// taritd must run as root for this to work). Env TARIT_VM_CGROUP_PARENT.
    pub vm_cgroup_parent: Option<String>,
    /// Optional per-VM jail root + uid/gid pool. When set, every VMM is staged
    /// in a private chroot with rewritten in-jail asset and socket paths.
    pub vm_jail: Option<VmJailConfig>,
    /// pids.max for each per-VM cgroup (fork-bomb ceiling). Env
    /// TARIT_VM_CGROUP_PIDS_MAX. Only used when `vm_cgroup_parent` is set.
    pub vm_cgroup_pids_max: u64,
    /// Optional per-VM cgroup v2 block-I/O throttles.
    pub vm_io_quota: VmIoQuotaConfig,
    /// Optional per-VM host TAP shaping limits.
    pub vm_net_quota: VmNetQuotaConfig,
    /// Filesystem pressure admission and owned-artifact GC policy.
    pub disk_pressure: DiskPressureConfig,
    /// Reading and remembering images, kernels and snapshot disks.
    pub(crate) verified_files: crate::verified_files::Settings,
    /// Warm-pool policy (loaded from the optional config file + env).
    pub warm_pool: WarmPoolConfig,
    /// How long a create() waits for a VM slot (warm backfill or a freed cold
    /// slot) before giving up, so bursts past capacity degrade in latency
    /// instead of erroring. Env TARIT_ADMISSION_TIMEOUT_MS.
    pub admission_timeout_ms: u64,
    /// Stop local `vmm serve` children on SIGTERM/SIGINT shutdown. Env
    /// TARIT_REAP_ON_SHUTDOWN; default false with TARIT_PRODUCTION, true
    /// otherwise (see [`default_reap_on_shutdown`]).
    pub reap_on_shutdown: bool,
    /// How long a start waits for running VMs to answer before it takes them
    /// over. Env TARIT_READOPT_MAX_WAIT_SECS; unset does not wait.
    pub(crate) readopt_max_wait: Option<std::time::Duration>,
    /// Topology labels advertised to the fleet for locality-aware placement and
    /// per-region autoscaling. Env TARIT_REGION / TARIT_ZONE / TARIT_CLOUD.
    pub region: String,
    pub zone: String,
    pub cloud: String,
    /// Fleet autoscaling policy (leader-elected; scales cloud instances).
    pub autoscale: AutoscaleConfig,
    /// SSH gateway listener. Disabled by default; enable with
    /// TARIT_SSH_GATEWAY=1.
    pub ssh_gateway_enabled: bool,
    pub ssh_gateway_addr: SocketAddr,
    pub ssh_gateway_host_key_path: PathBuf,
    /// Optional TCP listener for shared VM ports. When present, the normalized
    /// domain and a 32-byte token key are required.
    pub share_listen: Option<SocketAddr>,
    pub share_domain: Option<String>,
    pub share_token_key: Option<[u8; 32]>,
    pub share_token_ttl_secs: u64,
    pub share_connect_timeout_ms: u64,
    pub share_idle_timeout_secs: u64,
    /// Client request headers a private share forwards to the guest. `None`
    /// (TARIT_SHARE_PRIVATE_FORWARD_HEADERS unset) forwards every header except
    /// the gateway's control set, and also drops `Authorization` and `Cookie`
    /// when the share's owner or VM involves a service key; `Some` forwards
    /// exactly the listed headers (still never the control set).
    pub share_private_forward_headers: Option<std::sync::Arc<[axum::http::HeaderName]>>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AsyncExecutionLimits {
    pub(crate) global: usize,
    pub(crate) per_tenant: usize,
    pub(crate) per_vm: usize,
}

impl Default for AsyncExecutionLimits {
    fn default() -> Self {
        Self {
            global: 128,
            per_tenant: 32,
            per_vm: 4,
        }
    }
}

impl AsyncExecutionLimits {
    fn from_env() -> Result<Self> {
        let defaults = Self::default();
        Ok(Self {
            global: env_permit_limit("TARIT_MAX_ASYNC_EXECUTIONS", defaults.global)?,
            per_tenant: env_permit_limit(
                "TARIT_MAX_ASYNC_EXECUTIONS_PER_TENANT",
                defaults.per_tenant,
            )?,
            per_vm: env_permit_limit("TARIT_MAX_ASYNC_EXECUTIONS_PER_VM", defaults.per_vm)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PtyConnectionLimits {
    pub(crate) global: usize,
    pub(crate) per_tenant: usize,
    pub(crate) per_vm: usize,
}

impl Default for PtyConnectionLimits {
    fn default() -> Self {
        Self {
            global: 1_024,
            per_tenant: 128,
            per_vm: 16,
        }
    }
}

impl PtyConnectionLimits {
    pub(crate) fn from_env() -> Result<Self> {
        let defaults = Self::default();
        Self::new(
            env_positive_usize("TARIT_PTY_MAX_ACTIVE_CONNECTIONS", defaults.global)?,
            env_positive_usize(
                "TARIT_PTY_MAX_ACTIVE_CONNECTIONS_PER_TENANT",
                defaults.per_tenant,
            )?,
            env_positive_usize("TARIT_PTY_MAX_ACTIVE_CONNECTIONS_PER_VM", defaults.per_vm)?,
        )
    }

    fn new(global: usize, per_tenant: usize, per_vm: usize) -> Result<Self> {
        if global > tokio::sync::Semaphore::MAX_PERMITS {
            bail!("TARIT_PTY_MAX_ACTIVE_CONNECTIONS exceeds the runtime semaphore capacity");
        }
        if per_tenant >= global {
            bail!(
                "TARIT_PTY_MAX_ACTIVE_CONNECTIONS_PER_TENANT must be less than TARIT_PTY_MAX_ACTIVE_CONNECTIONS"
            );
        }
        if per_vm > per_tenant {
            bail!(
                "TARIT_PTY_MAX_ACTIVE_CONNECTIONS_PER_VM must not exceed TARIT_PTY_MAX_ACTIVE_CONNECTIONS_PER_TENANT"
            );
        }
        Ok(Self {
            global,
            per_tenant,
            per_vm,
        })
    }
}

/// Bounds on guest agent sessions: commands and file transfers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AgentLimits {
    /// Commands and file transfers one VM serves at once.
    pub(crate) sessions_per_vm: usize,
    /// Largest file one upload may write.
    pub(crate) file_max_bytes: u64,
}

impl Default for AgentLimits {
    fn default() -> Self {
        Self {
            sessions_per_vm: 32,
            file_max_bytes: 512 * 1024 * 1024,
        }
    }
}

impl AgentLimits {
    pub(crate) fn from_env() -> Result<Self> {
        let defaults = Self::default();
        Ok(Self {
            sessions_per_vm: env_positive_usize(
                "TARIT_AGENT_SESSIONS_PER_VM",
                defaults.sessions_per_vm,
            )?,
            file_max_bytes: env_positive_u64("TARIT_FILE_MAX_BYTES", defaults.file_max_bytes)?,
        })
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let listen = env::var("TARIT_LISTEN")
            .unwrap_or_else(|_| "0.0.0.0:8080".into())
            .parse::<SocketAddr>()
            .context("TARIT_LISTEN must be a valid socket address")?;

        let file_config = load_file_config()?;
        let api_keys = load_api_keys(file_config.as_ref())?;

        let host_id = env::var("TARIT_HOST_ID").unwrap_or_else(|_| default_hostname());
        let host_session_id = Uuid::new_v4();

        let vmm_bin = expand_path(&env::var("TARIT_VMM_BIN").unwrap_or_else(|_| "vmm".into()));
        let kernel = expand_path(
            &env::var("TARIT_KERNEL").unwrap_or_else(|_| "/tmp/vmlinux.microvm".into()),
        );
        let rootfs = expand_path(
            &env::var("TARIT_ROOTFS").unwrap_or_else(|_| "/tmp/debian-rootfs.ext4".into()),
        );
        let socket_dir = expand_path(
            &env::var("TARIT_SOCKET_DIR").unwrap_or_else(|_| "~/.taritd/sockets".into()),
        );
        let db_path =
            expand_path(&env::var("TARIT_DB").unwrap_or_else(|_| "~/.taritd/fleet.db".into()));
        let net_state_path = env::var("TARIT_NET_STATE")
            .map(|s| expand_path(&s))
            .unwrap_or_else(|_| default_net_state_path(&db_path));
        let images_dir = expand_path(
            &env::var("TARIT_IMAGES_DIR").unwrap_or_else(|_| "~/.taritd/images".into()),
        );
        let shared_block = parse_shared_block_config()?;
        let image_admission_policy = crate::image::ImageAdmissionPolicy::from_env()?;

        let max_vms_env = env_optional_positive_usize("TARIT_MAX_VMS")?;
        let max_vcpus_env = env_optional_positive_u64("TARIT_MAX_VCPUS")?;
        // Without an explicit ceiling, place no more guest memory than the
        // host has: a fixed default admitted 64 GiB on small hosts.
        let max_memory_mib =
            env_positive_u64("TARIT_MAX_MEMORY_MIB", host_memory_mib().unwrap_or(65_536))?;
        let database_url = env::var("TARIT_DATABASE_URL")
            .ok()
            .filter(|s| !s.is_empty());
        let peer_secret =
            load_peer_secret_for_mode(env::var("TARIT_PEER_SECRET").ok(), database_url.is_some())?;
        let rpc_addr = env::var("TARIT_RPC_ADDR")
            .unwrap_or_else(|_| format!("http://{}:{}", listen.ip(), listen.port()));
        let allow_insecure_peer_http = env_bool_checked("TARIT_ALLOW_INSECURE_PEER_HTTP", false)?;
        let production_mode = env_bool_checked("TARIT_PRODUCTION", false)?;
        let peer_listen = env::var("TARIT_PEER_LISTEN")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                value
                    .parse::<SocketAddr>()
                    .context("TARIT_PEER_LISTEN must be a valid socket address")
            })
            .transpose()?;
        let peer_tls = parse_peer_tls_config(
            env::var("TARIT_PEER_TLS_CERT").ok(),
            env::var("TARIT_PEER_TLS_KEY").ok(),
            env::var("TARIT_PEER_TLS_CLIENT_CA").ok(),
        )?;
        validate_peer_listener_config(
            database_url.is_some(),
            production_mode,
            allow_insecure_peer_http,
            peer_listen,
            peer_tls.as_ref(),
        )?;
        validate_rpc_addr(
            &rpc_addr,
            database_url.is_some(),
            allow_insecure_peer_http,
            production_mode,
        )?;
        validate_insecure_peer_http_scope(allow_insecure_peer_http, peer_listen, &rpc_addr)?;

        let enable_net = env_bool_checked("TARIT_ENABLE_NET", false)?;
        let guest_dns = parse_guest_dns(std::env::var("TARIT_GUEST_DNS").ok().as_deref())?;
        if !guest_dns.is_empty() && !enable_net {
            bail!("TARIT_GUEST_DNS requires TARIT_ENABLE_NET=1");
        }
        let deny_egress_cidrs =
            parse_deny_egress_cidrs(std::env::var("TARIT_DENY_EGRESS_CIDRS").ok().as_deref())?;
        if !deny_egress_cidrs.is_empty() && !enable_net {
            bail!("TARIT_DENY_EGRESS_CIDRS requires TARIT_ENABLE_NET=1");
        }
        validate_guest_dns_not_denied(&guest_dns, &deny_egress_cidrs)?;
        let egress_exits = parse_egress_exits(std::env::var("TARIT_EGRESS_EXITS").ok().as_deref())?;
        if !egress_exits.is_empty() && !enable_net {
            bail!("TARIT_EGRESS_EXITS requires TARIT_ENABLE_NET=1");
        }

        let rootfs_read_only = env_bool_checked("TARIT_ROOTFS_READONLY", false)?;

        let metrics_expose_tenant_labels =
            env_bool_checked("TARIT_METRICS_EXPOSE_TENANT_LABELS", false)?;
        let api_max_in_flight = env_permit_limit("TARIT_API_MAX_IN_FLIGHT", 1_024)?;
        let async_execution_limits = AsyncExecutionLimits::from_env()?;
        let api_requests_per_second = env_positive_u64("TARIT_API_REQUESTS_PER_SECOND", 5_000)?;
        let api_request_timeout_ms = env_positive_u64("TARIT_API_REQUEST_TIMEOUT_MS", 180_000)?;
        let execution_retention_hours = env::var("TARIT_EXECUTION_RETENTION_HOURS")
            .ok()
            .map(|value| value.parse::<u64>())
            .transpose()
            .context("TARIT_EXECUTION_RETENTION_HOURS must be a non-negative integer")?
            .unwrap_or(24);
        let api_max_body_bytes = env_positive_usize("TARIT_API_MAX_BODY_BYTES", 1024 * 1024)?;
        let max_concurrent_snapshots = env_positive_usize(
            "TARIT_MAX_CONCURRENT_SNAPSHOTS",
            std::thread::available_parallelism()
                .map(|n| n.get() / 2)
                .unwrap_or(1)
                .max(2),
        )?;

        let vm_cgroup_parent = env::var("TARIT_VM_CGROUP_PARENT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let vm_cgroup_pids_max = env_positive_u64("TARIT_VM_CGROUP_PIDS_MAX", 1024)?;
        let vm_io_quota = VmIoQuotaConfig {
            read_bps_max: env_optional_positive_u64("TARIT_VM_IO_READ_BPS_MAX")?,
            write_bps_max: env_optional_positive_u64("TARIT_VM_IO_WRITE_BPS_MAX")?,
            read_iops_max: env_optional_positive_u64("TARIT_VM_IO_READ_IOPS_MAX")?,
            write_iops_max: env_optional_positive_u64("TARIT_VM_IO_WRITE_IOPS_MAX")?,
        };
        let vm_net_quota = VmNetQuotaConfig {
            ingress_bps_max: env_optional_positive_u64("TARIT_VM_NET_INGRESS_BPS_MAX")?,
            egress_bps_max: env_optional_positive_u64("TARIT_VM_NET_EGRESS_BPS_MAX")?,
        };
        if vm_io_quota.is_configured() && vm_cgroup_parent.is_none() {
            bail!("TARIT_VM_IO_* limits require TARIT_VM_CGROUP_PARENT");
        }
        if vm_net_quota.is_configured() && !enable_net {
            bail!("TARIT_VM_NET_* limits require TARIT_ENABLE_NET=1");
        }
        let disk_pressure = parse_disk_pressure_config()?;

        let warm_pool = load_warm_pool(file_config.as_ref())?;
        if !enable_net && warm_pool.classes.iter().any(|c| !c.egress.is_empty()) {
            bail!("egress of a warm-pool class requires TARIT_ENABLE_NET=1");
        }
        refuse_handover_in_fleet(&warm_pool, database_url.is_some())?;

        let admission_timeout_ms = env_positive_u64("TARIT_ADMISSION_TIMEOUT_MS", 60_000)?;
        let reap_on_shutdown = env_bool_checked(
            "TARIT_REAP_ON_SHUTDOWN",
            default_reap_on_shutdown(production_mode),
        )?;

        // CPU overcommit: unless TARIT_MAX_VCPUS is pinned, derive the vCPU
        // ceiling from this host's cores * overcommit, so the default tracks
        // the machine and "400% overcommit" raises how many VMs we place.
        let max_vcpus = max_vcpus_env.unwrap_or_else(|| {
            let cores = std::thread::available_parallelism()
                .map(|n| n.get() as f64)
                .unwrap_or(1.0);
            ((cores * warm_pool.cpu_overcommit).ceil() as u64).max(1)
        });
        // Every VM takes at least one vCPU, so without an explicit cap the
        // vCPU ceiling bounds the VM count too. A fixed 32 left large hosts
        // mostly idle.
        let max_vms = max_vms_env.unwrap_or_else(|| default_max_vms(max_vcpus));
        let vm_jail = parse_vm_jail_config(max_vms)?;

        let region = env::var("TARIT_REGION").unwrap_or_else(|_| "local".into());
        let zone = env::var("TARIT_ZONE").unwrap_or_else(|_| region.clone());
        let cloud = env::var("TARIT_CLOUD").unwrap_or_else(|_| "onprem".into());

        let env_u64 = |k: &str, d: u64| env::var(k).ok().and_then(|s| s.parse().ok()).unwrap_or(d);
        let env_usize =
            |k: &str, d: usize| env::var(k).ok().and_then(|s| s.parse().ok()).unwrap_or(d);
        let autoscale = AutoscaleConfig {
            enabled: env_bool_checked("TARIT_AUTOSCALE", false)?,
            min_nodes: env_usize("TARIT_AUTOSCALE_MIN", 1),
            max_nodes: env_usize("TARIT_AUTOSCALE_MAX", 10),
            scale_out_free_vcpus: env_u64("TARIT_AUTOSCALE_OUT_FREE_VCPUS", 2),
            scale_in_free_vcpus: env_u64("TARIT_AUTOSCALE_IN_FREE_VCPUS", 64),
            provider_cmd: env::var("TARIT_AUTOSCALE_PROVIDER_CMD")
                .ok()
                .filter(|s| !s.is_empty()),
        };

        let ssh_gateway_enabled = env_bool_checked("TARIT_SSH_GATEWAY", false)?;
        let ssh_gateway_addr = env::var("TARIT_SSH_GATEWAY_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:2222".into())
            .parse::<SocketAddr>()
            .context("TARIT_SSH_GATEWAY_ADDR must be a valid socket address")?;
        let ssh_gateway_host_key_path = expand_path(
            &env::var("TARIT_SSH_GATEWAY_HOST_KEY")
                .unwrap_or_else(|_| "~/.taritd/ssh_host_ed25519".into()),
        );
        let share_listen_raw = env::var("TARIT_SHARE_LISTEN").ok();
        let share_domain_raw = env::var("TARIT_SHARE_DOMAIN").ok();
        let share_token_key_raw = env::var("TARIT_SHARE_TOKEN_KEY").ok();
        let share_token_ttl_secs_raw = env::var("TARIT_SHARE_TOKEN_TTL_SECS").ok();
        let share_connect_timeout_ms_raw = env::var("TARIT_SHARE_CONNECT_TIMEOUT_MS").ok();
        let share_idle_timeout_secs_raw = env::var("TARIT_SHARE_IDLE_TIMEOUT_SECS").ok();
        let (
            share_listen,
            share_domain,
            share_token_key,
            share_token_ttl_secs,
            share_connect_timeout_ms,
            share_idle_timeout_secs,
        ) = parse_share_config(
            share_listen_raw.as_deref(),
            share_domain_raw.as_deref(),
            share_token_key_raw.as_deref(),
            share_token_ttl_secs_raw.as_deref(),
            share_connect_timeout_ms_raw.as_deref(),
            share_idle_timeout_secs_raw.as_deref(),
        )?;
        let share_private_forward_headers = env::var_os("TARIT_SHARE_PRIVATE_FORWARD_HEADERS")
            .map(|raw| {
                parse_share_forward_headers(raw.to_str().context(
                    "TARIT_SHARE_PRIVATE_FORWARD_HEADERS must contain valid header names",
                )?)
            })
            .transpose()?
            .map(Into::into);

        if production_mode {
            if !image_admission_policy.require_signature {
                bail!("TARIT_PRODUCTION requires TARIT_IMAGE_REQUIRE_SIGNATURE=1");
            }
            validate_production_requirements(
                database_url.as_deref(),
                &vmm_bin,
                &kernel,
                &rootfs,
                enable_net,
                &deny_egress_cidrs,
                vm_cgroup_parent.as_deref(),
                vm_jail.as_ref(),
                &vm_io_quota,
                &vm_net_quota,
                &disk_pressure,
                shared_block.as_ref(),
                allow_insecure_peer_http,
            )?;
        }

        Ok(Self {
            listen,
            api_keys,
            host_id,
            host_session_id,
            vmm_bin,
            kernel,
            rootfs,
            socket_dir,
            db_path,
            net_state_path,
            images_dir,
            shared_block,
            image_admission_policy,
            max_vms,
            max_vcpus,
            max_memory_mib,
            peer_secret,
            peer_listen,
            peer_tls,
            database_url,
            rpc_addr,
            allow_insecure_peer_http,
            enable_net,
            guest_dns,
            deny_egress_cidrs,
            egress_exits,
            rootfs_read_only,
            require_post_fork_hook: env_bool_checked("TARIT_REQUIRE_POST_FORK_HOOK", false)?,
            metrics_expose_tenant_labels,
            api_max_in_flight,
            async_execution_limits,
            api_requests_per_second,
            api_request_timeout_ms,
            api_max_body_bytes,
            execution_retention_hours,
            max_concurrent_snapshots,
            vm_cgroup_parent,
            vm_jail,
            vm_cgroup_pids_max,
            vm_io_quota,
            vm_net_quota,
            disk_pressure,
            verified_files: verified_files_settings()?,
            warm_pool,
            admission_timeout_ms,
            reap_on_shutdown,
            readopt_max_wait: readopt_max_wait()?,
            region,
            zone,
            cloud,
            autoscale,
            ssh_gateway_enabled,
            ssh_gateway_addr,
            ssh_gateway_host_key_path,
            share_listen,
            share_domain,
            share_token_key,
            share_token_ttl_secs,
            share_connect_timeout_ms,
            share_idle_timeout_secs,
            share_private_forward_headers,
        })
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("api_keys", &self.api_keys)
            .field("host_id", &self.host_id)
            .field("host_session_id", &self.host_session_id)
            .field("vmm_bin", &self.vmm_bin)
            .field("kernel", &self.kernel)
            .field("rootfs", &self.rootfs)
            .field("socket_dir", &self.socket_dir)
            .field("db_path", &self.db_path)
            .field("net_state_path", &self.net_state_path)
            .field("images_dir", &self.images_dir)
            .field("shared_block", &self.shared_block)
            .field("image_admission_policy", &self.image_admission_policy)
            .field("max_vms", &self.max_vms)
            .field("max_vcpus", &self.max_vcpus)
            .field("max_memory_mib", &self.max_memory_mib)
            .field("peer_secret", &"[REDACTED]")
            .field("peer_listen", &self.peer_listen)
            .field("peer_tls", &self.peer_tls)
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("rpc_addr", &self.rpc_addr)
            .field("allow_insecure_peer_http", &self.allow_insecure_peer_http)
            .field("enable_net", &self.enable_net)
            .field("guest_dns", &self.guest_dns)
            .field("deny_egress_cidrs", &self.deny_egress_cidrs)
            .field("egress_exits", &self.egress_exits)
            .field("rootfs_read_only", &self.rootfs_read_only)
            .field(
                "metrics_expose_tenant_labels",
                &self.metrics_expose_tenant_labels,
            )
            .field("api_max_in_flight", &self.api_max_in_flight)
            .field("async_execution_limits", &self.async_execution_limits)
            .field("max_concurrent_snapshots", &self.max_concurrent_snapshots)
            .field("api_requests_per_second", &self.api_requests_per_second)
            .field("api_request_timeout_ms", &self.api_request_timeout_ms)
            .field("api_max_body_bytes", &self.api_max_body_bytes)
            .field("vm_cgroup_parent", &self.vm_cgroup_parent)
            .field("vm_jail", &self.vm_jail)
            .field("vm_cgroup_pids_max", &self.vm_cgroup_pids_max)
            .field("vm_io_quota", &self.vm_io_quota)
            .field("vm_net_quota", &self.vm_net_quota)
            .field("disk_pressure", &self.disk_pressure)
            .field("verified_files", &self.verified_files)
            .field("warm_pool", &self.warm_pool)
            .field("admission_timeout_ms", &self.admission_timeout_ms)
            .field("reap_on_shutdown", &self.reap_on_shutdown)
            .field("readopt_max_wait", &self.readopt_max_wait)
            .field("region", &self.region)
            .field("zone", &self.zone)
            .field("cloud", &self.cloud)
            .field("autoscale", &self.autoscale)
            .field("ssh_gateway_enabled", &self.ssh_gateway_enabled)
            .field("ssh_gateway_addr", &self.ssh_gateway_addr)
            .field("ssh_gateway_host_key_path", &self.ssh_gateway_host_key_path)
            .field("share_listen", &self.share_listen)
            .field("share_domain", &self.share_domain)
            .field(
                "share_token_key",
                &self.share_token_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("share_token_ttl_secs", &self.share_token_ttl_secs)
            .field("share_connect_timeout_ms", &self.share_connect_timeout_ms)
            .field("share_idle_timeout_secs", &self.share_idle_timeout_secs)
            .field(
                "share_private_forward_headers",
                &self.share_private_forward_headers,
            )
            .finish()
    }
}

/// Parse a comma-separated header allowlist for private shares. An empty
/// value forwards no client headers. Headers the gateway always strips or
/// rebuilds cannot be listed.
fn parse_share_forward_headers(raw: &str) -> Result<Vec<axum::http::HeaderName>> {
    let mut names = Vec::new();
    for item in raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let name = axum::http::HeaderName::from_bytes(item.as_bytes()).with_context(|| {
            format!("TARIT_SHARE_PRIVATE_FORWARD_HEADERS contains an invalid header name '{item}'")
        })?;
        if crate::share_gateway::never_forwarded_request_header(&name) {
            bail!("TARIT_SHARE_PRIVATE_FORWARD_HEADERS cannot forward '{name}'; the share gateway always strips or rebuilds it");
        }
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

type ShareConfig = (
    Option<SocketAddr>,
    Option<String>,
    Option<[u8; 32]>,
    u64,
    u64,
    u64,
);

fn parse_share_config(
    listen_raw: Option<&str>,
    domain_raw: Option<&str>,
    token_key_raw: Option<&str>,
    token_ttl_secs_raw: Option<&str>,
    connect_timeout_ms_raw: Option<&str>,
    idle_timeout_secs_raw: Option<&str>,
) -> Result<ShareConfig> {
    let share_listen = listen_raw
        .map(|raw| {
            raw.parse::<SocketAddr>()
                .context("TARIT_SHARE_LISTEN must be a valid socket address")
        })
        .transpose()?;
    let share_domain = domain_raw.map(normalize_share_domain).transpose()?;
    let share_token_key = token_key_raw.map(parse_share_token_key).transpose()?;

    if share_listen.is_some() && share_domain.is_none() {
        bail!("TARIT_SHARE_DOMAIN must be a normalized domain when TARIT_SHARE_LISTEN is enabled");
    }
    if share_listen.is_some() && share_token_key.is_none() {
        bail!("TARIT_SHARE_TOKEN_KEY must decode to exactly 32 bytes when TARIT_SHARE_LISTEN is enabled");
    }

    let share_token_ttl_secs =
        parse_positive_share_setting("TARIT_SHARE_TOKEN_TTL_SECS", token_ttl_secs_raw, 300)?;
    validate_share_token_ttl(share_token_ttl_secs)?;

    Ok((
        share_listen,
        share_domain,
        share_token_key,
        share_token_ttl_secs,
        parse_positive_share_setting(
            "TARIT_SHARE_CONNECT_TIMEOUT_MS",
            connect_timeout_ms_raw,
            10_000,
        )?,
        parse_positive_share_setting("TARIT_SHARE_IDLE_TIMEOUT_SECS", idle_timeout_secs_raw, 300)?,
    ))
}

fn normalize_share_domain(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.trim() != raw {
        bail!("TARIT_SHARE_DOMAIN must be a normalized domain");
    }
    let normalized = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized.parse::<std::net::IpAddr>().is_ok()
    {
        bail!("TARIT_SHARE_DOMAIN must be a normalized domain");
    }
    if normalized.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        bail!("TARIT_SHARE_DOMAIN must be a normalized domain");
    }
    Ok(normalized)
}

fn parse_share_token_key(raw: &str) -> Result<[u8; 32]> {
    let decoded = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| anyhow::anyhow!("TARIT_SHARE_TOKEN_KEY must be canonical base64url"))?;
    if URL_SAFE_NO_PAD.encode(&decoded) != raw {
        bail!("TARIT_SHARE_TOKEN_KEY must be canonical base64url");
    }
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("TARIT_SHARE_TOKEN_KEY must decode to exactly 32 bytes"))
}

fn parse_positive_share_setting(name: &str, raw: Option<&str>, default: u64) -> Result<u64> {
    let Some(raw) = raw else {
        return Ok(default);
    };
    let value = raw
        .parse::<u64>()
        .with_context(|| format!("{name} must be a positive integer"))?;
    if value == 0 {
        bail!("{name} must be a positive integer");
    }
    Ok(value)
}

fn validate_share_token_ttl(ttl_secs: u64) -> Result<()> {
    let ttl = i64::try_from(ttl_secs)
        .context("TARIT_SHARE_TOKEN_TTL_SECS must fit token timestamp arithmetic")?;
    let expiry = Timestamp::now()
        .unix_timestamp()
        .checked_add(ttl)
        .and_then(|timestamp| Timestamp::from_timestamp(timestamp, 0));
    if expiry.is_none() {
        bail!("TARIT_SHARE_TOKEN_TTL_SECS must fit token timestamp arithmetic");
    }
    Ok(())
}

fn load_peer_secret_for_mode(raw: Option<String>, cluster_mode: bool) -> Result<String> {
    match raw {
        Some(secret) if secret.trim().len() >= 32 && secret != "dev-peer-secret" => Ok(secret),
        Some(_) => bail!(
            "TARIT_PEER_SECRET must be at least 32 characters and not the dev default"
        ),
        None if cluster_mode => bail!(
            "TARIT_PEER_SECRET must be set to a strong value when TARIT_DATABASE_URL is configured for a fleet"
        ),
        None => Ok(format!("local-{}", Uuid::new_v4().simple())),
    }
}

fn parse_peer_tls_config(
    certificate_chain: Option<String>,
    private_key: Option<String>,
    client_ca_bundle: Option<String>,
) -> Result<Option<PeerTlsConfig>> {
    match (certificate_chain, private_key, client_ca_bundle) {
        (None, None, None) => Ok(None),
        (Some(certificate_chain), Some(private_key), Some(client_ca_bundle)) => {
            let config = PeerTlsConfig {
                certificate_chain: expand_path(certificate_chain.trim()),
                private_key: expand_path(private_key.trim()),
                client_ca_bundle: expand_path(client_ca_bundle.trim()),
            };
            for (name, path) in [
                ("TARIT_PEER_TLS_CERT", &config.certificate_chain),
                ("TARIT_PEER_TLS_KEY", &config.private_key),
                ("TARIT_PEER_TLS_CLIENT_CA", &config.client_ca_bundle),
            ] {
                if path.as_os_str().is_empty() {
                    bail!("{name} must not be empty");
                }
            }
            Ok(Some(config))
        }
        _ => bail!(
            "TARIT_PEER_TLS_CERT, TARIT_PEER_TLS_KEY, and TARIT_PEER_TLS_CLIENT_CA must be configured together"
        ),
    }
}

fn validate_peer_listener_config(
    cluster_mode: bool,
    production_mode: bool,
    allow_insecure_http: bool,
    peer_listen: Option<SocketAddr>,
    peer_tls: Option<&PeerTlsConfig>,
) -> Result<()> {
    if cluster_mode && peer_listen.is_none() {
        bail!("fleet mode requires a dedicated TARIT_PEER_LISTEN");
    }
    if peer_tls.is_some() && peer_listen.is_none() {
        bail!("peer TLS requires TARIT_PEER_LISTEN");
    }
    if cluster_mode && !allow_insecure_http && peer_tls.is_none() {
        bail!("fleet peer RPC requires mutual TLS certificate, key, and client CA configuration");
    }
    if production_mode && peer_tls.is_none() {
        bail!("TARIT_PRODUCTION requires mutual TLS on the dedicated peer listener");
    }
    if peer_tls.is_some() && allow_insecure_http {
        bail!("TARIT_ALLOW_INSECURE_PEER_HTTP cannot be combined with peer TLS");
    }
    Ok(())
}

fn validate_rpc_addr(
    raw: &str,
    cluster_mode: bool,
    allow_insecure_http: bool,
    production_mode: bool,
) -> Result<()> {
    let url = reqwest::Url::parse(raw).context("TARIT_RPC_ADDR must be an absolute HTTP URL")?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || url.port_or_known_default().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        bail!(
            "TARIT_RPC_ADDR must be a normalized http(s) origin without credentials, path, query, or fragment"
        );
    }
    if cluster_mode && url.scheme() != "https" && !allow_insecure_http {
        bail!(
            "fleet peer RPC must use https; set TARIT_ALLOW_INSECURE_PEER_HTTP=1 only for an isolated development network"
        );
    }
    if production_mode && (url.scheme() != "https" || allow_insecure_http) {
        bail!("TARIT_PRODUCTION requires HTTPS peer RPC and forbids insecure peer HTTP");
    }
    Ok(())
}

/// Plaintext peer RPC carries exec commands, output and forwarded identities.
/// When `TARIT_ALLOW_INSECURE_PEER_HTTP=1` is set, both the address the peer
/// listener binds and the advertised `TARIT_RPC_ADDR` must stay on a loopback
/// or private network (IPv4 RFC 1918 or IPv6 unique-local), so a cluster
/// started without `TARIT_PRODUCTION` cannot run its peer traffic in the clear
/// over a public network. A wildcard bind (`0.0.0.0`, `::`) is refused because
/// it listens on every interface, including public ones. A DNS name in
/// `TARIT_RPC_ADDR` is not resolved here (other than `localhost`); the bound
/// peer listener address is what limits where plaintext is accepted.
fn validate_insecure_peer_http_scope(
    allow_insecure_http: bool,
    peer_listen: Option<SocketAddr>,
    rpc_addr: &str,
) -> Result<()> {
    if !allow_insecure_http {
        return Ok(());
    }
    if let Some(address) = peer_listen {
        if !is_loopback_or_private_ip(address.ip()) {
            bail!(
                "TARIT_ALLOW_INSECURE_PEER_HTTP=1 requires TARIT_PEER_LISTEN to be a loopback or private (RFC 1918 / unique-local) address, got {address}; configure peer mutual TLS instead"
            );
        }
    }
    let url =
        reqwest::Url::parse(rpc_addr).context("TARIT_RPC_ADDR must be an absolute HTTP URL")?;
    let rpc_ip = url
        .host_str()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|host| host.parse::<std::net::IpAddr>().ok());
    if let Some(ip) = rpc_ip {
        if !is_loopback_or_private_ip(ip) {
            bail!(
                "TARIT_ALLOW_INSECURE_PEER_HTTP=1 requires TARIT_RPC_ADDR to name a loopback or private (RFC 1918 / unique-local) address, got {rpc_addr}; configure peer mutual TLS instead"
            );
        }
    }
    Ok(())
}

fn is_loopback_or_private_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        // fc00::/7 is the IPv6 unique-local range (RFC 4193).
        std::net::IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// The startup warning logged whenever plaintext peer HTTP is permitted.
pub(crate) fn insecure_peer_http_warning(config: &Config) -> Option<String> {
    config.allow_insecure_peer_http.then(|| {
        let listener = config
            .peer_listen
            .map(|address| address.to_string())
            .unwrap_or_else(|| "none".into());
        format!(
            "INSECURE: TARIT_ALLOW_INSECURE_PEER_HTTP=1 is set; peer RPC (exec commands, output and forwarded identities) travels as plaintext HTTP (peer listener {listener}, advertised {}). Use only on an isolated development network; configure peer mutual TLS for any real cluster",
            config.rpc_addr
        )
    })
}

/// Comma-separated IPv4 or IPv6 resolver addresses, at most three (what a
/// guest's resolv.conf uses).
fn parse_guest_dns(value: Option<&str>) -> Result<Vec<String>> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    let servers = value
        .split(',')
        .map(|server| {
            let server = server.trim();
            server
                .parse::<std::net::IpAddr>()
                .map(|address| address.to_string())
                .map_err(|_| {
                    anyhow::anyhow!("TARIT_GUEST_DNS entry {server:?} is not an IP address")
                })
        })
        .collect::<Result<Vec<_>>>()?;
    if servers.len() > 3 {
        bail!("TARIT_GUEST_DNS allows at most three resolvers");
    }
    Ok(servers)
}

/// Comma-separated IPv4 networks or addresses that no guest may reach. Guests
/// have no IPv6 path (each TAP drops every frame that is not ARP or IPv4), so
/// only IPv4 is accepted. A network with host bits set is rejected rather than
/// silently widened or narrowed.
/// `name=address,...`. Names are 1-32 lower-case letters, digits and `-`;
/// addresses are unicast IPv4, each used once.
fn parse_egress_exits(
    value: Option<&str>,
) -> Result<std::collections::BTreeMap<String, std::net::Ipv4Addr>> {
    let mut exits = std::collections::BTreeMap::new();
    for entry in value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let Some((name, address)) = entry.split_once('=') else {
            bail!("TARIT_EGRESS_EXITS entry {entry:?} is not name=address");
        };
        let (name, address) = (name.trim(), address.trim());
        let valid_name = !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid_name {
            bail!("TARIT_EGRESS_EXITS name {name:?}: use 1-32 lower-case letters, digits or '-'");
        }
        let address: std::net::Ipv4Addr = address.parse().with_context(|| {
            format!("TARIT_EGRESS_EXITS {name}: {address:?} is not an IPv4 address")
        })?;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
        {
            bail!("TARIT_EGRESS_EXITS {name}: {address} cannot be a source address");
        }
        if exits.values().any(|existing| *existing == address) {
            bail!("TARIT_EGRESS_EXITS lists {address} twice");
        }
        if exits.insert(name.to_owned(), address).is_some() {
            bail!("TARIT_EGRESS_EXITS lists {name} twice");
        }
    }
    Ok(exits)
}

fn parse_deny_egress_cidrs(value: Option<&str>) -> Result<Vec<Ipv4Net>> {
    const MAX_DENY_EGRESS_CIDRS: usize = 64;
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut cidrs = value
        .split(',')
        .map(|entry| {
            let entry = entry.trim();
            let cidr = match entry.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(address)) => Ipv4Net::from(address),
                Ok(std::net::IpAddr::V6(_)) => {
                    bail!("TARIT_DENY_EGRESS_CIDRS entry {entry:?} is IPv6; guests are IPv4-only")
                }
                Err(_) => match entry.parse::<IpNet>() {
                    Ok(IpNet::V4(cidr)) => cidr,
                    Ok(IpNet::V6(_)) => bail!(
                        "TARIT_DENY_EGRESS_CIDRS entry {entry:?} is IPv6; guests are IPv4-only"
                    ),
                    Err(_) => {
                        bail!("TARIT_DENY_EGRESS_CIDRS entry {entry:?} is not an IPv4 CIDR")
                    }
                },
            };
            if cidr != cidr.trunc() {
                bail!(
                    "TARIT_DENY_EGRESS_CIDRS entry {entry:?} has host bits set; write {}",
                    cidr.trunc()
                );
            }
            if cidr.prefix_len() == 0 {
                bail!("TARIT_DENY_EGRESS_CIDRS entry {entry:?} would deny every destination");
            }
            Ok(cidr)
        })
        .collect::<Result<Vec<_>>>()?;
    cidrs.sort_unstable();
    cidrs.dedup();
    if cidrs.len() > MAX_DENY_EGRESS_CIDRS {
        bail!("TARIT_DENY_EGRESS_CIDRS allows at most {MAX_DENY_EGRESS_CIDRS} entries");
    }
    Ok(cidrs)
}

/// A resolver inside a denied range would leave every guest without DNS (on
/// Azure the default resolver is the WireServer address).
fn validate_guest_dns_not_denied(
    guest_dns: &[String],
    deny_egress_cidrs: &[Ipv4Net],
) -> Result<()> {
    let denied = crate::net::denied_egress_destinations(deny_egress_cidrs);
    for server in guest_dns {
        let Ok(std::net::IpAddr::V4(address)) = server.parse::<std::net::IpAddr>() else {
            continue;
        };
        if let Some(cidr) = denied.iter().find(|cidr| cidr.contains(&address)) {
            bail!(
                "TARIT_GUEST_DNS resolver {server} is inside {cidr}, which guests can never reach; use a resolver outside the denied ranges"
            );
        }
    }
    Ok(())
}

/// Production workers must name the infrastructure guests may never reach;
/// the built-in guards alone do not cover the worker's own network.
fn validate_production_egress_deny(deny_egress_cidrs: &[Ipv4Net]) -> Result<()> {
    if deny_egress_cidrs.is_empty() {
        bail!(
            "TARIT_PRODUCTION requires TARIT_DENY_EGRESS_CIDRS listing the worker network, peered networks and management/storage endpoints that guests must never reach"
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_production_requirements(
    database_url: Option<&str>,
    vmm_bin: &Path,
    kernel: &Path,
    rootfs: &Path,
    enable_net: bool,
    deny_egress_cidrs: &[Ipv4Net],
    vm_cgroup_parent: Option<&str>,
    vm_jail: Option<&VmJailConfig>,
    vm_io_quota: &VmIoQuotaConfig,
    vm_net_quota: &VmNetQuotaConfig,
    disk_pressure: &DiskPressureConfig,
    shared_block: Option<&SharedBlockConfig>,
    allow_insecure_peer_http: bool,
) -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("TARIT_PRODUCTION is supported only on Linux");
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("TARIT_PRODUCTION jail, TAP, cgroup, and device staging require root privileges");
    }
    let Some(database_url) = database_url else {
        bail!(
            "TARIT_PRODUCTION requires TARIT_DATABASE_URL for durable global control-plane state"
        );
    };
    validate_production_database_url(database_url)?;
    if !enable_net {
        bail!("TARIT_PRODUCTION requires TARIT_ENABLE_NET=1");
    }
    validate_production_egress_deny(deny_egress_cidrs)?;
    let vm_jail = vm_jail.ok_or_else(|| {
        anyhow::anyhow!(
            "TARIT_PRODUCTION requires TARIT_VM_JAIL_BASE plus TARIT_VM_JAIL_UID_BASE/TARIT_VM_JAIL_GID_BASE"
        )
    })?;
    if !vm_jail.base_dir.is_absolute() {
        bail!("TARIT_VM_JAIL_BASE must be an absolute path");
    }
    if vm_jail.profile != SUPPORTED_VM_JAIL_PROFILE {
        bail!("TARIT_PRODUCTION requires TARIT_VM_JAIL_PROFILE={SUPPORTED_VM_JAIL_PROFILE}");
    }
    if !vm_jail.seccomp {
        bail!("TARIT_PRODUCTION requires TARIT_VM_JAIL_SECCOMP=1");
    }
    validate_production_jail_network_isolation(vm_jail)?;
    // Rootfs isolation is enforced by the supervisor: every immutable base is
    // attached through a private per-VM CoW overlay. `TARIT_ROOTFS_READONLY`
    // controls guest mount semantics and is intentionally not a production gate.
    let cgroup = vm_cgroup_parent
        .map(Path::new)
        .filter(|path| path.is_absolute() && path.starts_with("/sys/fs/cgroup/"))
        .ok_or_else(|| {
            anyhow::anyhow!("TARIT_PRODUCTION requires TARIT_VM_CGROUP_PARENT below /sys/fs/cgroup")
        })?;
    if cgroup == Path::new("/sys/fs/cgroup") {
        bail!("TARIT_VM_CGROUP_PARENT must be a dedicated child cgroup");
    }
    if vm_io_quota.is_configured() && vm_cgroup_parent.is_none() {
        bail!("TARIT_VM_IO_* limits require TARIT_VM_CGROUP_PARENT");
    }
    if vm_net_quota.is_configured() && !enable_net {
        bail!("TARIT_VM_NET_* limits require TARIT_ENABLE_NET=1");
    }
    if !disk_pressure.is_configured() {
        bail!("TARIT_PRODUCTION requires byte or inode disk-pressure high/low watermarks");
    }
    if let Some(shared_block) = shared_block {
        validate_production_shared_block(shared_block)?;
    }
    for (name, path) in [
        ("TARIT_VMM_BIN", vmm_bin),
        ("TARIT_KERNEL", kernel),
        ("TARIT_ROOTFS", rootfs),
    ] {
        if !path.is_absolute() || !path.is_file() {
            bail!("{name} must be an existing absolute regular file in TARIT_PRODUCTION");
        }
    }
    if allow_insecure_peer_http {
        bail!("TARIT_PRODUCTION forbids TARIT_ALLOW_INSECURE_PEER_HTTP");
    }
    Ok(())
}

fn validate_production_database_url(database_url: &str) -> Result<()> {
    match tarit_fleet::database_url_requires_tls(database_url) {
        Ok(true) => Ok(()),
        Ok(false) => bail!(
            "TARIT_PRODUCTION requires TARIT_DATABASE_URL to set sslmode=require unless every host is a Unix socket"
        ),
        Err(error) => bail!("TARIT_DATABASE_URL is not a valid PostgreSQL URL: {error}"),
    }
}

fn validate_production_shared_block(shared_block: &SharedBlockConfig) -> Result<()> {
    if shared_block.kind == SharedBlockProviderKind::NfsV4_1
        && shared_block.security != tarit_volume::NfsSecurityFlavor::Krb5Privacy
    {
        bail!("TARIT_PRODUCTION generic NFS volumes require TARIT_SHARED_BLOCK_SECURITY=krb5p");
    }
    Ok(())
}

fn validate_production_jail_network_isolation(vm_jail: &VmJailConfig) -> Result<()> {
    if !vm_jail.pid_namespace {
        bail!("TARIT_PRODUCTION requires TARIT_VM_JAIL_PID_NAMESPACE=1");
    }
    if !vm_jail.network_namespace {
        bail!("TARIT_PRODUCTION requires TARIT_VM_JAIL_NETWORK_NAMESPACE=1");
    }
    Ok(())
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[test]
    fn share_listener_requires_domain_and_exactly_32_key_bytes() {
        let key = URL_SAFE_NO_PAD.encode([9u8; 32]);
        assert!(
            parse_share_config(Some("127.0.0.1:8443"), None, Some(&key), None, None, None,)
                .is_err()
        );
        assert!(parse_share_config(
            Some("127.0.0.1:8443"),
            Some("shares.example.test"),
            Some(&URL_SAFE_NO_PAD.encode([9u8; 31])),
            None,
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn share_config_normalizes_domain_and_rejects_noncanonical_key() {
        let key = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let config = parse_share_config(
            Some("127.0.0.1:8443"),
            Some("SHARES.Example.TEST."),
            Some(&key),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(config.1.as_deref(), Some("shares.example.test"));
        assert_eq!(config.2, Some([9u8; 32]));
        assert!(parse_share_config(
            Some("127.0.0.1:8443"),
            Some("shares.example.test"),
            Some(&format!("{key}=")),
            None,
            None,
            None,
        )
        .is_err());
    }

    #[test]
    fn share_token_ttl_must_fit_token_timestamp_arithmetic() {
        for ttl in [i64::MAX as u64, i64::MAX as u64 + 1] {
            assert!(
                parse_share_config(None, None, None, Some(&ttl.to_string()), None, None,).is_err()
            );
        }
    }

    #[test]
    fn peer_secret_requires_explicit_strong_value_for_cluster() {
        assert!(load_peer_secret_for_mode(None, true).is_err());
        assert!(load_peer_secret_for_mode(Some("dev-peer-secret".into()), true).is_err());
        assert!(load_peer_secret_for_mode(Some("short".into()), true).is_err());

        let strong = "0123456789abcdef0123456789abcdef".to_string();
        assert_eq!(
            load_peer_secret_for_mode(Some(strong.clone()), true).unwrap(),
            strong
        );
    }

    #[test]
    fn missing_single_node_peer_secret_is_not_the_public_dev_default() {
        let a = load_peer_secret_for_mode(None, false).unwrap();
        let b = load_peer_secret_for_mode(None, false).unwrap();

        assert_ne!(a, "dev-peer-secret");
        assert_ne!(a, b);
        assert!(a.len() >= 32);
        assert!(b.len() >= 32);
    }

    #[test]
    fn peer_rpc_origin_requires_https_unless_development_escape_is_explicit() {
        assert!(validate_rpc_addr("http://node-a:8080", true, false, false).is_err());
        assert!(validate_rpc_addr("http://node-a:8080", true, true, false).is_ok());
        assert!(validate_rpc_addr("https://node-a.example:8443", true, false, false).is_ok());
        assert!(validate_rpc_addr("https://node-a.example/path", true, false, false).is_err());
        assert!(validate_rpc_addr("https://node-a.example:8443", true, true, true).is_err());
    }

    #[test]
    fn fleet_peer_listener_requires_complete_mutual_tls_configuration() {
        let address = Some("127.0.0.1:8443".parse().unwrap());
        assert!(validate_peer_listener_config(true, false, false, None, None).is_err());
        assert!(validate_peer_listener_config(true, false, false, address, None).is_err());

        let tls = PeerTlsConfig {
            certificate_chain: "node.pem".into(),
            private_key: "node-key.pem".into(),
            client_ca_bundle: "peer-ca.pem".into(),
        };
        assert!(validate_peer_listener_config(true, false, false, address, Some(&tls)).is_ok());
        assert!(validate_peer_listener_config(true, false, true, address, Some(&tls)).is_err());
        assert!(validate_peer_listener_config(false, false, true, address, None).is_ok());
        assert!(validate_peer_listener_config(true, false, true, address, None).is_ok());
        assert!(validate_peer_listener_config(true, true, true, address, None).is_err());
        assert!(validate_peer_listener_config(true, true, false, address, None).is_err());
    }

    #[test]
    fn insecure_peer_http_is_limited_to_loopback_and_private_addresses() {
        let listen = |raw: &str| Some(raw.parse::<SocketAddr>().unwrap());
        // Without the flag nothing is restricted here (TLS rules apply elsewhere).
        assert!(validate_insecure_peer_http_scope(
            false,
            listen("203.0.113.7:9443"),
            "https://203.0.113.7:9443"
        )
        .is_ok());
        for (peer, rpc) in [
            ("127.0.0.1:9443", "http://127.0.0.1:9443"),
            ("10.1.2.3:9443", "http://10.1.2.3:9443"),
            ("172.16.0.9:9443", "http://172.31.255.1:9443"),
            ("192.168.1.5:9443", "http://192.168.1.5:9443"),
            ("[::1]:9443", "http://[::1]:9443"),
            ("[fd12:3456::1]:9443", "http://[fd12:3456::1]:9443"),
            ("[::ffff:10.0.0.1]:9443", "http://localhost:9443"),
            ("10.0.0.4:9443", "http://node-a:9443"),
        ] {
            assert!(
                validate_insecure_peer_http_scope(true, listen(peer), rpc).is_ok(),
                "{peer} / {rpc} is private"
            );
        }
        for (peer, rpc) in [
            ("203.0.113.7:9443", "http://10.0.0.1:9443"),
            ("0.0.0.0:9443", "http://10.0.0.1:9443"),
            ("[::]:9443", "http://10.0.0.1:9443"),
            ("172.32.0.1:9443", "http://10.0.0.1:9443"),
            ("169.254.1.1:9443", "http://10.0.0.1:9443"),
            ("[2001:db8::1]:9443", "http://10.0.0.1:9443"),
            ("10.0.0.1:9443", "http://198.51.100.4:9443"),
            ("10.0.0.1:9443", "http://[2001:db8::2]:9443"),
            ("10.0.0.1:9443", "http://0.0.0.0:9443"),
        ] {
            let error = validate_insecure_peer_http_scope(true, listen(peer), rpc)
                .expect_err(&format!("{peer} / {rpc} must be refused"))
                .to_string();
            assert!(
                error.contains("TARIT_ALLOW_INSECURE_PEER_HTTP=1 requires"),
                "{error}"
            );
        }
        // Single-node mode without a peer listener still checks the advertised address.
        assert!(validate_insecure_peer_http_scope(true, None, "http://127.0.0.1:8080").is_ok());
        assert!(validate_insecure_peer_http_scope(true, None, "http://8.8.8.8:8080").is_err());
    }

    #[test]
    fn insecure_peer_http_logs_a_startup_warning() {
        let mut config = crate::api::tests::test_state().config.clone();
        config.allow_insecure_peer_http = true;
        let warning = insecure_peer_http_warning(&config).expect("flag set must warn");
        assert!(warning.contains("INSECURE"), "{warning}");
        assert!(
            warning.contains("TARIT_ALLOW_INSECURE_PEER_HTTP"),
            "{warning}"
        );
        config.allow_insecure_peer_http = false;
        assert!(insecure_peer_http_warning(&config).is_none());
    }

    #[test]
    fn peer_tls_paths_are_all_or_nothing() {
        assert!(parse_peer_tls_config(Some("node.pem".into()), None, None).is_err());
        assert!(parse_peer_tls_config(
            Some("node.pem".into()),
            Some("node-key.pem".into()),
            Some("peer-ca.pem".into()),
        )
        .unwrap()
        .is_some());
    }

    #[test]
    fn pty_active_connection_limits_preserve_noisy_neighbor_headroom() {
        assert_eq!(
            PtyConnectionLimits::new(1_024, 128, 16).unwrap(),
            PtyConnectionLimits::default()
        );
        assert!(PtyConnectionLimits::new(8, 8, 1).is_err());
        assert!(PtyConnectionLimits::new(8, 4, 5).is_err());
        assert!(PtyConnectionLimits::new(8, 4, 4).is_ok());
        assert!(PtyConnectionLimits::new(tokio::sync::Semaphore::MAX_PERMITS + 1, 4, 1).is_err());
    }
}

fn load_file_config() -> Result<Option<FileConfig>> {
    let path = env::var("TARIT_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|_| expand_path("~/.taritd/config.toml"));
    if path.exists() {
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("read config file {}", path.display()))?;
        let file: FileConfig = toml::from_str(&text)
            .with_context(|| format!("parse config file {}", path.display()))?;
        Ok(Some(file))
    } else {
        Ok(None)
    }
}

fn load_api_keys(file_config: Option<&FileConfig>) -> Result<ApiKeyRegistry> {
    let mut entries = Vec::new();

    if let Some(file) = file_config {
        for (key, def) in &file.api_keys {
            entries.push((key.clone(), def.tenant.clone(), def.role, def.max_vms));
        }
    }

    match env::var("TARIT_API_KEYS") {
        Ok(raw) if raw.trim().is_empty() => bail!("TARIT_API_KEYS must not be empty when set"),
        Ok(raw) => entries.extend(parse_api_keys_env(&raw)?),
        Err(_) => {}
    }

    match env::var("TARIT_API_KEY") {
        Ok(key) if key.is_empty() => bail!("TARIT_API_KEY must not be empty"),
        Ok(key) => entries.push((key, "default".into(), ApiRole::Admin, 0)),
        Err(_) => {}
    }

    if entries.is_empty() {
        bail!("configure at least one API key with TARIT_API_KEY, TARIT_API_KEYS, or [api_keys] in TARIT_CONFIG");
    }

    Ok(ApiKeyRegistry::from_plaintext_entries(entries)?
        .with_service_shell_access(env_bool_checked("TARIT_SERVICE_SHELL_ACCESS", false)?))
}

fn parse_api_keys_env(raw: &str) -> Result<Vec<(String, String, ApiRole, usize)>> {
    let mut entries = Vec::new();
    for item in raw.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let parts: Vec<_> = item.split(':').map(str::trim).collect();
        if !(parts.len() == 3 || parts.len() == 4) {
            bail!("TARIT_API_KEYS entries must be key:tenant:role[:max_vms]");
        }
        let key = parts[0];
        let tenant = parts[1];
        if key.is_empty() {
            bail!("TARIT_API_KEYS entries must not contain empty keys");
        }
        if tenant.is_empty() {
            bail!("TARIT_API_KEYS entries must not contain empty tenants");
        }
        let role = parts[2].parse::<ApiRole>()?;
        let max_vms = if parts.len() == 4 {
            parts[3]
                .parse::<usize>()
                .context("TARIT_API_KEYS max_vms must be a non-negative integer")?
        } else {
            0
        };
        entries.push((key.to_string(), tenant.to_string(), role, max_vms));
    }
    if entries.is_empty() {
        bail!("TARIT_API_KEYS must include at least one entry");
    }
    Ok(entries)
}

/// Load warm-pool config from the optional TOML file (TARIT_CONFIG, else
/// ~/.taritd/config.toml), then apply env overrides. Missing file = defaults.
pub fn load_warm_pool_config() -> Result<WarmPoolConfig> {
    let file_config = load_file_config()?;
    load_warm_pool(file_config.as_ref())
}

fn load_warm_pool(file_config: Option<&FileConfig>) -> Result<WarmPoolConfig> {
    let mut draft = warm_pool_draft_from_file(file_config);
    apply_warm_pool_env(&mut draft);
    draft.finish()
}

fn warm_pool_draft_from_file(file_config: Option<&FileConfig>) -> WarmPoolDraft {
    let mut draft = WarmPoolDraft::default();

    if let Some(file) = file_config {
        if let Some(f) = &file.warm_pool {
            if let Some(e) = f.enabled {
                draft.enabled = e;
            }
            if let Some(o) = f.cpu_overcommit {
                draft.cpu_overcommit = o;
            }
            if let Some(c) = f.replenish_concurrency {
                draft.replenish_concurrency = c.max(1);
            }
            if let Some(prewarm_clones) = f.prewarm_clones {
                draft.prewarm_clones = prewarm_clones;
            }
            if let Some(path) = &f.refill_cgroup {
                draft.refill_cgroup.path = non_empty_path(path);
            }
            if let Some(weight) = f.refill_cpu_weight {
                draft.refill_cgroup.cpu_weight = normalize_cpu_weight(weight);
            }
            if let Some(classes) = f.learn_classes {
                draft.learn.max_classes = classes;
            }
            if let Some(target) = f.learn_target {
                draft.learn.target = target;
            }
            if let Some(secs) = f.learn_idle_secs {
                draft.learn.idle = Duration::from_secs(secs.max(1));
            }
            if !f.class.is_empty() {
                draft.classes = f.class.iter().map(WarmClassSpec::from_file).collect();
            }
        }
    }
    draft
}

fn apply_warm_pool_env(draft: &mut WarmPoolDraft) {
    // Env overrides (handy without a file): TARIT_WARM_POOL=1 enables it,
    // TARIT_WARM_POOL_TARGET sets the (single default class) target, and
    // TARIT_CPU_OVERCOMMIT sets the overcommit ratio.
    if let Ok(v) = env::var("TARIT_WARM_POOL") {
        draft.enabled = v == "1" || v.eq_ignore_ascii_case("true");
    }
    if let Some(o) = env::var("TARIT_CPU_OVERCOMMIT")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        draft.cpu_overcommit = o;
    }
    if let Some(t) = env::var("TARIT_WARM_POOL_TARGET")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
    {
        if let Some(first) = draft.classes.first_mut() {
            first.target = t;
        }
    }
    if let Some(v) = env_usize("TARIT_WARM_POOL_HARD_FLOOR") {
        if let Some(first) = draft.classes.first_mut() {
            first.hard_floor = Some(v);
        }
    }
    if let Some(v) = env_usize("TARIT_WARM_POOL_LOW_WATERMARK") {
        if let Some(first) = draft.classes.first_mut() {
            first.low_watermark = Some(v);
        }
    }
    if let Some(v) = env_usize("TARIT_WARM_POOL_HIGH_WATERMARK") {
        if let Some(first) = draft.classes.first_mut() {
            first.high_watermark = Some(v);
        }
    }
    if let Ok(v) = env::var("TARIT_WARM_POOL_RESTORE") {
        if let Some(first) = draft.classes.first_mut() {
            first.restore = v == "1" || v.eq_ignore_ascii_case("true");
        }
    }
    if let Ok(r) = env::var("TARIT_WARM_POOL_ROOTFS") {
        if !r.is_empty() {
            if let Some(first) = draft.classes.first_mut() {
                first.rootfs = Some(expand_path(&r));
            }
        }
    }
    if let Ok(image) = env::var("TARIT_WARM_POOL_IMAGE") {
        if !image.trim().is_empty() {
            if let Some(first) = draft.classes.first_mut() {
                first.image = Some(image.trim().to_string());
            }
        }
    }
    if let Ok(command) = env::var("TARIT_WARM_POOL_PREWARM") {
        if !command.trim().is_empty() {
            if let Some(first) = draft.classes.first_mut() {
                first.prewarm = Some(command.trim().to_string());
            }
        }
    }
    if let Ok(egress) = env::var("TARIT_WARM_POOL_EGRESS") {
        if !egress.trim().is_empty() {
            if let Some(first) = draft.classes.first_mut() {
                first.egress = egress
                    .split(',')
                    .map(|entry| entry.trim().to_string())
                    .collect();
            }
        }
    }
    if let Ok(v) = env::var("TARIT_WARM_POOL_PREWARM_CLONES") {
        draft.prewarm_clones = v == "1" || v.eq_ignore_ascii_case("true");
    }
    if let Some(classes) = env_usize("TARIT_WARM_POOL_LEARN_CLASSES") {
        draft.learn.max_classes = classes;
    }
    if let Some(target) = env_usize("TARIT_WARM_POOL_LEARN_TARGET") {
        draft.learn.target = target;
    }
    if let Some(secs) = env::var("TARIT_WARM_POOL_LEARN_IDLE_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    {
        draft.learn.idle = Duration::from_secs(secs.max(1));
    }
    if let Ok(path) = env::var("TARIT_REFILL_CGROUP") {
        draft.refill_cgroup.path = non_empty_path(&path);
    }
    if let Some(weight) = env::var("TARIT_REFILL_CPU_WEIGHT")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    {
        draft.refill_cgroup.cpu_weight = normalize_cpu_weight(weight);
    }
}

fn hash_api_key(key: &str) -> [u8; 32] {
    Sha256::digest(key.as_bytes()).into()
}

/// A stable, non-secret identifier for an API key: the lowercase hex of its
/// SHA-256 hash. Safe to store and to expose to a user/billing layer.
fn hex_key_id(key_hash: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in key_hash {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn quota_from_config(max_vms: usize) -> Option<usize> {
    if max_vms == 0 {
        None
    } else {
        Some(max_vms)
    }
}

/// The tenant's name below `namespace`, when it is `<namespace>.<name>`.
fn namespace_member<'a>(namespace: &str, tenant: &'a str) -> Option<&'a str> {
    tenant
        .strip_prefix(namespace)?
        .strip_prefix('.')
        .filter(|name| !name.is_empty())
}

fn validate_tenant_id(tenant: &str) -> Result<()> {
    if tenant.is_empty() {
        bail!("tenant id must not be empty");
    }
    if !tenant
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("tenant id may only contain ASCII letters, digits, '.', '_', or '-'");
    }
    Ok(())
}

fn default_hostname() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

/// Whether stopping taritd stops its VMs when TARIT_REAP_ON_SHUTDOWN is unset.
/// A production node keeps them: a restart or upgrade re-adopts every VMM
/// that is still running, so stopping the service must not destroy tenant
/// VMs. Development and test hosts keep the old behaviour, where stopping
/// taritd cleans up everything it started.
fn default_reap_on_shutdown(production: bool) -> bool {
    !production
}

fn env_bool_checked(key: &str, default: bool) -> Result<bool> {
    match env::var(key) {
        Ok(raw) => parse_bool(&raw).ok_or_else(|| {
            anyhow::anyhow!("{key} must be a boolean (1/0, true/false, yes/no, on/off)")
        }),
        Err(_) => Ok(default),
    }
}

/// The VM slot count when TARIT_MAX_VMS is unset: one slot per schedulable
/// vCPU, never fewer than the historical 32.
fn default_max_vms(max_vcpus: u64) -> usize {
    usize::try_from(max_vcpus).unwrap_or(usize::MAX).max(32)
}

/// Total host memory in MiB from /proc/meminfo, if readable.
fn host_memory_mib() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kib = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    (kib >= 1024).then_some(kib / 1024)
}

fn verified_files_settings() -> Result<crate::verified_files::Settings> {
    const MAX_WAIT: &str = "TARIT_DIGEST_PREWARM_MAX_WAIT_SECS";
    let default = crate::verified_files::Settings::default();
    Ok(crate::verified_files::Settings {
        keep: env_bool_checked("TARIT_KEEP_VERIFIED_FILES", default.keep)?,
        max_wait: match env::var(MAX_WAIT) {
            Ok(raw) => raw
                .parse()
                .map(std::time::Duration::from_secs)
                .with_context(|| format!("{MAX_WAIT} must be a number of seconds, 0 for none"))?,
            Err(_) => default.max_wait,
        },
    })
}

fn readopt_max_wait() -> Result<Option<std::time::Duration>> {
    let secs = env_optional_positive_u64("TARIT_READOPT_MAX_WAIT_SECS")?;
    Ok(secs.map(|secs| std::time::Duration::from_secs(secs.min(600))))
}

fn env_positive_u64(key: &str, default: u64) -> Result<u64> {
    let Some(raw) = env::var(key).ok() else {
        return Ok(default);
    };
    let value = raw
        .parse::<u64>()
        .with_context(|| format!("{key} must be a positive integer"))?;
    if value == 0 {
        bail!("{key} must be a positive integer");
    }
    Ok(value)
}

fn env_optional_positive_u64(key: &str) -> Result<Option<u64>> {
    env::var(key)
        .ok()
        .map(|raw| {
            let value = raw
                .parse::<u64>()
                .with_context(|| format!("{key} must be a positive integer"))?;
            if value == 0 {
                bail!("{key} must be a positive integer");
            }
            Ok(value)
        })
        .transpose()
}

fn env_optional_positive_u32(key: &str) -> Result<Option<u32>> {
    env_optional_positive_u64(key)?
        .map(|value| u32::try_from(value).with_context(|| format!("{key} exceeds u32")))
        .transpose()
}

fn parse_shared_block_config() -> Result<Option<SharedBlockConfig>> {
    const RELATED: &[&str] = &[
        "TARIT_SHARED_BLOCK_ENDPOINT",
        "TARIT_SHARED_BLOCK_EXPORT",
        "TARIT_SHARED_BLOCK_MOUNT_ROOT",
        "TARIT_SHARED_BLOCK_MAX_BYTES",
        "TARIT_SHARED_BLOCK_TIMEOUT_MS",
        "TARIT_SHARED_BLOCK_SECURITY",
    ];
    let provider = env::var("TARIT_SHARED_BLOCK_PROVIDER")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let Some(provider) = provider else {
        if RELATED.iter().any(|key| env::var(key).is_ok()) {
            bail!("TARIT_SHARED_BLOCK_PROVIDER is required when shared-block settings are present");
        }
        return Ok(None);
    };
    let kind = match provider.as_str() {
        "nfs_v4_1_block" => SharedBlockProviderKind::NfsV4_1,
        _ => bail!(
            "unsupported TARIT_SHARED_BLOCK_PROVIDER={provider:?}; supported provider is nfs_v4_1_block"
        ),
    };
    let security = match env::var("TARIT_SHARED_BLOCK_SECURITY")
        .unwrap_or_else(|_| "sys".into())
        .as_str()
    {
        "sys" => tarit_volume::NfsSecurityFlavor::Sys,
        "krb5" => tarit_volume::NfsSecurityFlavor::Krb5,
        "krb5i" => tarit_volume::NfsSecurityFlavor::Krb5Integrity,
        "krb5p" => tarit_volume::NfsSecurityFlavor::Krb5Privacy,
        value => bail!(
            "unsupported TARIT_SHARED_BLOCK_SECURITY={value:?}; supported values are sys, krb5, krb5i, and krb5p"
        ),
    };
    let endpoint = env::var("TARIT_SHARED_BLOCK_ENDPOINT")
        .context("TARIT_SHARED_BLOCK_ENDPOINT must be set")?;
    let export =
        env::var("TARIT_SHARED_BLOCK_EXPORT").context("TARIT_SHARED_BLOCK_EXPORT must be set")?;
    tarit_volume::NfsProvider::new(
        tarit_volume::NfsDialect::GenericV4_1,
        endpoint.clone(),
        export.clone(),
        None,
        None,
    )
    .and_then(|provider| provider.with_security(security))
    .map_err(|error| anyhow::anyhow!("invalid shared-block NFS configuration: {error}"))?;
    let mount_root = expand_path(
        &env::var("TARIT_SHARED_BLOCK_MOUNT_ROOT")
            .context("TARIT_SHARED_BLOCK_MOUNT_ROOT must be set")?,
    );
    if !mount_root.is_absolute() {
        bail!("TARIT_SHARED_BLOCK_MOUNT_ROOT must be an absolute path");
    }
    let max_size_bytes =
        env_positive_u64("TARIT_SHARED_BLOCK_MAX_BYTES", 1024 * 1024 * 1024 * 1024)?;
    if max_size_bytes < tarit_volume::MIN_BLOCK_VOLUME_BYTES {
        bail!(
            "TARIT_SHARED_BLOCK_MAX_BYTES must be at least {}",
            tarit_volume::MIN_BLOCK_VOLUME_BYTES
        );
    }
    Ok(Some(SharedBlockConfig {
        kind,
        security,
        endpoint,
        export,
        mount_root,
        max_size_bytes,
        operation_timeout_ms: env_positive_u64("TARIT_SHARED_BLOCK_TIMEOUT_MS", 20_000)?,
    }))
}

fn parse_vm_jail_config(max_vms: usize) -> Result<Option<VmJailConfig>> {
    let base_dir = env::var("TARIT_VM_JAIL_BASE")
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|raw| !raw.is_empty())
        .map(PathBuf::from);
    let uid_base = env_optional_positive_u32("TARIT_VM_JAIL_UID_BASE")?;
    let gid_base = env_optional_positive_u32("TARIT_VM_JAIL_GID_BASE")?;
    let id_count = env_optional_positive_u32("TARIT_VM_JAIL_ID_COUNT")?;
    let profile =
        env::var("TARIT_VM_JAIL_PROFILE").unwrap_or_else(|_| SUPPORTED_VM_JAIL_PROFILE.to_string());
    let seccomp = env_bool_checked("TARIT_VM_JAIL_SECCOMP", true)?;
    let pid_namespace = env_bool_checked("TARIT_VM_JAIL_PID_NAMESPACE", false)?;
    let network_namespace = env_bool_checked("TARIT_VM_JAIL_NETWORK_NAMESPACE", false)?;

    if base_dir.is_none()
        && uid_base.is_none()
        && gid_base.is_none()
        && id_count.is_none()
        && env::var("TARIT_VM_JAIL_PROFILE").is_err()
        && env::var("TARIT_VM_JAIL_SECCOMP").is_err()
        && env::var("TARIT_VM_JAIL_PID_NAMESPACE").is_err()
        && env::var("TARIT_VM_JAIL_NETWORK_NAMESPACE").is_err()
    {
        return Ok(None);
    }

    let base_dir = base_dir.ok_or_else(|| anyhow::anyhow!("TARIT_VM_JAIL_BASE must be set"))?;
    if !base_dir.is_absolute() {
        bail!("TARIT_VM_JAIL_BASE must be an absolute path");
    }
    let uid_base = uid_base.ok_or_else(|| anyhow::anyhow!("TARIT_VM_JAIL_UID_BASE must be set"))?;
    let gid_base = gid_base.ok_or_else(|| anyhow::anyhow!("TARIT_VM_JAIL_GID_BASE must be set"))?;
    let id_count = id_count.unwrap_or_else(|| u32::try_from(max_vms.max(1)).unwrap_or(u32::MAX));
    let required_ids = u32::try_from(max_vms.max(1))
        .context("TARIT_MAX_VMS exceeds the supported jail uid/gid pool size")?;
    if id_count < required_ids {
        bail!("TARIT_VM_JAIL_ID_COUNT must be at least TARIT_MAX_VMS");
    }
    uid_base
        .checked_add(id_count - 1)
        .ok_or_else(|| anyhow::anyhow!("TARIT_VM_JAIL_UID_BASE + ID_COUNT overflows u32"))?;
    gid_base
        .checked_add(id_count - 1)
        .ok_or_else(|| anyhow::anyhow!("TARIT_VM_JAIL_GID_BASE + ID_COUNT overflows u32"))?;
    if profile != SUPPORTED_VM_JAIL_PROFILE {
        bail!(
            "unsupported TARIT_VM_JAIL_PROFILE={profile:?}; supported profile is {SUPPORTED_VM_JAIL_PROFILE}"
        );
    }
    if !seccomp {
        bail!("TARIT_VM_JAIL_SECCOMP=0 is unsupported for the safe jail profile");
    }

    Ok(Some(VmJailConfig {
        base_dir,
        uid_base,
        gid_base,
        id_count,
        profile,
        seccomp,
        pid_namespace,
        network_namespace,
    }))
}

fn parse_disk_pressure_config() -> Result<DiskPressureConfig> {
    let bytes_high = env_optional_positive_u64("TARIT_DISK_BYTES_HIGH_WATERMARK")?;
    let bytes_low = env_optional_positive_u64("TARIT_DISK_BYTES_LOW_WATERMARK")?;
    let inodes_high = env_optional_positive_u64("TARIT_DISK_INODES_HIGH_WATERMARK")?;
    let inodes_low = env_optional_positive_u64("TARIT_DISK_INODES_LOW_WATERMARK")?;
    validate_watermark_pair("TARIT_DISK_BYTES", bytes_high, bytes_low)?;
    validate_watermark_pair("TARIT_DISK_INODES", inodes_high, inodes_low)?;
    Ok(DiskPressureConfig {
        bytes_high,
        bytes_low,
        inodes_high,
        inodes_low,
        sweep_interval_secs: env_positive_u64("TARIT_ARTIFACT_GC_INTERVAL_SECS", 30)?,
        artifact_min_age_secs: env_positive_u64("TARIT_ARTIFACT_GC_MIN_AGE_SECS", 300)?,
    })
}

fn validate_watermark_pair(prefix: &str, high: Option<u64>, low: Option<u64>) -> Result<()> {
    match (high, low) {
        (None, None) => Ok(()),
        (Some(high), Some(low)) if low < high => Ok(()),
        (Some(_), Some(_)) => {
            bail!("{prefix}_LOW_WATERMARK must be less than {prefix}_HIGH_WATERMARK")
        }
        _ => bail!("{prefix}_HIGH_WATERMARK and {prefix}_LOW_WATERMARK must be set together"),
    }
}

fn env_positive_usize(key: &str, default: usize) -> Result<usize> {
    let value = env_positive_u64(key, default as u64)?;
    usize::try_from(value).with_context(|| format!("{key} exceeds this platform's size limit"))
}

fn env_permit_limit(key: &str, default: usize) -> Result<usize> {
    let limit = env_positive_usize(key, default)?;
    if limit > tokio::sync::Semaphore::MAX_PERMITS {
        bail!("{key} exceeds the runtime semaphore capacity");
    }
    Ok(limit)
}

fn env_optional_positive_usize(key: &str) -> Result<Option<usize>> {
    env_optional_positive_u64(key)?
        .map(|value| {
            usize::try_from(value)
                .with_context(|| format!("{key} exceeds this platform's size limit"))
        })
        .transpose()
}

fn env_usize(key: &str) -> Option<usize> {
    env::var(key).ok().and_then(|s| s.parse().ok())
}

fn non_empty_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(expand_path(trimmed))
    }
}

fn normalize_cpu_weight(weight: u64) -> u64 {
    weight.clamp(1, 10_000)
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn default_net_state_path(db_path: &Path) -> PathBuf {
    let file_name = db_path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| "fleet.db".into());
    db_path.with_file_name(format!("{file_name}.net.json"))
}

pub fn expand_path(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(())).lock().unwrap()
    }

    fn parse_reap(raw: Option<&str>) -> bool {
        raw.and_then(parse_bool).unwrap_or(true)
    }

    const SHARED_BLOCK_ENV: &[&str] = &[
        "TARIT_SHARED_BLOCK_PROVIDER",
        "TARIT_SHARED_BLOCK_ENDPOINT",
        "TARIT_SHARED_BLOCK_EXPORT",
        "TARIT_SHARED_BLOCK_MOUNT_ROOT",
        "TARIT_SHARED_BLOCK_MAX_BYTES",
        "TARIT_SHARED_BLOCK_TIMEOUT_MS",
        "TARIT_SHARED_BLOCK_SECURITY",
    ];

    fn clear_shared_block_env() {
        for key in SHARED_BLOCK_ENV {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn shared_block_config_is_all_or_none() {
        let _guard = env_lock();
        clear_shared_block_env();
        assert!(parse_shared_block_config().unwrap().is_none());

        std::env::set_var("TARIT_SHARED_BLOCK_ENDPOINT", "127.0.0.1");
        let error = parse_shared_block_config().expect_err("partial config must fail closed");
        assert!(error.to_string().contains("TARIT_SHARED_BLOCK_PROVIDER"));
        clear_shared_block_env();
    }

    #[test]
    fn shared_block_config_parses_validated_nfs_profile() {
        let _guard = env_lock();
        clear_shared_block_env();
        std::env::set_var("TARIT_SHARED_BLOCK_PROVIDER", "nfs_v4_1_block");
        std::env::set_var("TARIT_SHARED_BLOCK_ENDPOINT", "127.0.0.1");
        std::env::set_var("TARIT_SHARED_BLOCK_EXPORT", "/srv/tarit");
        std::env::set_var("TARIT_SHARED_BLOCK_MOUNT_ROOT", "/run/tarit/shared-block");
        std::env::set_var("TARIT_SHARED_BLOCK_MAX_BYTES", "8388608");
        std::env::set_var("TARIT_SHARED_BLOCK_TIMEOUT_MS", "30000");

        let config = parse_shared_block_config().unwrap().unwrap();
        assert_eq!(config.kind, SharedBlockProviderKind::NfsV4_1);
        assert_eq!(config.security, tarit_volume::NfsSecurityFlavor::Sys);
        assert_eq!(config.endpoint, "127.0.0.1");
        assert_eq!(config.export, "/srv/tarit");
        assert_eq!(config.mount_root, PathBuf::from("/run/tarit/shared-block"));
        assert_eq!(config.max_size_bytes, 8 * 1024 * 1024);
        assert_eq!(config.operation_timeout_ms, 30_000);
        let debug = format!("{config:?}");
        assert!(!debug.contains("127.0.0.1"));
        assert!(!debug.contains("/srv/tarit"));
        clear_shared_block_env();
    }

    #[test]
    fn production_database_url_must_not_fall_back_to_plaintext() {
        let error = validate_production_database_url("postgres://u:secret@db.example:5432/tarit")
            .expect_err("the default sslmode=prefer must not pass the production gate");
        assert!(error.to_string().contains("sslmode=require"));
        validate_production_database_url(
            "postgres://u:secret@db.example:5432/tarit?sslmode=require",
        )
        .unwrap();
        validate_production_database_url("postgres://u@%2Frun%2Fpostgresql/tarit").unwrap();
        let error =
            validate_production_database_url("postgres://u:secret@db.example/tarit?sslmode=bogus")
                .expect_err("unknown sslmode must be rejected");
        assert!(!error.to_string().contains("secret"));
    }

    #[test]
    fn production_shared_nfs_requires_privacy_protection() {
        let base = SharedBlockConfig {
            kind: SharedBlockProviderKind::NfsV4_1,
            security: tarit_volume::NfsSecurityFlavor::Sys,
            endpoint: "server.internal".into(),
            export: "/srv/tarit".into(),
            mount_root: PathBuf::from("/run/tarit/shared-block"),
            max_size_bytes: 8 * 1024 * 1024,
            operation_timeout_ms: 30_000,
        };
        let error = validate_production_shared_block(&base)
            .expect_err("AUTH_SYS must not be admitted in production");
        assert!(error.to_string().contains("krb5p"));
        let protected = SharedBlockConfig {
            security: tarit_volume::NfsSecurityFlavor::Krb5Privacy,
            ..base
        };
        validate_production_shared_block(&protected).unwrap();
    }

    #[test]
    fn shared_block_security_flavor_is_validated() {
        let _guard = env_lock();
        clear_shared_block_env();
        std::env::set_var("TARIT_SHARED_BLOCK_PROVIDER", "nfs_v4_1_block");
        std::env::set_var("TARIT_SHARED_BLOCK_ENDPOINT", "server.internal");
        std::env::set_var("TARIT_SHARED_BLOCK_EXPORT", "/srv/tarit");
        std::env::set_var("TARIT_SHARED_BLOCK_MOUNT_ROOT", "/run/tarit/shared-block");
        std::env::set_var("TARIT_SHARED_BLOCK_SECURITY", "krb5p");
        let config = parse_shared_block_config().unwrap().unwrap();
        assert_eq!(
            config.security,
            tarit_volume::NfsSecurityFlavor::Krb5Privacy
        );

        std::env::set_var("TARIT_SHARED_BLOCK_SECURITY", "soft");
        let error = parse_shared_block_config().expect_err("unknown flavor must fail closed");
        assert!(error.to_string().contains("supported values"));
        clear_shared_block_env();
    }

    #[test]
    fn shared_block_config_rejects_too_small_volume_ceiling() {
        let _guard = env_lock();
        clear_shared_block_env();
        std::env::set_var("TARIT_SHARED_BLOCK_PROVIDER", "nfs_v4_1_block");
        std::env::set_var("TARIT_SHARED_BLOCK_ENDPOINT", "127.0.0.1");
        std::env::set_var("TARIT_SHARED_BLOCK_EXPORT", "/srv/tarit");
        std::env::set_var("TARIT_SHARED_BLOCK_MOUNT_ROOT", "/run/tarit/shared-block");
        std::env::set_var("TARIT_SHARED_BLOCK_MAX_BYTES", "1024");
        let error = parse_shared_block_config().expect_err("undersized ceiling must fail");
        assert!(error.to_string().contains("must be at least"));
        clear_shared_block_env();
    }

    #[test]
    fn reap_on_shutdown_defaults_true() {
        assert!(parse_reap(None));
        assert!(parse_reap(Some("unexpected")));
    }

    #[test]
    fn production_keeps_vms_running_when_taritd_stops() {
        assert!(!default_reap_on_shutdown(true));
        assert!(default_reap_on_shutdown(false));
    }

    #[test]
    fn reap_on_shutdown_parses_boolean_values() {
        for value in ["1", "true", "TRUE", "yes", "on"] {
            assert!(parse_reap(Some(value)), "{value}");
        }
        for value in ["0", "false", "FALSE", "no", "off"] {
            assert!(!parse_reap(Some(value)), "{value}");
        }
    }

    #[test]
    fn a_start_waits_for_running_vms_ten_minutes_at_most() {
        const MAX_WAIT: &str = "TARIT_READOPT_MAX_WAIT_SECS";
        let _guard = env_lock();
        assert_eq!(readopt_max_wait().unwrap(), None);
        for (secs, waits) in [("120", 120), ("600", 600), ("3600", 600)] {
            env::set_var(MAX_WAIT, secs);
            let max_wait = std::time::Duration::from_secs(waits);
            assert_eq!(readopt_max_wait().unwrap(), Some(max_wait));
        }
        env::remove_var(MAX_WAIT);
    }

    /// With the rest of the configuration, before anything is touched.
    #[test]
    fn verified_files_settings_are_refused_when_they_cannot_be_read() {
        const KEEP: &str = "TARIT_KEEP_VERIFIED_FILES";
        const MAX_WAIT: &str = "TARIT_DIGEST_PREWARM_MAX_WAIT_SECS";
        let _guard = env_lock();
        let settings = |keep: Option<&str>, max_wait: Option<&str>| {
            for (name, value) in [(KEEP, keep), (MAX_WAIT, max_wait)] {
                match value {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
            let settings = verified_files_settings();
            env::remove_var(KEEP);
            env::remove_var(MAX_WAIT);
            settings.map(|settings| (settings.keep, settings.max_wait.as_secs()))
        };
        assert_eq!(settings(None, None).unwrap(), (true, 600));
        assert_eq!(settings(Some("off"), Some("0")).unwrap(), (false, 0));
        let error = format!("{:#}", settings(Some("none"), None).unwrap_err());
        assert!(error.contains(KEEP), "{error}");
        for value in ["10m", "-1", ""] {
            let error = format!("{:#}", settings(None, Some(value)).unwrap_err());
            assert!(error.contains(MAX_WAIT), "{error}");
        }
    }

    #[test]
    fn parses_env_api_keys_with_roles_and_quotas() {
        let parsed = parse_api_keys_env("key1:tenant-a:user:20,key2:tenant_b:admin:0").unwrap();
        let registry = ApiKeyRegistry::from_plaintext_entries(parsed).unwrap();

        let user = registry.resolve("key1").unwrap();
        assert_eq!(user.tenant, "tenant-a");
        assert_eq!(user.role, ApiRole::User);
        assert_eq!(user.max_vms, Some(20));

        let admin = registry.resolve("key2").unwrap();
        assert_eq!(admin.tenant, "tenant_b");
        assert_eq!(admin.role, ApiRole::Admin);
        assert_eq!(admin.max_vms, None);
        assert!(registry.resolve("missing").is_none());
    }

    fn service_registry() -> ApiKeyRegistry {
        let parsed = parse_api_keys_env(
            "user-key:tenant-a:user:3,admin-key:default:admin,service-key:svc:service:2",
        )
        .unwrap();
        ApiKeyRegistry::from_plaintext_entries(parsed).unwrap()
    }

    #[test]
    fn a_signed_identity_gets_this_nodes_limit_for_its_key() {
        let registry = ApiKeyRegistry::from_plaintext_entries(
            parse_api_keys_env(
                "user-key:tenant-a:user:3,admin-key:default:admin,service-key:svc:service:2,\
                 provisioned-key:svc.bob:user:1",
            )
            .unwrap(),
        )
        .unwrap();
        for (key, acting) in [
            ("user-key", None),
            ("admin-key", None),
            ("service-key", Some("svc.alice")),
            ("service-key", Some("svc.bob")),
        ] {
            let assertion = acting.map(str::as_bytes);
            let identity = registry.resolve_acting(key, assertion.as_slice()).unwrap();
            assert_eq!(
                registry.configured_max_vms(&identity),
                Some(identity.max_vms),
                "{key} {acting:?}"
            );
        }
        let user = registry.resolve("user-key").unwrap();
        let elsewhere = ApiKeyRegistry::from_plaintext_entries(
            parse_api_keys_env("other-key:tenant-a:user:9").unwrap(),
        )
        .unwrap();
        // A key this node does not have, or one named for another tenant or
        // role, has no limit here rather than an unlimited one.
        assert_eq!(elsewhere.configured_max_vms(&user), None);
        for forged in [
            ApiIdentity {
                tenant: "tenant-b".into(),
                ..user.clone()
            },
            ApiIdentity {
                role: ApiRole::Admin,
                ..user.clone()
            },
        ] {
            assert_eq!(registry.configured_max_vms(&forged), None);
        }
        let alice = registry
            .resolve_acting("service-key", &[b"svc.alice"])
            .unwrap();
        for forged in [
            ApiIdentity {
                tenant: "svc.bob".into(),
                ..alice.clone()
            },
            ApiIdentity {
                role: ApiRole::User,
                ..alice.clone()
            },
        ] {
            assert_eq!(registry.configured_max_vms(&forged), None);
        }
    }

    #[test]
    fn service_key_acts_only_for_a_named_tenant_in_its_namespace() {
        let registry = service_registry();
        let service = registry.resolve("service-key").unwrap();
        assert_eq!(service.role, ApiRole::Service);
        assert!(!service.is_admin());

        let alice = registry
            .resolve_acting("service-key", &[b"svc.alice"])
            .unwrap();
        assert_eq!(alice.tenant, "svc.alice");
        assert_eq!(alice.role, ApiRole::Service);
        assert!(!alice.is_admin());
        // The service key's quota applies to each tenant it acts for.
        assert_eq!(alice.max_vms, Some(2));
        // Usage and audit rows are scoped to the tenant, not shared by the key.
        let bob = registry
            .resolve_acting("service-key", &[b"svc.bob"])
            .unwrap();
        assert_eq!(
            alice.api_key_id,
            format!("service:{}/svc.alice", service.api_key_id)
        );
        assert_ne!(alice.api_key_id, bob.api_key_id);

        let refused = |headers: &[&[u8]]| registry.resolve_acting("service-key", headers);
        assert!(matches!(refused(&[]), Err(OrchError::Forbidden(_))));
        for outside in [&b"svc"[..], b"svc.", b"svcx.alice", b"tenant-a", b"default"] {
            assert!(
                matches!(refused(&[outside]), Err(OrchError::Forbidden(_))),
                "{}",
                String::from_utf8_lossy(outside)
            );
        }
        for malformed in [&b"svc.a/b"[..], b"svc.a b", b"", b"svc.\xff"] {
            assert!(matches!(
                refused(&[malformed]),
                Err(OrchError::BadRequest(_))
            ));
        }
        assert!(matches!(
            refused(&[b"svc.alice", b"svc.alice"]),
            Err(OrchError::BadRequest(_))
        ));
        assert!(matches!(
            registry.resolve_acting("missing", &[b"svc.alice"]),
            Err(OrchError::Unauthorized)
        ));
    }

    #[test]
    fn admin_and_user_keys_always_act_as_themselves() {
        let registry = service_registry();
        for key in ["user-key", "admin-key"] {
            assert_eq!(
                registry.resolve_acting(key, &[]).unwrap(),
                registry.resolve(key).unwrap()
            );
            assert_eq!(
                registry.resolve_acting(key, &[b"svc.alice"]).unwrap(),
                registry.resolve(key).unwrap()
            );
        }
        assert!(matches!(
            registry.resolve_acting("missing", &[]),
            Err(OrchError::Unauthorized)
        ));
    }

    #[test]
    fn asserted_tenant_ids_are_bounded_in_length() {
        let registry = service_registry();
        let tenant = |len: usize| format!("svc.{}", "a".repeat(len - "svc.".len()));
        let longest = tenant(MAX_ASSERTED_TENANT_LEN);
        let acting = registry
            .resolve_acting("service-key", &[longest.as_bytes()])
            .unwrap();
        assert_eq!(acting.tenant, longest);
        for too_long in [MAX_ASSERTED_TENANT_LEN + 1, 4096] {
            assert!(matches!(
                registry.resolve_acting("service-key", &[tenant(too_long).as_bytes()]),
                Err(OrchError::BadRequest(_))
            ));
        }
        // Configured tenants and direct keys are not affected by the bound.
        let configured = format!("{}-user", "t".repeat(MAX_ASSERTED_TENANT_LEN));
        let registry = ApiKeyRegistry::from_plaintext_entries(vec![(
            "user-key".into(),
            configured.clone(),
            ApiRole::User,
            0,
        )])
        .unwrap();
        assert_eq!(
            registry
                .resolve_acting("user-key", &[longest.as_bytes()])
                .unwrap()
                .tenant,
            configured
        );
    }

    #[test]
    fn service_namespaces_must_not_overlap_other_keys() {
        for raw in [
            "user-key:svc:user,service-key:svc:service",
            "admin-key:svc.ops:admin,service-key:svc:service",
            "one:svc:service,two:svc.inner:service",
        ] {
            let parsed = parse_api_keys_env(raw).unwrap();
            assert!(
                ApiKeyRegistry::from_plaintext_entries(parsed).is_err(),
                "{raw}"
            );
        }
        for raw in [
            "user-key:svc.alice:user,service-key:svc:service",
            "user-key:svc-other:user,service-key:svc:service",
            "one:svc:service,two:svc:service",
            "one:svc:service,two:other:service",
        ] {
            let parsed = parse_api_keys_env(raw).unwrap();
            assert!(
                ApiKeyRegistry::from_plaintext_entries(parsed).is_ok(),
                "{raw}"
            );
        }
        assert!("SERVICE".parse::<ApiRole>().unwrap() == ApiRole::Service);
        assert!("owner".parse::<ApiRole>().is_err());
    }

    #[test]
    fn native_shells_are_off_for_service_tenants_unless_enabled() {
        let registry = service_registry();
        let alice = registry
            .resolve_acting("service-key", &[b"svc.alice"])
            .unwrap();
        let user = registry.resolve("user-key").unwrap();
        let admin = registry.resolve("admin-key").unwrap();

        assert!(matches!(
            registry.ensure_native_shell(&alice),
            Err(OrchError::Forbidden(_))
        ));
        assert!(registry.ensure_native_shell(&user).is_ok());
        assert!(registry.ensure_native_shell(&admin).is_ok());
        assert!(!registry.native_shell_allowed_for_owner("svc.alice", None));
        assert!(registry.native_shell_allowed_for_owner("tenant-a", None));
        assert!(registry.native_shell_allowed_for_owner("default", None));
        assert_eq!(registry.service_namespace("svc.alice"), Some("svc"));
        assert_eq!(registry.service_namespace("tenant-a"), None);

        let revoked = ApiKeyRegistry::default();
        assert!(!revoked.native_shell_allowed_for_owner(&alice.tenant, Some(&alice.api_key_id)));

        // A namespace tenant with its own user key keeps SSH to VMs that no
        // service request created.
        let direct = ApiKeyRegistry::from_plaintext_entries(
            parse_api_keys_env("alice-key:svc.alice:user,service-key:svc:service").unwrap(),
        )
        .unwrap();
        let alice_key_id = direct.resolve("alice-key").unwrap().api_key_id;
        assert!(direct.native_shell_allowed_for_owner("svc.alice", Some(&alice_key_id)));
        assert!(direct.native_shell_allowed_for_owner("svc.alice", None));
        assert!(!direct.native_shell_allowed_for_owner("svc.alice", Some(&alice.api_key_id)));
        assert!(!direct.native_shell_allowed_for_owner("svc.bob", Some(&alice_key_id)));
        assert!(!direct.native_shell_allowed_for_owner("svc.bob", None));
        // Shares still treat her as a service tenant.
        assert!(direct.involves_service("svc.alice", Some(&alice_key_id)));

        let enabled = service_registry().with_service_shell_access(true);
        assert!(enabled.ensure_native_shell(&alice).is_ok());
        assert!(enabled.native_shell_allowed_for_owner("svc.alice", None));
    }

    #[test]
    fn share_forward_headers_parse_as_a_strict_allowlist() {
        let names = parse_share_forward_headers(" X-App-Token, authorization ,,x-app-token")
            .unwrap()
            .into_iter()
            .map(|name| name.as_str().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, ["x-app-token", "authorization"]);
        assert!(parse_share_forward_headers("").unwrap().is_empty());
        for refused in [
            "x-api-key",
            "x-tarit-share-token",
            "x-tarit-on-behalf-of",
            "host",
            "connection",
            "proxy-authorization",
            "x-forwarded-for",
            "bad header",
        ] {
            assert!(parse_share_forward_headers(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn api_key_registry_hashes_and_does_not_debug_raw_keys() {
        let registry = ApiKeyRegistry::from_plaintext_entries(vec![(
            "super-secret-key".to_string(),
            "tenant-a".to_string(),
            ApiRole::User,
            1,
        )])
        .unwrap();

        assert_eq!(registry.len(), 1);
        assert!(registry.resolve("super-secret-key").is_some());
        assert!(registry.resolve("wrong").is_none());
        assert!(!format!("{registry:?}").contains("super-secret-key"));
        assert!(constant_time_eq(
            &hash_api_key("super-secret-key"),
            &hash_api_key("super-secret-key")
        ));
        assert!(!constant_time_eq(
            &hash_api_key("super-secret-key"),
            &hash_api_key("other-key")
        ));
    }

    #[test]
    fn warm_class_derives_hysteresis_watermarks_from_target() {
        let class = WarmClassSpec::default_class().finish().unwrap();

        assert_eq!(class.hard_floor, 4);
        assert_eq!(class.low_watermark, 6);
        assert_eq!(class.target, 8);
        assert_eq!(class.high_watermark, 10);
    }

    #[test]
    fn hysteresis_refill_decision_starts_below_low_and_fills_to_target() {
        let class = WarmClassSpec::default_class().finish().unwrap();

        assert_eq!(class.refill_needed(6), 0);
        assert_eq!(class.refill_needed(5), 3);
        assert_eq!(class.refill_needed(0), 8);
        assert_eq!(class.refill_needed(10), 0);
    }

    #[test]
    fn a_refill_continues_across_rounds_until_the_pool_is_at_target() {
        let class = WarmClassSpec::default_class().finish().unwrap();
        let mut filling = false;

        assert_eq!(class.refill_round(6, &mut filling), 0, "not below low");
        assert_eq!(class.refill_round(5, &mut filling), 3);
        assert_eq!(
            class.refill_round(7, &mut filling),
            1,
            "past low, not at target"
        );
        assert_eq!(class.refill_round(8, &mut filling), 0);
        assert_eq!(class.refill_round(7, &mut filling), 0, "refill finished");
        assert_eq!(class.refill_round(0, &mut filling), 8);
        assert_eq!(class.refill_round(10, &mut filling), 0);
        assert!(!filling);
    }

    #[test]
    fn warm_pool_config_parses_explicit_watermarks_and_refill_cgroup() {
        let file: FileConfig = toml::from_str(
            r#"
            [warm_pool]
            enabled = true
            cpu_overcommit = 3.5
            replenish_concurrency = 0
            prewarm_clones = true
            refill_cgroup = "/sys/fs/cgroup/taritd-refill"
            refill_cpu_weight = 10

            [[warm_pool.class]]
            vcpus = 2
            memory_mib = 512
            hard_floor = 3
            low_watermark = 5
            target = 8
            high_watermark = 11
            restore = true
            rootfs = "target/taritd-config-test/rootfs.ext4"
            prewarm = "node -e 0"
            "#,
        )
        .unwrap();

        let config = warm_pool_draft_from_file(Some(&file)).finish().unwrap();
        assert!(config.enabled);
        assert_eq!(config.cpu_overcommit, 3.5);
        assert_eq!(config.replenish_concurrency, 1);
        assert!(config.prewarm_clones);
        assert_eq!(
            config.refill_cgroup.path,
            Some(PathBuf::from("/sys/fs/cgroup/taritd-refill"))
        );
        assert_eq!(config.refill_cgroup.cpu_weight, 10);

        let class = &config.classes[0];
        assert_eq!(class.vcpus, 2);
        assert_eq!(class.memory_mib, 512);
        assert_eq!(class.hard_floor, 3);
        assert_eq!(class.low_watermark, 5);
        assert_eq!(class.target, 8);
        assert_eq!(class.high_watermark, 11);
        assert!(class.restore);
        assert_eq!(class.prewarm.as_deref(), Some("node -e 0"));
        assert_eq!(
            class.rootfs,
            Some(PathBuf::from("target/taritd-config-test/rootfs.ext4"))
        );
    }

    #[test]
    fn clones_are_prewarmed_only_when_asked_and_the_environment_wins() {
        let _guard = env_lock();
        let with_env = |value: Option<&str>, in_file: bool| {
            match value {
                Some(value) => std::env::set_var("TARIT_WARM_POOL_PREWARM_CLONES", value),
                None => std::env::remove_var("TARIT_WARM_POOL_PREWARM_CLONES"),
            }
            let mut draft = WarmPoolDraft {
                prewarm_clones: in_file,
                ..WarmPoolDraft::default()
            };
            apply_warm_pool_env(&mut draft);
            std::env::remove_var("TARIT_WARM_POOL_PREWARM_CLONES");
            draft.prewarm_clones
        };
        assert!(!WarmPoolDraft::default().prewarm_clones);
        assert!(!with_env(None, false));
        assert!(with_env(None, true));
        assert!(with_env(Some("1"), false));
        assert!(with_env(Some("TRUE"), false));
        assert!(!with_env(Some("0"), true));
        assert!(!with_env(Some("yes please"), true));
    }

    #[test]
    fn a_warm_class_takes_the_egress_list_a_create_takes_but_no_host_names() {
        let class_with = |egress: &str| {
            let file: FileConfig = toml::from_str(&format!(
                "[warm_pool]\nenabled = true\n\
                 [[warm_pool.class]]\nvcpus = 1\nmemory_mib = 256\ntarget = 8\n{egress}\n"
            ))
            .unwrap();
            warm_pool_draft_from_file(Some(&file))
                .finish()
                .map(|config| config.classes[0].egress.clone())
        };
        // A file from before the setting, and an empty list, are deny all.
        assert!(class_with("").unwrap().is_empty());
        assert!(class_with("egress = []").unwrap().is_empty());
        assert_eq!(class_with(r#"egress = ["0.0.0.0/0"]"#).unwrap().len(), 1);
        let entries = ["203.0.113.9/24", "198.51.100.10:443", "203.0.113.0/24"];
        assert_eq!(
            class_with(&format!("egress = {entries:?}")).unwrap(),
            crate::egress_names::normalize_declared(&entries.map(String::from)).unwrap()
        );
        for (egress, reason) in [
            (r#"["203.0.113.0/33"]"#, "203.0.113.0/33"),
            (r#"["example.com:443"]"#, "is a host name"),
        ] {
            let error = format!(
                "{:#}",
                class_with(&format!("egress = {egress}")).unwrap_err()
            );
            assert!(error.contains(reason), "{error}");
            assert!(error.contains("1 vCPU/256 MiB"), "{error}");
        }
    }

    #[test]
    fn a_warm_class_requires_the_hook_only_when_asked_and_only_for_restored_vms() {
        let _guard = env_lock();
        let class_with = |settings: &str, restore_env: Option<&str>| {
            let file: FileConfig = toml::from_str(&format!(
                "[warm_pool]\nenabled = true\n\
                 [[warm_pool.class]]\nvcpus = 1\nmemory_mib = 256\ntarget = 8\n{settings}\n"
            ))
            .unwrap();
            if let Some(value) = restore_env {
                std::env::set_var("TARIT_WARM_POOL_RESTORE", value);
            }
            let config = load_warm_pool(Some(&file));
            std::env::remove_var("TARIT_WARM_POOL_RESTORE");
            config.map(|config| config.classes[0].require_post_fork_hook)
        };
        let file: FileConfig = toml::from_str(
            "[warm_pool]\nenabled = true\n[[warm_pool.class]]\nvcpus = 1\nmemory_mib = 256\n\
             target = 8\nrequire_post_fork_hook = true\nhandover = true\n\
             [[warm_pool.class]]\nvcpus = 2\nmemory_mib = 256\ntarget = 8\n",
        )
        .unwrap();
        let mut config = load_warm_pool(Some(&file)).unwrap();
        assert!(config.classes[0].handover && !config.classes[1].handover);
        assert!(refuse_handover_in_fleet(&config, false).is_ok());
        let error = refuse_handover_in_fleet(&config, true).unwrap_err();
        assert!(error.to_string().contains("not supported in a fleet"));
        config.classes[0].handover = false;
        assert!(refuse_handover_in_fleet(&config, true).is_ok());
        let error = class_with("handover = true", None).unwrap_err().to_string();
        assert!(
            error.contains("handover without require_post_fork_hook"),
            "{error}"
        );
        assert!(!class_with("", None).unwrap());
        assert!(!class_with("require_post_fork_hook = false\nrestore = false", None).unwrap());
        assert!(class_with("require_post_fork_hook = true", None).unwrap());
        for (settings, restore_env) in [
            ("require_post_fork_hook = true\nrestore = false", None),
            ("require_post_fork_hook = true", Some("0")),
        ] {
            let error = class_with(settings, restore_env).unwrap_err().to_string();
            assert!(error.contains("1 vCPU/256 MiB"), "{error}");
            assert!(
                error.contains("require_post_fork_hook with restore = false"),
                "{error}"
            );
        }
    }

    #[test]
    fn the_egress_variable_replaces_the_list_of_the_first_class() {
        let _guard = env_lock();
        let with_env = |value: &str| {
            std::env::set_var("TARIT_WARM_POOL_EGRESS", value);
            let mut draft = WarmPoolDraft::default();
            draft.classes[0].egress = vec!["192.0.2.0/24".into()];
            apply_warm_pool_env(&mut draft);
            std::env::remove_var("TARIT_WARM_POOL_EGRESS");
            draft.classes[0].egress.clone()
        };
        assert_eq!(
            with_env("203.0.113.0/24, 198.51.100.10:443"),
            ["203.0.113.0/24", "198.51.100.10:443"]
        );
        assert_eq!(with_env(" "), ["192.0.2.0/24"]);
    }

    #[test]
    fn warm_pool_config_rejects_invalid_watermark_order() {
        let file: FileConfig = toml::from_str(
            r#"
            [warm_pool]
            enabled = true

            [[warm_pool.class]]
            vcpus = 1
            memory_mib = 256
            hard_floor = 7
            low_watermark = 6
            target = 8
            high_watermark = 10
            "#,
        )
        .unwrap();

        assert!(warm_pool_draft_from_file(Some(&file)).finish().is_err());
    }

    #[test]
    fn vm_jail_config_requires_base_uid_and_gid_together() {
        let _guard = env_lock();
        std::env::set_var("TARIT_VM_JAIL_BASE", "/srv/tarit/jails");
        std::env::remove_var("TARIT_VM_JAIL_UID_BASE");
        std::env::remove_var("TARIT_VM_JAIL_GID_BASE");
        std::env::remove_var("TARIT_VM_JAIL_ID_COUNT");
        let error = parse_vm_jail_config(4).expect_err("partial jail config must fail");
        assert!(error.to_string().contains("TARIT_VM_JAIL_UID_BASE"));
        std::env::remove_var("TARIT_VM_JAIL_BASE");
    }

    #[test]
    fn the_default_vm_cap_follows_the_vcpu_ceiling() {
        assert_eq!(super::default_max_vms(8), 32);
        assert_eq!(super::default_max_vms(48), 48);
        assert_eq!(super::default_max_vms(512), 512);
    }

    #[test]
    fn vm_jail_config_defaults_id_count_to_max_vms() {
        let _guard = env_lock();
        std::env::set_var("TARIT_VM_JAIL_BASE", "/srv/tarit/jails");
        std::env::set_var("TARIT_VM_JAIL_UID_BASE", "200000");
        std::env::set_var("TARIT_VM_JAIL_GID_BASE", "300000");
        std::env::remove_var("TARIT_VM_JAIL_ID_COUNT");
        let jail = parse_vm_jail_config(8).unwrap().expect("jail config");
        assert_eq!(jail.base_dir, PathBuf::from("/srv/tarit/jails"));
        assert_eq!(jail.uid_base, 200_000);
        assert_eq!(jail.gid_base, 300_000);
        assert_eq!(jail.id_count, 8);
        assert_eq!(jail.profile, SUPPORTED_VM_JAIL_PROFILE);
        assert!(jail.seccomp);
        std::env::remove_var("TARIT_VM_JAIL_BASE");
        std::env::remove_var("TARIT_VM_JAIL_UID_BASE");
        std::env::remove_var("TARIT_VM_JAIL_GID_BASE");
    }

    #[test]
    fn vm_jail_parses_pid_and_network_namespaces() {
        let _guard = env_lock();
        std::env::set_var("TARIT_VM_JAIL_BASE", "/srv/tarit/jails");
        std::env::set_var("TARIT_VM_JAIL_UID_BASE", "200000");
        std::env::set_var("TARIT_VM_JAIL_GID_BASE", "300000");
        std::env::set_var("TARIT_VM_JAIL_PID_NAMESPACE", "1");
        std::env::set_var("TARIT_VM_JAIL_NETWORK_NAMESPACE", "1");
        let jail = parse_vm_jail_config(8).unwrap().unwrap();
        assert!(jail.pid_namespace);
        assert!(jail.network_namespace);
        for key in [
            "TARIT_VM_JAIL_BASE",
            "TARIT_VM_JAIL_UID_BASE",
            "TARIT_VM_JAIL_GID_BASE",
            "TARIT_VM_JAIL_PID_NAMESPACE",
            "TARIT_VM_JAIL_NETWORK_NAMESPACE",
        ] {
            std::env::remove_var(key);
        }
    }

    #[test]
    fn production_jail_fails_closed_without_network_namespace() {
        let jail = VmJailConfig {
            base_dir: PathBuf::from("/srv/tarit/jails"),
            uid_base: 200_000,
            gid_base: 300_000,
            id_count: 8,
            profile: SUPPORTED_VM_JAIL_PROFILE.into(),
            seccomp: true,
            pid_namespace: true,
            network_namespace: false,
        };
        let error = validate_production_jail_network_isolation(&jail)
            .expect_err("host-network jail must not pass the production gate");
        assert!(error
            .to_string()
            .contains("TARIT_VM_JAIL_NETWORK_NAMESPACE=1"));
    }

    #[test]
    fn egress_exits_are_named_unique_ipv4_addresses() {
        assert!(parse_egress_exits(None).unwrap().is_empty());
        let exits = parse_egress_exits(Some(" static-a=203.0.113.7 , b2=198.51.100.9")).unwrap();
        assert_eq!(exits.len(), 2);
        assert_eq!(exits["static-a"].to_string(), "203.0.113.7");
        for bad in [
            "noequals",
            "Upper=203.0.113.7",
            "a=not-an-ip",
            "a=0.0.0.0",
            "a=127.0.0.1",
            "a=203.0.113.7,b=203.0.113.7",
            "a=203.0.113.7,a=203.0.113.8",
            "a=2001:db8::1",
        ] {
            assert!(parse_egress_exits(Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn deny_egress_cidrs_are_canonical_ipv4_networks() {
        assert!(parse_deny_egress_cidrs(None).unwrap().is_empty());
        assert!(parse_deny_egress_cidrs(Some("  ")).unwrap().is_empty());
        let cidrs = parse_deny_egress_cidrs(Some(
            "10.1.0.0/16, 192.168.0.0/24 ,10.0.0.4,10.1.0.0/16,10.0.0.4/32",
        ))
        .unwrap();
        assert_eq!(
            cidrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["10.0.0.4/32", "10.1.0.0/16", "192.168.0.0/24"]
        );

        for (value, reason) in [
            ("10.1.2.3/16", "has host bits set; write 10.1.0.0/16"),
            ("fd00::/8", "is IPv6"),
            ("::1", "is IPv6"),
            ("storage.internal", "is not an IPv4 CIDR"),
            ("10.0.0.0/33", "is not an IPv4 CIDR"),
            ("0.0.0.0/0", "would deny every destination"),
            ("10.0.0.0/8,", "is not an IPv4 CIDR"),
            ("10.0.0.0/8 10.1.0.0/16", "is not an IPv4 CIDR"),
        ] {
            let error = parse_deny_egress_cidrs(Some(value))
                .expect_err("malformed deny list must not be accepted");
            assert!(error.to_string().contains(reason), "{value:?}: {error}");
        }

        let list = |count: u32| {
            (0..count)
                .map(|index| format!("10.0.{index}.0/24"))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(parse_deny_egress_cidrs(Some(&list(64))).unwrap().len(), 64);
        let error = parse_deny_egress_cidrs(Some(&list(65)))
            .expect_err("an unbounded deny list must not be accepted");
        assert!(error.to_string().contains("at most 64"));
    }

    #[test]
    fn production_refuses_an_empty_infrastructure_deny_list() {
        let error = validate_production_egress_deny(&[])
            .expect_err("production must not start without infrastructure deny ranges");
        assert!(error.to_string().contains("TARIT_DENY_EGRESS_CIDRS"));
        validate_production_egress_deny(&parse_deny_egress_cidrs(Some("10.1.0.0/16")).unwrap())
            .unwrap();
    }

    #[test]
    fn guest_resolver_inside_a_denied_range_is_rejected() {
        // The Azure-provided resolver is the WireServer address, which guests
        // can never reach, with or without an operator list.
        let error = validate_guest_dns_not_denied(&["168.63.129.16".into()], &[])
            .expect_err("an unreachable resolver must not be accepted");
        assert!(error.to_string().contains("168.63.129.16"));
        let operator = parse_deny_egress_cidrs(Some("10.1.0.0/16")).unwrap();
        let error =
            validate_guest_dns_not_denied(&["1.1.1.1".into(), "10.1.0.53".into()], &operator)
                .expect_err("a resolver inside an operator range must not be accepted");
        assert!(error.to_string().contains("10.1.0.53"));
        assert!(error.to_string().contains("10.1.0.0/16"));
        validate_guest_dns_not_denied(
            &[
                "1.1.1.1".into(),
                "10.2.0.53".into(),
                "2606:4700:4700::1111".into(),
            ],
            &operator,
        )
        .unwrap();
        validate_guest_dns_not_denied(&[], &operator).unwrap();
    }
}
