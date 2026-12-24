use crate::api::AppState;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering},
    Arc,
};
use tarit_types::{ShareVisibility, VmStatus};

const SHARE_VISIBILITY_COUNT: usize = 3;
const SHARE_STATUS_CLASS_COUNT: usize = 6;

#[repr(u8)]
#[derive(Clone, Copy)]
pub(crate) enum ShareMetricVisibility {
    Public = 0,
    Private = 1,
    Unknown = 2,
}

impl ShareMetricVisibility {
    fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Unknown => "unknown",
        }
    }
}

impl From<ShareVisibility> for ShareMetricVisibility {
    fn from(visibility: ShareVisibility) -> Self {
        match visibility {
            ShareVisibility::Public => Self::Public,
            ShareVisibility::Private => Self::Private,
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy)]
enum ShareStatusClass {
    Informational = 0,
    Success = 1,
    Redirect = 2,
    ClientError = 3,
    ServerError = 4,
    Cancelled = 5,
}

impl ShareStatusClass {
    fn from_status(status: u16) -> Self {
        match status {
            100..=199 => Self::Informational,
            200..=299 => Self::Success,
            300..=399 => Self::Redirect,
            400..=499 => Self::ClientError,
            _ => Self::ServerError,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Informational => "1xx",
            Self::Success => "2xx",
            Self::Redirect => "3xx",
            Self::ClientError => "4xx",
            Self::ServerError => "5xx",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug)]
pub struct Metrics {
    vm_create_total: AtomicU64,
    vm_create_errors_total: AtomicU64,
    exec_total: AtomicU64,
    store_enqueue_failures_total: AtomicU64,
    execution_records_unsaved_total: AtomicU64,
    store_write_failures_total: AtomicU64,
    share_requests: [AtomicU64; SHARE_VISIBILITY_COUNT * SHARE_STATUS_CLASS_COUNT],
    share_auth_failures_total: AtomicU64,
    share_owner_failures_total: AtomicU64,
    share_target_failures_total: AtomicU64,
    share_bytes_in_total: AtomicU64,
    share_bytes_out_total: AtomicU64,
    active_share_http: AtomicU64,
    active_share_websockets: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            vm_create_total: AtomicU64::new(0),
            vm_create_errors_total: AtomicU64::new(0),
            exec_total: AtomicU64::new(0),
            store_enqueue_failures_total: AtomicU64::new(0),
            execution_records_unsaved_total: AtomicU64::new(0),
            store_write_failures_total: AtomicU64::new(0),
            share_requests: std::array::from_fn(|_| AtomicU64::new(0)),
            share_auth_failures_total: AtomicU64::new(0),
            share_owner_failures_total: AtomicU64::new(0),
            share_target_failures_total: AtomicU64::new(0),
            share_bytes_in_total: AtomicU64::new(0),
            share_bytes_out_total: AtomicU64::new(0),
            active_share_http: AtomicU64::new(0),
            active_share_websockets: AtomicU64::new(0),
        }
    }
}

pub(crate) struct ActiveShareHttp {
    metrics: Arc<Metrics>,
    visibility: AtomicU8,
    finished: AtomicBool,
}

impl ActiveShareHttp {
    pub(crate) fn set_visibility(&self, visibility: ShareMetricVisibility) {
        self.visibility.store(visibility as u8, Ordering::Relaxed);
    }

    pub(crate) fn finish(&self, status: u16) {
        if !self.finished.swap(true, Ordering::AcqRel) {
            self.metrics
                .observe_share(self.visibility(), ShareStatusClass::from_status(status));
        }
    }

    fn visibility(&self) -> ShareMetricVisibility {
        match self.visibility.load(Ordering::Relaxed) {
            value if value == ShareMetricVisibility::Public as u8 => ShareMetricVisibility::Public,
            value if value == ShareMetricVisibility::Private as u8 => {
                ShareMetricVisibility::Private
            }
            _ => ShareMetricVisibility::Unknown,
        }
    }
}

impl Drop for ActiveShareHttp {
    fn drop(&mut self) {
        if !self.finished.swap(true, Ordering::AcqRel) {
            self.metrics
                .observe_share(self.visibility(), ShareStatusClass::Cancelled);
        }
        decrement_gauge(&self.metrics.active_share_http);
    }
}

pub(crate) struct ActiveShareWebSocket {
    metrics: Arc<Metrics>,
}

impl Drop for ActiveShareWebSocket {
    fn drop(&mut self) {
        decrement_gauge(&self.metrics.active_share_websockets);
    }
}

impl Metrics {
    pub fn inc_vm_create_total(&self) {
        increment_counter(&self.vm_create_total, 1);
    }

    pub fn inc_vm_create_errors_total(&self) {
        increment_counter(&self.vm_create_errors_total, 1);
    }

    pub fn inc_exec_total(&self) {
        increment_counter(&self.exec_total, 1);
    }

    pub(crate) fn inc_store_enqueue_failure(&self) {
        increment_counter(&self.store_enqueue_failures_total, 1);
    }

    pub(crate) fn inc_execution_record_unsaved(&self) {
        increment_counter(&self.execution_records_unsaved_total, 1);
    }

    pub(crate) fn inc_store_write_failure(&self) {
        increment_counter(&self.store_write_failures_total, 1);
    }

    pub(crate) fn track_share_http(self: &Arc<Self>) -> ActiveShareHttp {
        increment_counter(&self.active_share_http, 1);
        ActiveShareHttp {
            metrics: Arc::clone(self),
            visibility: AtomicU8::new(ShareMetricVisibility::Unknown as u8),
            finished: AtomicBool::new(false),
        }
    }

    pub(crate) fn track_share_websocket(self: &Arc<Self>) -> ActiveShareWebSocket {
        increment_counter(&self.active_share_websockets, 1);
        ActiveShareWebSocket {
            metrics: Arc::clone(self),
        }
    }

    pub(crate) fn inc_share_auth_failures(&self) {
        increment_counter(&self.share_auth_failures_total, 1);
    }

    pub(crate) fn inc_share_owner_failures(&self) {
        increment_counter(&self.share_owner_failures_total, 1);
    }

    pub(crate) fn inc_share_target_failures(&self) {
        increment_counter(&self.share_target_failures_total, 1);
    }

    pub(crate) fn add_share_bytes_in(&self, bytes: u64) {
        increment_counter(&self.share_bytes_in_total, bytes);
    }

    pub(crate) fn add_share_bytes_out(&self, bytes: u64) {
        increment_counter(&self.share_bytes_out_total, bytes);
    }

    #[cfg(test)]
    pub(crate) fn active_share_websockets(&self) -> u64 {
        self.active_share_websockets.load(Ordering::Relaxed)
    }

    fn observe_share(&self, visibility: ShareMetricVisibility, status: ShareStatusClass) {
        let index = visibility as usize * SHARE_STATUS_CLASS_COUNT + status as usize;
        increment_counter(&self.share_requests[index], 1);
    }

    pub(crate) fn render_share_metrics(&self) -> String {
        let mut out = String::new();
        metric_header(
            &mut out,
            "taritd_share_requests_total",
            "counter",
            "Share gateway requests by bounded visibility and response status class.",
        );
        for visibility in [
            ShareMetricVisibility::Public,
            ShareMetricVisibility::Private,
            ShareMetricVisibility::Unknown,
        ] {
            for status in [
                ShareStatusClass::Informational,
                ShareStatusClass::Success,
                ShareStatusClass::Redirect,
                ShareStatusClass::ClientError,
                ShareStatusClass::ServerError,
                ShareStatusClass::Cancelled,
            ] {
                let index = visibility as usize * SHARE_STATUS_CLASS_COUNT + status as usize;
                let _ = writeln!(
                    out,
                    "taritd_share_requests_total{{visibility=\"{}\",status_class=\"{}\"}} {}",
                    visibility.label(),
                    status.label(),
                    self.share_requests[index].load(Ordering::Relaxed)
                );
            }
        }
        for (name, help, counter) in [
            (
                "taritd_share_auth_failures_total",
                "Share gateway authorization failures.",
                &self.share_auth_failures_total,
            ),
            (
                "taritd_share_owner_failures_total",
                "Share gateway owner resolution failures.",
                &self.share_owner_failures_total,
            ),
            (
                "taritd_share_target_failures_total",
                "Share gateway upstream target failures.",
                &self.share_target_failures_total,
            ),
            (
                "taritd_share_bytes_in_total",
                "Bytes read from share gateway clients.",
                &self.share_bytes_in_total,
            ),
            (
                "taritd_share_bytes_out_total",
                "Bytes written to share gateway clients.",
                &self.share_bytes_out_total,
            ),
        ] {
            metric_header(&mut out, name, "counter", help);
            let _ = writeln!(out, "{} {}", name, counter.load(Ordering::Relaxed));
        }
        for (name, help, gauge) in [
            (
                "taritd_share_active_http",
                "In-flight share gateway HTTP requests.",
                &self.active_share_http,
            ),
            (
                "taritd_share_active_websockets",
                "Active share gateway WebSocket bridges.",
                &self.active_share_websockets,
            ),
        ] {
            metric_header(&mut out, name, "gauge", help);
            let _ = writeln!(out, "{} {}", name, gauge.load(Ordering::Relaxed));
        }
        out
    }

    fn vm_create_total(&self) -> u64 {
        self.vm_create_total.load(Ordering::Relaxed)
    }

    fn vm_create_errors_total(&self) -> u64 {
        self.vm_create_errors_total.load(Ordering::Relaxed)
    }

    fn exec_total(&self) -> u64 {
        self.exec_total.load(Ordering::Relaxed)
    }
}

pub(crate) fn increment_counter(counter: &AtomicU64, amount: u64) {
    counter.update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        current.saturating_add(amount)
    });
}

fn decrement_gauge(gauge: &AtomicU64) {
    gauge.update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        current.saturating_sub(1)
    });
}

pub fn render_metrics(state: &AppState) -> String {
    let mut out = String::new();

    metric_header(
        &mut out,
        "taritd_up",
        "gauge",
        "Whether this taritd process can render metrics.",
    );
    out.push_str("taritd_up 1\n");

    metric_header(
        &mut out,
        "taritd_node_cordoned",
        "gauge",
        "Whether this process currently observes its node as cordoned.",
    );
    let _ = writeln!(
        out,
        "taritd_node_cordoned {}",
        u8::from(state.supervisor.is_cordoned())
    );
    metric_header(
        &mut out,
        "taritd_reap_on_shutdown",
        "gauge",
        "Whether this running daemon is configured to stop its VMs on shutdown.",
    );
    let _ = writeln!(
        out,
        "taritd_reap_on_shutdown {}",
        u8::from(state.config.reap_on_shutdown)
    );

    metric_header(
        &mut out,
        "taritd_vms",
        "gauge",
        "VM records in the local in-memory cache, counted by lifecycle status.",
    );
    for (status, count) in vm_status_counts(state) {
        let _ = writeln!(
            out,
            "taritd_vms{{status=\"{}\"}} {}",
            escape_label_value(status),
            count
        );
    }

    metric_header(
        &mut out,
        "taritd_tenant_vms",
        "gauge",
        if state.config.metrics_expose_tenant_labels {
            "Active VM records in the local in-memory cache, counted by tenant."
        } else {
            "Active VM records counted by tenant. The tenant label is a stable hash unless TARIT_METRICS_EXPOSE_TENANT_LABELS=1."
        },
    );
    let expose_tenant = state.config.metrics_expose_tenant_labels;
    let label_secret = state.config.peer_secret.as_bytes();
    for (tenant, count) in tenant_vm_counts(state) {
        let label = if expose_tenant {
            tenant
        } else {
            hashed_label(label_secret, &tenant)
        };
        let _ = writeln!(
            out,
            "taritd_tenant_vms{{tenant=\"{}\"}} {}",
            escape_label_value(&label),
            count
        );
    }

    metric_header(
        &mut out,
        "taritd_warm_pool_depth",
        "gauge",
        "Idle warm-pool VMs currently parked per class, configured or learned.",
    );
    for (class, depth) in warm_pool_depths(state) {
        let _ = writeln!(
            out,
            "taritd_warm_pool_depth{{class=\"{}\"}} {}",
            escape_label_value(&class),
            depth
        );
    }
    metric_header(
        &mut out,
        "taritd_warm_pool_watermark",
        "gauge",
        "Effective warm-pool hysteresis watermarks per configured class.",
    );
    for (class, watermark, value) in warm_pool_watermarks(state) {
        let _ = writeln!(
            out,
            "taritd_warm_pool_watermark{{class=\"{}\",watermark=\"{}\"}} {}",
            escape_label_value(&class),
            watermark,
            value
        );
    }

    let capacity = state.scheduler.local_capacity(1, 256);
    metric_header(
        &mut out,
        "taritd_scheduler_free_vcpus",
        "gauge",
        "Scheduler-advertised local free vCPU capacity for a 1-vCPU placement.",
    );
    let _ = writeln!(out, "taritd_scheduler_free_vcpus {}", capacity.free_vcpus);
    metric_header(
        &mut out,
        "taritd_scheduler_free_memory_mib",
        "gauge",
        "Scheduler-advertised local free memory capacity for a 256-MiB placement.",
    );
    let _ = writeln!(
        out,
        "taritd_scheduler_free_memory_mib {}",
        capacity.free_memory_mib
    );
    let disk = state.supervisor.disk_pressure_snapshot();
    metric_header(
        &mut out,
        "taritd_disk_pressure",
        "gauge",
        "Whether node disk pressure is blocking VM admission and warm refill.",
    );
    let _ = writeln!(out, "taritd_disk_pressure {}", u8::from(disk.pressured));
    metric_header(
        &mut out,
        "taritd_disk_used_bytes",
        "gauge",
        "Filesystem bytes currently used on the Tarit artifact filesystem.",
    );
    let _ = writeln!(out, "taritd_disk_used_bytes {}", disk.used_bytes);
    metric_header(
        &mut out,
        "taritd_disk_used_inodes",
        "gauge",
        "Filesystem inodes currently used on the Tarit artifact filesystem.",
    );
    let _ = writeln!(out, "taritd_disk_used_inodes {}", disk.used_inodes);
    metric_header(
        &mut out,
        "taritd_artifact_gc_removed",
        "gauge",
        "Tarit-owned artifacts removed by the most recent sweep.",
    );
    let _ = writeln!(
        out,
        "taritd_artifact_gc_removed{{kind=\"file\"}} {}",
        disk.last_removed_files
    );
    let _ = writeln!(
        out,
        "taritd_artifact_gc_removed{{kind=\"jail\"}} {}",
        disk.last_removed_jails
    );

    metric_header(
        &mut out,
        "taritd_vm_create_total",
        "counter",
        "Successful public VM create requests handled by this taritd.",
    );
    let _ = writeln!(
        out,
        "taritd_vm_create_total {}",
        state.metrics.vm_create_total()
    );
    metric_header(
        &mut out,
        "taritd_vm_create_errors_total",
        "counter",
        "Failed public VM create requests handled by this taritd.",
    );
    let _ = writeln!(
        out,
        "taritd_vm_create_errors_total {}",
        state.metrics.vm_create_errors_total()
    );
    metric_header(
        &mut out,
        "taritd_exec_total",
        "counter",
        "Public exec requests accepted by this taritd.",
    );
    let _ = writeln!(out, "taritd_exec_total {}", state.metrics.exec_total());
    metric_header(
        &mut out,
        "taritd_store_enqueue_failures_total",
        "counter",
        "Writes that encountered a full or closed bounded persistence queue.",
    );
    let _ = writeln!(
        out,
        "taritd_store_enqueue_failures_total {}",
        state
            .metrics
            .store_enqueue_failures_total
            .load(Ordering::Relaxed)
    );
    metric_header(
        &mut out,
        "taritd_execution_records_unsaved_total",
        "counter",
        "Completed /v1/execute commands returned although their record could not be saved.",
    );
    let _ = writeln!(
        out,
        "taritd_execution_records_unsaved_total {}",
        state
            .metrics
            .execution_records_unsaved_total
            .load(Ordering::Relaxed)
    );
    metric_header(
        &mut out,
        "taritd_store_write_failures_total",
        "counter",
        "SQLite persistence operations that failed in the background writer.",
    );
    let _ = writeln!(
        out,
        "taritd_store_write_failures_total {}",
        state
            .metrics
            .store_write_failures_total
            .load(Ordering::Relaxed)
    );
    metric_header(
        &mut out,
        "taritd_store_queue_available",
        "gauge",
        "Currently available slots in the bounded persistence queue.",
    );
    let _ = writeln!(
        out,
        "taritd_store_queue_available {}",
        state.store_tx.capacity()
    );

    let pty = state.pty_registry.connection_stats();
    metric_header(
        &mut out,
        "taritd_pty_active_connections",
        "gauge",
        "Active guest PTY WebSocket connections.",
    );
    let _ = writeln!(out, "taritd_pty_active_connections {}", pty.active);
    metric_header(
        &mut out,
        "taritd_pty_connection_limit",
        "gauge",
        "Configured active PTY connection limit by bounded admission scope.",
    );
    for (scope, limit) in [
        ("global", pty.limit_global),
        ("tenant", pty.limit_per_tenant),
        ("vm", pty.limit_per_vm),
    ] {
        let _ = writeln!(
            out,
            "taritd_pty_connection_limit{{scope=\"{scope}\"}} {limit}"
        );
    }
    metric_header(
        &mut out,
        "taritd_pty_admission_rejections_total",
        "counter",
        "PTY WebSocket admissions rejected by bounded capacity scope.",
    );
    for (scope, rejected) in [
        ("global", pty.rejected_global),
        ("tenant", pty.rejected_tenant),
        ("vm", pty.rejected_vm),
    ] {
        let _ = writeln!(
            out,
            "taritd_pty_admission_rejections_total{{scope=\"{scope}\"}} {rejected}"
        );
    }

    metric_header(
        &mut out,
        "taritd_vm_memory_rss_bytes",
        "gauge",
        "Host RSS bytes for currently-running local VMM processes. The vm_id label is a stable hash unless TARIT_METRICS_EXPOSE_TENANT_LABELS=1.",
    );
    metric_header(
        &mut out,
        "taritd_vm_cpu_seconds_total",
        "counter",
        "Host CPU seconds consumed by currently-running local VMM processes. The vm_id label is a stable hash unless TARIT_METRICS_EXPOSE_TENANT_LABELS=1.",
    );
    for (vm_id, pid) in running_local_vms(state) {
        let vm_label = if expose_tenant {
            vm_id
        } else {
            hashed_label(label_secret, &vm_id)
        };
        if let Some(rss_bytes) = proc_rss_bytes(pid) {
            let _ = writeln!(
                out,
                "taritd_vm_memory_rss_bytes{{vm_id=\"{}\"}} {}",
                escape_label_value(&vm_label),
                rss_bytes
            );
        }
        if let Some(cpu_seconds) = proc_cpu_seconds_total(pid) {
            let _ = writeln!(
                out,
                "taritd_vm_cpu_seconds_total{{vm_id=\"{}\"}} {:.2}",
                escape_label_value(&vm_label),
                cpu_seconds
            );
        }
    }

    out.push_str(&state.metrics.render_share_metrics());

    out
}

fn metric_header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

fn vm_status_counts(state: &AppState) -> Vec<(&'static str, usize)> {
    let statuses = [
        VmStatus::Creating,
        VmStatus::Running,
        VmStatus::Paused,
        VmStatus::Suspended,
        VmStatus::Hibernated,
        VmStatus::Stopped,
        VmStatus::Error,
    ];
    let mut counts = BTreeMap::new();
    for status in statuses {
        counts.insert(status.as_str(), 0usize);
    }
    if let Ok(cache) = state.vm_cache.read() {
        for vm in cache.values() {
            *counts.entry(vm.status.as_str()).or_default() += 1;
        }
    }
    counts.into_iter().collect()
}

/// Stable, non-reversible label for a confidential identifier (tenant key or VM
/// id), so the unauthenticated `/metrics` endpoint does not enumerate them. The
/// value is keyed with the node's peer secret via HMAC-SHA256 so low-entropy
/// identifiers cannot be recovered by offline brute force. 48 bits of the tag
/// keep distinct values distinct on a dashboard without revealing identity.
fn hashed_label(secret: &[u8], value: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(value.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut s = String::from("h:");
    for b in digest.iter().take(6) {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn tenant_vm_counts(state: &AppState) -> Vec<(String, usize)> {
    let mut counts = BTreeMap::new();
    if let Ok(cache) = state.vm_cache.read() {
        for vm in cache.values() {
            if matches!(
                vm.status,
                VmStatus::Creating
                    | VmStatus::Running
                    | VmStatus::Paused
                    | VmStatus::Suspended
                    | VmStatus::Hibernated
            ) {
                let tenant = vm.owner_key.as_deref().unwrap_or("unknown");
                *counts.entry(tenant.to_string()).or_default() += 1;
            }
        }
    }
    counts.into_iter().collect()
}

fn warm_pool_depths(state: &AppState) -> Vec<(String, usize)> {
    let mut classes = BTreeMap::new();
    let learned = state.supervisor.learned_classes_snapshot();
    for class in state.config.warm_pool.classes.iter().chain(&learned) {
        let spawn = crate::supervisor::VmSpawnConfig::from_warm_class(&state.config, class);
        classes.insert(warm_pool_class_label(&spawn), spawn);
    }
    classes
        .into_iter()
        .map(|(label, spawn)| (label, state.supervisor.warm_count(&spawn)))
        .collect()
}

fn warm_pool_class_label(spawn: &crate::supervisor::VmSpawnConfig) -> String {
    use sha2::{Digest, Sha256};
    let identity = format!(
        "{}\0{}\0{}\0{}",
        spawn.kernel_path.display(),
        spawn
            .rootfs_path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        spawn.cmdline,
        spawn.read_only
    );
    let digest = Sha256::digest(identity.as_bytes());
    let mut short = String::with_capacity(12);
    for byte in &digest[..6] {
        let _ = write!(&mut short, "{byte:02x}");
    }
    format!("{}vcpu_{}mib_{}", spawn.vcpus, spawn.memory_mib, short)
}

fn warm_pool_watermarks(state: &AppState) -> Vec<(String, &'static str, usize)> {
    let mut out = Vec::new();
    for class in &state.config.warm_pool.classes {
        let spawn = crate::supervisor::VmSpawnConfig::from_warm_class(&state.config, class);
        let label = warm_pool_class_label(&spawn);
        out.push((label.clone(), "hard_floor", class.hard_floor));
        out.push((label.clone(), "low_watermark", class.low_watermark));
        out.push((label.clone(), "target", class.target));
        out.push((label, "high_watermark", class.high_watermark));
    }
    out
}

fn running_local_vms(state: &AppState) -> Vec<(String, u32)> {
    state
        .vm_cache
        .read()
        .map(|cache| {
            cache
                .values()
                .filter(|vm| vm.host_id == state.config.host_id)
                .filter(|vm| vm.status == VmStatus::Running)
                .filter_map(|vm| vm.pid.map(|pid| (vm.id.to_string(), pid)))
                .collect()
        })
        .unwrap_or_default()
}

fn proc_rss_bytes(pid: u32) -> Option<u64> {
    let statm = std::fs::read_to_string(format!("/proc/{pid}/statm")).ok()?;
    let rss_pages = statm.split_whitespace().nth(1)?.parse::<u64>().ok()?;
    Some(rss_pages.saturating_mul(page_size_bytes()))
}

fn proc_cpu_seconds_total(pid: u32) -> Option<f64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let fields: Vec<&str> = stat.get(close + 2..)?.split_whitespace().collect();
    let utime = fields.get(11)?.parse::<u64>().ok()?;
    let stime = fields.get(12)?.parse::<u64>().ok()?;
    Some((utime + stime) as f64 / clock_ticks_per_second() as f64)
}

fn escape_label_value(value: &str) -> String {
    value
        .replace('\\', r"\\")
        .replace('\n', r"\n")
        .replace('"', r#"\""#)
}

#[cfg(target_os = "linux")]
fn page_size_bytes() -> u64 {
    sysconf_or(30, 4096)
}

#[cfg(not(target_os = "linux"))]
fn page_size_bytes() -> u64 {
    4096
}

#[cfg(target_os = "linux")]
fn clock_ticks_per_second() -> u64 {
    sysconf_or(2, 100)
}

#[cfg(not(target_os = "linux"))]
fn clock_ticks_per_second() -> u64 {
    100
}

#[cfg(target_os = "linux")]
fn sysconf_or(name: i32, default: u64) -> u64 {
    extern "C" {
        fn sysconf(name: i32) -> isize;
    }
    let value = unsafe { sysconf(name) };
    u64::try_from(value)
        .ok()
        .filter(|v| *v > 0)
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ApiKeyRegistry, ApiRole, AutoscaleConfig, Config, WarmPoolConfig};
    use crate::peer::PeerClient;
    use crate::pty::PtyRegistry;
    use crate::scheduler::Scheduler;
    use crate::supervisor::VmmSupervisor;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, RwLock};
    use tarit_store::Store;
    use tarit_types::Timestamp;
    use tarit_types::VmRecord;
    use uuid::Uuid;

    #[test]
    fn counters_and_gauges_saturate_instead_of_wrapping() {
        let counter = AtomicU64::new(u64::MAX - 1);
        increment_counter(&counter, 8);
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);

        let gauge = AtomicU64::new(1);
        decrement_gauge(&gauge);
        decrement_gauge(&gauge);
        assert_eq!(gauge.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn render_metrics_has_prometheus_shape() {
        let state = test_state();
        state.metrics.inc_vm_create_total();
        state.metrics.inc_vm_create_errors_total();
        state.metrics.inc_exec_total();

        let vm_id = Uuid::new_v4();
        let now = Timestamp::now();
        state.vm_cache.write().unwrap().insert(
            vm_id,
            VmRecord {
                id: vm_id,
                host_id: state.config.host_id.clone(),
                owner_key: Some("tenant-a".into()),
                api_key_id: None,
                status: VmStatus::Running,
                revision: 1,
                startup_path: None,
                memory_mib: 256,
                vcpus: 1,
                kernel_path: "kernel".into(),
                rootfs_path: None,
                rootfs_read_only: false,
                cmdline: "console=ttyS0".into(),
                runtime_layout: None,
                socket_path: Some("socket".into()),
                pid: Some(std::process::id()),
                created_at: now,
                updated_at: now,
            },
        );

        let body = render_metrics(&state);

        for metric in [
            "taritd_up",
            "taritd_vms",
            "taritd_tenant_vms",
            "taritd_warm_pool_depth",
            "taritd_warm_pool_watermark",
            "taritd_scheduler_free_vcpus",
            "taritd_scheduler_free_memory_mib",
            "taritd_vm_create_total",
            "taritd_vm_create_errors_total",
            "taritd_exec_total",
            "taritd_pty_active_connections",
            "taritd_pty_connection_limit",
            "taritd_pty_admission_rejections_total",
            "taritd_vm_memory_rss_bytes",
            "taritd_vm_cpu_seconds_total",
            "taritd_share_requests_total",
            "taritd_share_auth_failures_total",
            "taritd_share_owner_failures_total",
            "taritd_share_target_failures_total",
            "taritd_share_bytes_in_total",
            "taritd_share_bytes_out_total",
            "taritd_share_active_http",
            "taritd_share_active_websockets",
        ] {
            assert!(body.contains(&format!("# HELP {metric} ")), "{metric} HELP");
            assert!(body.contains(&format!("# TYPE {metric} ")), "{metric} TYPE");
        }

        assert!(body.contains("taritd_up 1\n"));
        assert!(body.contains("taritd_reap_on_shutdown 1\n"));
        assert!(body.contains("taritd_node_cordoned 0\n"));
        state.supervisor.set_cordoned(true);
        assert!(render_metrics(&state).contains("taritd_node_cordoned 1\n"));
        assert!(body.contains("taritd_vms{status=\"running\"} 1\n"));
        // Tenant labels are hashed by default so metrics do not expose raw
        // tenant names to any scraper granted metrics access (R-012).
        assert!(
            !body.contains("tenant=\"tenant-a\""),
            "raw tenant name must not appear when labels are not exposed"
        );
        assert!(
            body.contains("taritd_tenant_vms{tenant=\"h:"),
            "tenant label should be a hash by default"
        );
        assert!(body.contains("taritd_warm_pool_depth{class=\"1vcpu_256mib_"));
        assert!(body.contains("taritd_warm_pool_watermark{class=\"1vcpu_256mib_"));
        assert!(body.contains("taritd_vm_create_total 1\n"));
        assert!(body.contains("taritd_vm_create_errors_total 1\n"));
        assert!(body.contains("taritd_exec_total 1\n"));
        assert!(body.contains("taritd_pty_active_connections 0\n"));
        assert!(body.contains("taritd_pty_connection_limit{scope=\"global\"} 1024\n"));
        assert!(body.contains("taritd_pty_connection_limit{scope=\"tenant\"} 128\n"));
        assert!(body.contains("taritd_pty_connection_limit{scope=\"vm\"} 16\n"));
        assert!(body.contains("taritd_pty_admission_rejections_total{scope=\"tenant\"} 0\n"));

        for line in body.lines().filter(|line| !line.starts_with('#')) {
            let (sample, value) = line.rsplit_once(' ').expect("sample has value");
            assert!(!sample.is_empty(), "sample name");
            value.parse::<f64>().expect("numeric sample value");
        }
    }

    #[test]
    fn hashed_label_is_stable_and_opaque() {
        let secret = b"metrics-label-secret-key";
        let a = hashed_label(secret, "tenant-a");
        let b = hashed_label(secret, "tenant-a");
        let c = hashed_label(secret, "tenant-b");
        assert_eq!(a, b, "hash is stable for a value under one key");
        assert_ne!(a, c, "different values map to different labels");
        assert!(a.starts_with("h:"));
        assert!(!a.contains("tenant-a"));
        assert_eq!(a.len(), 14, "h: plus 12 hex chars");

        let other_key = hashed_label(b"a-different-secret-key-value", "tenant-a");
        assert_ne!(a, other_key, "the label is keyed by the peer secret");

        let vm = "0949fd9e-2084-4155-b5a7-ca0bfb54b920";
        let hashed_vm = hashed_label(secret, vm);
        assert!(hashed_vm.starts_with("h:"));
        assert!(
            !hashed_vm.contains(vm),
            "raw VM id must not survive hashing"
        );
    }

    #[test]
    fn share_metrics_are_bounded_secret_safe_and_raii_balanced() {
        let metrics = Arc::new(Metrics::default());

        let request = metrics.track_share_http();
        request.set_visibility(ShareMetricVisibility::Public);
        request.finish(200);
        drop(request);

        let cancelled = metrics.track_share_http();
        drop(cancelled);

        let websocket = metrics.track_share_websocket();
        drop(websocket);

        metrics.inc_share_auth_failures();
        metrics.inc_share_owner_failures();
        metrics.inc_share_target_failures();
        metrics.add_share_bytes_in(12);
        metrics.add_share_bytes_out(34);

        let rendered = metrics.render_share_metrics();

        for metric in [
            "taritd_share_requests_total",
            "taritd_share_auth_failures_total",
            "taritd_share_owner_failures_total",
            "taritd_share_target_failures_total",
            "taritd_share_bytes_in_total",
            "taritd_share_bytes_out_total",
            "taritd_share_active_http",
            "taritd_share_active_websockets",
        ] {
            assert!(
                rendered.contains(&format!("# HELP {metric} ")),
                "{metric} HELP"
            );
            assert!(
                rendered.contains(&format!("# TYPE {metric} ")),
                "{metric} TYPE"
            );
        }

        assert!(rendered
            .contains("taritd_share_requests_total{visibility=\"public\",status_class=\"2xx\"} 1"));
        assert!(rendered.contains(
            "taritd_share_requests_total{visibility=\"unknown\",status_class=\"cancelled\"} 1"
        ));
        assert!(rendered.contains("taritd_share_bytes_in_total 12"));
        assert!(rendered.contains("taritd_share_bytes_out_total 34"));
        assert!(rendered.contains("taritd_share_active_http 0"));
        assert!(rendered.contains("taritd_share_active_websockets 0"));

        assert_eq!(
            rendered
                .lines()
                .filter(|line| line.starts_with("taritd_share_requests_total{"))
                .count(),
            18,
            "the visibility/status dimensions must stay bounded"
        );
        for secret_or_identifier in ["calm-red-fox", "share-token", "tenant-a", "token=", "slug="] {
            assert!(
                !rendered.contains(secret_or_identifier),
                "share metric output leaked {secret_or_identifier}"
            );
        }
    }

    fn test_state() -> AppState {
        let config = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            api_keys: ApiKeyRegistry::from_plaintext_entries(vec![(
                "test-key".into(),
                "tenant-a".into(),
                ApiRole::Admin,
                0,
            )])
            .unwrap(),
            host_id: "test-host".into(),
            host_session_id: Uuid::nil(),
            vmm_bin: PathBuf::from("target/taritd-metrics-test/vmm"),
            kernel: PathBuf::from("target/taritd-metrics-test/kernel"),
            rootfs: PathBuf::from("target/taritd-metrics-test/rootfs"),
            socket_dir: PathBuf::from("target/taritd-metrics-test/sockets"),
            db_path: PathBuf::from("target/taritd-metrics-test/fleet.db"),
            net_state_path: PathBuf::from("target/taritd-metrics-test/net-state.json"),
            images_dir: PathBuf::from("target/taritd-metrics-test/images"),
            shared_block: None,
            image_admission_policy: crate::image::ImageAdmissionPolicy::default(),
            max_vms: 4,
            max_vcpus: 4,
            max_memory_mib: 1024,
            peer_secret: "peer-secret".into(),
            peer_listen: None,
            peer_tls: None,
            database_url: None,
            rpc_addr: "http://127.0.0.1:0".into(),
            allow_insecure_peer_http: true,
            enable_net: false,
            guest_dns: Vec::new(),
            deny_egress_cidrs: Vec::new(),
            egress_exits: Default::default(),
            require_post_fork_hook: false,
            rootfs_read_only: false,
            metrics_expose_tenant_labels: false,
            api_max_in_flight: 128,
            async_execution_limits: Default::default(),
            execution_retention_hours: 24,
            max_concurrent_snapshots: 2,
            api_requests_per_second: 10_000,
            api_request_timeout_ms: 5_000,
            api_max_body_bytes: 1024 * 1024,
            vm_cgroup_parent: None,
            vm_jail: None,
            vm_cgroup_pids_max: 1024,
            vm_io_quota: crate::config::VmIoQuotaConfig::default(),
            vm_net_quota: crate::config::VmNetQuotaConfig::default(),
            disk_pressure: crate::config::DiskPressureConfig::default(),
            warm_pool: WarmPoolConfig::default(),
            admission_timeout_ms: 1,
            reap_on_shutdown: true,
            region: "local".into(),
            zone: "local".into(),
            cloud: "onprem".into(),
            autoscale: AutoscaleConfig::default(),
            ssh_gateway_enabled: false,
            ssh_gateway_addr: "127.0.0.1:0".parse().unwrap(),
            ssh_gateway_host_key_path: PathBuf::from("target/taritd-metrics-test/ssh_host"),
            share_listen: None,
            share_domain: None,
            share_token_key: None,
            share_token_ttl_secs: 300,
            share_connect_timeout_ms: 10_000,
            share_idle_timeout_secs: 300,
            share_private_forward_headers: None,
        };
        let store = Arc::new(Mutex::new(Store::open(":memory:").unwrap()));
        let shares = crate::shares::ShareRepository::new(Arc::clone(&store), None);
        let (store_tx, _store_rx) = tokio::sync::mpsc::channel(128);
        AppState {
            config: config.clone(),
            audit_outbox: Arc::new(crate::audit::LocalAuditOutbox::new(Arc::clone(&store))),
            store,
            exec_cache: Arc::new(RwLock::new(HashMap::new())),
            vm_cache: Arc::new(RwLock::new(HashMap::new())),
            store_tx,
            lifecycle: Arc::new(Mutex::new(HashMap::new())),
            activation_gates: Arc::new(Mutex::new(HashMap::new())),
            lifecycle_faults: Arc::new(Mutex::new(Vec::new())),
            lifecycle_pauses: Arc::new(Mutex::new(HashMap::new())),
            terminal_transition_gate: Arc::new(tokio::sync::Mutex::new(())),
            pty_registry: Arc::new(PtyRegistry::default()),
            activity: Default::default(),
            agent_limits: Default::default(),
            egress_names: Default::default(),
            vault: Default::default(),
            egress_proxy: Default::default(),
            events: Default::default(),
            supervisor: Arc::new(VmmSupervisor::new(config.clone())),
            scheduler: Arc::new(Scheduler::new(config)),
            peer: Arc::new(PeerClient::new("peer-secret".into())),
            shares,
            fleet: None,
            metrics: Arc::new(Metrics::default()),
            share_runtime: Arc::new(crate::share_gateway::ShareRuntime::default()),
        }
    }
}
