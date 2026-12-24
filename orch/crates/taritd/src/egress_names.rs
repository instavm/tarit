//! Egress rules that name a host instead of an address.
//!
//! An allowlist entry may be `name[:port[/proto]]`, for example
//! `api.github.com:443`. The stored policy keeps the name. What reaches
//! nftables is the *effective* allowlist: every address rule as written, plus
//! one address rule per IPv4 address the name currently resolves to. The
//! network layer (`crate::net`) therefore still sees only addresses, and its
//! rule validation is unchanged.
//!
//! taritd resolves the names itself, with the resolvers the guest is given
//! (`TARIT_GUEST_DNS`) so both see the same answers, and re-resolves them
//! periodically. An address stays allowed for a hold period after it was last
//! seen, because a name with several addresses does not return all of them
//! every time and the guest may have cached an earlier answer.
//!
//! Limits of this design, which a DNS proxy in the guest's path would not
//! have: the guest and taritd resolve independently, so a name served from a
//! large rotating pool can hand the guest an address taritd has not seen yet,
//! and that connection is refused until the next refresh. Wildcards cannot be
//! enumerated and are not accepted. For such destinations, allow the
//! provider's published CIDRs.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tarit_types::{OrchError, Timestamp};

/// Rules the network layer accepts for one VM (`net::normalize_egress_allowlist`).
const MAX_EFFECTIVE_RULES: usize = 256;
/// Names one policy may list.
pub(crate) const MAX_DOMAIN_RULES: usize = 16;
/// Addresses kept per name: the most recently seen.
pub(crate) const MAX_ADDRESSES_PER_NAME: usize = 12;
const MAX_RULE_BYTES: usize = 128;
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// How often names are re-resolved and how long an address outlives its last
/// sighting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EgressDnsLimits {
    pub(crate) refresh: Duration,
    pub(crate) hold: Duration,
}

impl Default for EgressDnsLimits {
    fn default() -> Self {
        Self {
            refresh: Duration::from_secs(30),
            hold: Duration::from_secs(60 * 60),
        }
    }
}

impl EgressDnsLimits {
    pub(crate) fn from_env() -> anyhow::Result<Self> {
        let defaults = Self::default();
        let secs = |name: &str, default: Duration, min: u64| -> anyhow::Result<Duration> {
            let Ok(raw) = std::env::var(name) else {
                return Ok(default);
            };
            match raw.trim().parse::<u64>() {
                Ok(value) if value >= min => Ok(Duration::from_secs(value)),
                _ => anyhow::bail!("{name} must be an integer of at least {min} seconds"),
            }
        };
        let limits = Self {
            refresh: secs("TARIT_EGRESS_DNS_REFRESH_SECS", defaults.refresh, 5)?,
            hold: secs("TARIT_EGRESS_DNS_HOLD_SECS", defaults.hold, 5)?,
        };
        if limits.hold < limits.refresh {
            anyhow::bail!(
                "TARIT_EGRESS_DNS_HOLD_SECS must not be shorter than TARIT_EGRESS_DNS_REFRESH_SECS"
            );
        }
        Ok(limits)
    }
}

/// One `name[:port[/proto]]` entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct DomainRule {
    pub(crate) name: String,
    pub(crate) port: Option<(u16, &'static str)>,
}

impl DomainRule {
    fn render(&self) -> String {
        match self.port {
            Some((port, proto)) => format!("{}:{port}/{proto}", self.name),
            None => self.name.clone(),
        }
    }

    fn address_rule(&self, address: Ipv4Addr) -> String {
        match self.port {
            Some((port, proto)) => format!("{address}:{port}/{proto}"),
            None => address.to_string(),
        }
    }
}

/// Whether an address rule in its normal form is one that a name in `declared`
/// could have opened.
pub(crate) fn may_be_resolved(declared: &[String], rule: &str) -> bool {
    let address = rule.split([':', '/']).next().unwrap_or_default();
    address.parse::<Ipv4Addr>().is_ok_and(|address| {
        is_public(address)
            && domain_rules(declared)
                .iter()
                .any(|name| name.address_rule(address) == rule)
    })
}

/// Parse an entry as a domain rule. `None` means the entry is an address
/// rule (or malformed as one) and belongs to the network layer's parser.
pub(crate) fn parse_domain_rule(entry: &str) -> Option<Result<DomainRule, OrchError>> {
    let bad = |why: &str| OrchError::BadRequest(format!("bad egress rule {entry:?}: {why}"));
    // Bracketed or multi-colon entries are IPv6 literals, never names.
    if entry.contains(['[', ']']) || entry.matches(':').count() > 1 {
        return None;
    }
    let (host, port_proto) = match entry.split_once(':') {
        Some((host, rest)) => (host, Some(rest)),
        None => (entry, None),
    };
    if host.parse::<IpAddr>().is_ok()
        || host.contains('/')
        || !host.chars().any(|c| c.is_ascii_alphabetic() || c == '*')
    {
        return None;
    }
    Some((|| {
        if host.contains('*') {
            return Err(bad(
                "wildcard names cannot be resolved ahead of time; list each host or use a CIDR",
            ));
        }
        let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let labels = name.split('.').collect::<Vec<_>>();
        let label_ok = |label: &&str| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        if name.len() > 253 || labels.len() < 2 || !labels.iter().all(label_ok) {
            return Err(bad(
                "not a host name (use a fully qualified ASCII name such as api.example.com)",
            ));
        }
        if labels
            .last()
            .is_some_and(|tld| tld.chars().all(|c| c.is_ascii_digit()))
        {
            return Err(bad("not a host name or an IPv4 address"));
        }
        let port = match port_proto {
            None => None,
            Some(port_proto) => {
                let (port, proto) = match port_proto.split_once('/') {
                    Some((port, "tcp")) => (port, "tcp"),
                    Some((port, "udp")) => (port, "udp"),
                    Some((_, other)) => return Err(bad(&format!("unknown proto {other:?}"))),
                    None => (port_proto, "tcp"),
                };
                match port.parse::<u16>() {
                    Ok(port) if port != 0 => Some((port, proto)),
                    _ => return Err(bad(&format!("invalid port {port:?}"))),
                }
            }
        };
        Ok(DomainRule { name, port })
    })())
}

fn split_declared(entries: &[String]) -> Result<(Vec<String>, Vec<DomainRule>), OrchError> {
    let mut addresses = Vec::new();
    let mut domains = Vec::new();
    for entry in entries {
        if entry.len() > MAX_RULE_BYTES {
            return Err(OrchError::BadRequest(format!(
                "egress rule exceeds {MAX_RULE_BYTES} bytes"
            )));
        }
        match parse_domain_rule(entry) {
            Some(rule) => domains.push(rule?),
            None => addresses.push(entry.clone()),
        }
    }
    Ok((addresses, domains))
}

/// Validate and canonicalize a policy as a tenant declares it: address rules
/// through the network layer's own parser, then domain rules, each sorted.
pub(crate) fn normalize_declared(entries: &[String]) -> Result<Vec<String>, OrchError> {
    let (addresses, mut domains) = split_declared(entries)?;
    let mut normalized = crate::net::normalize_tenant_egress_allowlist(&addresses)?;
    domains.sort();
    domains.dedup();
    if domains.len() > MAX_DOMAIN_RULES {
        return Err(OrchError::BadRequest(format!(
            "egress allowlist names more than {MAX_DOMAIN_RULES} hosts"
        )));
    }
    // Every name may expand to MAX_ADDRESSES_PER_NAME rules; admit only
    // policies whose worst case the network layer accepts.
    if normalized.len() + domains.len() * MAX_ADDRESSES_PER_NAME > MAX_EFFECTIVE_RULES {
        return Err(OrchError::BadRequest(format!(
            "egress allowlist is too large: each host name counts as {MAX_ADDRESSES_PER_NAME} \
             rules and the total may not exceed {MAX_EFFECTIVE_RULES}"
        )));
    }
    normalized.extend(domains.iter().map(DomainRule::render));
    Ok(normalized)
}

/// The domain rules of a stored policy. Entries that do not parse are
/// skipped: a stored policy was validated when it was written.
pub(crate) fn domain_rules(declared: &[String]) -> Vec<DomainRule> {
    declared
        .iter()
        .filter_map(|entry| parse_domain_rule(entry)?.ok())
        .collect()
}

/// An address a name may open. A name never opens a private, loopback,
/// link-local or otherwise special address, whatever its DNS zone answers:
/// whoever controls the zone must not be able to point a sandbox at the
/// host's own networks. Those are allowed by CIDR, deliberately.
pub(crate) fn is_public(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_unspecified()
        || address.is_broadcast()
        || address.is_multicast()
        || address.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b)))
}

/// Something that can turn a name into IPv4 addresses.
pub(crate) trait Lookup: Send + Sync + 'static {
    fn ipv4(&self, name: &str) -> Result<Vec<Ipv4Addr>, String>;
}

/// Asks the guests' resolvers directly, or the host's resolver when the
/// guests are not given any.
pub(crate) struct DnsLookup {
    servers: Vec<SocketAddr>,
}

impl DnsLookup {
    pub(crate) fn new(guest_dns: &[String]) -> Self {
        Self {
            servers: guest_dns
                .iter()
                .filter_map(|server| server.parse::<IpAddr>().ok())
                .map(|address| SocketAddr::new(address, 53))
                .collect(),
        }
    }
}

impl Lookup for DnsLookup {
    fn ipv4(&self, name: &str) -> Result<Vec<Ipv4Addr>, String> {
        if self.servers.is_empty() {
            return (name, 0)
                .to_socket_addrs()
                .map(|addresses| {
                    addresses
                        .filter_map(|address| match address.ip() {
                            IpAddr::V4(address) => Some(address),
                            IpAddr::V6(_) => None,
                        })
                        .collect()
                })
                .map_err(|error| error.to_string());
        }
        let mut last = String::from("no resolver configured");
        for server in &self.servers {
            match query_a(*server, name) {
                Ok(addresses) => return Ok(addresses),
                Err(error) => last = format!("{server}: {error}"),
            }
        }
        Err(last)
    }
}

/// Build a recursive A query, with an EDNS record so the answer is not cut
/// at 512 bytes.
fn encode_query(id: u16, name: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(name.len() + 29);
    packet.extend_from_slice(&id.to_be_bytes());
    // Flags: recursion desired. One question, one additional record.
    packet.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    // Root label, QTYPE A, QCLASS IN.
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    // OPT: root name, type 41, UDP payload 1232, no flags, no options.
    packet.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    packet
}

/// Skip a possibly compressed name, returning the offset after it.
fn skip_name(packet: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = *packet.get(at)? as usize;
        match length {
            0 => return Some(at + 1),
            _ if length & 0xc0 == 0xc0 => return Some(at + 2),
            _ if length & 0xc0 != 0 => return None,
            _ => at += 1 + length,
        }
    }
}

/// The A records of a response to query `id`. Records of every owner name
/// count, since a recursive answer carries the CNAME chain's addresses.
fn decode_response(id: u16, packet: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    let short = || String::from("malformed DNS response");
    if packet.len() < 12 {
        return Err(short());
    }
    let word = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    if word(0) != id || packet[2] & 0x80 == 0 {
        return Err("DNS response does not match the query".into());
    }
    match packet[3] & 0x0f {
        0 => {}
        3 => return Err("no such name".into()),
        code => return Err(format!("resolver answered with error code {code}")),
    }
    let (questions, answers) = (word(4), word(6));
    let mut at = 12;
    for _ in 0..questions {
        at = skip_name(packet, at).ok_or_else(short)? + 4;
    }
    let mut addresses = Vec::new();
    for _ in 0..answers {
        at = skip_name(packet, at).ok_or_else(short)?;
        let header = packet.get(at..at + 10).ok_or_else(short)?;
        let (kind, class) = (
            u16::from_be_bytes([header[0], header[1]]),
            u16::from_be_bytes([header[2], header[3]]),
        );
        let length = u16::from_be_bytes([header[8], header[9]]) as usize;
        let data = packet.get(at + 10..at + 10 + length).ok_or_else(short)?;
        if kind == 1 && class == 1 && length == 4 {
            addresses.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        at += 10 + length;
    }
    Ok(addresses)
}

fn query_a(server: SocketAddr, name: &str) -> Result<Vec<Ipv4Addr>, String> {
    let bind: SocketAddr = match server {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().expect("valid address"),
        SocketAddr::V6(_) => "[::]:0".parse().expect("valid address"),
    };
    let socket = UdpSocket::bind(bind).map_err(|error| error.to_string())?;
    // Connected, so only the resolver's own datagrams are received.
    socket.connect(server).map_err(|error| error.to_string())?;
    socket
        .set_read_timeout(Some(QUERY_TIMEOUT))
        .map_err(|error| error.to_string())?;
    let id = {
        let random = uuid::Uuid::new_v4();
        u16::from_be_bytes([random.as_bytes()[0], random.as_bytes()[1]])
    };
    let query = encode_query(id, name);
    let mut error = String::new();
    for _attempt in 0..2 {
        socket.send(&query).map_err(|error| error.to_string())?;
        let mut buffer = [0u8; 1500];
        match socket.recv(&mut buffer) {
            Ok(length) => return decode_response(id, &buffer[..length]),
            Err(receive) => error = format!("no answer: {receive}"),
        }
    }
    Err(error)
}

#[derive(Debug, Default)]
struct NameState {
    /// Address and when a lookup last returned it.
    addresses: BTreeMap<Ipv4Addr, Instant>,
    checked_at: Option<Instant>,
    resolved_at: Option<Timestamp>,
    error: Option<String>,
}

/// What one allowlist entry currently allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RuleStatus {
    /// The entry as stored in the policy.
    rule: String,
    /// `address` for a CIDR rule, `domain` for a host name.
    kind: &'static str,
    /// For a host name, the addresses it currently opens.
    #[serde(skip_serializing_if = "Option::is_none")]
    addresses: Option<Vec<String>>,
    /// When the name last resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_at: Option<Timestamp>,
    /// Why the last lookup failed, if it did. Earlier addresses stay allowed
    /// until they expire.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Resolves the names in egress policies and remembers what they resolved to.
pub(crate) struct EgressNames {
    lookup: Arc<dyn Lookup>,
    limits: EgressDnsLimits,
    names: Mutex<HashMap<String, NameState>>,
}

impl std::fmt::Debug for EgressNames {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressNames")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Default for EgressNames {
    fn default() -> Self {
        Self::new(Arc::new(DnsLookup::new(&[])), EgressDnsLimits::default())
    }
}

impl EgressNames {
    pub(crate) fn new(lookup: Arc<dyn Lookup>, limits: EgressDnsLimits) -> Self {
        Self {
            lookup,
            limits,
            names: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn limits(&self) -> EgressDnsLimits {
        self.limits
    }

    fn names(&self) -> std::sync::MutexGuard<'_, HashMap<String, NameState>> {
        self.names.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Look one name up now and fold the answer into what is remembered.
    /// Blocking.
    fn refresh(&self, name: &str) {
        // Resolve without holding the lock: a slow resolver must not stall
        // readers of other names.
        let answer = self.lookup.ipv4(name);
        let now = Instant::now();
        let mut names = self.names();
        let state = names.entry(name.to_owned()).or_default();
        state.checked_at = Some(now);
        match answer {
            Ok(addresses) => {
                let public = addresses
                    .into_iter()
                    .filter(|address| is_public(*address))
                    .collect::<Vec<_>>();
                state.error = public
                    .is_empty()
                    .then(|| "resolved to no public IPv4 address".to_owned());
                if !public.is_empty() {
                    state.resolved_at = Some(Timestamp::now());
                }
                for address in public {
                    state.addresses.insert(address, now);
                }
            }
            Err(error) => state.error = Some(error),
        }
        let hold = self.limits.hold;
        state
            .addresses
            .retain(|_, seen| now.duration_since(*seen) <= hold);
        if state.addresses.len() > MAX_ADDRESSES_PER_NAME {
            let mut by_age = state
                .addresses
                .iter()
                .map(|(address, seen)| (*seen, *address))
                .collect::<Vec<_>>();
            by_age.sort_unstable_by(|a, b| b.cmp(a));
            state.addresses = by_age
                .into_iter()
                .take(MAX_ADDRESSES_PER_NAME)
                .map(|(seen, address)| (address, seen))
                .collect();
        }
    }

    /// Look up every name in `declared` that has not been looked up within
    /// the refresh interval. Blocking.
    pub(crate) fn refresh_stale(&self, declared: &[String]) {
        let stale = {
            let names = self.names();
            domain_rules(declared)
                .into_iter()
                .map(|rule| rule.name)
                .filter(|name| {
                    names
                        .get(name)
                        .and_then(|state| state.checked_at)
                        .is_none_or(|checked| checked.elapsed() >= self.limits.refresh)
                })
                .collect::<HashSet<_>>()
        };
        for name in stale {
            self.refresh(&name);
        }
    }

    /// The address rules `declared` currently stands for, from what is
    /// remembered. A name that has not resolved contributes nothing, so an
    /// unresolvable name allows nothing.
    pub(crate) fn expand(&self, declared: &[String]) -> Vec<String> {
        let names = self.names();
        let mut effective = Vec::new();
        for entry in declared {
            match parse_domain_rule(entry) {
                None => effective.push(entry.clone()),
                Some(Ok(rule)) => {
                    if let Some(state) = names.get(&rule.name) {
                        effective.extend(
                            state
                                .addresses
                                .keys()
                                .map(|address| rule.address_rule(*address)),
                        );
                    }
                }
                Some(Err(_)) => {}
            }
        }
        effective.sort_unstable();
        effective.dedup();
        effective.truncate(MAX_EFFECTIVE_RULES);
        effective
    }

    /// Resolve what needs resolving, then expand. Blocking.
    pub(crate) fn resolve(&self, declared: &[String]) -> Vec<String> {
        self.refresh_stale(declared);
        self.expand(declared)
    }

    /// Per-entry view of a policy for the API.
    pub(crate) fn status(&self, declared: &[String]) -> Vec<RuleStatus> {
        let names = self.names();
        declared
            .iter()
            .map(|entry| match parse_domain_rule(entry) {
                Some(Ok(rule)) => {
                    let state = names.get(&rule.name);
                    RuleStatus {
                        rule: entry.clone(),
                        kind: "domain",
                        addresses: Some(
                            state
                                .map(|state| {
                                    state.addresses.keys().map(Ipv4Addr::to_string).collect()
                                })
                                .unwrap_or_default(),
                        ),
                        resolved_at: state.and_then(|state| state.resolved_at),
                        error: match state {
                            Some(state) => state.error.clone(),
                            None => Some("not resolved yet".into()),
                        },
                    }
                }
                _ => RuleStatus {
                    rule: entry.clone(),
                    kind: "address",
                    addresses: None,
                    resolved_at: None,
                    error: None,
                },
            })
            .collect()
    }

    /// Forget names no policy uses any more.
    pub(crate) fn retain(&self, in_use: &HashSet<String>) {
        self.names().retain(|name, _| in_use.contains(name));
    }

    /// Move every remembered sighting and lookup back, as if `by` had passed.
    #[cfg(test)]
    pub(crate) fn age_for_test(&self, by: Duration) {
        for state in self.names().values_mut() {
            state.checked_at = state.checked_at.map(|at| at.checked_sub(by).unwrap());
            for seen in state.addresses.values_mut() {
                *seen = seen.checked_sub(by).unwrap();
            }
        }
    }
}

/// A VM's egress policy as it is enforced right now.
#[derive(Debug, Serialize)]
pub(crate) struct ResolvedEgress {
    vm_id: uuid::Uuid,
    /// Revision of the stored policy this describes.
    revision: u64,
    allow_existing: bool,
    /// One entry per allowlist entry, in the policy's order.
    rules: Vec<RuleStatus>,
    /// The address rules installed on the host. Absent unless the VM is
    /// running with orchestrator-provisioned networking.
    #[serde(skip_serializing_if = "Option::is_none")]
    applied: Option<Vec<String>>,
    /// How often host names are resolved again.
    refresh_interval_secs: u64,
    /// How long an address stays allowed after a lookup last returned it.
    hold_secs: u64,
}

/// `GET /v1/vms/{id}/egress-policy/resolved`.
pub(crate) async fn get_resolved_egress(
    axum::extract::State(state): axum::extract::State<crate::api::AppState>,
    axum::Extension(identity): axum::Extension<crate::config::ApiIdentity>,
    axum::extract::Path(id): axum::extract::Path<uuid::Uuid>,
) -> Result<axum::Json<ResolvedEgress>, crate::api::ApiError> {
    use crate::cluster::Owner;
    let vm =
        match crate::cluster::resolve_owner(&state, id).await? {
            Owner::Local => crate::ops::get_local_view(&state, id)?,
            Owner::Remote(_) => return Err(OrchError::Conflict(
                "this VM runs on another node, and its resolved egress policy is not forwarded \
                 between nodes yet; send the request to the node that owns it"
                    .into(),
            )
            .into()),
        };
    crate::api::ensure_vm_access(&identity, &vm)?;
    let owner = vm.owner_key.ok_or_else(|| {
        OrchError::BadRequest("admin-owned VM has no durable tenant policy".into())
    })?;
    let policy = crate::ops::get_egress_policy_local(&state, id, &owner)?;
    let limits = state.egress_names.limits();
    Ok(axum::Json(ResolvedEgress {
        vm_id: id,
        revision: policy.revision,
        allow_existing: policy.allow_existing,
        rules: state.egress_names.status(&policy.allowlist),
        applied: state.supervisor.applied_egress(id),
        refresh_interval_secs: limits.refresh.as_secs(),
        hold_secs: limits.hold.as_secs(),
    }))
}

/// Resolve the names of every stored policy again and, for running VMs whose
/// addresses changed, replace the host's rules.
pub(crate) async fn refresh_names(state: &crate::api::AppState) {
    let policies = match state
        .store
        .lock()
        .map_err(|_| "store lock poisoned".to_owned())
        .and_then(|store| {
            store
                .list_egress_policies()
                .map_err(|error| error.to_string())
        }) {
        Ok(policies) => policies,
        Err(error) => {
            tracing::warn!(%error, "egress name refresh could not list policies");
            return;
        }
    };
    let named = policies
        .into_iter()
        .filter(|policy| !domain_rules(&policy.allowlist).is_empty())
        .collect::<Vec<_>>();
    // Names of hibernated VMs are kept, so what they resolved to is still
    // held when they wake; only running VMs need fresh answers now.
    state.egress_names.retain(
        &named
            .iter()
            .flat_map(|policy| domain_rules(&policy.allowlist))
            .map(|rule| rule.name)
            .collect(),
    );
    let running = named
        .into_iter()
        .filter(|policy| {
            crate::ops::get_local(state, policy.vm_id)
                .is_ok_and(|vm| vm.status == tarit_types::VmStatus::Running)
        })
        .collect::<Vec<_>>();
    if running.is_empty() {
        return;
    }
    let names = Arc::clone(&state.egress_names);
    let declared = running
        .iter()
        .map(|policy| policy.allowlist.clone())
        .collect::<Vec<_>>();
    if let Err(join) = tokio::task::spawn_blocking(move || {
        for allowlist in &declared {
            names.refresh_stale(allowlist);
        }
    })
    .await
    {
        tracing::warn!(%join, "egress name refresh task failed");
        return;
    }
    for policy in running {
        match crate::ops::refresh_egress_names_local(state, policy.vm_id, &policy.owner_key).await {
            Ok(true) => {
                tracing::info!(vm = %policy.vm_id, "egress rules follow new addresses of the policy's host names");
            }
            Ok(false) => {}
            // No provisioned network, or the VM went away meanwhile.
            Err(OrchError::BadRequest(_) | OrchError::NotFound(_)) => {}
            Err(error) => {
                tracing::warn!(vm = %policy.vm_id, %error, "egress name refresh was not applied");
            }
        }
    }
}

pub(crate) fn spawn_refresher(
    state: crate::api::AppState,
    mut shutdown_rx: tokio::sync::watch::Receiver<Option<&'static str>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(state.egress_names.limits().refresh);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.wait_for(Option::is_some) => break,
                _ = interval.tick() => {}
            }
            refresh_names(&state).await;
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A resolver whose answers the test sets.
    #[derive(Default)]
    pub(crate) struct FakeLookup {
        pub(crate) answers: Mutex<HashMap<String, Result<Vec<Ipv4Addr>, String>>>,
        pub(crate) lookups: Mutex<Vec<String>>,
    }

    impl FakeLookup {
        pub(crate) fn set(&self, name: &str, addresses: &[&str]) {
            self.answers.lock().unwrap().insert(
                name.into(),
                Ok(addresses.iter().map(|a| a.parse().unwrap()).collect()),
            );
        }

        pub(crate) fn fail(&self, name: &str, error: &str) {
            self.answers
                .lock()
                .unwrap()
                .insert(name.into(), Err(error.into()));
        }
    }

    impl Lookup for FakeLookup {
        fn ipv4(&self, name: &str) -> Result<Vec<Ipv4Addr>, String> {
            self.lookups.lock().unwrap().push(name.into());
            self.answers
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .unwrap_or_else(|| Err("no such name".into()))
        }
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn domain_rules_are_told_apart_from_address_rules_and_canonicalized() {
        for address in [
            "1.1.1.1",
            "10.0.0.0/8:443",
            "1.1.1.1:53/udp",
            "[::1]:80",
            "::1",
        ] {
            assert!(parse_domain_rule(address).is_none(), "{address}");
        }
        let rule = |entry: &str| parse_domain_rule(entry).unwrap().unwrap().render();
        assert_eq!(rule("API.GitHub.com:443"), "api.github.com:443/tcp");
        assert_eq!(rule("example.com."), "example.com");
        assert_eq!(rule("ntp.example.org:123/udp"), "ntp.example.org:123/udp");
        for bad in [
            "*.example.com:443",
            "localhost:80",
            "exa_mple.com",
            "-bad.example.com",
            "example.com:0",
            "example.com:70000",
            "example.com:443/icmp",
            "example.123",
            "münchen.de",
        ] {
            assert!(
                matches!(parse_domain_rule(bad), Some(Err(OrchError::BadRequest(_)))),
                "{bad}"
            );
        }

        let normalized = normalize_declared(&strings(&[
            "PyPI.org:443",
            "1.1.1.1:53/udp",
            "pypi.org:443/tcp",
            "10.0.0.5",
        ]))
        .unwrap();
        assert_eq!(
            normalized,
            strings(&["1.1.1.1:53/udp", "10.0.0.5", "pypi.org:443/tcp"])
        );
        // Address rules keep the network layer's own checks.
        assert!(normalize_declared(&strings(&["169.254.169.254:80"])).is_err());
        // Each name is budgeted at its worst-case expansion.
        let many = (0..=MAX_DOMAIN_RULES)
            .map(|i| format!("h{i}.example.com:443"))
            .collect::<Vec<_>>();
        assert!(normalize_declared(&many).is_err());
        let mut full = (0..(MAX_EFFECTIVE_RULES - MAX_ADDRESSES_PER_NAME + 1))
            .map(|i| format!("20.{}.{}.1", i / 256, i % 256))
            .collect::<Vec<_>>();
        full.push("example.com:443".into());
        assert!(normalize_declared(&full).is_err());
        full.remove(0);
        assert!(normalize_declared(&full).is_ok());
    }

    #[test]
    fn a_name_expands_to_its_public_addresses_and_holds_them_for_a_while() {
        let lookup = Arc::new(FakeLookup::default());
        let names = EgressNames::new(
            lookup.clone(),
            EgressDnsLimits {
                refresh: Duration::from_secs(30),
                hold: Duration::from_secs(600),
            },
        );
        let declared = strings(&[
            "1.1.1.1:53/udp",
            "api.example.com:443/tcp",
            "cdn.example.com",
        ]);
        // Nothing is allowed for a name until it has resolved.
        assert_eq!(names.expand(&declared), strings(&["1.1.1.1:53/udp"]));

        // A zone cannot point a sandbox at private or metadata addresses.
        lookup.set(
            "api.example.com",
            &["140.82.112.5", "10.0.0.7", "169.254.169.254", "127.0.0.1"],
        );
        lookup.set("cdn.example.com", &["151.101.1.1"]);
        assert_eq!(
            names.resolve(&declared),
            strings(&["1.1.1.1:53/udp", "140.82.112.5:443/tcp", "151.101.1.1"])
        );
        // Fresh names are not looked up again.
        let before = lookup.lookups.lock().unwrap().len();
        names.resolve(&declared);
        assert_eq!(lookup.lookups.lock().unwrap().len(), before);

        // The answer rotates: the new address is added, the old one held.
        names.age_for_test(Duration::from_secs(31));
        lookup.set("api.example.com", &["140.82.113.6"]);
        assert_eq!(
            names.resolve(&declared),
            strings(&[
                "1.1.1.1:53/udp",
                "140.82.112.5:443/tcp",
                "140.82.113.6:443/tcp",
                "151.101.1.1"
            ])
        );

        // A failing resolver costs nothing while addresses are held ...
        names.age_for_test(Duration::from_secs(31));
        lookup.fail("api.example.com", "timed out");
        assert!(names
            .resolve(&declared)
            .contains(&"140.82.113.6:443/tcp".to_owned()));
        let status = names.status(&declared);
        assert_eq!(status[0].kind, "address");
        assert_eq!(status[1].error.as_deref(), Some("timed out"));
        assert_eq!(
            status[1].addresses,
            Some(strings(&["140.82.112.5", "140.82.113.6"]))
        );
        // ... and once they expire the name allows nothing.
        names.age_for_test(Duration::from_secs(601));
        lookup.fail("cdn.example.com", "timed out");
        assert_eq!(names.resolve(&declared), strings(&["1.1.1.1:53/udp"]));

        names.retain(&HashSet::from(["cdn.example.com".to_owned()]));
        assert_eq!(names.names().len(), 1);
    }

    #[test]
    fn a_name_keeps_only_its_most_recent_addresses() {
        let lookup = Arc::new(FakeLookup::default());
        let names = EgressNames::new(lookup.clone(), EgressDnsLimits::default());
        let declared = strings(&["big.example.com:443/tcp"]);
        let first = (0..MAX_ADDRESSES_PER_NAME)
            .map(|i| format!("20.0.0.{i}"))
            .collect::<Vec<_>>();
        lookup.set(
            "big.example.com",
            &first.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        names.resolve(&declared);
        names.age_for_test(Duration::from_secs(31));
        lookup.set("big.example.com", &["30.0.0.1", "30.0.0.2"]);
        let effective = names.resolve(&declared);
        assert_eq!(effective.len(), MAX_ADDRESSES_PER_NAME);
        assert!(effective.contains(&"30.0.0.1:443/tcp".to_owned()));
        assert!(effective.contains(&"30.0.0.2:443/tcp".to_owned()));
    }

    #[test]
    fn dns_a_queries_round_trip_and_reject_what_does_not_match() {
        let query = encode_query(0xbeef, "api.example.com");
        assert_eq!(&query[..2], &[0xbe, 0xef]);
        assert_eq!(skip_name(&query, 12), Some(12 + 17));

        // Response: the question, a CNAME, then two A records whose owner
        // names are compression pointers.
        let mut response = query[..12 + 17 + 4].to_vec();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6..8].copy_from_slice(&3u16.to_be_bytes());
        response[10..12].copy_from_slice(&0u16.to_be_bytes());
        let record = |kind: u16, data: &[u8]| {
            let mut record = vec![0xc0, 0x0c];
            record.extend_from_slice(&kind.to_be_bytes());
            record.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            record.extend_from_slice(&(data.len() as u16).to_be_bytes());
            record.extend_from_slice(data);
            record
        };
        response.extend(record(5, &[3, b'c', b'd', b'n', 0xc0, 0x10]));
        response.extend(record(1, &[140, 82, 112, 5]));
        response.extend(record(1, &[140, 82, 113, 6]));
        assert_eq!(
            decode_response(0xbeef, &response).unwrap(),
            [
                "140.82.112.5".parse::<Ipv4Addr>().unwrap(),
                "140.82.113.6".parse().unwrap()
            ]
        );

        assert!(decode_response(0xbeee, &response).is_err(), "wrong id");
        assert!(decode_response(0xbeef, &query).is_err(), "not a response");
        let mut missing = response.clone();
        missing[3] = 0x83;
        assert_eq!(
            decode_response(0xbeef, &missing).unwrap_err(),
            "no such name"
        );
        // Truncated anywhere, it is an error rather than a panic.
        for length in 0..response.len() {
            let _ = decode_response(0xbeef, &response[..length]);
        }
        assert!(decode_response(0xbeef, &response[..response.len() - 1]).is_err());
    }

    #[test]
    fn a_query_is_answered_by_a_resolver_on_the_loopback() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let responder = std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            let (length, peer) = server.recv_from(&mut buffer).unwrap();
            let mut response = buffer[..length - 11].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response[10..12].copy_from_slice(&0u16.to_be_bytes());
            response
                .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
            server.send_to(&response, peer).unwrap();
        });
        let lookup = DnsLookup::new(&[address.ip().to_string()]);
        // The lookup always asks port 53; ask the test resolver directly.
        assert_eq!(lookup.servers[0].port(), 53);
        assert_eq!(
            query_a(address, "example.com").unwrap(),
            ["93.184.216.34".parse::<Ipv4Addr>().unwrap()]
        );
        responder.join().unwrap();
    }

    #[test]
    fn a_policy_keeps_its_host_names_and_reports_what_they_open() {
        use crate::api::tests::{
            insert_vm, request_json, response_json, test_runtime, test_state_with_audit,
        };
        use axum::http::StatusCode;
        use serde_json::json;
        use tarit_types::VmStatus;

        let (mut state, _writes) = test_state_with_audit();
        let lookup = Arc::new(FakeLookup::default());
        lookup.set("api.example.com", &["140.82.112.5", "10.0.0.7"]);
        state.egress_names = Arc::new(EgressNames::new(lookup.clone(), EgressDnsLimits::default()));
        let (asleep, awake) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        insert_vm(&state, asleep, "tenant-a", VmStatus::Hibernated);
        insert_vm(&state, awake, "tenant-a", VmStatus::Running);
        let app = crate::api::router(state.clone());
        test_runtime().block_on(async {
            let policy_uri = format!("/v1/vms/{asleep}/egress-policy");
            let put = |allowlist: serde_json::Value| {
                request_json(
                    app.clone(),
                    "PUT",
                    &policy_uri,
                    "tenant-a-key",
                    json!({ "expected_revision": 1, "allowlist": allowlist }),
                )
            };
            // Rejected whole, before anything is stored.
            for bad in [json!(["*.example.com:443"]), json!(["localhost:80"])] {
                assert_eq!(put(bad).await.status(), StatusCode::BAD_REQUEST);
            }
            // A hibernated VM has no host rules to change: the policy is
            // stored as declared, names included, and resolved on wake.
            let stored = put(json!(["API.Example.com:443", "1.1.1.1:53/udp"])).await;
            assert_eq!(stored.status(), StatusCode::OK);
            let stored = response_json(stored).await;
            assert_eq!(
                stored["allowlist"],
                json!(["1.1.1.1:53/udp", "api.example.com:443/tcp"])
            );
            assert_eq!(stored["revision"], 2);
            assert!(lookup.lookups.lock().unwrap().is_empty());

            let resolved_uri = format!("/v1/vms/{asleep}/egress-policy/resolved");
            let resolved =
                |key: &'static str| request_json(app.clone(), "GET", &resolved_uri, key, json!({}));
            assert_eq!(
                resolved("tenant-b-key").await.status(),
                StatusCode::FORBIDDEN
            );
            let before = response_json(resolved("tenant-a-key").await).await;
            assert_eq!(before["revision"], 2);
            assert_eq!(
                before["rules"][0],
                json!({ "rule": "1.1.1.1:53/udp", "kind": "address" })
            );
            assert_eq!(before["rules"][1]["kind"], "domain");
            assert_eq!(before["rules"][1]["addresses"], json!([]));
            assert_eq!(before["rules"][1]["error"], "not resolved yet");
            assert!(before.get("applied").is_none());
            assert_eq!(before["refresh_interval_secs"], 30);
        });

        // The refresher resolves the names of running VMs' policies only,
        // and forgets names no policy uses.
        lookup.set("unused.example.com", &["8.8.8.8"]);
        state.egress_names.refresh("unused.example.com");
        let declared = vec!["api.example.com:443/tcp".to_owned()];
        state
            .store
            .lock()
            .unwrap()
            .update_egress_policy("tenant-a", awake, 1, &declared, false, Timestamp::now())
            .unwrap();
        lookup.lookups.lock().unwrap().clear();
        test_runtime().block_on(refresh_names(&state));
        assert_eq!(*lookup.lookups.lock().unwrap(), ["api.example.com"]);
        assert_eq!(
            state.egress_names.expand(&declared),
            ["140.82.112.5:443/tcp"]
        );
        assert!(!state
            .egress_names
            .names()
            .contains_key("unused.example.com"));
        let status = state.egress_names.status(&declared);
        assert_eq!(status[0].addresses, Some(strings(&["140.82.112.5"])));
        assert_eq!(status[0].error, None);
    }
}
