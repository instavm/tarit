//! Per-VM host networking provisioning (tap + /30 + NAT masquerade).
//!
//! Production host networking is the orchestrator's job (the VMM only attaches a
//! virtio-net device to a pre-created tap). Each VM gets a private /30 out of
//! 172.16.0.0/16: `.1` is the host (tap) side, `.2` the guest. We enable IPv4
//! forwarding and per-allocation masquerade rules so guest egress is NAT'd out
//! the host uplink. Requires CAP_NET_ADMIN (run taritd as root); gated behind
//! `TARIT_ENABLE_NET` so the default (no-net) path is unaffected.

use crate::config::VmNetQuotaConfig;
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicU32, Ordering},
    Mutex,
};
use std::time::Duration;
use tarit_types::OrchError;
use uuid::Uuid;

mod verify;

const NFT_TABLE: &str = "taritd_nat";
const NFT_CHAIN: &str = "post";
/// Filter/forward chain that enforces per-VM egress allowlists (R-005). The
/// orchestrator owns host networking, so egress is enforced here on the host
/// rather than only validated inside the VMM. Named to avoid the reserved nft
/// keyword `fwd`.
const NFT_FWD_CHAIN: &str = "vm_egress";
/// Filter/input chain that rejects guest-initiated traffic to the host while
/// preserving only stateful replies to host-initiated flows.
const NFT_INPUT_CHAIN: &str = "vm_input";
/// Socket mark of taritd's egress-proxy listeners. Each TAP's input chain
/// accepts new connections to its host address on [`EGRESS_PROXY_PORT`] only
/// when the receiving socket carries this mark, so no other host service on
/// that port becomes reachable from a guest.
pub(crate) const EGRESS_PROXY_MARK: u32 = 0x5441_5249;
/// Port of the egress proxy on each TAP's host address.
pub(crate) const EGRESS_PROXY_PORT: u16 = 443;
/// Each TAP gets its own netdev table so teardown can atomically remove its
/// ingress base chain without touching another VM's filter.
const NFT_INGRESS_TABLE_PREFIX: &str = "taritd_ingress_";
const NFT_INGRESS_CHAIN: &str = "ingress";
/// IPv4 link-local, which hosts cloud instance metadata services
/// (169.254.169.254) and other host-adjacent endpoints. Every TAP drops it at
/// ingress and again in the forward chain ahead of tenant allow rules, so no
/// allowlist can open it.
const LINK_LOCAL_CIDR: &str = "169.254.0.0/16";
/// Azure WireServer (platform DNS, DHCP, health probes and the VM agent
/// channel). It is not link-local, so the link-local guard does not cover it.
const AZURE_WIRESERVER_CIDR: &str = "168.63.129.16/32";
/// Every guest and every TAP's host address. A guest reaches only its own TAP's
/// host address, and that only to answer connections the host opened.
const GUEST_POOL_CIDR: &str = "172.16.0.0/16";
/// Forward-chain matches, each dropped toward a TAP: anything that is not a
/// reply in a connection the guest opened. A ct expression does not match a
/// packet without a conntrack entry, so invalid and untracked need their own.
const FORWARD_INBOUND_MATCHES: [&str; 4] = [
    "ct state new",
    "ct state invalid",
    "ct state untracked",
    "ct direction original",
];
const TAP_PREFIX: &str = "insta";
const NET_POOL_SLOTS: u32 = 1 << 14;
const NET_STATE_VERSION: u32 = 3;
const CONNTRACK_DELETE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNTRACK_RETRY_TIMEOUT: Duration = Duration::from_millis(250);
const CONNTRACK_STDERR_LIMIT: usize = 8 * 1024;
const STALE_TAP_MIN_AGE: Duration = Duration::from_secs(30);
static STATE_WRITE_SEQUENCE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static FAIL_NEXT_STATE_DIRECTORY_SYNC: AtomicBool = AtomicBool::new(false);

/// A provisioned per-VM network: the tap name and the /30 addressing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetAlloc {
    pub idx: u32,
    pub vm_id: Uuid,
    pub tap: String,
    pub host_ip: String,
    pub guest_ip: String,
    pub prefix: u8,
}

impl NetAlloc {
    /// Derive the /30 for slot `idx`: base = 172.16.0.0 + idx*4, host = base+1,
    /// guest = base+2. The /16 contains 16,384 non-overlapping /30 slots.
    fn for_slot(vm_id: Uuid, idx: u32) -> Result<Self, OrchError> {
        if idx >= NET_POOL_SLOTS {
            return Err(OrchError::Internal(format!(
                "network slot {idx} exceeds /30 pool size {NET_POOL_SLOTS}"
            )));
        }
        let base = idx * 4;
        let (b2, b3) = ((base >> 8) as u8, (base & 0xff) as u8);
        Ok(NetAlloc {
            idx,
            vm_id,
            tap: tap_name(idx),
            host_ip: format!("172.16.{b2}.{}", b3 + 1),
            guest_ip: format!("172.16.{b2}.{}", b3 + 2),
            prefix: 30,
        })
    }

    #[cfg(test)]
    fn for_idx(idx: u32) -> Self {
        Self::for_slot(Uuid::nil(), idx).unwrap()
    }

    /// The `ip=` kernel cmdline fragment that auto-configures the guest eth0
    /// (client:server:gw:netmask:host:dev:autoconf). No DNS here — the guest
    /// gets the gateway; DNS is a higher-layer concern.
    pub fn ip_cmdline(&self) -> String {
        format!(
            "ip={}::{}:255.255.255.252::eth0:off",
            self.guest_ip, self.host_ip
        )
    }
}

/// Allocates and provisions per-VM taps. `uplink` is the host egress iface.
pub struct NetProvisioner {
    inner: Mutex<SlotAllocator>,
    network_transactions: NetworkTransactionLock,
    state_path: PathBuf,
    uplink: String,
    quota: VmNetQuotaConfig,
    /// Destinations every TAP drops at ingress, before routing or any DNAT:
    /// the built-in guards plus `TARIT_DENY_EGRESS_CIDRS`.
    denied_destinations: Vec<Ipv4Net>,
    recovered_tap_owners: HashMap<Uuid, (u32, u32)>,
    /// A post-rename state-sync error leaves the on-disk ownership ambiguous.
    /// Keep all current reservations and refuse further provisioning in this
    /// process rather than risk reusing a slot after a failed free.
    fail_closed: AtomicBool,
    retry_cursor: AtomicU32,
    /// Exit address each VM should use, consulted when its network is set
    /// up. `None`: the VM names an exit this node does not have, and gets no
    /// network rather than the default address.
    exits: Mutex<HashMap<Uuid, Option<std::net::Ipv4Addr>>>,
}

#[derive(Default)]
struct NetworkTransactionLock {
    // Acquire this before `NetProvisioner::inner`; never acquire it while
    // holding the allocator lock. This keeps update, teardown, and slot reuse
    // in one order.
    inner: Mutex<()>,
}

impl NetworkTransactionLock {
    fn run<T>(&self, work: impl FnOnce() -> T) -> Result<T, OrchError> {
        let _guard = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net egress update lock poisoned".into()))?;
        Ok(work())
    }
}

impl NetProvisioner {
    /// Detect the default-route interface, recover persisted slot ownership,
    /// ensure the shared nft table exists, and sweep stale taritd-owned artifacts.
    #[cfg(test)]
    pub fn new(
        state_path: PathBuf,
        live_vm_ids: impl IntoIterator<Item = Uuid>,
        quota: VmNetQuotaConfig,
    ) -> Result<Self, OrchError> {
        let state_path_for_policies = state_path.clone();
        Self::new_with_tap_owners(
            state_path,
            live_vm_ids,
            quota,
            HashMap::new(),
            &[],
            &BTreeMap::new(),
            &HashMap::new(),
            &tests::saved_as_committed(&state_path_for_policies),
        )
    }

    /// `committed_egress` is what the database has for the live VMs, and is
    /// what they get: the saved state may hold a policy whose update never
    /// finished. A VM without an entry has no stored policy: deny all.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_tap_owners(
        state_path: PathBuf,
        live_vm_ids: impl IntoIterator<Item = Uuid>,
        quota: VmNetQuotaConfig,
        recovered_tap_owners: HashMap<Uuid, (u32, u32)>,
        deny_egress_cidrs: &[Ipv4Net],
        egress_exits: &BTreeMap<String, std::net::Ipv4Addr>,
        stored_exits: &HashMap<Uuid, String>,
        committed_egress: &HashMap<Uuid, CommittedEgress>,
    ) -> Result<Self, OrchError> {
        let live_vm_ids = live_vm_ids.into_iter().collect::<HashSet<_>>();
        // Verify the dependency before changing live networking. Once that
        // succeeds, contain existing TAPs before reading ownership or policy;
        // corrupt state must not leave them forwarding during failed recovery.
        // The exception is a TAP whose installed rules are exactly its
        // persisted policy: it keeps forwarding under them. Until recovery
        // completes, dropping `held` contains those TAPs too.
        conntrack_preflight()?;
        let denied_destinations = denied_egress_destinations(deny_egress_cidrs);
        let mut held = HeldTaps::contain_unverified(
            discover_startup_taps()?,
            verify::Expected {
                state_path: state_path.clone(),
                quota: quota.clone(),
                denied: denied_destinations.clone(),
                exits: egress_exits.clone(),
                identity: Some(verify::Identity {
                    live_vm_ids: live_vm_ids.clone(),
                    tap_owners: recovered_tap_owners.clone(),
                    stored_exits: stored_exits.clone(),
                    committed_egress: committed_egress.clone(),
                }),
            },
        )?;
        let uplink = default_uplink()?;
        let entries = load_state(&state_path, &live_vm_ids)?;
        let mut allocator = SlotAllocator::from_entries(entries)?;
        allocator.adopt_committed_egress(&live_vm_ids, committed_egress);
        let provisioner = Self {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactionLock::default(),
            state_path,
            uplink,
            quota,
            denied_destinations,
            recovered_tap_owners,
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };
        let all_allocations = provisioner.all_allocations()?;
        let recovered_allocations = provisioner.allocations_for_vms(&live_vm_ids)?;
        if let Err(error) = ensure_host_networking() {
            return Err(provisioner.recovery_failure_after_emergency_isolation(
                &all_allocations,
                "initialize nft base policy",
                error,
            ));
        }
        let recovered_allocations = match provisioner.set_aside_lost_taps(recovered_allocations) {
            Ok(recovered) => recovered,
            Err(error) => {
                return Err(provisioner.recovery_failure_after_emergency_isolation(
                    &all_allocations,
                    "set aside allocations without a TAP",
                    error,
                ));
            }
        };
        for alloc in all_allocations.iter().filter(|alloc| {
            !live_vm_ids.contains(&alloc.vm_id)
                || provisioner.is_cleanup_pending(alloc).unwrap_or(false)
        }) {
            let cleanup = if provisioner.is_quarantined(alloc)? {
                // Reconfirm isolation on restart, but leave expensive retries
                // to the bounded lifecycle worker instead of stalling startup.
                provisioner.quarantine_allocation(alloc)
            } else {
                provisioner.teardown_or_defer_locked(alloc)
            };
            if let Err(error) = cleanup {
                return Err(provisioner.recovery_failure_after_emergency_isolation(
                    &all_allocations,
                    "remove stale persisted network allocation before slot reuse",
                    error,
                ));
            }
        }
        let contained_allocations = recovered_allocations
            .iter()
            .filter(|alloc| !held.kept.contains_key(&alloc.tap))
            .cloned()
            .collect::<Vec<_>>();
        provisioner
            .reconcile_recovered_allocations(&recovered_allocations, &contained_allocations)?;
        if let Err(error) = (|| {
            let allocator = provisioner
                .inner
                .lock()
                .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
            persist_allocator(&provisioner.state_path, &allocator)
                .map_err(PersistenceError::into_orch)
        })() {
            return Err(provisioner.recovery_failure_after_cleanup(
                &recovered_allocations,
                "persist recovered network state before quarantine release",
                error,
            ));
        }
        if let Err(error) = provisioner.validate_complete_effective_policies(None) {
            return Err(provisioner.recovery_failure_after_cleanup(
                &recovered_allocations,
                "revalidate closed Tarit security-chain ownership before quarantine release",
                error,
            ));
        }
        // Named exits are checked while every recovered network is still
        // quarantined: a configuration that cannot be served leaves them all
        // contained, not forwarding while startup fails.
        if let Err(error) = check_exits_on_uplink(&provisioner.uplink, egress_exits) {
            return Err(provisioner.recovery_failure_after_cleanup(
                &recovered_allocations,
                "check configured egress exits before quarantine release",
                error,
            ));
        }
        // A VM that survived the restart and cannot keep the exit it has
        // cannot be served: startup stops here, with every recovered network
        // still contained, and names the VMs. Nothing they send leaves,
        // directly or through the egress proxy, and none of them is stopped;
        // the operator configures the exit again and moves them.
        let mut recovered_exits = Vec::with_capacity(recovered_allocations.len());
        for alloc in &recovered_allocations {
            match provisioner.egress_policy_for(alloc) {
                Ok(policy) => recovered_exits.push((alloc.vm_id, policy.exit)),
                Err(error) => {
                    return Err(provisioner.recovery_failure_after_cleanup(
                        &recovered_allocations,
                        "read a recovered network's egress exit before quarantine release",
                        error,
                    ));
                }
            }
        }
        let orphaned = unservable_exits(&recovered_exits, stored_exits, egress_exits);
        if !orphaned.is_empty() {
            return Err(provisioner.recovery_failure_after_cleanup(
                &recovered_allocations,
                "check the egress exits of running VMs before quarantine release",
                OrchError::Internal(format!(
                    "running VMs use egress exits that TARIT_EGRESS_EXITS no longer has as they \
                     were: {}; configure those exits again as they were, give the VMs another \
                     exit or the default (PUT /v1/vms/{{id}}/egress-exit) or hibernate them, \
                     then change the exits",
                    orphaned.join("; ")
                )),
            ));
        }
        // The kept TAPs passed the same complete-policy check above.
        let released = &contained_allocations;
        if let Err(error) = provisioner.delete_recovery_quarantine_atomically(released) {
            return Err(provisioner.recovery_failure_after_cleanup(
                &recovered_allocations,
                "release recovered allocation quarantine",
                error,
            ));
        }
        held.release();
        tracing::info!(
            kept = recovered_allocations.len() - contained_allocations.len(),
            rebuilt = contained_allocations.len(),
            "net: recovered VM networks"
        );
        Ok(provisioner)
    }

    /// Whether this allocation's TAP has the egress-proxy input accept.
    pub fn has_egress_proxy_rule(&self, alloc: &NetAlloc) -> Result<bool, OrchError> {
        let listing = command_stdout(
            "nft",
            &["-a", "list", "chain", "ip", NFT_TABLE, NFT_INPUT_CHAIN],
        )?;
        Ok(allocation_rules(NFT_INPUT_CHAIN, &listing, alloc)?
            .iter()
            .any(|(_, role, _)| *role == SecurityRuleRole::InputProxyAccept))
    }

    /// Record the exit a VM should use when its network is next set up.
    /// Returns the entry it replaced, for [`Self::restore_desired_exit`].
    pub fn set_desired_exit(
        &self,
        vm_id: Uuid,
        exit: Option<std::net::Ipv4Addr>,
    ) -> Option<Option<std::net::Ipv4Addr>> {
        let mut exits = self.exits.lock().ok()?;
        match exit {
            Some(exit) => exits.insert(vm_id, Some(exit)),
            None => exits.remove(&vm_id),
        }
    }

    /// Put back an entry [`Self::set_desired_exit`] replaced.
    pub fn restore_desired_exit(&self, vm_id: Uuid, previous: Option<Option<std::net::Ipv4Addr>>) {
        if let Ok(mut exits) = self.exits.lock() {
            match previous {
                Some(entry) => exits.insert(vm_id, entry),
                None => exits.remove(&vm_id),
            };
        }
    }

    /// The VM names an exit this node does not have: set up no network for
    /// it until it is given one that exists.
    pub fn block_exit(&self, vm_id: Uuid) {
        if let Ok(mut exits) = self.exits.lock() {
            exits.insert(vm_id, None);
        }
    }

    fn desired_exit(&self, vm_id: Uuid) -> Result<Option<std::net::Ipv4Addr>, OrchError> {
        match self
            .exits
            .lock()
            .map_err(|_| OrchError::Internal("net exits lock poisoned".into()))?
            .get(&vm_id)
        {
            None => Ok(None),
            Some(Some(exit)) => Ok(Some(*exit)),
            Some(None) => Err(OrchError::Conflict(format!(
                "VM {vm_id} names an egress exit this node does not have; give it an existing \
                 exit (PUT /v1/vms/{vm_id}/egress-exit) before it can have a network"
            ))),
        }
    }

    /// The exit address a provisioned VM's traffic uses now.
    pub fn applied_exit(&self, alloc: &NetAlloc) -> Option<std::net::Ipv4Addr> {
        self.egress_policy_for(alloc).ok()?.exit
    }

    /// Move a running VM's traffic to another exit by replacing its NAT rule.
    /// Connections already open keep the source address they started with.
    /// The rule is replaced in one nft transaction, so a failure there
    /// changes nothing. If the policy cannot be persisted, or the rules fail
    /// the check after it, the previous rule and policy are put back; if
    /// that fails too, the TAP is taken down rather than left leaving from
    /// an address nothing records.
    pub fn apply_exit(
        &self,
        alloc: &NetAlloc,
        exit: Option<std::net::Ipv4Addr>,
    ) -> Result<(), OrchError> {
        self.network_transactions.run(|| {
            self.require_active_allocation(alloc)?;
            let previous = self.egress_policy_for(alloc)?;
            if previous.exit == exit {
                return Ok(());
            }
            let mut policy = previous.clone();
            policy.exit = exit;
            run_nft_script(&self.exit_replacement_script(alloc, exit)?)?;
            let failure = match self.persist_egress_policy(alloc, policy) {
                Err(error) => Some((error, false)),
                Ok(()) => self
                    .validate_complete_effective_policies(None)
                    .err()
                    .map(|error| (error, true)),
            };
            match failure {
                None => Ok(()),
                Some((error, persisted)) => {
                    Err(self.undo_exit_change(alloc, previous, persisted, error))
                }
            }
        })?
    }

    /// One nft transaction that replaces the allocation's NAT rule with the
    /// one for `exit`: the rule is replaced, never missing.
    fn exit_replacement_script(
        &self,
        alloc: &NetAlloc,
        exit: Option<std::net::Ipv4Addr>,
    ) -> Result<String, OrchError> {
        let listing = command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, NFT_CHAIN])?;
        let handles = listing
            .lines()
            .filter(|line| is_taritd_nft_rule_for_alloc(line, alloc))
            .map(|line| {
                nft_handle(line).ok_or_else(|| {
                    OrchError::Internal(format!(
                        "net: NAT rule for {} has no nft handle",
                        alloc.tap
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut script = handles
            .iter()
            .map(|handle| format!("delete rule ip {NFT_TABLE} {NFT_CHAIN} handle {handle}"))
            .collect::<Vec<_>>();
        script.push(masquerade_nft_argv(alloc, &self.uplink, exit)[1..].join(" "));
        Ok(script.join("\n") + "\n")
    }

    /// Put back the NAT rule and policy an exit change replaced, and check
    /// the rule. Returns the error to report: the original one, or, when the
    /// previous rule could not be put back, that the TAP was contained.
    fn undo_exit_change(
        &self,
        alloc: &NetAlloc,
        previous: EgressPolicy,
        persisted: bool,
        error: OrchError,
    ) -> OrchError {
        let exit = previous.exit;
        let undone = (|| {
            run_nft_script(&self.exit_replacement_script(alloc, exit)?)?;
            if persisted {
                self.persist_egress_policy(alloc, previous)?;
            }
            let listing =
                command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, NFT_CHAIN])?;
            validate_complete_masquerade_policy(alloc, &self.uplink, exit, &listing)
        })();
        match undone {
            Ok(()) => error,
            Err(undo) => self.contain(
                alloc,
                OrchError::Internal(format!(
                    "{error}; the previous exit could not be put back: {undo}"
                )),
            ),
        }
    }

    /// Take a VM's TAP down after a network change that could not be
    /// completed or undone. Returns `cause`, with what containment found if
    /// the TAP could not be taken down.
    pub fn contain(&self, alloc: &NetAlloc, cause: OrchError) -> OrchError {
        let cause = OrchError::Internal(format!(
            "{cause}; the VM's network was taken down until it is set up again"
        ));
        // No TAP, nothing to take down: a failed link-down would otherwise
        // switch off forwarding for the whole host.
        if self.is_tap_lost(alloc).unwrap_or(false) {
            return cause;
        }
        self.fail_egress_update(alloc, cause)
    }

    pub fn uplink(&self) -> &str {
        &self.uplink
    }

    /// Create a tap for a new VM: allocate a reusable slot, persist ownership,
    /// create `ip tuntap`, configure the host /30, and add an nft NAT rule.
    #[cfg(test)]
    pub fn provision(&self, vm_id: Uuid) -> Result<NetAlloc, OrchError> {
        self.provision_with_owner(vm_id, None)
    }

    #[cfg(test)]
    pub fn provision_with_owner(
        &self,
        vm_id: Uuid,
        owner: Option<(u32, u32)>,
    ) -> Result<NetAlloc, OrchError> {
        self.provision_with_owner_and_policy(vm_id, owner, &[], &[], false)
    }

    /// Provision networking with the durable desired egress policy already
    /// installed. The allocator state is persisted with that policy before any
    /// host interface is created, so boot/resume cannot briefly run default-open
    /// or lose policy intent across a hibernation allocation cycle.
    pub fn provision_with_owner_and_policy(
        &self,
        vm_id: Uuid,
        owner: Option<(u32, u32)>,
        declared: &[String],
        allowlist: &[String],
        allow_existing: bool,
    ) -> Result<NetAlloc, OrchError> {
        let allowlist = normalize_egress_allowlist(allowlist)?;
        self.network_transactions
            .run(|| self.provision_locked(vm_id, owner, declared, allowlist, allow_existing))?
    }

    fn provision_locked(
        &self,
        vm_id: Uuid,
        owner: Option<(u32, u32)>,
        declared: &[String],
        allowlist: Vec<String>,
        allow_existing: bool,
    ) -> Result<NetAlloc, OrchError> {
        self.ensure_provisioning_available()?;
        let alloc = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
            let exit = self.desired_exit(vm_id)?;
            let alloc = inner.allocate(vm_id)?;
            inner.replace_egress_policy(
                &alloc,
                EgressPolicy {
                    allowlist,
                    allow_existing,
                    exit,
                    declared: Some(declared.to_vec()),
                },
            )?;
            if let Err(error) = persist_allocator(&self.state_path, &inner) {
                return Err(self.persistence_failure("persist newly allocated network slot", error));
            }
            alloc
        };

        let policy = self.egress_policy_for(&alloc)?;
        if let Err(e) = self
            .prepare_slot_for_provision(&alloc)
            .and_then(|()| self.set_quarantined(&alloc, false))
            .and_then(|()| self.provision_host(&alloc, &policy, owner))
        {
            if let Err(cleanup_error) = self.contain_failed_provision(&alloc) {
                tracing::warn!(
                    tap = %alloc.tap,
                    vm_id = %alloc.vm_id,
                    slot = alloc.idx,
                    "net: retained failed provisioning allocation after containment failure: {cleanup_error}"
                );
            }
            return Err(e);
        }

        Ok(alloc)
    }

    /// Remove a VM's tap and exact nft rule(s), then free and persist the slot.
    /// Idempotent and fail-closed: a slot remains owned until interface deletion
    /// and exact policy cleanup are both confirmed.
    #[cfg(test)]
    pub fn teardown(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        self.network_transactions
            .run(|| self.teardown_with_retry_ownership(alloc, false, CONNTRACK_DELETE_TIMEOUT))?
    }

    fn teardown_with_retry_ownership(
        &self,
        alloc: &NetAlloc,
        defer: bool,
        timeout: Duration,
    ) -> Result<(), OrchError> {
        // A repeated cleanup must never flush state or remove a TAP that has
        // since been assigned to a new VM at the same address.
        if !self.is_current_allocation(alloc)? {
            return Ok(());
        }
        self.mark_cleanup_pending(alloc)?;
        self.delete_tap_for_teardown(alloc)?;
        if let Err(error) = flush_guest_conntrack_with_timeout(alloc, timeout) {
            // No interface can produce new flows. Remove exact policy before
            // excluding this reservation from complete active-policy checks.
            self.quarantine_allocation(alloc)?;
            if defer && !self.fail_closed.load(Ordering::SeqCst) {
                tracing::warn!(vm = %alloc.vm_id, slot = alloc.idx, %error,
                    "isolated network cleanup transferred to durable retry reservation");
                return Ok(());
            }
            return Err(error);
        }
        self.delete_nft_rules_for_alloc(alloc)?;
        self.require_no_tagged_policy_residual(alloc)?;
        self.free_allocation_locked(alloc)
    }

    /// Enforce a VM's egress allowlist on the host (R-005). The orchestrator
    /// owns the tap + NAT, so it also owns egress filtering: this reprograms the
    /// forward chain for the guest IP so the allowlist is actually applied, not
    /// merely validated. An empty allowlist is deny-all (only established and
    /// related return traffic survives when `allow_existing` is set). Returns
    /// the number of allow rules programmed.
    /// `declared` is the policy as stored, which may name hosts; `allowlist`
    /// is the addresses it stands for now.
    pub fn apply_egress(
        &self,
        alloc: &NetAlloc,
        declared: &[String],
        allowlist: &[String],
        allow_existing: bool,
    ) -> Result<usize, OrchError> {
        self.network_transactions
            .run(|| self.apply_egress_locked(alloc, declared, allowlist, allow_existing))?
    }

    fn apply_egress_locked(
        &self,
        alloc: &NetAlloc,
        declared: &[String],
        allowlist: &[String],
        allow_existing: bool,
    ) -> Result<usize, OrchError> {
        self.require_active_allocation(alloc)?;
        // Build every rule before touching nft, so a bad rule cannot leave a
        // half-applied policy (default-open) on the host.
        let policy = EgressPolicy {
            allowlist: allowlist.to_vec(),
            allow_existing,
            exit: self.egress_policy_for(alloc)?.exit,
            declared: Some(declared.to_vec()),
        };
        egress_policy_argv(alloc, allowlist, allow_existing)?;
        if let Err(error) = self.install_egress_update_quarantine(alloc) {
            return Err(self.fail_egress_update(alloc, error));
        }
        if let Err(error) = (|| {
            self.validate_security_chain_ownership()?;
            let listing = command_stdout(
                "nft",
                &["-a", "list", "chain", "ip", NFT_TABLE, NFT_FWD_CHAIN],
            )?;
            run_nft_script(&egress_replacement_script(alloc, &policy, &listing)?)?;
            self.verify_egress_policy(alloc, &policy)?;
            self.persist_egress_policy(alloc, policy)?;
            self.validate_complete_effective_policies(None)?;
            self.delete_egress_update_quarantine_atomically(alloc)
        })() {
            return Err(self.fail_egress_update(alloc, error));
        }
        Ok(allowlist.len())
    }

    /// Teardown by VM id from recovered persistent state. This covers restart
    /// cases where the supervisor no longer has a RunningVm/NetAlloc in memory.
    pub fn teardown_vm_id(&self, vm_id: Uuid) -> Result<(), OrchError> {
        self.network_transactions
            .run(|| self.teardown_vm_id_locked(vm_id))?
    }

    fn teardown_vm_id_locked(&self, vm_id: Uuid) -> Result<(), OrchError> {
        let alloc = self
            .inner
            .lock()
            .map_err(|_| {
                OrchError::Internal(
                    "net allocator lock poisoned while looking up VM teardown".into(),
                )
            })?
            .by_vm
            .get(&vm_id)
            .copied()
            .map(|slot| NetAlloc::for_slot(vm_id, slot))
            .transpose()?;
        if let Some(alloc) = alloc {
            self.teardown_or_defer_locked(&alloc)?;
        }
        Ok(())
    }

    /// Complete runtime teardown once the network has either been removed or
    /// durably transferred to an isolated retry reservation. The caller may
    /// finish terminal state and billing; this allocator still owns the IP.
    pub fn teardown_or_defer(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        self.network_transactions
            .run(|| self.teardown_or_defer_locked(alloc))?
    }

    fn teardown_or_defer_locked(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        self.teardown_with_retry_ownership(alloc, true, CONNTRACK_DELETE_TIMEOUT)
    }

    fn is_cleanup_pending(&self, alloc: &NetAlloc) -> Result<bool, OrchError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        Ok(inner.by_slot.get(&alloc.idx) == Some(&alloc.vm_id)
            && inner.cleanup_pending.contains(&alloc.vm_id))
    }

    fn is_quarantined(&self, alloc: &NetAlloc) -> Result<bool, OrchError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        Ok(inner.by_slot.get(&alloc.idx) == Some(&alloc.vm_id)
            && inner.quarantined.contains(&alloc.vm_id))
    }

    fn mark_cleanup_pending(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        // Retain the in-memory retry even if persistence fails. The previous
        // durable allocation still reserves this address across a crash.
        inner.cleanup_pending.insert(alloc.vm_id);
        persist_allocator(&self.state_path, &inner)
            .map_err(|error| self.persistence_failure("persist pending network cleanup", error))
    }

    fn set_quarantined(&self, alloc: &NetAlloc, quarantined: bool) -> Result<(), OrchError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        let original = inner.clone();
        if quarantined {
            inner.quarantined.insert(alloc.vm_id);
            inner.cleanup_pending.insert(alloc.vm_id);
        } else {
            inner.quarantined.remove(&alloc.vm_id);
            inner.cleanup_pending.remove(&alloc.vm_id);
        }
        if let Err(error) = persist_allocator(&self.state_path, &inner) {
            *inner = original;
            return Err(self.persistence_failure("persist isolated network retry ownership", error));
        }
        Ok(())
    }

    fn quarantine_allocation(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        self.delete_tap_for_teardown(alloc)?;
        self.delete_nft_rules_for_alloc(alloc)?;
        self.require_no_tagged_policy_residual(alloc)?;
        self.set_quarantined(alloc, true)
    }

    /// Retry one owned cleanup per lifecycle tick, round-robin. A broken slot
    /// cannot starve another. Four 250ms conntrack commands cap the reuse-barrier
    /// work at one second instead of using the foreground five-second deadline.
    pub(crate) fn retry_pending_cleanup(&self) {
        let result = self.network_transactions.run(|| {
            let allocations = self.all_allocations()?;
            let cursor = self.retry_cursor.load(Ordering::Relaxed);
            let pending_ids = self
                .inner
                .lock()
                .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?
                .cleanup_pending
                .clone();
            let mut pending = allocations
                .into_iter()
                .filter(|a| pending_ids.contains(&a.vm_id))
                .collect::<Vec<_>>();
            pending.sort_by_key(|a| (a.idx < cursor, a.idx));
            if let Some(alloc) = pending.first() {
                self.retry_cursor
                    .store((alloc.idx + 1) % NET_POOL_SLOTS, Ordering::Relaxed);
                self.teardown_with_retry_ownership(alloc, false, CONNTRACK_RETRY_TIMEOUT)?;
            }
            Ok::<(), OrchError>(())
        });
        if let Err(error) = result.and_then(|result| result) {
            tracing::warn!(%error, "owned network cleanup will retry on a later lifecycle tick");
        }
    }

    fn prepare_slot_for_provision(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        self.delete_tap_for_teardown(alloc).map_err(|error| {
            OrchError::Internal(format!(
                "net: cannot remove pre-existing strict TAP {} before provisioning; retaining slot and existing policy: {error}",
                alloc.tap
            ))
        })?;
        // Also flush fresh/free slots: an upgrade or orphaned old allocation
        // may have no persisted owner, yet still have kernel NAT state.
        flush_guest_conntrack(alloc)?;
        delete_ingress_table_for_slot(alloc.idx)?;
        self.delete_nft_rules_for_slot(alloc.idx)?;
        Ok(())
    }

    fn provision_host(
        &self,
        alloc: &NetAlloc,
        policy: &EgressPolicy,
        owner: Option<(u32, u32)>,
    ) -> Result<(), OrchError> {
        run_tap_plan(&tap_provision_argv(
            alloc,
            &self.uplink,
            owner,
            &self.denied_destinations,
        ))?;
        run_argv(&masquerade_nft_argv(alloc, &self.uplink, policy.exit))?;
        self.install_egress_policy(alloc, policy)?;
        self.validate_complete_effective_policies(None)?;
        run("ip", &["link", "set", &alloc.tap, "up"])?;
        for argv in traffic_control_argv(alloc, &self.quota) {
            run_argv(&argv)?;
        }
        Ok(())
    }

    fn egress_policy_for(&self, alloc: &NetAlloc) -> Result<EgressPolicy, OrchError> {
        self.inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?
            .egress_policy_for(alloc)
    }

    /// The allowlist currently recorded, and installed, for an allocation.
    pub(crate) fn applied_egress(&self, alloc: &NetAlloc) -> Option<Vec<String>> {
        self.egress_policy_for(alloc)
            .ok()
            .map(|policy| policy.allowlist)
    }

    fn persist_egress_policy(
        &self,
        alloc: &NetAlloc,
        policy: EgressPolicy,
    ) -> Result<(), OrchError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        let previous = inner.replace_egress_policy(alloc, policy)?;
        if let Err(error) = persist_allocator(&self.state_path, &inner) {
            inner.egress_by_vm.insert(alloc.vm_id, previous);
            return Err(self.persistence_failure("persist egress policy update", error));
        }
        Ok(())
    }

    fn install_egress_policy(
        &self,
        alloc: &NetAlloc,
        policy: &EgressPolicy,
    ) -> Result<(), OrchError> {
        for argv in egress_policy_argv(alloc, &policy.allowlist, policy.allow_existing)? {
            run_argv(&argv)?;
        }
        Ok(())
    }

    fn fail_egress_update(&self, alloc: &NetAlloc, error: OrchError) -> OrchError {
        match run("ip", &["link", "set", &alloc.tap, "down"]) {
            Ok(()) => error,
            Err(link_down_error) => {
                let mut failures = vec![format!("link-down failed: {link_down_error}")];
                if let Err(link_delete_error) = run("ip", &["link", "del", &alloc.tap]) {
                    failures.push(format!("link-delete failed: {link_delete_error}"));
                }
                for argv in emergency_forwarding_disable_argv() {
                    if let Err(forwarding_error) = run_argv(&argv) {
                        failures.push(format!(
                            "host forwarding disable failed ({}): {forwarding_error}",
                            argv.join(" ")
                        ));
                    }
                }
                OrchError::Internal(format!(
                    "net: update egress policy for {}: {error}; emergency containment attempted: {}",
                    alloc.tap,
                    failures.join("; ")
                ))
            }
        }
    }

    fn install_egress_update_quarantine(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        let interface = nft_quote(&alloc.tap);
        let comment = nft_quote(&egress_update_quarantine_comment(alloc));
        run_nft_script(&format!(
            "insert rule ip {NFT_TABLE} {NFT_FWD_CHAIN} iifname {interface} drop comment {comment}\n"
        ))
    }

    fn delete_egress_update_quarantine_atomically(
        &self,
        alloc: &NetAlloc,
    ) -> Result<(), OrchError> {
        let listing = command_stdout(
            "nft",
            &["-a", "list", "chain", "ip", NFT_TABLE, NFT_FWD_CHAIN],
        )?;
        let handles = listing
            .lines()
            .filter(|line| {
                is_recognized_taritd_rule(NFT_FWD_CHAIN, line)
                    && is_egress_update_quarantine_rule_for_alloc(line, alloc)
            })
            .map(|line| {
                nft_handle(line).ok_or_else(|| {
                    OrchError::Internal(format!(
                        "net: egress update quarantine for {} has no nft handle",
                        alloc.tap
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if handles.is_empty() {
            return Err(OrchError::Internal(format!(
                "net: missing egress update quarantine for {}",
                alloc.tap
            )));
        }
        let script = handles
            .into_iter()
            .map(|handle| format!("delete rule ip {NFT_TABLE} {NFT_FWD_CHAIN} handle {handle}"))
            .collect::<Vec<_>>()
            .join("\n");
        run_nft_script(&(script + "\n"))
    }

    fn verify_egress_policy(
        &self,
        alloc: &NetAlloc,
        policy: &EgressPolicy,
    ) -> Result<(), OrchError> {
        self.validate_complete_effective_policies(Some((alloc, policy)))?;
        let listing = command_stdout(
            "nft",
            &["-a", "list", "chain", "ip", NFT_TABLE, NFT_FWD_CHAIN],
        )?;
        for rule in egress_policy_argv(alloc, &policy.allowlist, policy.allow_existing)? {
            let expected = rule[6..].join(" ");
            if !listing.contains(&expected) {
                return Err(OrchError::Internal(format!(
                    "net: egress policy for {} is missing rule {expected:?}",
                    alloc.tap
                )));
            }
        }
        Ok(())
    }

    fn all_allocations(&self) -> Result<Vec<NetAlloc>, OrchError> {
        self.inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?
            .active_allocations()
            .into_iter()
            .map(|(slot, vm_id)| NetAlloc::for_slot(vm_id, slot))
            .collect()
    }

    fn allocations_for_vms(&self, vm_ids: &HashSet<Uuid>) -> Result<Vec<NetAlloc>, OrchError> {
        Ok(self
            .all_allocations()?
            .into_iter()
            .filter(|alloc| {
                vm_ids.contains(&alloc.vm_id) && !self.is_cleanup_pending(alloc).unwrap_or(true)
            })
            .collect())
    }

    /// Return the recovered network allocation for a single VM, if one is
    /// persisted. Used when re-adopting VMs after a taritd restart so the
    /// supervisor can attach the recovered TAP/IP to the running VM handle.
    pub fn allocation_for_vm(&self, vm_id: Uuid) -> Result<Option<NetAlloc>, OrchError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        if inner.cleanup_pending.contains(&vm_id) {
            return Ok(None);
        }
        inner
            .by_vm
            .get(&vm_id)
            .copied()
            .map(|slot| NetAlloc::for_slot(vm_id, slot))
            .transpose()
    }

    fn ensure_provisioning_available(&self) -> Result<(), OrchError> {
        if self.fail_closed.load(Ordering::SeqCst) {
            Err(OrchError::Internal(
                "net: provisioning is fail-closed after an ambiguous durable-state write; restart only after inspecting and reconciling TARIT_NET_STATE"
                    .into(),
            ))
        } else {
            Ok(())
        }
    }

    fn persistence_failure(&self, operation: &str, error: PersistenceError) -> OrchError {
        if error.is_ambiguous() {
            self.fail_closed.store(true, Ordering::SeqCst);
            OrchError::Internal(format!(
                "net: {operation}: {error}; current process is fail-closed and retains in-memory ownership because the renamed state may be durable"
            ))
        } else {
            OrchError::Internal(format!("net: {operation}: {error}"))
        }
    }

    fn contain_failed_provision(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        self.mark_cleanup_pending(alloc)?;
        self.delete_tap_for_teardown(alloc)?;
        delete_ingress_table_for_slot(alloc.idx)?;
        self.delete_nft_rules_for_slot(alloc.idx)?;
        self.require_no_tagged_policy_residual(alloc)?;
        self.set_quarantined(alloc, true)
    }

    /// Rebuild the policy of `contained` under quarantine. The rest of
    /// `allocations` keeps the rules it was verified to have, and is contained
    /// with the others if any step fails.
    fn reconcile_recovered_allocations(
        &self,
        allocations: &[NetAlloc],
        contained: &[NetAlloc],
    ) -> Result<(), OrchError> {
        if let Err(error) = self.install_recovery_quarantine(contained) {
            return Err(self.recovery_failure_after_emergency_isolation(
                allocations,
                "install recovery quarantine",
                error,
            ));
        }
        let isolation = self.emergency_isolate_recovered_taps(contained);
        if !isolation.failures.is_empty() {
            return Err(self.recovery_failure_after_emergency_isolation(
                allocations,
                "isolate recovered allocations before reconciliation",
                OrchError::Internal(isolation.failures.join("; ")),
            ));
        }
        for alloc in contained {
            if let Err(error) = self.egress_policy_for(alloc) {
                return Err(self.recovery_failure_after_emergency_isolation(
                    allocations,
                    "load persisted recovered egress policy",
                    error,
                ));
            }
        }

        for alloc in contained {
            if let Err(error) = self.delete_stale_recovery_rules_for_alloc(alloc) {
                return Err(self.recovery_failure_after_emergency_isolation(
                    allocations,
                    "purge stale recovered policy",
                    error,
                ));
            }
        }

        for alloc in contained {
            if let Err(error) = self.program_recovered_allocation(alloc) {
                return Err(self.recovery_failure_after_cleanup(
                    allocations,
                    "program recovered policy",
                    error,
                ));
            }
            if let Err(error) = self.verify_recovered_allocation_policy(alloc) {
                return Err(self.recovery_failure_after_cleanup(
                    allocations,
                    "verify recovered policy",
                    error,
                ));
            }
        }

        let report = match self.sweep_orphans() {
            Ok(report) => report,
            Err(error) => {
                return Err(self.recovery_failure_after_cleanup(
                    allocations,
                    "sweep stale networking artifacts",
                    error,
                ));
            }
        };
        if report.has_work() {
            tracing::info!(
                taps_removed = report.taps_removed,
                nft_rules_removed = report.nft_rules_removed,
                ingress_tables_removed = report.ingress_tables_removed,
                "net: startup stale sweep completed"
            );
        }
        if let Err(error) = self.validate_security_chain_ownership() {
            return Err(self.recovery_failure_after_cleanup(
                allocations,
                "validate closed Tarit security-chain ownership",
                error,
            ));
        }
        self.raise_recovered_allocations(contained)
            .map_err(|error| {
                self.recovery_failure_after_cleanup(
                    allocations,
                    "raise recovered allocations under quarantine",
                    error,
                )
            })
    }

    /// Take allocations whose TAP does not exist out of recovery, so one of
    /// them cannot stop every other VM's network from coming back. A taritd
    /// killed while it created a VM leaves its slot persisted before the TAP
    /// exists. Without a TAP nothing can be forwarded, and there is nothing to
    /// contain or rebuild.
    ///
    /// Nothing is released here. The slot stays reserved until re-adoption has
    /// confirmed that the VM has no VMM process left, or the VM is deleted.
    /// Only a TAP that is neither listed nor found by name counts as absent;
    /// any other answer leaves the allocation to normal recovery.
    fn set_aside_lost_taps(&self, recovered: Vec<NetAlloc>) -> Result<Vec<NetAlloc>, OrchError> {
        if recovered.is_empty() {
            return Ok(recovered);
        }
        let taps = discover_strict_tap_names()?;
        let mut present = Vec::with_capacity(recovered.len());
        for alloc in recovered {
            if taps.contains(&alloc.tap)
                || run("ip", &["link", "show", "dev", &alloc.tap]).is_ok()
                || !strict_tap_is_absent(&alloc.tap)?
            {
                present.push(alloc);
                continue;
            }
            delete_ingress_table_for_slot(alloc.idx)?;
            self.delete_nft_rules_for_slot(alloc.idx)?;
            self.require_no_tagged_policy_residual(&alloc)?;
            tracing::warn!(tap = %alloc.tap, vm = %alloc.vm_id,
                "net: the TAP of a persisted allocation does not exist; keeping its slot reserved without a network");
            self.inner
                .lock()
                .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?
                .tap_lost
                .insert(alloc.vm_id);
        }
        Ok(present)
    }

    fn is_tap_lost(&self, alloc: &NetAlloc) -> Result<bool, OrchError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        Ok(inner.by_slot.get(&alloc.idx) == Some(&alloc.vm_id)
            && inner.tap_lost.contains(&alloc.vm_id))
    }

    fn install_recovery_quarantine(&self, allocations: &[NetAlloc]) -> Result<(), OrchError> {
        if allocations.is_empty() {
            return Ok(());
        }
        run_nft_script(&recovery_quarantine_script(allocations))
    }

    fn raise_recovered_allocations(&self, allocations: &[NetAlloc]) -> Result<(), OrchError> {
        for alloc in allocations {
            run("ip", &["link", "set", &alloc.tap, "up"])?;
        }
        Ok(())
    }

    fn delete_recovery_quarantine_atomically(
        &self,
        allocations: &[NetAlloc],
    ) -> Result<(), OrchError> {
        if allocations.is_empty() {
            return Ok(());
        }
        let script = recovery_quarantine_delete_script(allocations)?;
        run_nft_script(&script)
    }

    fn recovery_failure_after_emergency_isolation(
        &self,
        allocations: &[NetAlloc],
        context: &str,
        original_error: OrchError,
    ) -> OrchError {
        let isolation = self.emergency_isolate_all_tarit_taps(allocations);
        let mut failures = isolation.failures;
        for argv in emergency_forwarding_disable_argv() {
            if let Err(error) = run_argv(&argv) {
                failures.push(format!(
                    "emergency host forwarding disable failed ({}): {error}",
                    argv.join(" ")
                ));
            }
        }
        let details = if failures.is_empty() {
            "all emergency containment commands completed".to_string()
        } else {
            failures.join("; ")
        };
        OrchError::Internal(format!(
            "net: {context}: {original_error}; catastrophic containment attempted: {details}"
        ))
    }

    fn emergency_isolate_recovered_taps(&self, allocations: &[NetAlloc]) -> IsolationReport {
        let taps = allocations
            .iter()
            .map(|alloc| alloc.tap.clone())
            .collect::<Vec<_>>();
        emergency_isolate_tap_names(&taps)
    }

    fn emergency_isolate_all_tarit_taps(&self, allocations: &[NetAlloc]) -> IsolationReport {
        let mut taps = allocations
            .iter()
            .map(|alloc| alloc.tap.clone())
            .collect::<BTreeSet<_>>();
        match discover_strict_tap_names() {
            Ok(discovered) => taps.extend(discovered),
            Err(error) => {
                let mut isolation =
                    emergency_isolate_tap_names(&taps.into_iter().collect::<Vec<_>>());
                isolation
                    .failures
                    .insert(0, format!("discover strict Tarit TAPs: {error}"));
                return isolation;
            }
        }
        emergency_isolate_tap_names(&taps.into_iter().collect::<Vec<_>>())
    }

    fn validate_security_chain_ownership(&self) -> Result<(), OrchError> {
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            let listing = command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, chain])?;
            if chain == NFT_CHAIN {
                validate_taritd_nat_chain(&listing)?;
            } else {
                validate_taritd_security_chain(chain, &listing)?;
            }
        }
        Ok(())
    }

    fn validate_complete_effective_policies(
        &self,
        replacement: Option<(&NetAlloc, &EgressPolicy)>,
    ) -> Result<(), OrchError> {
        let mut policies = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
            inner
                .active_allocations()
                .into_iter()
                .filter(|(_, vm_id)| {
                    !inner.quarantined.contains(vm_id) && !inner.tap_lost.contains(vm_id)
                })
                .map(|(slot, vm_id)| {
                    let alloc = NetAlloc::for_slot(vm_id, slot)?;
                    let policy = inner.egress_policy_for(&alloc)?;
                    Ok((alloc, policy))
                })
                .collect::<Result<Vec<_>, OrchError>>()?
        };
        if let Some((alloc, policy)) = replacement {
            let entry = policies
                .iter_mut()
                .find(|(candidate, _)| candidate == alloc)
                .ok_or_else(|| {
                    OrchError::NotFound(format!(
                        "network allocation for VM {} is no longer active",
                        alloc.vm_id
                    ))
                })?;
            entry.1 = policy.clone();
        }
        let forward = command_stdout(
            "nft",
            &["-a", "list", "chain", "ip", NFT_TABLE, NFT_FWD_CHAIN],
        )?;
        let input = command_stdout(
            "nft",
            &["-a", "list", "chain", "ip", NFT_TABLE, NFT_INPUT_CHAIN],
        )?;
        let nat = command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, NFT_CHAIN])?;
        validate_complete_effective_security_policies(
            &policies,
            &self.uplink,
            &self.denied_destinations,
            &nat,
            &forward,
            &input,
        )
    }

    fn recovery_failure_after_cleanup(
        &self,
        allocations: &[NetAlloc],
        context: &str,
        original_error: OrchError,
    ) -> OrchError {
        let isolation = self.emergency_isolate_all_tarit_taps(allocations);
        let mut failures = isolation.failures;
        for argv in emergency_forwarding_disable_argv() {
            if let Err(error) = run_argv(&argv) {
                failures.push(format!(
                    "emergency host forwarding disable failed ({}): {error}",
                    argv.join(" ")
                ));
            }
        }
        failures.extend(self.best_effort_recovery_cleanup(allocations, &isolation.contained));
        if failures.is_empty() {
            OrchError::Internal(format!("net: {context}: {original_error}"))
        } else {
            OrchError::Internal(format!(
                "net: {context}: {original_error}; {}",
                failures.join("; ")
            ))
        }
    }

    fn program_recovered_allocation(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        if let Some(owner) = self.recovered_tap_owners.get(&alloc.vm_id).copied() {
            self.verify_recovered_tap_owner(alloc, owner)?;
        }
        run_tap_plan(&recovered_tap_reconcile_argv(
            alloc,
            &self.uplink,
            &self.denied_destinations,
        ))?;
        let policy = self.egress_policy_for(alloc)?;
        run_argv(&masquerade_nft_argv(alloc, &self.uplink, policy.exit))?;
        self.install_egress_policy(alloc, &policy)?;
        self.reconcile_traffic_control(alloc)?;
        Ok(())
    }

    fn verify_recovered_tap_owner(
        &self,
        alloc: &NetAlloc,
        expected: (u32, u32),
    ) -> Result<(), OrchError> {
        let listing = command_stdout("ip", &["-json", "tuntap", "show"])?;
        let actual = parse_tap_owner(&listing, &alloc.tap)?;
        if actual == Some(expected) {
            Ok(())
        } else {
            Err(OrchError::Internal(format!(
                "net: recovered tap {} ownership mismatch: actual={actual:?}, expected={expected:?}; refusing to recover the jailed VM",
                alloc.tap
            )))
        }
    }

    fn reconcile_traffic_control(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        let qdiscs = command_stdout("tc", &["qdisc", "show", "dev", &alloc.tap])?;
        for argv in obsolete_traffic_control_argv(alloc, &self.quota, &qdiscs) {
            run_argv(&argv)?;
        }
        for argv in traffic_control_argv(alloc, &self.quota) {
            run_argv(&argv)?;
        }
        Ok(())
    }

    fn verify_recovered_allocation_policy(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        self.validate_security_chain_ownership()?;
        for (setting, expected) in tap_sysctl_settings(&alloc.tap) {
            let actual = command_stdout("sysctl", &["-qn", &setting])?;
            if actual.trim() != expected {
                return Err(OrchError::Internal(format!(
                    "net: recovered tap {} has {setting}={}, expected {expected}",
                    alloc.tap,
                    actual.trim()
                )));
            }
        }
        let ingress_table = ingress_table_name(alloc.idx);
        let ingress = command_stdout("nft", &["-a", "list", "table", "netdev", &ingress_table])?;
        if !ingress_table_enforces(&ingress, alloc, &self.denied_destinations) {
            return Err(OrchError::Internal(format!(
                "net: recovered tap {} ingress policy is incomplete",
                alloc.tap
            )));
        }
        let forward_guards = 4
            + FORWARD_INBOUND_MATCHES.len()
            + forward_denied_guard_cidrs(&self.denied_destinations).count();
        for (chain, kind, minimum_rules) in [
            (NFT_CHAIN, TaritdNftRuleKind::Nat, 1),
            (NFT_FWD_CHAIN, TaritdNftRuleKind::Guard, forward_guards),
            (NFT_INPUT_CHAIN, TaritdNftRuleKind::Input, 3),
        ] {
            let listing = command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, chain])?;
            let found = listing
                .lines()
                .filter_map(parse_taritd_nft_rule_tag)
                .filter(|tag| {
                    tag.kind == kind
                        && tag.slot == alloc.idx
                        && tag.vm_id == alloc.vm_id
                        && tag.tap == alloc.tap
                })
                .count();
            if found < minimum_rules {
                return Err(OrchError::Internal(format!(
                    "net: recovered tap {} has only {found}/{minimum_rules} {kind:?} policy rules",
                    alloc.tap
                )));
            }
        }
        let policy = self.egress_policy_for(alloc)?;
        let expected_egress = egress_policy_argv(alloc, &policy.allowlist, policy.allow_existing)?;
        let forward = command_stdout(
            "nft",
            &["-a", "list", "chain", "ip", NFT_TABLE, NFT_FWD_CHAIN],
        )?;
        for rule in expected_egress {
            let expected = rule[6..].join(" ");
            if !forward.contains(&expected) {
                return Err(OrchError::Internal(format!(
                    "net: recovered tap {} is missing persisted egress policy rule {expected:?}",
                    alloc.tap
                )));
            }
        }
        self.verify_traffic_control(alloc)?;
        Ok(())
    }

    fn verify_traffic_control(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        let qdiscs = command_stdout("tc", &["qdisc", "show", "dev", &alloc.tap])?;
        let filters = if qdiscs.contains(" ingress ") {
            command_stdout(
                "tc",
                &["filter", "show", "dev", &alloc.tap, "parent", "ffff:"],
            )?
        } else {
            String::new()
        };
        validate_traffic_control_output(&self.quota, &qdiscs, &filters).map_err(|reason| {
            OrchError::Internal(format!("net: recovered tap {} {reason}", alloc.tap))
        })
    }

    fn best_effort_recovery_cleanup(
        &self,
        allocations: &[NetAlloc],
        contained_taps: &BTreeSet<String>,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        for alloc in allocations {
            if !contained_taps.contains(&alloc.tap) {
                failures.push(format!(
                    "retained ingress and policy for {} because link containment failed",
                    alloc.tap
                ));
                continue;
            }
            if let Err(error) = self.delete_recovery_rules_for_alloc(alloc) {
                failures.push(format!(
                    "partial recovered policy cleanup failed for {}: {error}",
                    alloc.tap
                ));
            }
            if let Err(error) = delete_ingress_table_for_alloc(alloc) {
                failures.push(format!(
                    "partial recovered ingress cleanup failed for {}: {error}",
                    alloc.tap
                ));
            }
        }
        failures
    }

    fn delete_tap_for_teardown(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        if strict_tap_is_absent(&alloc.tap)? {
            return Ok(());
        }
        run("ip", &["link", "set", &alloc.tap, "down"]).map_err(|error| {
            OrchError::Internal(format!(
                "net: cannot contain TAP {} before teardown; retaining policy and slot: {error}",
                alloc.tap
            ))
        })?;
        run("ip", &["link", "del", &alloc.tap]).map_err(|error| {
            OrchError::Internal(format!(
                "net: cannot delete contained TAP {}; retaining policy and slot: {error}",
                alloc.tap
            ))
        })?;
        if strict_tap_is_absent(&alloc.tap)? {
            Ok(())
        } else {
            Err(OrchError::Internal(format!(
                "net: TAP {} remained present after deletion; retaining policy and slot",
                alloc.tap
            )))
        }
    }

    fn free_allocation_locked(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        let mut inner = self.inner.lock().map_err(|_| {
            OrchError::Internal("net allocator lock poisoned while freeing slot".into())
        })?;
        let original = inner.clone();
        inner.free(alloc);
        if let Err(error) = persist_allocator(&self.state_path, &inner) {
            *inner = original;
            return Err(self.persistence_failure(
                &format!(
                    "persist freed slot {}; retaining allocation ownership",
                    alloc.idx
                ),
                error,
            ));
        }
        Ok(())
    }

    fn is_current_allocation(&self, alloc: &NetAlloc) -> Result<bool, OrchError> {
        if *alloc != NetAlloc::for_slot(alloc.vm_id, alloc.idx)? {
            return Err(OrchError::Conflict(
                "noncanonical network allocation".into(),
            ));
        }
        let inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        match inner.by_slot.get(&alloc.idx) {
            Some(owner) if *owner == alloc.vm_id && inner.by_vm.get(owner) == Some(&alloc.idx) => {
                Ok(true)
            }
            Some(_) => Err(OrchError::Conflict(format!(
                "network slot {} has a different owner",
                alloc.idx
            ))),
            None => Ok(false),
        }
    }

    fn require_active_allocation(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        if inner.by_vm.get(&alloc.vm_id) == Some(&alloc.idx)
            && inner.by_slot.get(&alloc.idx) == Some(&alloc.vm_id)
            && !inner.cleanup_pending.contains(&alloc.vm_id)
        {
            if inner.tap_lost.contains(&alloc.vm_id) {
                return Err(OrchError::Conflict(format!(
                    "VM {} lost its network device and has no network until it is set up again",
                    alloc.vm_id
                )));
            }
            Ok(())
        } else {
            Err(OrchError::NotFound(format!(
                "network allocation for VM {} is no longer active",
                alloc.vm_id
            )))
        }
    }

    fn sweep_orphans(&self) -> Result<SweepReport, OrchError> {
        let active = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?
            .active_allocations();
        let active_slots = active.keys().copied().collect::<HashSet<_>>();
        let taps = discover_taps()?;
        let stale_taps = stale_taps_to_sweep(&taps, &active_slots, STALE_TAP_MIN_AGE);

        let mut report = SweepReport::default();
        for tap in stale_taps {
            if let Some(slot) = slot_from_tap(&tap.name) {
                let policy_rules = self.count_nft_rules_for_slot(slot)?;
                if policy_rules == 0 {
                    tracing::debug!(
                        tap = %tap.name,
                        slot,
                        "net: preserving unowned stale-named tap without Tarit policy"
                    );
                    continue;
                }
                let orphan = NetAlloc::for_slot(Uuid::nil(), slot)?;
                self.delete_tap_for_teardown(&orphan)?;
                let removed = self.delete_nft_rules_for_slot(slot)?;
                report.nft_rules_removed += removed;
                if removed == 0 {
                    return Err(OrchError::Internal(format!(
                        "net: exact orphan policy for {} disappeared after TAP deletion; refusing slot reuse",
                        tap.name
                    )));
                }
                report.taps_removed += 1;
            }
        }

        let strict_taps = discover_strict_tap_names()?;
        report.nft_rules_removed += self.delete_orphan_nft_rules(&active, &strict_taps)?;
        report.ingress_tables_removed += self.delete_orphan_ingress_tables(&active)?;
        Ok(report)
    }

    fn delete_nft_rules_for_alloc(&self, alloc: &NetAlloc) -> Result<usize, OrchError> {
        let mut removed = 0;
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            removed += delete_nft_rules_in_chain(chain, |line| {
                is_recognized_taritd_rule(chain, line) && is_taritd_nft_rule_for_alloc(line, alloc)
            })?;
        }
        removed += delete_ingress_table_for_alloc(alloc)?;
        Ok(removed)
    }

    fn require_no_tagged_policy_residual(&self, alloc: &NetAlloc) -> Result<(), OrchError> {
        let listing = command_stdout("nft", &["-a", "list", "table", "ip", NFT_TABLE])?;
        if has_exact_allocation_tag(&listing, alloc) {
            return Err(OrchError::Internal(format!(
                "net: tagged policy remains for {} after exact cleanup; retaining allocation ownership",
                alloc.tap
            )));
        }
        for table in netdev_table_names()? {
            let listing = command_stdout("nft", &["-a", "list", "table", "netdev", &table])?;
            if has_exact_allocation_tag(&listing, alloc) {
                return Err(OrchError::Internal(format!(
                    "net: tagged netdev policy remains for {} after exact cleanup; retaining allocation ownership",
                    alloc.tap
                )));
            }
        }
        Ok(())
    }

    fn delete_recovery_rules_for_alloc(&self, alloc: &NetAlloc) -> Result<usize, OrchError> {
        let mut removed = 0;
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            removed += delete_nft_rules_in_chain(chain, |line| {
                is_recognized_taritd_rule(chain, line)
                    && is_recovery_nft_rule_for_alloc(line, alloc)
            })?;
        }
        Ok(removed)
    }

    fn delete_stale_recovery_rules_for_alloc(&self, alloc: &NetAlloc) -> Result<usize, OrchError> {
        let mut removed = 0;
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            removed += delete_nft_rules_in_chain(chain, |line| {
                is_recognized_taritd_rule(chain, line)
                    && is_stale_recovery_rule_for_alloc(line, alloc)
            })?;
        }
        removed += delete_ingress_table_for_alloc(alloc)?;
        Ok(removed)
    }

    fn delete_nft_rules_for_slot(&self, slot: u32) -> Result<usize, OrchError> {
        let mut removed = 0;
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            removed += delete_nft_rules_in_chain(chain, |line| {
                is_recognized_taritd_rule(chain, line) && is_taritd_nft_rule_for_slot(line, slot)
            })?;
        }
        Ok(removed)
    }

    fn count_nft_rules_for_slot(&self, slot: u32) -> Result<usize, OrchError> {
        let mut count = 0;
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            count += command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, chain])?
                .lines()
                .filter(|line| {
                    is_recognized_taritd_rule(chain, line)
                        && is_taritd_nft_rule_for_slot(line, slot)
                })
                .count();
        }
        Ok(count)
    }

    fn delete_orphan_nft_rules(
        &self,
        active: &BTreeMap<u32, Uuid>,
        strict_taps: &[String],
    ) -> Result<usize, OrchError> {
        let mut removed = 0;
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            removed += delete_nft_rules_in_chain(chain, |line| {
                is_recognized_taritd_rule(chain, line)
                    && is_orphan_taritd_nft_rule(line, active)
                    && parse_taritd_nft_rule_tag(line)
                        .is_some_and(|tag| !strict_taps.iter().any(|tap| tap == &tag.tap))
            })?;
        }
        Ok(removed)
    }

    fn delete_orphan_ingress_tables(
        &self,
        active: &BTreeMap<u32, Uuid>,
    ) -> Result<usize, OrchError> {
        let _ = active;
        // A table name only encodes a slot. Without a recovered or explicitly
        // torn-down allocation we cannot prove its VM identity, so preserve it.
        Ok(0)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SweepReport {
    taps_removed: usize,
    nft_rules_removed: usize,
    ingress_tables_removed: usize,
}

impl SweepReport {
    fn has_work(self) -> bool {
        self.taps_removed > 0 || self.nft_rules_removed > 0 || self.ingress_tables_removed > 0
    }
}

#[derive(Debug, Clone)]
struct SlotAllocator {
    free: BTreeSet<u32>,
    by_slot: BTreeMap<u32, Uuid>,
    by_vm: HashMap<Uuid, u32>,
    egress_by_vm: HashMap<Uuid, Option<EgressPolicy>>,
    quarantined: HashSet<Uuid>,
    cleanup_pending: HashSet<Uuid>,
    /// Startup found no TAP for these. Not persisted: the next start looks
    /// again.
    tap_lost: HashSet<Uuid>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct EgressPolicy {
    allowlist: Vec<String>,
    allow_existing: bool,
    /// Source address of the guest's traffic on the uplink: a named egress
    /// exit. The uplink's own address (masquerade) when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit: Option<std::net::Ipv4Addr>,
    /// The stored policy `allowlist` was resolved from. Addresses alone do not
    /// say which host names they came from. Absent in state written by older
    /// releases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    declared: Option<Vec<String>>,
}

/// A VM's egress policy as the database has it, which is what the API returns.
#[derive(Debug, Clone, Default)]
pub struct CommittedEgress {
    /// Addresses and host names, as declared.
    pub allowlist: Vec<String>,
    pub allow_existing: bool,
}

impl CommittedEgress {
    /// The entries that are addresses, as the host rules hold them. An error
    /// if any entry is invalid, address or host name.
    fn addresses(&self) -> Result<Vec<String>, OrchError> {
        // Only this many rules are enforced, host names included.
        if self.allowlist.len() > MAX_EGRESS_RULES {
            return Err(OrchError::BadRequest(format!(
                "egress allowlist exceeds {MAX_EGRESS_RULES} rules"
            )));
        }
        let mut addresses = Vec::new();
        for entry in &self.allowlist {
            match crate::egress_names::parse_domain_rule(entry) {
                None => addresses.push(entry.clone()),
                Some(name) => drop(name?),
            }
        }
        normalize_egress_allowlist(&addresses)
    }

    /// Whether the policy can be enforced as it is stored. The API accepts no
    /// other, so one that cannot is damaged.
    fn is_valid(&self) -> bool {
        self.addresses().is_ok()
    }

    /// What is enforced of a stored policy: all of it, or nothing if any rule
    /// is invalid. Never the rest of a damaged one.
    pub(crate) fn enforceable(policy: &tarit_types::EgressPolicyRecord) -> Self {
        let stored = Self {
            allowlist: policy.allowlist.clone(),
            allow_existing: policy.allow_existing,
        };
        if stored.is_valid() {
            stored
        } else {
            Self::default()
        }
    }

    /// Whether `saved` is this policy. Unclear means no.
    fn is_saved_as(&self, saved: &EgressPolicy) -> bool {
        saved.allow_existing == self.allow_existing && self.has_destinations_of(saved)
    }

    /// Whether the addresses in `saved` are what this policy allows.
    fn has_destinations_of(&self, saved: &EgressPolicy) -> bool {
        let Ok(addresses) = self.addresses() else {
            return false;
        };
        let Ok(enforced) = normalize_egress_allowlist(&saved.allowlist) else {
            return false;
        };
        if crate::egress_names::domain_rules(&self.allowlist).is_empty() {
            return enforced == addresses;
        }
        match &saved.declared {
            Some(declared) => *declared == self.allowlist,
            // Saved by an older release. Taking every such policy for another
            // one would cut off all VMs with host names at the first start
            // after an upgrade. What else is allowed must look like an answer
            // for one of these names; it is checked against the names as soon
            // as taritd serves.
            None => {
                addresses.iter().all(|rule| enforced.contains(rule))
                    && enforced.iter().all(|rule| {
                        addresses.contains(rule)
                            || crate::egress_names::may_be_resolved(&self.allowlist, rule)
                    })
            }
        }
    }

    /// This policy as it is enforced after a restart. The saved addresses are
    /// used only if they are this policy's. Otherwise host names allow nothing
    /// until they are resolved again: the addresses may be of other names.
    fn recovered(&self, saved: &EgressPolicy) -> Result<EgressPolicy, OrchError> {
        let (allowlist, declared) = if self.has_destinations_of(saved) {
            // Not known to be of these names yet: do not record that they are.
            let known = saved.declared.is_some();
            (
                saved.allowlist.clone(),
                known.then(|| self.allowlist.clone()),
            )
        } else {
            (self.addresses()?, Some(self.allowlist.clone()))
        };
        Ok(EgressPolicy {
            allowlist,
            allow_existing: self.allow_existing,
            exit: saved.exit,
            declared,
        })
    }
}

impl SlotAllocator {
    fn empty() -> Self {
        Self {
            free: (0..NET_POOL_SLOTS).collect(),
            by_slot: BTreeMap::new(),
            by_vm: HashMap::new(),
            egress_by_vm: HashMap::new(),
            quarantined: HashSet::new(),
            cleanup_pending: HashSet::new(),
            tap_lost: HashSet::new(),
        }
    }

    fn from_entries(entries: Vec<NetStateEntry>) -> Result<Self, OrchError> {
        validate_state_entries(&entries)?;
        let mut allocator = Self::empty();
        for NetStateEntry {
            slot,
            vm_id,
            tap: _,
            egress,
            quarantined,
            cleanup_pending,
        } in entries
        {
            allocator.free.remove(&slot);
            allocator.by_slot.insert(slot, vm_id);
            allocator.by_vm.insert(vm_id, slot);
            allocator.egress_by_vm.insert(vm_id, egress);
            if quarantined {
                allocator.quarantined.insert(vm_id);
            }
            if cleanup_pending || quarantined {
                allocator.cleanup_pending.insert(vm_id);
            }
        }
        Ok(allocator)
    }

    /// Replace the saved policies of live VMs with their committed ones. One
    /// that cannot be enforced leaves that VM, and no other, with nothing
    /// allowed. A saved allocation without a policy stays refused by recovery.
    fn adopt_committed_egress(
        &mut self,
        live_vm_ids: &HashSet<Uuid>,
        committed: &HashMap<Uuid, CommittedEgress>,
    ) {
        let deny_all = CommittedEgress::default();
        for (vm_id, saved) in &mut self.egress_by_vm {
            let Some(saved) = saved.as_mut().filter(|_| live_vm_ids.contains(vm_id)) else {
                continue;
            };
            let policy = committed.get(vm_id).unwrap_or(&deny_all);
            if !policy.is_saved_as(saved) {
                tracing::warn!(vm = %vm_id,
                    "net: the saved egress policy is not known to be the committed one; enforcing the committed one");
            }
            *saved = policy.recovered(saved).unwrap_or_else(|error| {
                tracing::error!(vm = %vm_id, %error,
                    "net: the committed egress policy is invalid; the VM's egress stays blocked until a policy is set");
                EgressPolicy {
                    exit: saved.exit,
                    ..EgressPolicy::default()
                }
            });
        }
    }

    fn allocate(&mut self, vm_id: Uuid) -> Result<NetAlloc, OrchError> {
        // Provisioning builds a new TAP.
        self.tap_lost.remove(&vm_id);
        if let Some(slot) = self.by_vm.get(&vm_id).copied() {
            return NetAlloc::for_slot(vm_id, slot);
        }
        let Some(slot) = self.free.pop_first() else {
            return Err(OrchError::Overloaded {
                message: format!(
                    "per-VM network address pool exhausted ({NET_POOL_SLOTS} /30 slots in 172.16.0.0/16)"
                ),
                retry_after_secs: 1,
            });
        };
        self.by_slot.insert(slot, vm_id);
        self.by_vm.insert(vm_id, slot);
        self.egress_by_vm
            .insert(vm_id, Some(EgressPolicy::default()));
        NetAlloc::for_slot(vm_id, slot)
    }

    fn free(&mut self, alloc: &NetAlloc) {
        match self.by_vm.remove(&alloc.vm_id) {
            Some(slot) => {
                self.by_slot.remove(&slot);
                self.free.insert(slot);
                self.egress_by_vm.remove(&alloc.vm_id);
                self.quarantined.remove(&alloc.vm_id);
                self.cleanup_pending.remove(&alloc.vm_id);
                self.tap_lost.remove(&alloc.vm_id);
            }
            None => match self.by_slot.get(&alloc.idx).copied() {
                Some(owner) if owner == alloc.vm_id => {
                    self.by_slot.remove(&alloc.idx);
                    self.free.insert(alloc.idx);
                    self.egress_by_vm.remove(&alloc.vm_id);
                    self.quarantined.remove(&alloc.vm_id);
                    self.cleanup_pending.remove(&alloc.vm_id);
                    self.tap_lost.remove(&alloc.vm_id);
                }
                Some(owner) => tracing::warn!(
                    slot = alloc.idx,
                    expected_vm = %alloc.vm_id,
                    owner_vm = %owner,
                    "net: refused to free slot owned by a different VM"
                ),
                None if alloc.idx < NET_POOL_SLOTS => {
                    self.free.insert(alloc.idx);
                }
                None => {}
            },
        }
    }

    fn egress_policy_for(&self, alloc: &NetAlloc) -> Result<EgressPolicy, OrchError> {
        match (
            self.by_vm.get(&alloc.vm_id).copied(),
            self.egress_by_vm.get(&alloc.vm_id),
        ) {
            (Some(slot), Some(Some(policy))) if slot == alloc.idx => Ok(policy.clone()),
            _ => Err(OrchError::Internal(format!(
                "net: missing persisted egress policy for recovered allocation {} (slot {}); refusing recovery",
                alloc.vm_id, alloc.idx
            ))),
        }
    }

    fn replace_egress_policy(
        &mut self,
        alloc: &NetAlloc,
        policy: EgressPolicy,
    ) -> Result<Option<EgressPolicy>, OrchError> {
        if self.by_vm.get(&alloc.vm_id).copied() != Some(alloc.idx) {
            return Err(OrchError::Internal(format!(
                "net: cannot persist egress policy for unallocated VM {}",
                alloc.vm_id
            )));
        }
        Ok(self
            .egress_by_vm
            .insert(alloc.vm_id, Some(policy))
            .flatten())
    }

    fn active_allocations(&self) -> BTreeMap<u32, Uuid> {
        self.by_slot.clone()
    }

    fn entries(&self) -> Vec<NetStateEntry> {
        self.by_slot
            .iter()
            .map(|(slot, vm_id)| NetStateEntry {
                slot: *slot,
                vm_id: *vm_id,
                tap: tap_name(*slot),
                egress: self.egress_by_vm.get(vm_id).cloned().flatten(),
                quarantined: self.quarantined.contains(vm_id),
                cleanup_pending: self.cleanup_pending.contains(vm_id),
            })
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NetStateFile {
    version: u32,
    allocations: Vec<NetStateEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NetStateEntry {
    slot: u32,
    vm_id: Uuid,
    tap: String,
    #[serde(default)]
    egress: Option<EgressPolicy>,
    /// TAP and exact policy are absent; only the address reuse barrier remains.
    #[serde(default)]
    quarantined: bool,
    /// Cleanup intent is owned even if isolation/policy cleanup has not finished.
    #[serde(default)]
    cleanup_pending: bool,
}

fn load_state(path: &Path, live_vm_ids: &HashSet<Uuid>) -> Result<Vec<NetStateEntry>, OrchError> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(OrchError::Internal(format!(
                "read net state {}: {e}",
                path.display()
            )))
        }
    };
    decode_net_state(&text, path, live_vm_ids)
}

fn decode_net_state(
    text: &str,
    path: &Path,
    live_vm_ids: &HashSet<Uuid>,
) -> Result<Vec<NetStateEntry>, OrchError> {
    let state = serde_json::from_str::<NetStateFile>(text)
        .map_err(|e| OrchError::Internal(format!("parse net state {}: {e}", path.display())))?;
    validate_state_entries(&state.allocations)?;
    match state.version {
        NET_STATE_VERSION | 2 => Ok(state.allocations),
        1 => {
            if state
                .allocations
                .iter()
                .any(|allocation| live_vm_ids.contains(&allocation.vm_id))
            {
                Err(OrchError::Internal(format!(
                    "net state version 1 in {} has live allocations without required egress semantics; refusing recovery",
                    path.display()
                )))
            } else {
                Ok(state.allocations)
            }
        }
        version => Err(OrchError::Internal(format!(
            "unsupported net state version {version} in {}",
            path.display()
        ))),
    }
}

fn validate_state_entries(entries: &[NetStateEntry]) -> Result<(), OrchError> {
    let mut slots = HashSet::new();
    let mut vm_ids = HashSet::new();
    for entry in entries {
        if entry.slot >= NET_POOL_SLOTS {
            return Err(OrchError::Internal(format!(
                "net state has invalid slot {} outside the /30 pool",
                entry.slot
            )));
        }
        if entry.vm_id.is_nil() {
            return Err(OrchError::Internal(
                "net state has ambiguous nil VM ownership".into(),
            ));
        }
        if entry.tap != tap_name(entry.slot) {
            return Err(OrchError::Internal(format!(
                "net state has contradictory identity: slot {} is not TAP {}",
                entry.slot,
                tap_name(entry.slot)
            )));
        }
        if !slots.insert(entry.slot) {
            return Err(OrchError::Internal(format!(
                "net state has duplicate ownership of slot {}",
                entry.slot
            )));
        }
        if !vm_ids.insert(entry.vm_id) {
            return Err(OrchError::Internal(format!(
                "net state has duplicate ownership for VM {}",
                entry.vm_id
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
fn legacy_v1_reader_accepts_version(version: u32) -> Result<(), OrchError> {
    if version == 1 {
        Ok(())
    } else {
        Err(OrchError::Internal(format!(
            "unsupported net state version {version}"
        )))
    }
}

#[derive(Debug)]
enum PersistenceError {
    NotCommitted(OrchError),
    CommitAmbiguous(OrchError),
}

impl PersistenceError {
    fn is_ambiguous(&self) -> bool {
        matches!(self, Self::CommitAmbiguous(_))
    }

    fn into_orch(self) -> OrchError {
        match self {
            Self::NotCommitted(error) => error,
            Self::CommitAmbiguous(error) => {
                OrchError::Internal(format!("{error}; state commit is ambiguous after rename"))
            }
        }
    }
}

impl std::fmt::Display for PersistenceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCommitted(error) => write!(formatter, "{error}"),
            Self::CommitAmbiguous(error) => {
                write!(formatter, "{error}; state commit is ambiguous after rename")
            }
        }
    }
}

fn persist_allocator(path: &Path, allocator: &SlotAllocator) -> Result<(), PersistenceError> {
    persist_entries(path, allocator.entries())
}

fn persist_entries(path: &Path, allocations: Vec<NetStateEntry>) -> Result<(), PersistenceError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            PersistenceError::NotCommitted(OrchError::Internal(format!(
                "create net state dir {}: {e}",
                parent.display()
            )))
        })?;
    }
    let state = NetStateFile {
        version: NET_STATE_VERSION,
        allocations,
    };
    let text = serde_json::to_string_pretty(&state).map_err(|e| {
        PersistenceError::NotCommitted(OrchError::Internal(format!("encode net state: {e}")))
    })?;
    let (tmp, mut file) = {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_else(|| "net-state.json".into());
        let mut created = None;
        for _ in 0..128 {
            let sequence = STATE_WRITE_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let candidate = parent.join(format!(
                ".{file_name}.tmp-{}-{sequence}",
                std::process::id()
            ));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&candidate) {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(PersistenceError::NotCommitted(OrchError::Internal(
                        format!("create net state temp {}: {error}", candidate.display()),
                    )));
                }
            }
        }
        created.ok_or_else(|| {
            PersistenceError::NotCommitted(OrchError::Internal(format!(
                "create unique net state temp beside {}: exhausted retries",
                path.display()
            )))
        })?
    };
    if let Err(error) = file
        .write_all(text.as_bytes())
        .and_then(|_| file.flush())
        .and_then(|_| file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(PersistenceError::NotCommitted(OrchError::Internal(
            format!("write durable net state {}: {error}", tmp.display()),
        )));
    }
    drop(file);
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(PersistenceError::CommitAmbiguous(OrchError::Internal(
            format!(
                "replace net state {} with {}: {error}",
                path.display(),
                tmp.display()
            ),
        )));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    sync_state_directory(parent).map_err(|e| {
        PersistenceError::CommitAmbiguous(OrchError::Internal(format!(
            "sync net state directory {}: {e}",
            parent.display()
        )))
    })?;
    Ok(())
}

fn sync_state_directory(parent: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_NEXT_STATE_DIRECTORY_SYNC.swap(false, Ordering::SeqCst) {
        return Err(std::io::Error::other("injected directory sync failure"));
    }
    std::fs::File::open(parent).and_then(|directory| directory.sync_all())
}

#[cfg(test)]
fn state_write_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| "net-state.json".into());
    path.with_file_name(format!("{file_name}.new"))
}

fn ensure_host_networking() -> Result<(), OrchError> {
    for argv in host_nft_base_argv() {
        if argv.first().is_some_and(|command| command == "nft") {
            run_nft_allowing_existing(&argv)?;
        } else {
            run_argv(&argv)?;
        }
    }
    for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
        validate_existing_nft_base_chain_topology(chain)?;
    }
    Ok(())
}

fn host_nft_base_argv() -> Vec<Vec<String>> {
    vec![
        command_argv(&["sysctl", "-qw", "net.ipv4.ip_forward=1"]),
        command_argv(&["nft", "add", "table", "ip", NFT_TABLE]),
        command_argv(&[
            "nft",
            "add",
            "chain",
            "ip",
            NFT_TABLE,
            NFT_CHAIN,
            "{ type nat hook postrouting priority 100 ; policy accept ; }",
        ]),
        command_argv(&[
            "nft",
            "add",
            "chain",
            "ip",
            NFT_TABLE,
            NFT_FWD_CHAIN,
            "{ type filter hook forward priority 0 ; policy accept ; }",
        ]),
        command_argv(&[
            "nft",
            "add",
            "chain",
            "ip",
            NFT_TABLE,
            NFT_INPUT_CHAIN,
            "{ type filter hook input priority 0 ; policy accept ; }",
        ]),
    ]
}

fn validate_existing_nft_base_chain_topology(chain: &str) -> Result<(), OrchError> {
    let listing = command_stdout("nft", &["-j", "list", "chain", "ip", NFT_TABLE, chain])?;
    validate_nft_base_chain_topology_json(chain, &listing)
}

fn validate_nft_base_chain_topology_json(chain: &str, listing: &str) -> Result<(), OrchError> {
    let (expected_type, expected_hook, expected_priority) = match chain {
        NFT_CHAIN => ("nat", "postrouting", 100),
        NFT_FWD_CHAIN => ("filter", "forward", 0),
        NFT_INPUT_CHAIN => ("filter", "input", 0),
        _ => {
            return Err(OrchError::Internal(format!(
                "net: no expected topology for nft base chain {chain}"
            )))
        }
    };
    let value: serde_json::Value = serde_json::from_str(listing).map_err(|error| {
        OrchError::Internal(format!(
            "net: parse nft JSON for {NFT_TABLE}/{chain}: {error}"
        ))
    })?;
    let Some(nftables) = value.get("nftables").and_then(serde_json::Value::as_array) else {
        return Err(OrchError::Internal(format!(
            "net: nft JSON for {NFT_TABLE}/{chain} has no nftables array"
        )));
    };
    let Some(base_chain) = nftables
        .iter()
        .filter_map(|entry| entry.get("chain"))
        .find(|entry| {
            entry.get("family").and_then(serde_json::Value::as_str) == Some("ip")
                && entry.get("table").and_then(serde_json::Value::as_str) == Some(NFT_TABLE)
                && entry.get("name").and_then(serde_json::Value::as_str) == Some(chain)
        })
    else {
        return Err(OrchError::Internal(format!(
            "net: nft base chain ip {NFT_TABLE} {chain} is missing"
        )));
    };
    let valid = base_chain.get("type").and_then(serde_json::Value::as_str) == Some(expected_type)
        && base_chain.get("hook").and_then(serde_json::Value::as_str) == Some(expected_hook)
        && base_chain.get("prio").and_then(serde_json::Value::as_i64) == Some(expected_priority)
        && base_chain.get("policy").and_then(serde_json::Value::as_str) == Some("accept");
    if valid {
        Ok(())
    } else {
        Err(OrchError::Internal(format!(
            "net: unexpected nft base-chain topology for ip {NFT_TABLE} {chain}"
        )))
    }
}

/// Running VMs whose exit the configuration cannot serve as it was: one
/// leaving from an address no exit has, one whose stored exit name is no
/// longer configured (an exit renamed, even to the same address, is a
/// different exit: the name is what was granted), and one whose stored exit
/// now names another address than the one it leaves from.
fn unservable_exits(
    recovered: &[(Uuid, Option<std::net::Ipv4Addr>)],
    stored: &HashMap<Uuid, String>,
    configured: &BTreeMap<String, std::net::Ipv4Addr>,
) -> Vec<String> {
    let addresses = configured.values().copied().collect::<HashSet<_>>();
    let mut unservable = Vec::new();
    for (vm_id, leaves_from) in recovered {
        if let Some(address) = leaves_from.filter(|address| !addresses.contains(address)) {
            unservable.push(format!(
                "VM {vm_id} leaves from {address}, which no exit has"
            ));
            continue;
        }
        let Some(name) = stored.get(vm_id) else {
            continue;
        };
        match (configured.get(name), leaves_from) {
            (None, _) => unservable.push(format!(
                "VM {vm_id} names exit {name:?}, which is not configured"
            )),
            (Some(address), Some(current)) if address != current => unservable.push(format!(
                "VM {vm_id} names exit {name:?}, now {address}, but leaves from {current}"
            )),
            _ => {}
        }
    }
    unservable
}

/// Every egress exit must be an address the uplink holds, or traffic sent
/// from it would never come back. Checked at startup.
pub(crate) fn check_exits_on_uplink(
    uplink: &str,
    exits: &std::collections::BTreeMap<String, std::net::Ipv4Addr>,
) -> Result<(), OrchError> {
    if exits.is_empty() {
        return Ok(());
    }
    let listing = command_stdout("ip", &["-j", "-4", "addr", "show", "dev", uplink])?;
    let held = uplink_addresses(&listing)?;
    for (name, address) in exits {
        if !held.contains(address) {
            return Err(OrchError::Internal(format!(
                "egress exit {name} ({address}) is not an address of uplink {uplink}; add it to the interface or remove it from TARIT_EGRESS_EXITS"
            )));
        }
    }
    Ok(())
}

fn uplink_addresses(listing: &str) -> Result<Vec<std::net::Ipv4Addr>, OrchError> {
    let value: serde_json::Value = serde_json::from_str(listing)
        .map_err(|error| OrchError::Internal(format!("net: parse ip addr JSON: {error}")))?;
    Ok(value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|link| link.get("addr_info").and_then(serde_json::Value::as_array))
        .flatten()
        .filter(|info| info.get("family").and_then(serde_json::Value::as_str) == Some("inet"))
        .filter_map(|info| info.get("local").and_then(serde_json::Value::as_str))
        .filter_map(|local| local.parse().ok())
        .collect())
}

/// Destinations a guest can never reach, whatever its egress allowlist says:
/// IPv4 link-local (instance metadata), Azure WireServer, the guest pool, and
/// the operator's infrastructure ranges (`TARIT_DENY_EGRESS_CIDRS`). Sorted and
/// deduplicated so every TAP carries the same rules in the same order.
pub(crate) fn denied_egress_destinations(operator: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut denied = [LINK_LOCAL_CIDR, AZURE_WIRESERVER_CIDR, GUEST_POOL_CIDR]
        .into_iter()
        .map(|cidr| {
            cidr.parse::<Ipv4Net>()
                .expect("built-in deny CIDR is valid")
        })
        .chain(operator.iter().map(Ipv4Net::trunc))
        .collect::<Vec<_>>();
    denied.sort_unstable();
    denied.dedup();
    denied
}

/// Denied destinations that need their own forward guard. The guest pool and
/// link-local already have one (`ForwardLateralGuard`, `ForwardLinkLocalGuard`).
fn forward_denied_guard_cidrs(denied: &[Ipv4Net]) -> impl Iterator<Item = Ipv4Net> + '_ {
    denied.iter().copied().filter(|cidr| {
        nft_ipv4_daddr(*cidr) != GUEST_POOL_CIDR && nft_ipv4_daddr(*cidr) != LINK_LOCAL_CIDR
    })
}

/// The TAP's netdev ingress chain sees each guest frame before prerouting, so
/// its destination drops act on the address the guest chose, before routing or
/// any DNAT can rewrite it. The TAP's own host address stays reachable for
/// replies to host-initiated connections; `vm_input` still polices it.
fn tap_provision_argv(
    alloc: &NetAlloc,
    uplink: &str,
    owner: Option<(u32, u32)>,
    denied: &[Ipv4Net],
) -> Vec<Vec<String>> {
    let tap = tap_name(alloc.idx);
    let ingress_table = ingress_table_name(alloc.idx);
    let ingress_comment = nft_quote(&ingress_comment(alloc));
    let guard_comment = nft_quote(&guard_comment(alloc));
    let input_comment = nft_quote(&input_comment(alloc));
    let interface = nft_quote(&tap);
    let uplink = nft_quote(uplink);
    let mut create = vec![
        "ip".into(),
        "tuntap".into(),
        "add".into(),
        "dev".into(),
        tap.clone(),
        "mode".into(),
        "tap".into(),
    ];
    if let Some((uid, gid)) = owner {
        create.extend([
            "user".into(),
            uid.to_string(),
            "group".into(),
            gid.to_string(),
        ]);
    }
    let mut argv = vec![create];
    argv.extend(tap_sysctl_argv(&tap));
    argv.extend([
        vec![
            "nft".into(),
            "add".into(),
            "table".into(),
            "netdev".into(),
            ingress_table.clone(),
        ],
        vec![
            "nft".into(),
            "add".into(),
            "chain".into(),
            "netdev".into(),
            ingress_table.clone(),
            NFT_INGRESS_CHAIN.into(),
            format!("{{ type filter hook ingress device {tap} priority filter ; policy drop ; }}"),
        ],
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "netdev".into(),
            ingress_table.clone(),
            NFT_INGRESS_CHAIN.into(),
            "ether".into(),
            "type".into(),
            "arp".into(),
            "accept".into(),
            "comment".into(),
            ingress_comment.clone(),
        ],
        // Checked at the TAP, before prerouting reassembles IPv4 fragments,
        // so only the guest's own address enters reassembly and routing.
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "netdev".into(),
            ingress_table.clone(),
            NFT_INGRESS_CHAIN.into(),
            "ip".into(),
            "saddr".into(),
            "!=".into(),
            alloc.guest_ip.clone(),
            "counter".into(),
            "drop".into(),
            "comment".into(),
            ingress_comment.clone(),
        ],
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "netdev".into(),
            ingress_table.clone(),
            NFT_INGRESS_CHAIN.into(),
            "ip".into(),
            "daddr".into(),
            alloc.host_ip.clone(),
            "accept".into(),
            "comment".into(),
            ingress_comment.clone(),
        ],
    ]);
    argv.extend(denied.iter().map(|cidr| {
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "netdev".into(),
            ingress_table.clone(),
            NFT_INGRESS_CHAIN.into(),
            "ip".into(),
            "daddr".into(),
            nft_ipv4_daddr(*cidr),
            "drop".into(),
            "comment".into(),
            ingress_comment.clone(),
        ]
    }));
    argv.extend([
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "netdev".into(),
            ingress_table,
            NFT_INGRESS_CHAIN.into(),
            "ether".into(),
            "type".into(),
            "ip".into(),
            "accept".into(),
            "comment".into(),
            ingress_comment,
        ],
        vec![
            "ip".into(),
            "addr".into(),
            "add".into(),
            format!("{}/{}", alloc.host_ip, alloc.prefix),
            "dev".into(),
            tap.clone(),
        ],
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_FWD_CHAIN.into(),
            "iifname".into(),
            interface.clone(),
            "ip".into(),
            "saddr".into(),
            "!=".into(),
            alloc.guest_ip.clone(),
            "counter".into(),
            "drop".into(),
            "comment".into(),
            guard_comment.clone(),
        ],
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_FWD_CHAIN.into(),
            "iifname".into(),
            interface.clone(),
            "ip".into(),
            "saddr".into(),
            alloc.guest_ip.clone(),
            "ip".into(),
            "daddr".into(),
            "172.16.0.0/16".into(),
            "drop".into(),
            "comment".into(),
            guard_comment.clone(),
        ],
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_FWD_CHAIN.into(),
            "iifname".into(),
            interface.clone(),
            "ip".into(),
            "saddr".into(),
            alloc.guest_ip.clone(),
            "ip".into(),
            "daddr".into(),
            LINK_LOCAL_CIDR.into(),
            "drop".into(),
            "comment".into(),
            guard_comment.clone(),
        ],
    ]);
    // The ingress drops judge the destination the guest wrote. These judge
    // the one the packet is forwarded to, after any DNAT on the host, so a
    // translation cannot carry an allowed address into a denied range.
    argv.extend(forward_denied_guard_cidrs(denied).map(|cidr| {
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_FWD_CHAIN.into(),
            "iifname".into(),
            interface.clone(),
            "ip".into(),
            "saddr".into(),
            alloc.guest_ip.clone(),
            "ip".into(),
            "daddr".into(),
            nft_ipv4_daddr(cidr),
            "drop".into(),
            "comment".into(),
            guard_comment.clone(),
        ]
    }));
    argv.extend([vec![
        "nft".into(),
        "add".into(),
        "rule".into(),
        "ip".into(),
        NFT_TABLE.into(),
        NFT_FWD_CHAIN.into(),
        "iifname".into(),
        interface.clone(),
        "ip".into(),
        "saddr".into(),
        alloc.guest_ip.clone(),
        "oifname".into(),
        "!=".into(),
        uplink,
        "drop".into(),
        "comment".into(),
        guard_comment.clone(),
    ]]);
    // Nothing reaches a guest through forwarding unless it is a reply in a
    // connection the guest opened: new, invalid and untracked packets are
    // dropped, and so is the original direction of any connection someone
    // else opened. taritd's ingress (shares, PTY, exec) comes from host-local
    // sockets and never crosses this chain. Drops, not an accept, so no rule
    // for this TAP can skip another TAP's guards.
    argv.extend(FORWARD_INBOUND_MATCHES.iter().map(|matcher| {
        let mut rule = vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_FWD_CHAIN.into(),
            "oifname".into(),
            interface.clone(),
        ];
        rule.extend(matcher.split_whitespace().map(String::from));
        rule.extend(["drop".into(), "comment".into(), guard_comment.clone()]);
        rule
    }));
    argv.extend([
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_INPUT_CHAIN.into(),
            "iifname".into(),
            interface.clone(),
            "ip".into(),
            "saddr".into(),
            "!=".into(),
            alloc.guest_ip.clone(),
            "counter".into(),
            "drop".into(),
            "comment".into(),
            input_comment.clone(),
        ],
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_INPUT_CHAIN.into(),
            "iifname".into(),
            interface.clone(),
            "ct".into(),
            "state".into(),
            "established,related".into(),
            "accept".into(),
            "comment".into(),
            input_comment.clone(),
        ],
        input_proxy_argv(alloc, &interface, &input_comment),
        vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_INPUT_CHAIN.into(),
            "iifname".into(),
            interface,
            "drop".into(),
            "comment".into(),
            input_comment,
        ],
    ]);
    argv
}

/// The guest may open connections to its TAP's host address on the egress
/// proxy port, and only to a socket taritd marked as an egress-proxy listener.
/// Without such a listener the packet matches nothing here and is dropped.
fn input_proxy_argv(alloc: &NetAlloc, interface: &str, comment: &str) -> Vec<String> {
    let mut argv: Vec<String> = ["nft", "add", "rule", "ip", NFT_TABLE, NFT_INPUT_CHAIN]
        .into_iter()
        .map(String::from)
        .collect();
    argv.extend(
        input_proxy_rule_text(interface, alloc)
            .split_whitespace()
            .map(String::from),
    );
    argv.extend(["comment".into(), comment.to_owned()]);
    argv
}

fn input_proxy_rule_text(interface: &str, alloc: &NetAlloc) -> String {
    format!(
        "iifname {interface} ip saddr {} ip daddr {} tcp dport {EGRESS_PROXY_PORT} socket mark {EGRESS_PROXY_MARK:#010x} accept",
        alloc.guest_ip, alloc.host_ip
    )
}

fn traffic_control_argv(alloc: &NetAlloc, quota: &VmNetQuotaConfig) -> Vec<Vec<String>> {
    let mut argv = Vec::new();
    // VM ingress leaves the host through the TAP, so shape it on the TAP root
    // egress qdisc. VM egress enters the host through the TAP, so police it on
    // the TAP ingress hook.
    if let Some(rate_bps) = quota.ingress_bps_max {
        argv.push(vec![
            "tc".into(),
            "qdisc".into(),
            "replace".into(),
            "dev".into(),
            alloc.tap.clone(),
            "root".into(),
            "tbf".into(),
            "rate".into(),
            format!("{rate_bps}bps"),
            "burst".into(),
            format!("{}b", tbf_burst_bytes(rate_bps)),
            "latency".into(),
            "50ms".into(),
        ]);
    }

    if let Some(rate_bps) = quota.egress_bps_max {
        argv.push(vec![
            "tc".into(),
            "qdisc".into(),
            "replace".into(),
            "dev".into(),
            alloc.tap.clone(),
            "handle".into(),
            "ffff:".into(),
            "ingress".into(),
        ]);
        argv.push(vec![
            "tc".into(),
            "filter".into(),
            "replace".into(),
            "dev".into(),
            alloc.tap.clone(),
            "parent".into(),
            "ffff:".into(),
            "protocol".into(),
            "all".into(),
            "prio".into(),
            "1".into(),
            "u32".into(),
            "match".into(),
            "u32".into(),
            "0".into(),
            "0".into(),
            "police".into(),
            "rate".into(),
            format!("{rate_bps}bps"),
            "burst".into(),
            format!("{}b", tbf_burst_bytes(rate_bps)),
            "drop".into(),
            "flowid".into(),
            ":1".into(),
        ]);
    }
    argv
}

fn obsolete_traffic_control_argv(
    alloc: &NetAlloc,
    quota: &VmNetQuotaConfig,
    qdiscs: &str,
) -> Vec<Vec<String>> {
    let mut argv = Vec::new();
    if quota.ingress_bps_max.is_none() && qdiscs.contains(" tbf ") {
        argv.push(vec![
            "tc".into(),
            "qdisc".into(),
            "del".into(),
            "dev".into(),
            alloc.tap.clone(),
            "root".into(),
        ]);
    }
    if quota.egress_bps_max.is_none() && qdiscs.contains(" ingress ") {
        argv.push(vec![
            "tc".into(),
            "qdisc".into(),
            "del".into(),
            "dev".into(),
            alloc.tap.clone(),
            "ingress".into(),
        ]);
    }
    argv
}

fn validate_traffic_control_output(
    quota: &VmNetQuotaConfig,
    qdiscs: &str,
    filters: &str,
) -> Result<(), &'static str> {
    if quota.ingress_bps_max.is_some() && !qdiscs.contains(" tbf ") {
        return Err("is missing the VM-ingress root tbf");
    }
    if quota.ingress_bps_max.is_none() && qdiscs.contains(" tbf ") {
        return Err("retains an obsolete VM-ingress root tbf");
    }
    if quota.egress_bps_max.is_some() && !qdiscs.contains(" ingress ") {
        return Err("is missing the VM-egress ingress qdisc");
    }
    if quota.egress_bps_max.is_none() && qdiscs.contains(" ingress ") {
        return Err("retains an obsolete VM-egress ingress qdisc");
    }
    if quota.egress_bps_max.is_some() && !filters.contains(" police ") {
        return Err("is missing the VM-egress policer");
    }
    if quota.egress_bps_max.is_none() && filters.contains(" police ") {
        return Err("retains an obsolete VM-egress policer");
    }
    Ok(())
}

fn tbf_burst_bytes(rate_bps: u64) -> u64 {
    (rate_bps / 100).max(16 * 1024)
}

/// Split a TAP plan into the steps that run it. The commands that build the
/// slot's netdev ingress table become one `nft -f` transaction, so a taritd
/// that stops part way leaves that table complete or absent. A partial table
/// is not the managed policy, and recovery refuses to delete or adopt it.
fn tap_plan_steps(plan: &[Vec<String>]) -> Vec<TapPlanStep> {
    let mut steps = Vec::new();
    let mut ingress = String::new();
    for argv in plan {
        if argv.get(..1) == Some(&["nft".to_string()][..])
            && argv.get(3).is_some_and(|family| family == "netdev")
        {
            ingress.push_str(&argv[1..].join(" "));
            ingress.push('\n');
            continue;
        }
        if !ingress.is_empty() {
            steps.push(TapPlanStep::NftTransaction(std::mem::take(&mut ingress)));
        }
        steps.push(TapPlanStep::Command(argv.clone()));
    }
    if !ingress.is_empty() {
        steps.push(TapPlanStep::NftTransaction(ingress));
    }
    steps
}

#[derive(Debug, PartialEq, Eq)]
enum TapPlanStep {
    Command(Vec<String>),
    NftTransaction(String),
}

fn run_tap_plan(plan: &[Vec<String>]) -> Result<(), OrchError> {
    for step in tap_plan_steps(plan) {
        match step {
            TapPlanStep::Command(argv) => run_argv(&argv)?,
            TapPlanStep::NftTransaction(script) => run_nft_script(&script)?,
        }
    }
    Ok(())
}

fn recovered_tap_reconcile_argv(
    alloc: &NetAlloc,
    uplink: &str,
    denied: &[Ipv4Net],
) -> Vec<Vec<String>> {
    recovery_steps(alloc, tap_provision_argv(alloc, uplink, None, denied))
}

/// The provisioning steps that apply to a TAP that already exists.
fn recovery_steps(alloc: &NetAlloc, plan: Vec<Vec<String>>) -> Vec<Vec<String>> {
    plan.into_iter()
        .filter_map(|mut argv| {
            if argv.starts_with(&["ip".into(), "tuntap".into(), "add".into()]) {
                return None;
            }
            // Raised only once its policy is verified.
            if argv == ["ip", "link", "set", alloc.tap.as_str(), "up"] {
                return None;
            }
            if argv.starts_with(&["ip".into(), "addr".into(), "add".into()]) {
                argv[2] = "replace".into();
            }
            Some(argv)
        })
        .collect()
}

fn parse_tap_owner(listing: &str, tap: &str) -> Result<Option<(u32, u32)>, OrchError> {
    let entries = serde_json::from_str::<Vec<serde_json::Value>>(listing).map_err(|error| {
        OrchError::Internal(format!("net: parse ip tuntap ownership JSON: {error}"))
    })?;
    let mut found = None;
    for entry in entries {
        if entry.get("ifname").and_then(serde_json::Value::as_str) != Some(tap) {
            continue;
        }
        if found.is_some() {
            return Err(OrchError::Internal(format!(
                "net: ip tuntap reported duplicate entries for {tap}"
            )));
        }
        let user = entry
            .get("user")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());
        let group = entry
            .get("group")
            .and_then(serde_json::Value::as_u64)
            .and_then(|value| u32::try_from(value).ok());
        found = match (user, group) {
            (Some(user), Some(group)) => Some(Some((user, group))),
            _ => Some(None),
        };
    }
    Ok(found.flatten())
}

fn tap_sysctl_argv(tap: &str) -> Vec<Vec<String>> {
    tap_sysctl_settings(tap)
        .into_iter()
        .map(|(setting, value)| vec!["sysctl".into(), "-qw".into(), format!("{setting}={value}")])
        .collect()
}

fn tap_sysctl_settings(tap: &str) -> [(String, &'static str); 6] {
    [
        (format!("net.ipv6.conf.{tap}.disable_ipv6"), "1"),
        (format!("net.ipv6.conf.{tap}.forwarding"), "0"),
        (format!("net.ipv6.conf.{tap}.accept_ra"), "0"),
        (format!("net.ipv6.conf.{tap}.autoconf"), "0"),
        (format!("net.ipv6.conf.{tap}.accept_redirects"), "0"),
        (format!("net.ipv4.conf.{tap}.rp_filter"), "1"),
    ]
}

fn masquerade_nft_argv(
    alloc: &NetAlloc,
    uplink: &str,
    exit: Option<std::net::Ipv4Addr>,
) -> Vec<String> {
    let mut argv: Vec<String> = vec![
        "nft".into(),
        "add".into(),
        "rule".into(),
        "ip".into(),
        NFT_TABLE.into(),
        NFT_CHAIN.into(),
        "iifname".into(),
        nft_quote(&tap_name(alloc.idx)),
        "ip".into(),
        "saddr".into(),
        alloc.guest_ip.clone(),
        "oifname".into(),
        nft_quote(uplink),
    ];
    match exit {
        Some(exit) => argv.extend(["snat".into(), "to".into(), exit.to_string()]),
        None => argv.push("masquerade".into()),
    }
    argv.extend(["comment".into(), nft_quote(&nft_comment(alloc))]);
    argv
}

/// Tarit uses IPv4, zone zero, in the same network namespace as its TAP/NAT.
/// Match every address position so outbound SNAT, inbound/host flows, and
/// translated reply tuples are removed without selecting another slot or zone.
fn conntrack_delete_argv(alloc: &NetAlloc) -> Result<Vec<Vec<String>>, OrchError> {
    let canonical = NetAlloc::for_slot(alloc.vm_id, alloc.idx)?;
    if *alloc != canonical {
        return Err(OrchError::Conflict(
            "noncanonical network allocation".into(),
        ));
    }
    Ok(["--orig-src", "--orig-dst", "--reply-src", "--reply-dst"]
        .into_iter()
        .map(|selector| {
            command_argv(&[
                "-D",
                "-f",
                "ipv4",
                "--zone",
                "0",
                selector,
                &canonical.guest_ip,
            ])
        })
        .collect())
}

fn flush_guest_conntrack(alloc: &NetAlloc) -> Result<(), OrchError> {
    flush_guest_conntrack_with_timeout(alloc, CONNTRACK_DELETE_TIMEOUT)
}

fn flush_guest_conntrack_with_timeout(
    alloc: &NetAlloc,
    timeout: Duration,
) -> Result<(), OrchError> {
    for args in conntrack_delete_argv(alloc)? {
        run_conntrack_delete(&args, timeout).map_err(|error| {
            OrchError::Internal(format!("net: cannot invalidate conntrack for {} (slot {}); retaining allocation with TAP absent: {error}", alloc.guest_ip, alloc.idx))
        })?;
    }
    Ok(())
}

fn conntrack_preflight() -> Result<(), OrchError> {
    // A read-only netlink query verifies both the executable and permission in
    // the actual host namespace before startup lowers or deletes any live TAP.
    run_conntrack_command(
        &command_argv(&["-L", "-f", "ipv4", "--zone", "0", "--orig-src", "0.0.0.0"]),
        CONNTRACK_DELETE_TIMEOUT,
        false,
    )
}

/// Exit 1 also means an empty deletion in conntrack-tools. Accept only its
/// exact C-locale zero-match diagnostic, never generic errors with that status.
fn conntrack_delete_succeeded(status: std::process::ExitStatus, stderr: &[u8]) -> bool {
    let stderr = String::from_utf8_lossy(stderr);
    let line = stderr.trim();
    status.success()
        || (status.code() == Some(1)
            && !line.contains('\n')
            && line.starts_with("conntrack v")
            && line.ends_with(" (conntrack-tools): 0 flow entries have been deleted."))
}

/// Bound both process lifetime and captured diagnostics. stdout can contain
/// arbitrarily many deleted flows, so discard it instead of buffering it.
fn run_conntrack_delete(args: &[String], timeout: Duration) -> Result<(), OrchError> {
    run_conntrack_command(args, timeout, true)
}

fn run_conntrack_command(
    args: &[String],
    timeout: Duration,
    deletion: bool,
) -> Result<(), OrchError> {
    use std::io::Read;
    use std::os::fd::AsRawFd;
    let mut child = Command::new("conntrack")
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| OrchError::Internal(format!("conntrack: {error}")))?;
    let mut stderr_pipe = child.stderr.take().expect("piped conntrack stderr");
    let fd = stderr_pipe.as_raw_fd();
    // Nonblocking reads keep stderr saturation from hiding the process deadline.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let error = std::io::Error::last_os_error();
        let _ = child.kill();
        let _ = child.wait();
        return Err(OrchError::Internal(format!(
            "conntrack stderr setup: {error}"
        )));
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut stderr = Vec::new();
    let result = (|| {
        loop {
            let mut chunk = [0_u8; 1024];
            loop {
                match stderr_pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) if stderr.len() + n <= CONNTRACK_STDERR_LIMIT => {
                        stderr.extend_from_slice(&chunk[..n])
                    }
                    Ok(_) => {
                        return Err(OrchError::Internal(
                            "conntrack diagnostics exceeded limit".into(),
                        ))
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        return Err(OrchError::Internal(format!("conntrack stderr: {error}")))
                    }
                }
            }
            if let Some(status) = child
                .try_wait()
                .map_err(|error| OrchError::Internal(format!("conntrack wait: {error}")))?
            {
                // A successful delete needs no diagnostic. An empty-match
                // diagnostic may arrive between the final read and process exit.
                let mut tail = [0_u8; CONNTRACK_STDERR_LIMIT];
                if let Ok(n) = stderr_pipe.read(&mut tail) {
                    if stderr.len() + n > CONNTRACK_STDERR_LIMIT {
                        return Err(OrchError::Internal(
                            "conntrack diagnostics exceeded limit".into(),
                        ));
                    }
                    stderr.extend_from_slice(&tail[..n]);
                }
                return if status.success()
                    || (deletion && conntrack_delete_succeeded(status, &stderr))
                {
                    Ok(())
                } else {
                    Err(OrchError::Internal(format!(
                        "conntrack {args:?} failed ({status}): {}",
                        String::from_utf8_lossy(&stderr).trim()
                    )))
                };
            }
            if std::time::Instant::now() >= deadline {
                return Err(OrchError::Internal("conntrack command timed out".into()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn command_argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

fn nft_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn run_argv(argv: &[String]) -> Result<(), OrchError> {
    let (command, args) = argv
        .split_first()
        .ok_or_else(|| OrchError::Internal("empty network command".into()))?;
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    run(command, &args)
}

fn run_nft_script(script: &str) -> Result<(), OrchError> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| OrchError::Internal(format!("nft -f -: {e}")))?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| OrchError::Internal("nft -f - stdin unavailable".into()))?
        .write_all(script.as_bytes())
        .map_err(|e| OrchError::Internal(format!("write nft transaction: {e}")))?;
    let output = child
        .wait_with_output()
        .map_err(|e| OrchError::Internal(format!("nft -f -: {e}")))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(OrchError::Internal(format!(
            "nft -f - failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn run_nft_allowing_existing(argv: &[String]) -> Result<(), OrchError> {
    match run_argv(argv) {
        Ok(()) => Ok(()),
        Err(error) if error.to_string().contains("File exists") => Ok(()),
        Err(error) => Err(error),
    }
}

fn default_uplink() -> Result<String, OrchError> {
    let out = Command::new("ip")
        .args(["route", "get", "8.8.8.8"])
        .output()
        .map_err(|e| OrchError::Internal(format!("ip route get: {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout);
    // "8.8.8.8 via 172.31.32.1 dev enp39s0 src ..." → take the token after "dev".
    let mut it = text.split_whitespace();
    while let Some(tok) = it.next() {
        if tok == "dev" {
            if let Some(dev) = it.next() {
                return Ok(dev.to_string());
            }
        }
    }
    Err(OrchError::Internal(
        "could not detect default uplink".into(),
    ))
}

fn run(cmd: &str, args: &[&str]) -> Result<(), OrchError> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| OrchError::Internal(format!("{cmd}: {e}")))?;
    if !out.status.success() {
        return Err(OrchError::Internal(format!(
            "{cmd} {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn command_stdout(cmd: &str, args: &[&str]) -> Result<String, OrchError> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| OrchError::Internal(format!("{cmd}: {e}")))?;
    if !out.status.success() {
        return Err(OrchError::Internal(format!(
            "{cmd} {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn strict_tap_names_from_link_json(listing: &str) -> Result<Vec<String>, OrchError> {
    let links: Vec<serde_json::Value> = serde_json::from_str(listing).map_err(|error| {
        OrchError::Internal(format!("parse structured ip link output: {error}"))
    })?;
    let mut taps = links
        .into_iter()
        .filter_map(|link| {
            link.get("ifname")
                .and_then(serde_json::Value::as_str)
                .filter(|name| slot_from_tap(name).is_some())
                .map(str::to_owned)
        })
        .collect::<Vec<_>>();
    taps.sort();
    taps.dedup();
    Ok(taps)
}

fn discover_strict_tap_names() -> Result<Vec<String>, OrchError> {
    strict_tap_names_from_link_json(&command_stdout("ip", &["-j", "link", "show"])?)
}

fn strict_tap_is_absent(tap: &str) -> Result<bool, OrchError> {
    Ok(!discover_strict_tap_names()?.iter().any(|name| name == tap))
}

/// List every strict Tarit TAP and, if there is any, check the conntrack
/// dependency before startup changes live networking.
fn startup_preflight() -> Result<Vec<String>, OrchError> {
    let taps = discover_startup_taps()?;
    if !taps.is_empty() {
        conntrack_preflight()?;
    }
    Ok(taps)
}

/// List every strict Tarit TAP. If that fails, switch forwarding off: nothing
/// says which TAPs to lower.
fn discover_startup_taps() -> Result<Vec<String>, OrchError> {
    discover_strict_tap_names().map_err(|error| {
        catastrophic_startup_containment_error(
            "discover strict Tarit TAPs before recovery",
            vec![error.to_string()],
        )
    })
}

/// Lower these TAPs. Repeating this is safe: lowering an already down TAP is
/// idempotent. It needs nothing but `ip`, so it works when startup is failing.
fn contain_startup_taps<'a>(taps: impl Iterator<Item = &'a String>) -> Result<(), OrchError> {
    let isolation = emergency_isolate_tap_names(&taps.cloned().collect::<Vec<_>>());
    if isolation.failures.is_empty() {
        Ok(())
    } else {
        Err(catastrophic_startup_containment_error(
            "contain pre-existing Tarit TAPs before recovery",
            isolation.failures,
        ))
    }
}

/// Pre-existing TAPs during startup. Those not verified are down; those kept
/// up are contained too if startup fails before [`Self::release`].
#[derive(Default)]
pub struct HeldTaps {
    /// Every strict Tarit TAP found, contained or kept.
    pub all: Vec<String>,
    /// TAPs still up, with what the saved state says about them.
    kept: BTreeMap<String, Claim>,
}

/// The VM a kept TAP belongs to, and the saved policy it enforces.
type Claim = (Uuid, EgressPolicy);

impl HeldTaps {
    /// Contain pre-existing strict Tarit TAPs before any database, image, or
    /// VM discovery can fail, except those that carry exactly their persisted
    /// policy. [`Self::keep_live`] then applies what the database says, and
    /// [`NetProvisioner::new_with_tap_owners`] repeats the whole check once it
    /// also knows who owns each TAP.
    pub fn before_discovery(config: &crate::config::Config) -> Result<Self, OrchError> {
        let taps = startup_preflight()?;
        if !config.enable_net {
            contain_startup_taps(taps.iter())?;
            return Ok(Self {
                all: taps,
                kept: BTreeMap::new(),
            });
        }
        Self::contain_unverified(
            taps,
            verify::Expected {
                state_path: config.net_state_path.clone(),
                quota: config.vm_net_quota.clone(),
                denied: denied_egress_destinations(&config.deny_egress_cidrs),
                exits: config.egress_exits.clone(),
                identity: None,
            },
        )
    }

    fn contain_unverified(
        taps: Vec<String>,
        expected: verify::Expected,
    ) -> Result<Self, OrchError> {
        // First lower what the state file alone rules out: orphans, slots in
        // cleanup, VMs known not to be live. That must not wait for the check.
        let deadline = std::time::Instant::now() + verify::CHECK_TIMEOUT;
        let mut candidates = verify::candidates(&expected, deadline);
        candidates.retain(|(alloc, _)| taps.contains(&alloc.tap));
        let mut held = Self {
            all: taps,
            kept: candidates
                .iter()
                .map(|(alloc, policy)| (alloc.tap.clone(), (alloc.vm_id, policy.clone())))
                .collect(),
        };
        let started = std::time::Instant::now();
        contain_startup_taps(held.all.iter().filter(|tap| !held.kept.contains_key(*tap)))?;
        // Lowering many TAPs must not leave the check of the others no time.
        let deadline = deadline + started.elapsed();
        if !held.kept.is_empty() {
            let verified = verify::verified_taps(expected, candidates, deadline);
            held.keep_only(|tap, _| verified.contains(tap))?;
        }
        Ok(held)
    }

    /// Contain the TAPs of VMs the database does not have as live here.
    pub fn keep_live(&mut self, live_vm_ids: &[Uuid]) -> Result<(), OrchError> {
        self.keep_only(|_, (vm_id, _)| live_vm_ids.contains(vm_id))
    }

    /// Contain the TAPs of VMs whose saved policy is not the committed one, as
    /// after a crash during a policy update. Recovery rebuilds them with the
    /// committed one.
    pub fn keep_committed_egress(
        &mut self,
        committed: &HashMap<Uuid, CommittedEgress>,
    ) -> Result<(), OrchError> {
        let deny_all = CommittedEgress::default();
        self.keep_only(|_, (vm_id, saved)| {
            committed.get(vm_id).unwrap_or(&deny_all).is_saved_as(saved)
        })
    }

    /// Contain every TAP if a VM's named exit is not the one it leaves from:
    /// recovery refuses to start then.
    pub fn keep_servable_exits(
        &mut self,
        stored_exits: &HashMap<Uuid, String>,
        exits: &BTreeMap<String, std::net::Ipv4Addr>,
    ) -> Result<(), OrchError> {
        let leaving = self
            .kept
            .values()
            .map(|(vm_id, policy)| (*vm_id, policy.exit))
            .collect::<Vec<_>>();
        if unservable_exits(&leaving, stored_exits, exits).is_empty() {
            Ok(())
        } else {
            self.keep_only(|_, _| false)
        }
    }

    /// Contain the kept TAPs that `keep` rejects. On an error they stay
    /// listed, so dropping `self` tries again.
    fn keep_only(&mut self, keep: impl Fn(&str, &Claim) -> bool) -> Result<(), OrchError> {
        contain_startup_taps(
            self.kept
                .iter()
                .filter(|(tap, claim)| !keep(tap, claim))
                .map(|(tap, _)| tap),
        )?;
        self.kept.retain(|tap, claim| keep(tap, claim));
        Ok(())
    }

    /// Network recovery has completed: every TAP left up enforces its policy.
    pub fn release(&mut self) {
        self.kept.clear();
    }
}

impl Drop for HeldTaps {
    fn drop(&mut self) {
        if self.kept.is_empty() {
            return;
        }
        // The known ones first: that needs no listing to succeed.
        let known = contain_startup_taps(self.kept.keys());
        let all = discover_startup_taps().and_then(|taps| contain_startup_taps(taps.iter()));
        match known.and(all) {
            Ok(()) => tracing::warn!("net: startup stopped; contained every Tarit TAP"),
            Err(error) => tracing::error!(%error, "net: startup stopped; containment failed"),
        }
    }
}

fn catastrophic_startup_containment_error(context: &str, mut failures: Vec<String>) -> OrchError {
    for argv in emergency_forwarding_disable_argv() {
        if let Err(error) = run_argv(&argv) {
            failures.push(format!(
                "emergency host forwarding disable failed ({}): {error}",
                argv.join(" ")
            ));
        }
    }
    OrchError::Internal(format!(
        "net: {context}; catastrophic containment attempted: {}",
        failures.join("; ")
    ))
}

#[derive(Default)]
struct IsolationReport {
    contained: BTreeSet<String>,
    failures: Vec<String>,
}

fn emergency_isolate_tap_names(taps: &[String]) -> IsolationReport {
    let mut report = IsolationReport::default();
    for tap in taps {
        match run("ip", &["link", "set", tap, "down"]) {
            Ok(()) => {
                report.contained.insert(tap.clone());
            }
            Err(link_down_error) => {
                report.failures.push(format!(
                    "emergency link-down failed for {tap}: {link_down_error}"
                ));
                match run("ip", &["link", "del", tap]) {
                    Ok(()) => {
                        report.contained.insert(tap.clone());
                        tracing::warn!(
                            tap,
                            "net: deleted recovered tap after link-down isolation failed"
                        );
                    }
                    Err(link_delete_error) => report.failures.push(format!(
                        "emergency link-delete failed for {tap}: {link_delete_error}"
                    )),
                }
            }
        }
    }
    report
}

fn emergency_forwarding_disable_argv() -> Vec<Vec<String>> {
    vec![
        command_argv(&["sysctl", "-qw", "net.ipv4.ip_forward=0"]),
        command_argv(&["sysctl", "-qw", "net.ipv6.conf.all.forwarding=0"]),
    ]
}

fn discover_taps() -> Result<Vec<TapCandidate>, OrchError> {
    let text = command_stdout("ip", &["-o", "link", "show"])?;
    Ok(text
        .lines()
        .filter_map(parse_ip_link_name)
        .filter(|name| slot_from_tap(name).is_some())
        .map(|name| TapCandidate {
            age: tap_age(&name),
            name,
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TapCandidate {
    name: String,
    age: Option<Duration>,
}

fn stale_taps_to_sweep(
    taps: &[TapCandidate],
    active_slots: &HashSet<u32>,
    min_age: Duration,
) -> Vec<TapCandidate> {
    taps.iter()
        .filter(|tap| {
            let Some(slot) = slot_from_tap(&tap.name) else {
                return false;
            };
            !active_slots.contains(&slot) && tap.age.is_some_and(|age| age >= min_age)
        })
        .cloned()
        .collect()
}

fn tap_age(name: &str) -> Option<Duration> {
    std::fs::metadata(format!("/sys/class/net/{name}"))
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()
}

fn parse_ip_link_name(line: &str) -> Option<String> {
    let mut parts = line.splitn(3, ':');
    parts.next()?;
    let name = parts.next()?.trim().split('@').next()?.to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn tap_name(slot: u32) -> String {
    format!("{TAP_PREFIX}{slot}")
}

fn slot_from_tap(name: &str) -> Option<u32> {
    let raw = name.strip_prefix(TAP_PREFIX)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let slot = raw.parse::<u32>().ok()?;
    (slot < NET_POOL_SLOTS).then_some(slot)
}

fn ingress_table_name(slot: u32) -> String {
    format!("{NFT_INGRESS_TABLE_PREFIX}{slot}")
}

fn ingress_slot_from_table_name(table: &str) -> Option<u32> {
    let raw = table.strip_prefix(NFT_INGRESS_TABLE_PREFIX)?;
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let slot = raw.parse::<u32>().ok()?;
    (slot < NET_POOL_SLOTS).then_some(slot)
}

fn ingress_table_names() -> Result<Vec<String>, OrchError> {
    Ok(netdev_table_names()?
        .into_iter()
        .filter(|table| ingress_slot_from_table_name(table).is_some())
        .collect())
}

fn netdev_table_names() -> Result<Vec<String>, OrchError> {
    let listing = command_stdout("nft", &["list", "tables", "netdev"])?;
    Ok(listing
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            match (words.next(), words.next(), words.next(), words.next()) {
                (Some("table"), Some("netdev"), Some(table), None) => Some(table.to_string()),
                _ => None,
            }
        })
        .collect())
}

#[cfg(test)]
fn stale_ingress_tables_to_sweep(tables: &[String], active_slots: &HashSet<u32>) -> Vec<String> {
    tables
        .iter()
        .filter(|table| {
            ingress_slot_from_table_name(table).is_some_and(|slot| !active_slots.contains(&slot))
        })
        .cloned()
        .collect()
}

fn delete_ingress_table_argv(slot: u32) -> Vec<String> {
    vec![
        "nft".into(),
        "delete".into(),
        "table".into(),
        "netdev".into(),
        ingress_table_name(slot),
    ]
}

fn nft_listing_tokens(listing: &str) -> Option<Vec<String>> {
    let listing = listing
        .lines()
        .map(|line| {
            line.rsplit_once("# handle ")
                .filter(|(_, handle)| {
                    let handle = handle.trim();
                    !handle.is_empty() && handle.bytes().all(|byte| byte.is_ascii_digit())
                })
                .map(|(rule, _)| rule.trim_end())
                .unwrap_or(line)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for character in listing.chars() {
        if quoted {
            token.push(character);
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == '"' {
                quoted = false;
                tokens.push(std::mem::take(&mut token));
            }
            continue;
        }
        match character {
            '"' => {
                if !token.is_empty() {
                    tokens.push(std::mem::take(&mut token));
                }
                token.push(character);
                quoted = true;
            }
            '{' | '}' | ';' => {
                if !token.is_empty() {
                    tokens.push(std::mem::take(&mut token));
                }
                tokens.push(character.to_string());
            }
            character if character.is_whitespace() => {
                if !token.is_empty() {
                    tokens.push(std::mem::take(&mut token));
                }
            }
            _ => token.push(character),
        }
    }
    if quoted {
        None
    } else {
        if !token.is_empty() {
            tokens.push(token);
        }
        Some(tokens)
    }
}

fn consume_nft_tokens(tokens: &[String], index: &mut usize, expected: &[String]) -> bool {
    if tokens.get(*index..*index + expected.len()) != Some(expected) {
        return false;
    }
    *index += expected.len();
    true
}

/// Whether `listing` is exactly `table netdev <table> { }`: no chains, no
/// rules, nothing that could carry anyone's policy.
fn is_empty_netdev_table(listing: &str, table: &str) -> bool {
    nft_listing_tokens(listing)
        .is_some_and(|tokens| tokens == ["table", "netdev", table, "{", "}"].map(String::from))
}

#[derive(Debug, PartialEq, Eq)]
struct ManagedIngress {
    source_guard: bool,
    gateway_accept: bool,
    denied: Vec<String>,
}

/// Parse a slot's netdev table when it is exactly Tarit's ingress policy for
/// `alloc`: ARP, an optional drop of every source but the guest's, an optional
/// accept for the TAP's host address, any well-formed destination drops, then
/// IPv4. Both optional rules and any deny list are recognized, so a
/// table written by an earlier release or under an earlier
/// `TARIT_DENY_EGRESS_CIDRS` can still be reclaimed;
/// [`ingress_table_enforces`] checks it against the current list.
fn parse_managed_ingress_table(listing: &str, alloc: &NetAlloc) -> Option<ManagedIngress> {
    parse_ingress_table(listing, alloc, true)
}

/// The same policy for `alloc` after its TAP was deleted, on a kernel that
/// keeps a netdev base chain without its device instead of dropping it: nft
/// then lists the hook with no `device` clause. Only teardown may treat that as
/// the allocation's remains, and only once the TAP is confirmed absent.
fn parse_unbound_ingress_table(listing: &str, alloc: &NetAlloc) -> Option<ManagedIngress> {
    parse_ingress_table(listing, alloc, false)
}

fn parse_ingress_table(listing: &str, alloc: &NetAlloc, bound: bool) -> Option<ManagedIngress> {
    // The source check counts its drops; nft lists the running totals.
    let mut tokens = nft_listing_tokens(listing)?;
    let mut index = 0;
    while index + 4 < tokens.len() {
        if tokens[index] == "counter"
            && tokens[index + 1] == "packets"
            && tokens[index + 3] == "bytes"
            && [&tokens[index + 2], &tokens[index + 4]]
                .iter()
                .all(|count| !count.is_empty() && count.bytes().all(|byte| byte.is_ascii_digit()))
        {
            tokens.drain(index + 1..index + 5);
        }
        index += 1;
    }
    let mut index = 0;
    let comment = nft_quote(&ingress_comment(alloc));
    let table = ingress_table_name(alloc.idx);
    let device = nft_quote(&alloc.tap);
    let mut hook: Vec<String> = vec![
        "type".into(),
        "filter".into(),
        "hook".into(),
        "ingress".into(),
    ];
    if bound {
        hook.extend(["device".into(), device]);
    }
    let header = [
        vec!["table".into(), "netdev".into(), table, "{".into()],
        vec!["chain".into(), NFT_INGRESS_CHAIN.into(), "{".into()],
        [
            hook,
            vec![
                "priority".into(),
                "filter".into(),
                ";".into(),
                "policy".into(),
                "drop".into(),
                ";".into(),
            ],
        ]
        .concat(),
    ];
    for expected in &header {
        if !consume_nft_tokens(&tokens, &mut index, expected) {
            return None;
        }
    }
    let rule = |index: &mut usize, body: &[&str]| {
        let expected = body
            .iter()
            .map(|word| (*word).to_string())
            .chain(["comment".to_string(), comment.clone()])
            .collect::<Vec<_>>();
        if !consume_nft_tokens(&tokens, index, &expected) {
            return false;
        }
        if tokens.get(*index).is_some_and(|token| token == ";") {
            *index += 1;
        }
        true
    };
    if !rule(&mut index, &["ether", "type", "arp", "accept"]) {
        return None;
    }
    let source_guard = rule(
        &mut index,
        &["ip", "saddr", "!=", &alloc.guest_ip, "counter", "drop"],
    );
    let gateway_accept = rule(&mut index, &["ip", "daddr", &alloc.host_ip, "accept"]);
    let mut denied = Vec::new();
    while let Some(words) = tokens.get(index..index + 6) {
        if !(words[0] == "ip"
            && words[1] == "daddr"
            && words[3] == "drop"
            && words[4] == "comment"
            && words[5] == comment)
        {
            break;
        }
        let cidr = &words[2];
        if parse_ipv4_egress_cidr(cidr, cidr).ok().map(nft_ipv4_daddr) != Some(cidr.clone()) {
            return None;
        }
        denied.push(cidr.clone());
        index += 6;
        if tokens.get(index).is_some_and(|token| token == ";") {
            index += 1;
        }
    }
    if !rule(&mut index, &["ether", "type", "ip", "accept"]) {
        return None;
    }
    (tokens.get(index..) == Some(&["}".to_string(), "}".to_string()][..])).then_some(
        ManagedIngress {
            source_guard,
            gateway_accept,
            denied,
        },
    )
}

fn ingress_table_belongs_to_alloc(listing: &str, alloc: &NetAlloc) -> bool {
    parse_managed_ingress_table(listing, alloc).is_some()
}

/// Whether `listing` is the complete current ingress policy for `alloc`.
fn ingress_table_enforces(listing: &str, alloc: &NetAlloc, denied: &[Ipv4Net]) -> bool {
    parse_managed_ingress_table(listing, alloc).is_some_and(|table| {
        table.source_guard
            && table.gateway_accept
            && table.denied
                == denied
                    .iter()
                    .copied()
                    .map(nft_ipv4_daddr)
                    .collect::<Vec<_>>()
    })
}

fn delete_ingress_table_for_alloc(alloc: &NetAlloc) -> Result<usize, OrchError> {
    let table = ingress_table_name(alloc.idx);
    if !ingress_table_names()?.iter().any(|name| name == &table) {
        return Ok(0);
    }
    let listing = command_stdout("nft", &["-a", "list", "table", "netdev", &table])?;
    // Teardown removes the TAP first. Depending on the kernel, its netdev base
    // chain then either goes with the device, leaving this slot's table empty,
    // or stays without a device (Linux 6.8 does this), still holding this
    // allocation's rules. Once the TAP is gone, either form under the slot's
    // reserved name is the remains of this allocation and enforces nothing.
    let left_by_tap = (is_empty_netdev_table(&listing, &table)
        || parse_unbound_ingress_table(&listing, alloc).is_some())
        && strict_tap_is_absent(&alloc.tap)?;
    if !left_by_tap && !ingress_table_belongs_to_alloc(&listing, alloc) {
        tracing::warn!(%table, vm = %alloc.vm_id, tap = %alloc.tap, %listing,
            "ingress table does not match the managed policy; leaving it in place");
        return Err(OrchError::Internal(format!(
            "net: refusing to delete ingress table {table}: it is not the exact managed policy for VM {} on {}",
            alloc.vm_id, alloc.tap
        )));
    }
    run_argv(&delete_ingress_table_argv(alloc.idx))?;
    Ok(1)
}

fn ingress_table_owner(listing: &str, slot: u32) -> Option<NetAlloc> {
    let prefix = format!("taritd-ingress slot={slot} vm=");
    let mut owners = listing
        .lines()
        .filter_map(|line| line.rsplit_once(" comment \""))
        .filter_map(|(_, comment)| comment.split_once('"').map(|(comment, _)| comment))
        .filter_map(|comment| {
            let rest = comment.strip_prefix(&prefix)?;
            let (vm_id, tap) = rest.split_once(" tap=")?;
            (tap == tap_name(slot) && !vm_id.contains(char::is_whitespace))
                .then(|| Uuid::parse_str(vm_id).ok())
                .flatten()
        })
        .collect::<BTreeSet<_>>();
    (owners.len() == 1)
        .then(|| owners.pop_first())
        .flatten()
        .and_then(|vm_id| NetAlloc::for_slot(vm_id, slot).ok())
}

fn delete_ingress_table_for_slot(slot: u32) -> Result<usize, OrchError> {
    let table = ingress_table_name(slot);
    if !ingress_table_names()?.iter().any(|name| name == &table) {
        return Ok(0);
    }
    let listing = command_stdout("nft", &["-a", "list", "table", "netdev", &table])?;
    let alloc = ingress_table_owner(&listing, slot).ok_or_else(|| {
        OrchError::Internal(format!(
            "net: refusing to delete ingress table {table}: exact managed owner is unknown"
        ))
    })?;
    delete_ingress_table_for_alloc(&alloc)
}

fn nft_comment(alloc: &NetAlloc) -> String {
    format!(
        "taritd slot={} vm={} tap={}",
        alloc.idx,
        alloc.vm_id,
        tap_name(alloc.idx)
    )
}

fn ingress_comment(alloc: &NetAlloc) -> String {
    format!(
        "taritd-ingress slot={} vm={} tap={}",
        alloc.idx,
        alloc.vm_id,
        tap_name(alloc.idx)
    )
}

fn has_exact_allocation_tag(listing: &str, alloc: &NetAlloc) -> bool {
    let comments = [
        nft_comment(alloc),
        egress_comment(alloc),
        guard_comment(alloc),
        input_comment(alloc),
        recovery_quarantine_comment(alloc),
        egress_update_quarantine_comment(alloc),
        ingress_comment(alloc),
    ];
    listing.lines().any(|line| {
        comments
            .iter()
            .any(|comment| line.contains(&format!("comment \"{comment}\"")))
    })
}

fn guard_comment(alloc: &NetAlloc) -> String {
    format!(
        "taritd-guard slot={} vm={} tap={}",
        alloc.idx,
        alloc.vm_id,
        tap_name(alloc.idx)
    )
}

fn input_comment(alloc: &NetAlloc) -> String {
    format!(
        "taritd-input slot={} vm={} tap={}",
        alloc.idx,
        alloc.vm_id,
        tap_name(alloc.idx)
    )
}

fn recovery_quarantine_comment(alloc: &NetAlloc) -> String {
    format!(
        "taritd-recovery-quarantine slot={} vm={} tap={}",
        alloc.idx,
        alloc.vm_id,
        tap_name(alloc.idx)
    )
}

fn egress_update_quarantine_comment(alloc: &NetAlloc) -> String {
    format!(
        "taritd-egress-update-quarantine slot={} vm={} tap={}",
        alloc.idx,
        alloc.vm_id,
        tap_name(alloc.idx)
    )
}

fn recovery_quarantine_script(allocations: &[NetAlloc]) -> String {
    allocations
        .iter()
        .flat_map(|alloc| {
            let interface = nft_quote(&tap_name(alloc.idx));
            let comment = nft_quote(&recovery_quarantine_comment(alloc));
            [
                format!(
                    "insert rule ip {NFT_TABLE} {NFT_FWD_CHAIN} iifname {interface} drop comment {comment}"
                ),
                format!(
                    "insert rule ip {NFT_TABLE} {NFT_INPUT_CHAIN} iifname {interface} drop comment {comment}"
                ),
            ]
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn recovery_quarantine_delete_script(allocations: &[NetAlloc]) -> Result<String, OrchError> {
    let mut commands = Vec::new();
    for chain in [NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
        let listing = command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, chain])?;
        for alloc in allocations {
            let handles = listing
                .lines()
                .filter(|line| {
                    is_recognized_taritd_rule(chain, line)
                        && is_recovery_quarantine_rule_for_alloc(line, alloc)
                })
                .filter_map(nft_handle)
                .collect::<Vec<_>>();
            if handles.is_empty() {
                return Err(OrchError::Internal(format!(
                    "net: missing recovery quarantine for {} in {chain}",
                    alloc.tap
                )));
            }
            commands.extend(
                handles
                    .into_iter()
                    .map(|handle| format!("delete rule ip {NFT_TABLE} {chain} handle {handle}")),
            );
        }
    }
    Ok(commands.join("\n") + "\n")
}

fn delete_nft_rules_in_chain(
    chain: &str,
    mut predicate: impl FnMut(&str) -> bool,
) -> Result<usize, OrchError> {
    let listing = command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, chain])?;
    let handles = listing
        .lines()
        .filter(|line| predicate(line))
        .filter_map(nft_handle)
        .collect::<Vec<_>>();

    for handle in &handles {
        run(
            "nft",
            &["delete", "rule", "ip", NFT_TABLE, chain, "handle", handle],
        )?;
    }
    Ok(handles.len())
}

/// Comment tag stamped on every egress rule for a VM, so the rules can be found
/// and removed on update or teardown.
fn egress_comment(alloc: &NetAlloc) -> String {
    format!(
        "taritd-egress slot={} vm={} tap={}",
        alloc.idx,
        alloc.vm_id,
        tap_name(alloc.idx)
    )
}

/// Parse one `cidr[:port[/proto]]` allowlist entry, mirroring the VMM grammar.
/// Returns `(cidr, port, proto)` where `proto` is `None` for "any port/proto".
/// An explicitly specified port zero is rejected.
fn parse_egress_entry(entry: &str) -> Result<(String, u16, Option<&'static str>), OrchError> {
    if entry.is_empty() {
        return Err(OrchError::BadRequest("empty egress rule".into()));
    }
    if entry.contains(['[', ']']) || entry.matches(':').count() > 1 {
        return Err(OrchError::BadRequest(format!(
            "bad egress rule {entry:?}: IPv6 CIDRs are unsupported"
        )));
    }
    let (cidr, port_proto) = match entry.split_once(':') {
        Some(("", _)) => {
            return Err(OrchError::BadRequest(format!(
                "bad egress rule {entry:?}: missing CIDR"
            )))
        }
        Some((cidr, rest)) => (cidr, Some(rest)),
        None => (entry, None),
    };
    let cidr = nft_ipv4_daddr(parse_ipv4_egress_cidr(cidr, entry)?);
    let Some(port_proto) = port_proto else {
        return Ok((cidr, 0, None));
    };
    let (port_str, proto) = match port_proto.split_once('/') {
        Some((port, "tcp")) => (port, "tcp"),
        Some((port, "udp")) => (port, "udp"),
        Some((_, other)) => {
            return Err(OrchError::BadRequest(format!(
                "bad egress rule {entry:?}: unknown proto {other:?}"
            )))
        }
        None => (port_proto, "tcp"),
    };
    let port: u16 = port_str.parse().map_err(|_| {
        OrchError::BadRequest(format!(
            "bad egress rule {entry:?}: invalid port {port_str:?}"
        ))
    })?;
    if port == 0 {
        return Err(OrchError::BadRequest(format!(
            "bad egress rule {entry:?}: invalid port {port_str:?}"
        )));
    }
    Ok((cidr, port, Some(proto)))
}

const MAX_EGRESS_RULES: usize = 256;

/// Validate and canonicalize a durable policy before it is persisted. Keeping
/// one representation makes CAS results stable and prevents duplicate rules
/// from consuming unbounded nftables state.
pub(crate) fn normalize_egress_allowlist(entries: &[String]) -> Result<Vec<String>, OrchError> {
    if entries.len() > MAX_EGRESS_RULES {
        return Err(OrchError::BadRequest(format!(
            "egress allowlist exceeds {MAX_EGRESS_RULES} rules"
        )));
    }
    let mut normalized = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.len() > 128 {
            return Err(OrchError::BadRequest(
                "egress rule exceeds 128 bytes".into(),
            ));
        }
        let (cidr, port, proto) = parse_egress_entry(entry)?;
        normalized.push(match proto {
            Some(proto) => format!("{cidr}:{port}/{proto}"),
            None => cidr,
        });
    }
    normalized.sort_unstable();
    normalized.dedup();
    Ok(normalized)
}

/// Tenant-facing policy validation. An entry entirely inside the mandatory
/// link-local guard could never match, so reject it rather than persist a rule
/// the host always drops. Durable policies are still loaded with
/// [`normalize_egress_allowlist`], so an entry stored before the guard existed
/// stays inert instead of blocking boot or resume.
pub(crate) fn normalize_tenant_egress_allowlist(
    entries: &[String],
) -> Result<Vec<String>, OrchError> {
    let normalized = normalize_egress_allowlist(entries)?;
    let link_local = LINK_LOCAL_CIDR
        .parse::<Ipv4Net>()
        .expect("link-local guard CIDR is valid");
    for entry in &normalized {
        let (cidr, _, _) = parse_egress_entry(entry)?;
        if link_local.contains(&parse_ipv4_egress_cidr(&cidr, entry)?) {
            return Err(OrchError::BadRequest(format!(
                "bad egress rule {entry:?}: link-local {LINK_LOCAL_CIDR} is always denied"
            )));
        }
    }
    Ok(normalized)
}

fn parse_ipv4_egress_cidr(cidr: &str, entry: &str) -> Result<Ipv4Net, OrchError> {
    match cidr.parse::<IpAddr>() {
        Ok(IpAddr::V4(addr)) => Ok(Ipv4Net::from(addr)),
        Ok(IpAddr::V6(_)) => Err(OrchError::BadRequest(format!(
            "bad egress rule {entry:?}: IPv6 CIDRs are unsupported"
        ))),
        Err(_) => match cidr.parse::<IpNet>() {
            Ok(IpNet::V4(cidr)) => Ok(cidr.trunc()),
            Ok(IpNet::V6(_)) => Err(OrchError::BadRequest(format!(
                "bad egress rule {entry:?}: IPv6 CIDRs are unsupported"
            ))),
            Err(_) => Err(OrchError::BadRequest(format!(
                "bad egress rule {entry:?}: invalid IPv4 CIDR {cidr:?}"
            ))),
        },
    }
}

/// Render an IPv4 network the way nft canonicalizes it on `list`, so generated
/// rule text matches the kernel's stored form during activation verification.
/// nft prints a /32 host address without its prefix length, so emit the bare
/// address for /32 and keep the prefix for shorter masks.
fn nft_ipv4_daddr(net: Ipv4Net) -> String {
    if net.prefix_len() == 32 {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

/// Build the nft `add rule` argv for one allowlist entry in the forward chain.
fn compile_host_egress_rule(
    alloc: &NetAlloc,
    entry: &str,
    comment: &str,
) -> Result<Vec<String>, OrchError> {
    let (cidr, port, proto) = parse_egress_entry(entry)?;
    let tap = nft_quote(&tap_name(alloc.idx));
    let mut args: Vec<String> = vec![
        "add".into(),
        "rule".into(),
        "ip".into(),
        NFT_TABLE.into(),
        NFT_FWD_CHAIN.into(),
        "iifname".into(),
        tap,
        "ip".into(),
        "saddr".into(),
        alloc.guest_ip.clone(),
        "ip".into(),
        "daddr".into(),
        cidr,
    ];
    if let Some(proto) = proto {
        args.push(proto.into());
        args.push("dport".into());
        args.push(port.to_string());
    }
    args.push("accept".into());
    args.push("comment".into());
    args.push(comment.into());
    Ok(args)
}

fn egress_policy_argv(
    alloc: &NetAlloc,
    allowlist: &[String],
    allow_existing: bool,
) -> Result<Vec<Vec<String>>, OrchError> {
    let comment = nft_quote(&egress_comment(alloc));
    let tap = nft_quote(&tap_name(alloc.idx));
    let mut rules = Vec::with_capacity(allowlist.len() + usize::from(allow_existing) + 1);
    if allow_existing {
        rules.push(vec![
            "nft".into(),
            "add".into(),
            "rule".into(),
            "ip".into(),
            NFT_TABLE.into(),
            NFT_FWD_CHAIN.into(),
            "iifname".into(),
            tap.clone(),
            "ip".into(),
            "saddr".into(),
            alloc.guest_ip.clone(),
            "ct".into(),
            "state".into(),
            "established,related".into(),
            "accept".into(),
            "comment".into(),
            comment.clone(),
        ]);
    }
    for entry in allowlist {
        let mut rule = compile_host_egress_rule(alloc, entry, &comment)?;
        rule.insert(0, "nft".into());
        rules.push(rule);
    }
    rules.push(vec![
        "nft".into(),
        "add".into(),
        "rule".into(),
        "ip".into(),
        NFT_TABLE.into(),
        NFT_FWD_CHAIN.into(),
        "iifname".into(),
        tap,
        "ip".into(),
        "saddr".into(),
        alloc.guest_ip.clone(),
        "drop".into(),
        "comment".into(),
        comment,
    ]);
    Ok(rules)
}

fn egress_replacement_script(
    alloc: &NetAlloc,
    policy: &EgressPolicy,
    listing: &str,
) -> Result<String, OrchError> {
    let mut commands = listing
        .lines()
        .filter(|line| {
            is_recognized_taritd_rule(NFT_FWD_CHAIN, line)
                && is_egress_nft_rule_for_alloc(line, alloc)
        })
        .map(|line| {
            nft_handle(line).ok_or_else(|| {
                OrchError::Internal(format!(
                    "net: egress rule for {} has no nft handle",
                    alloc.tap
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|handle| format!("delete rule ip {NFT_TABLE} {NFT_FWD_CHAIN} handle {handle}"))
        .collect::<Vec<_>>();
    commands.extend(
        egress_policy_argv(alloc, &policy.allowlist, policy.allow_existing)?
            .into_iter()
            .map(|argv| {
                debug_assert_eq!(argv.first().map(String::as_str), Some("nft"));
                argv[1..].join(" ")
            }),
    );
    Ok(commands.join("\n") + "\n")
}

fn nft_handle(line: &str) -> Option<String> {
    let (_, handle) = line.rsplit_once("# handle ")?;
    let handle = handle.trim();
    (!handle.is_empty() && handle.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| handle.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaritdNftRuleKind {
    Nat,
    Egress,
    Guard,
    Input,
    RecoveryQuarantine,
    EgressUpdateQuarantine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TaritdNftRuleTag {
    kind: TaritdNftRuleKind,
    slot: u32,
    vm_id: Uuid,
    tap: String,
}

fn parse_taritd_nft_rule_tag(line: &str) -> Option<TaritdNftRuleTag> {
    let (_, comment) = line.rsplit_once(" comment \"")?;
    let (comment, suffix) = comment.split_once('"')?;
    if !suffix.trim().is_empty() && nft_handle(line).is_none() {
        return None;
    }
    let (kind, fields) = [
        (
            "taritd-recovery-quarantine ",
            TaritdNftRuleKind::RecoveryQuarantine,
        ),
        (
            "taritd-egress-update-quarantine ",
            TaritdNftRuleKind::EgressUpdateQuarantine,
        ),
        ("taritd-egress ", TaritdNftRuleKind::Egress),
        ("taritd-guard ", TaritdNftRuleKind::Guard),
        ("taritd-input ", TaritdNftRuleKind::Input),
        ("taritd ", TaritdNftRuleKind::Nat),
    ]
    .into_iter()
    .find_map(|(prefix, kind)| comment.strip_prefix(prefix).map(|fields| (kind, fields)))?;
    let mut fields = fields.split_whitespace();
    let slot = fields.next()?.strip_prefix("slot=")?.parse::<u32>().ok()?;
    let vm_id = Uuid::parse_str(fields.next()?.strip_prefix("vm=")?).ok()?;
    let tap = fields.next()?.strip_prefix("tap=")?;
    if fields.next().is_some() || tap != tap_name(slot) {
        return None;
    }
    Some(TaritdNftRuleTag {
        kind,
        slot,
        vm_id,
        tap: tap.to_string(),
    })
}

fn is_taritd_nft_rule_for_alloc(line: &str, alloc: &NetAlloc) -> bool {
    parse_taritd_nft_rule_tag(line).is_some_and(|tag| {
        tag.slot == alloc.idx && tag.vm_id == alloc.vm_id && tag.tap == alloc.tap
    })
}

fn is_egress_nft_rule_for_alloc(line: &str, alloc: &NetAlloc) -> bool {
    parse_taritd_nft_rule_tag(line).is_some_and(|tag| {
        tag.kind == TaritdNftRuleKind::Egress
            && tag.slot == alloc.idx
            && tag.vm_id == alloc.vm_id
            && tag.tap == alloc.tap
    })
}

fn is_recovery_nft_rule_for_alloc(line: &str, alloc: &NetAlloc) -> bool {
    parse_taritd_nft_rule_tag(line).is_some_and(|tag| {
        tag.slot == alloc.idx
            && tag.vm_id == alloc.vm_id
            && tag.tap == alloc.tap
            && matches!(
                tag.kind,
                TaritdNftRuleKind::Nat
                    | TaritdNftRuleKind::Egress
                    | TaritdNftRuleKind::Guard
                    | TaritdNftRuleKind::Input
            )
    })
}

fn is_recovery_quarantine_rule_for_alloc(line: &str, alloc: &NetAlloc) -> bool {
    parse_taritd_nft_rule_tag(line).is_some_and(|tag| {
        tag.kind == TaritdNftRuleKind::RecoveryQuarantine
            && tag.slot == alloc.idx
            && tag.vm_id == alloc.vm_id
            && tag.tap == alloc.tap
    })
}

fn is_egress_update_quarantine_rule_for_alloc(line: &str, alloc: &NetAlloc) -> bool {
    parse_taritd_nft_rule_tag(line).is_some_and(|tag| {
        tag.kind == TaritdNftRuleKind::EgressUpdateQuarantine
            && tag.slot == alloc.idx
            && tag.vm_id == alloc.vm_id
            && tag.tap == alloc.tap
    })
}

fn is_stale_recovery_rule_for_alloc(line: &str, alloc: &NetAlloc) -> bool {
    parse_taritd_nft_rule_tag(line).is_some_and(|tag| {
        tag.slot == alloc.idx
            && tag.tap == alloc.tap
            && !(tag.kind == TaritdNftRuleKind::RecoveryQuarantine && tag.vm_id == alloc.vm_id)
    })
}

fn is_taritd_nft_rule_for_slot(line: &str, slot: u32) -> bool {
    parse_taritd_nft_rule_tag(line).is_some_and(|tag| tag.slot == slot)
}

fn is_orphan_taritd_nft_rule(line: &str, active: &BTreeMap<u32, Uuid>) -> bool {
    parse_taritd_nft_rule_tag(line)
        .is_some_and(|tag| active.get(&tag.slot).copied() != Some(tag.vm_id))
}

fn security_chain_rule_text(line: &str) -> Option<String> {
    let (rule, _) = line.rsplit_once(" comment \"")?;
    let words = rule.split_whitespace().collect::<Vec<_>>();
    let mut normalized = Vec::with_capacity(words.len());
    let mut index = 0;
    while index < words.len() {
        if words[index] == "counter"
            && matches!(
                words.get(index + 1..index + 5),
                Some(["packets", packets, "bytes", bytes])
                    if packets.bytes().all(|byte| byte.is_ascii_digit())
                        && bytes.bytes().all(|byte| byte.is_ascii_digit())
            )
        {
            normalized.push("counter");
            index += 5;
        } else {
            normalized.push(words[index]);
            index += 1;
        }
    }
    Some(normalized.join(" "))
}

fn is_recognized_taritd_rule(chain: &str, line: &str) -> bool {
    let Some(tag) = parse_taritd_nft_rule_tag(line) else {
        return false;
    };
    let Some(rule) = security_chain_rule_text(line) else {
        return false;
    };
    match chain {
        NFT_CHAIN => {
            let tap = nft_quote(&tag.tap);
            let Some(alloc) = NetAlloc::for_slot(tag.vm_id, tag.slot).ok() else {
                return false;
            };
            tag.kind == TaritdNftRuleKind::Nat
                && valid_masquerade_rule(&rule, &tap, &alloc.guest_ip)
        }
        NFT_FWD_CHAIN | NFT_INPUT_CHAIN => valid_taritd_security_rule(chain, &rule, &tag).is_some(),
        _ => false,
    }
}

fn validate_taritd_nat_chain(listing: &str) -> Result<(), OrchError> {
    for line in listing
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        if !line.contains("comment \"taritd") {
            continue;
        }
        if !is_recognized_taritd_rule(NFT_CHAIN, line) {
            return Err(OrchError::Internal(format!(
                "net: refusing activation: invalid tagged rule shape in {NFT_CHAIN}: {line}"
            )));
        }
    }
    Ok(())
}

fn validate_taritd_security_chain(chain: &str, listing: &str) -> Result<(), OrchError> {
    if !matches!(chain, NFT_FWD_CHAIN | NFT_INPUT_CHAIN) {
        return Err(OrchError::Internal(format!(
            "net: {chain} is not a Tarit security chain"
        )));
    }
    let mut order = HashMap::<String, Vec<(usize, SecurityRuleRole)>>::new();
    for (index, line) in listing.lines().enumerate() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("table ")
            || line.starts_with("chain ")
            || line.starts_with("type ")
            || line == "}"
        {
            continue;
        }
        let tag = parse_taritd_nft_rule_tag(line).ok_or_else(|| {
            OrchError::Internal(format!(
                "net: refusing activation: unrecognized rule in closed Tarit {chain} chain: {line}"
            ))
        })?;
        let Some(rule) = security_chain_rule_text(line) else {
            return Err(OrchError::Internal(format!(
                "net: refusing activation: malformed managed rule in {chain}: {line}"
            )));
        };
        let role = valid_taritd_security_rule(chain, &rule, &tag).ok_or_else(|| {
            OrchError::Internal(format!(
                "net: refusing activation: invalid managed rule shape in {chain}: {line}"
            ))
        })?;
        order
            .entry(tag.tap.clone())
            .or_default()
            .push((index, role));
    }
    for (tap, rules) in order {
        validate_security_rule_order(chain, &tap, &rules)?;
    }
    Ok(())
}

fn validate_security_rule_order(
    chain: &str,
    tap: &str,
    rules: &[(usize, SecurityRuleRole)],
) -> Result<(), OrchError> {
    let first = |roles: &[SecurityRuleRole]| {
        rules
            .iter()
            .filter(|(_, role)| roles.contains(role))
            .map(|(index, _)| *index)
            .min()
    };
    let last = |roles: &[SecurityRuleRole]| {
        rules
            .iter()
            .filter(|(_, role)| roles.contains(role))
            .map(|(index, _)| *index)
            .max()
    };
    match chain {
        NFT_FWD_CHAIN => {
            let guards = [
                SecurityRuleRole::ForwardSourceGuard,
                SecurityRuleRole::ForwardLateralGuard,
                SecurityRuleRole::ForwardLinkLocalGuard,
                SecurityRuleRole::ForwardDeniedGuard,
                SecurityRuleRole::ForwardUplinkGuard,
                SecurityRuleRole::ForwardInboundGuard,
            ];
            let first_accept = first(&[
                SecurityRuleRole::EgressStateful,
                SecurityRuleRole::EgressAllow,
            ]);
            if let (Some(last_guard), Some(first_accept)) = (last(&guards), first_accept) {
                if last_guard > first_accept {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {tap} guard follows an egress accept"
                    )));
                }
            }
            if let (Some(stateful), Some(allow)) = (
                first(&[SecurityRuleRole::EgressStateful]),
                first(&[SecurityRuleRole::EgressAllow]),
            ) {
                if stateful > allow {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {tap} stateful return follows an egress allow"
                    )));
                }
            }
            if let (Some(allow), Some(deny)) = (
                last(&[SecurityRuleRole::EgressAllow]),
                first(&[SecurityRuleRole::EgressDeny]),
            ) {
                if allow > deny {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {tap} default deny precedes an egress allow"
                    )));
                }
            }
        }
        NFT_INPUT_CHAIN => {
            if let (Some(source), Some(accept)) = (
                last(&[SecurityRuleRole::InputSourceGuard]),
                first(&[SecurityRuleRole::InputStateful]),
            ) {
                if source > accept {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {tap} input source guard follows a return accept"
                    )));
                }
            }
            if let (Some(accept), Some(deny)) = (
                last(&[SecurityRuleRole::InputStateful]),
                first(&[SecurityRuleRole::InputDeny]),
            ) {
                if accept > deny {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {tap} input default deny precedes a return accept"
                    )));
                }
            }
            if let (Some(source), Some(proxy)) = (
                last(&[SecurityRuleRole::InputSourceGuard]),
                first(&[SecurityRuleRole::InputProxyAccept]),
            ) {
                if source > proxy {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {tap} input source guard follows the egress proxy accept"
                    )));
                }
            }
            if let (Some(proxy), Some(deny)) = (
                last(&[SecurityRuleRole::InputProxyAccept]),
                first(&[SecurityRuleRole::InputDeny]),
            ) {
                if proxy > deny {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {tap} input default deny precedes the egress proxy accept"
                    )));
                }
            }
        }
        _ => unreachable!("security chain validated above"),
    }
    Ok(())
}

fn validate_complete_effective_security_policies(
    allocations: &[(NetAlloc, EgressPolicy)],
    uplink: &str,
    denied: &[Ipv4Net],
    nat: &str,
    forward: &str,
    input: &str,
) -> Result<(), OrchError> {
    validate_taritd_nat_chain(nat)?;
    validate_taritd_security_chain(NFT_FWD_CHAIN, forward)?;
    validate_taritd_security_chain(NFT_INPUT_CHAIN, input)?;
    for (alloc, policy) in allocations {
        validate_complete_masquerade_policy(alloc, uplink, policy.exit, nat)?;
        validate_complete_forward_policy(alloc, policy, uplink, denied, forward)?;
        validate_complete_input_policy(alloc, input)?;
    }
    for (chain, listing) in [
        (NFT_CHAIN, nat),
        (NFT_FWD_CHAIN, forward),
        (NFT_INPUT_CHAIN, input),
    ] {
        for line in listing
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            if line.starts_with("table ")
                || line.starts_with("chain ")
                || line.starts_with("type ")
                || line == "}"
            {
                continue;
            }
            let tag = parse_taritd_nft_rule_tag(line).ok_or_else(|| {
                OrchError::Internal(format!(
                    "net: refusing activation: unrecognized rule in closed Tarit {chain} chain: {line}"
                ))
            })?;
            if !allocations.iter().any(|(alloc, _)| {
                alloc.idx == tag.slot && alloc.vm_id == tag.vm_id && alloc.tap == tag.tap
            }) {
                return Err(OrchError::Internal(format!(
                    "net: refusing activation: {chain} contains rule for inactive allocation {}",
                    tag.tap
                )));
            }
        }
    }
    Ok(())
}

fn allocation_rules(
    chain: &str,
    listing: &str,
    alloc: &NetAlloc,
) -> Result<Vec<(usize, SecurityRuleRole, String)>, OrchError> {
    listing
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim();
            let tag = parse_taritd_nft_rule_tag(line)?;
            (tag.slot == alloc.idx && tag.vm_id == alloc.vm_id && tag.tap == alloc.tap)
                .then_some((index, line, tag))
        })
        .map(|(index, line, tag)| {
            let rule = security_chain_rule_text(line).ok_or_else(|| {
                OrchError::Internal(format!(
                    "net: refusing activation: malformed managed rule for {}",
                    alloc.tap
                ))
            })?;
            let role = valid_taritd_security_rule(chain, &rule, &tag).ok_or_else(|| {
                OrchError::Internal(format!(
                    "net: refusing activation: invalid managed rule for {}",
                    alloc.tap
                ))
            })?;
            Ok((index, role, rule))
        })
        .collect()
}

fn exactly_one_rule(
    alloc: &NetAlloc,
    rules: &[(usize, SecurityRuleRole, String)],
    role: SecurityRuleRole,
    expected: &str,
) -> Result<usize, OrchError> {
    let matches = rules
        .iter()
        .filter(|(_, actual_role, rule)| *actual_role == role && rule == expected)
        .map(|(index, _, _)| *index)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(OrchError::Internal(format!(
            "net: refusing activation: {} requires exactly one {role:?} rule {expected:?}, found {}",
            alloc.tap,
            matches.len()
        )));
    }
    Ok(matches[0])
}

fn validate_complete_forward_policy(
    alloc: &NetAlloc,
    policy: &EgressPolicy,
    uplink: &str,
    denied: &[Ipv4Net],
    listing: &str,
) -> Result<(), OrchError> {
    let rules = allocation_rules(NFT_FWD_CHAIN, listing, alloc)?;
    let tap = nft_quote(&alloc.tap);
    let guards = [
        (
            SecurityRuleRole::ForwardSourceGuard,
            format!("iifname {tap} ip saddr != {} counter drop", alloc.guest_ip),
        ),
        (
            SecurityRuleRole::ForwardLateralGuard,
            format!(
                "iifname {tap} ip saddr {} ip daddr 172.16.0.0/16 drop",
                alloc.guest_ip
            ),
        ),
        (
            SecurityRuleRole::ForwardLinkLocalGuard,
            format!(
                "iifname {tap} ip saddr {} ip daddr {LINK_LOCAL_CIDR} drop",
                alloc.guest_ip
            ),
        ),
        (
            SecurityRuleRole::ForwardUplinkGuard,
            format!("iifname {tap} ip saddr {} oifname != ", alloc.guest_ip),
        ),
    ]
    .into_iter()
    .chain(FORWARD_INBOUND_MATCHES.iter().map(|matcher| {
        (
            SecurityRuleRole::ForwardInboundGuard,
            format!("oifname {tap} {matcher} drop"),
        )
    }))
    .collect::<Vec<_>>();
    let mut guard_positions = Vec::with_capacity(guards.len());
    for (role, expected) in guards {
        let position = match role {
            SecurityRuleRole::ForwardUplinkGuard => {
                let matches = rules
                    .iter()
                    .filter(|(_, actual_role, rule)| {
                        *actual_role == role
                            && valid_uplink_guard_rule(rule, &tap, &alloc.guest_ip, uplink)
                    })
                    .map(|(index, _, _)| *index)
                    .collect::<Vec<_>>();
                if matches.len() != 1 {
                    return Err(OrchError::Internal(format!(
                        "net: refusing activation: {} requires exactly one uplink guard, found {}",
                        alloc.tap,
                        matches.len()
                    )));
                }
                matches[0]
            }
            _ => exactly_one_rule(alloc, &rules, role, &expected)?,
        };
        guard_positions.push(position);
    }
    for cidr in forward_denied_guard_cidrs(denied) {
        guard_positions.push(exactly_one_rule(
            alloc,
            &rules,
            SecurityRuleRole::ForwardDeniedGuard,
            &format!(
                "iifname {tap} ip saddr {} ip daddr {} drop",
                alloc.guest_ip,
                nft_ipv4_daddr(cidr)
            ),
        )?);
    }

    let mut expected_allows = Vec::with_capacity(policy.allowlist.len());
    let mut seen_allows = BTreeSet::new();
    for entry in &policy.allowlist {
        let argv = compile_host_egress_rule(alloc, entry, &nft_quote(&egress_comment(alloc)))?;
        let expected = argv[5..argv.len() - 2].join(" ");
        if !seen_allows.insert(expected.clone()) {
            return Err(OrchError::Internal(format!(
                "net: refusing activation: persisted policy for {} duplicates allow {entry:?}",
                alloc.tap
            )));
        }
        expected_allows.push(expected);
    }
    let stateful = if policy.allow_existing {
        Some(exactly_one_rule(
            alloc,
            &rules,
            SecurityRuleRole::EgressStateful,
            &format!(
                "iifname {tap} ip saddr {} ct state established,related accept",
                alloc.guest_ip
            ),
        )?)
    } else {
        None
    };
    let mut allow_positions = Vec::with_capacity(expected_allows.len());
    for expected in &expected_allows {
        allow_positions.push(exactly_one_rule(
            alloc,
            &rules,
            SecurityRuleRole::EgressAllow,
            expected,
        )?);
    }
    let deny = exactly_one_rule(
        alloc,
        &rules,
        SecurityRuleRole::EgressDeny,
        &format!("iifname {tap} ip saddr {} drop", alloc.guest_ip),
    )?;
    if rules
        .iter()
        .filter(|(_, role, _)| {
            matches!(
                role,
                SecurityRuleRole::ForwardSourceGuard
                    | SecurityRuleRole::ForwardLateralGuard
                    | SecurityRuleRole::ForwardLinkLocalGuard
                    | SecurityRuleRole::ForwardDeniedGuard
                    | SecurityRuleRole::ForwardUplinkGuard
                    | SecurityRuleRole::ForwardInboundGuard
                    | SecurityRuleRole::EgressStateful
                    | SecurityRuleRole::EgressAllow
                    | SecurityRuleRole::EgressDeny
            )
        })
        .count()
        != guard_positions.len() + usize::from(stateful.is_some()) + allow_positions.len() + 1
    {
        return Err(OrchError::Internal(format!(
            "net: refusing activation: {} has duplicate or unpersisted egress policy rules",
            alloc.tap
        )));
    }
    let first_accept = stateful
        .into_iter()
        .chain(allow_positions.iter().copied())
        .min();
    if first_accept.is_some_and(|accept| guard_positions.iter().any(|guard| *guard > accept))
        || guard_positions.iter().any(|guard| *guard > deny)
    {
        return Err(OrchError::Internal(format!(
            "net: refusing activation: {} has an accept or default deny before all egress guards",
            alloc.tap
        )));
    }
    if let Some(stateful) = stateful {
        if allow_positions.iter().any(|allow| stateful > *allow) {
            return Err(OrchError::Internal(format!(
                "net: refusing activation: {} stateful return follows a persisted allow",
                alloc.tap
            )));
        }
    }
    if allow_positions
        .windows(2)
        .any(|positions| positions[0] > positions[1])
        || allow_positions.iter().any(|allow| *allow > deny)
    {
        return Err(OrchError::Internal(format!(
            "net: refusing activation: {} has misordered persisted allows or default deny",
            alloc.tap
        )));
    }
    Ok(())
}

fn validate_complete_masquerade_policy(
    alloc: &NetAlloc,
    uplink: &str,
    exit: Option<std::net::Ipv4Addr>,
    listing: &str,
) -> Result<(), OrchError> {
    let rules = listing
        .lines()
        .filter(|line| is_taritd_nft_rule_for_alloc(line, alloc))
        .map(|line| {
            security_chain_rule_text(line).ok_or_else(|| {
                OrchError::Internal(format!(
                    "net: refusing activation: malformed managed NAT rule for {}",
                    alloc.tap
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let expected_tap = nft_quote(&alloc.tap);
    if rules.len() != 1
        || !valid_nat_rule_for_exit(&rules[0], &expected_tap, &alloc.guest_ip, uplink, exit)
    {
        return Err(OrchError::Internal(format!(
            "net: refusing activation: {} requires exactly one NAT rule for uplink {uplink:?} and exit {exit:?}",
            alloc.tap
        )));
    }
    Ok(())
}

fn validate_complete_input_policy(alloc: &NetAlloc, listing: &str) -> Result<(), OrchError> {
    let rules = allocation_rules(NFT_INPUT_CHAIN, listing, alloc)?;
    let tap = nft_quote(&alloc.tap);
    let source = exactly_one_rule(
        alloc,
        &rules,
        SecurityRuleRole::InputSourceGuard,
        &format!("iifname {tap} ip saddr != {} counter drop", alloc.guest_ip),
    )?;
    let stateful = exactly_one_rule(
        alloc,
        &rules,
        SecurityRuleRole::InputStateful,
        &format!("iifname {tap} ct state established,related accept"),
    )?;
    let deny = exactly_one_rule(
        alloc,
        &rules,
        SecurityRuleRole::InputDeny,
        &format!("iifname {tap} drop"),
    )?;
    if rules
        .iter()
        .filter(|(_, role, _)| {
            matches!(
                role,
                SecurityRuleRole::InputSourceGuard
                    | SecurityRuleRole::InputStateful
                    | SecurityRuleRole::InputDeny
            )
        })
        .count()
        != 3
    {
        return Err(OrchError::Internal(format!(
            "net: refusing activation: {} has duplicate input policy rules",
            alloc.tap
        )));
    }
    if !(source < stateful && stateful < deny) {
        return Err(OrchError::Internal(format!(
            "net: refusing activation: {} has misordered input source guard, return accept, or default deny",
            alloc.tap
        )));
    }
    // A TAP provisioned before the egress proxy existed has no proxy rule.
    let proxies = rules
        .iter()
        .filter(|(_, role, _)| *role == SecurityRuleRole::InputProxyAccept)
        .map(|(index, _, _)| *index)
        .collect::<Vec<_>>();
    match proxies.as_slice() {
        [] => {}
        [proxy] if source < *proxy && *proxy < deny => {}
        [_] => {
            return Err(OrchError::Internal(format!(
                "net: refusing activation: {} has a misordered egress proxy accept",
                alloc.tap
            )))
        }
        _ => {
            return Err(OrchError::Internal(format!(
                "net: refusing activation: {} has duplicate egress proxy accepts",
                alloc.tap
            )))
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecurityRuleRole {
    ForwardSourceGuard,
    ForwardLateralGuard,
    ForwardLinkLocalGuard,
    ForwardDeniedGuard,
    ForwardUplinkGuard,
    ForwardInboundGuard,
    InputSourceGuard,
    InputStateful,
    InputDeny,
    InputProxyAccept,
    EgressStateful,
    EgressAllow,
    EgressDeny,
    Quarantine,
}

fn valid_taritd_security_rule(
    chain: &str,
    rule: &str,
    tag: &TaritdNftRuleTag,
) -> Option<SecurityRuleRole> {
    let tap = nft_quote(&tag.tap);
    let alloc = NetAlloc::for_slot(tag.vm_id, tag.slot).ok()?;
    match (chain, tag.kind) {
        (_, TaritdNftRuleKind::RecoveryQuarantine) if rule == format!("iifname {tap} drop") => {
            Some(SecurityRuleRole::Quarantine)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::EgressUpdateQuarantine)
            if rule == format!("iifname {tap} drop") =>
        {
            Some(SecurityRuleRole::Quarantine)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Guard)
            if rule == format!("iifname {tap} ip saddr != {} counter drop", alloc.guest_ip) =>
        {
            Some(SecurityRuleRole::ForwardSourceGuard)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Guard)
            if rule
                == format!(
                    "iifname {tap} ip saddr {} ip daddr 172.16.0.0/16 drop",
                    alloc.guest_ip
                ) =>
        {
            Some(SecurityRuleRole::ForwardLateralGuard)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Guard)
            if rule
                == format!(
                    "iifname {tap} ip saddr {} ip daddr {LINK_LOCAL_CIDR} drop",
                    alloc.guest_ip
                ) =>
        {
            Some(SecurityRuleRole::ForwardLinkLocalGuard)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Guard)
            if valid_denied_guard_rule(rule, &tap, &alloc.guest_ip) =>
        {
            Some(SecurityRuleRole::ForwardDeniedGuard)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Guard)
            if valid_any_uplink_guard_rule(rule, &tap, &alloc.guest_ip) =>
        {
            Some(SecurityRuleRole::ForwardUplinkGuard)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Guard)
            if FORWARD_INBOUND_MATCHES
                .iter()
                .any(|matcher| rule == format!("oifname {tap} {matcher} drop")) =>
        {
            Some(SecurityRuleRole::ForwardInboundGuard)
        }
        (NFT_INPUT_CHAIN, TaritdNftRuleKind::Input)
            if rule == format!("iifname {tap} ip saddr != {} counter drop", alloc.guest_ip) =>
        {
            Some(SecurityRuleRole::InputSourceGuard)
        }
        (NFT_INPUT_CHAIN, TaritdNftRuleKind::Input)
            if rule == format!("iifname {tap} ct state established,related accept") =>
        {
            Some(SecurityRuleRole::InputStateful)
        }
        (NFT_INPUT_CHAIN, TaritdNftRuleKind::Input) if rule == format!("iifname {tap} drop") => {
            Some(SecurityRuleRole::InputDeny)
        }
        (NFT_INPUT_CHAIN, TaritdNftRuleKind::Input)
            if rule == input_proxy_rule_text(&tap, &alloc) =>
        {
            Some(SecurityRuleRole::InputProxyAccept)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Egress)
            if rule
                == format!(
                    "iifname {tap} ip saddr {} ct state established,related accept",
                    alloc.guest_ip
                ) =>
        {
            Some(SecurityRuleRole::EgressStateful)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Egress)
            if rule == format!("iifname {tap} ip saddr {} drop", alloc.guest_ip) =>
        {
            Some(SecurityRuleRole::EgressDeny)
        }
        (NFT_FWD_CHAIN, TaritdNftRuleKind::Egress)
            if valid_egress_allow_rule(rule, &tap, &alloc.guest_ip) =>
        {
            Some(SecurityRuleRole::EgressAllow)
        }
        _ => None,
    }
}

/// A forward drop of one denied destination. Any canonical CIDR is recognized,
/// so a rule written under an earlier `TARIT_DENY_EGRESS_CIDRS` can still be
/// reclaimed; `validate_complete_forward_policy` requires the current list.
fn valid_denied_guard_rule(rule: &str, tap: &str, guest_ip: &str) -> bool {
    let words = rule.split_whitespace().collect::<Vec<_>>();
    matches!(
        words.as_slice(),
        ["iifname", interface, "ip", "saddr", source, "ip", "daddr", cidr, "drop"]
            if *interface == tap
                && *source == guest_ip
                && parse_ipv4_egress_cidr(cidr, cidr)
                    .ok()
                    .map(nft_ipv4_daddr)
                    .is_some_and(|canonical| canonical == *cidr)
    )
}

fn valid_any_uplink_guard_rule(rule: &str, tap: &str, guest_ip: &str) -> bool {
    let words = rule.split_whitespace().collect::<Vec<_>>();
    matches!(
        words.as_slice(),
        ["iifname", interface, "ip", "saddr", source, "oifname", "!=", uplink, "drop"]
            if *interface == tap
                && *source == guest_ip
                && uplink.starts_with('"')
                && uplink.ends_with('"')
                && uplink.len() > 2
    )
}

fn valid_uplink_guard_rule(rule: &str, tap: &str, guest_ip: &str, uplink: &str) -> bool {
    valid_any_uplink_guard_rule(rule, tap, guest_ip)
        && rule
            .split_whitespace()
            .nth(7)
            .is_some_and(|actual| actual == nft_quote(uplink))
}

/// The guest's NAT rule: masquerade, or SNAT to a named exit's address.
fn valid_masquerade_rule(rule: &str, tap: &str, guest_ip: &str) -> bool {
    let words = rule.split_whitespace().collect::<Vec<_>>();
    let quoted =
        |uplink: &str| uplink.starts_with('"') && uplink.ends_with('"') && uplink.len() > 2;
    match words.as_slice() {
        ["iifname", interface, "ip", "saddr", source, "oifname", uplink, "masquerade"] => {
            *interface == tap && *source == guest_ip && quoted(uplink)
        }
        ["iifname", interface, "ip", "saddr", source, "oifname", uplink, "snat", "to", address] => {
            *interface == tap
                && *source == guest_ip
                && quoted(uplink)
                && address.parse::<std::net::Ipv4Addr>().is_ok()
        }
        _ => false,
    }
}

fn valid_masquerade_rule_for_uplink(rule: &str, tap: &str, guest_ip: &str, uplink: &str) -> bool {
    valid_masquerade_rule(rule, tap, guest_ip)
        && rule
            .split_whitespace()
            .nth(6)
            .is_some_and(|actual| actual == nft_quote(uplink))
}

/// The rule exactly as taritd writes it for this exit.
fn valid_nat_rule_for_exit(
    rule: &str,
    tap: &str,
    guest_ip: &str,
    uplink: &str,
    exit: Option<std::net::Ipv4Addr>,
) -> bool {
    let tail = match exit {
        Some(exit) => format!("snat to {exit}"),
        None => "masquerade".into(),
    };
    valid_masquerade_rule_for_uplink(rule, tap, guest_ip, uplink) && rule.ends_with(&tail)
}

fn valid_egress_allow_rule(rule: &str, tap: &str, guest_ip: &str) -> bool {
    let prefix = format!("iifname {tap} ip saddr {guest_ip} ip daddr ");
    let Some(rest) = rule.strip_prefix(&prefix) else {
        return false;
    };
    let words = rest.split_whitespace().collect::<Vec<_>>();
    let (cidr, tail) = match words.as_slice() {
        [cidr, "accept"] => (*cidr, &[][..]),
        [cidr, proto, "dport", port, "accept"] if matches!(*proto, "tcp" | "udp") => {
            (*cidr, &[*port][..])
        }
        _ => return false,
    };
    parse_ipv4_egress_cidr(cidr, cidr).is_ok()
        && (tail.is_empty() || tail[0].parse::<u16>().is_ok_and(|port| port != 0))
}

#[cfg(test)]
impl NetProvisioner {
    /// A provisioner for tests that use only the exit cache; nothing on the
    /// host is touched.
    pub(crate) fn for_exit_tests() -> Self {
        Self {
            inner: Mutex::new(SlotAllocator::empty()),
            network_transactions: NetworkTransactionLock::default(),
            state_path: std::env::temp_dir().join(format!("tarit-exit-{}.json", Uuid::new_v4())),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        }
    }

    /// The cached exit entry for a VM: `None` when there is none.
    pub(crate) fn desired_exit_entry(&self, vm_id: Uuid) -> Option<Option<std::net::Ipv4Addr>> {
        self.exits.lock().unwrap().get(&vm_id).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn exits(entries: &[(&str, [u8; 4])]) -> BTreeMap<String, std::net::Ipv4Addr> {
        entries
            .iter()
            .map(|(name, ip)| (name.to_string(), std::net::Ipv4Addr::from(*ip)))
            .collect()
    }

    /// The case the address check alone let through: exit `a` renamed to
    /// `b` on the same address. A VM granted `a` must not keep leaving from
    /// that address under a name it was never given.
    #[test]
    fn a_renamed_exit_on_the_same_address_is_unservable() {
        let vm = Uuid::new_v4();
        let ip = std::net::Ipv4Addr::new(192, 0, 2, 10);
        let stored = HashMap::from([(vm, "a".to_string())]);
        let renamed = exits(&[("b", [192, 0, 2, 10])]);
        let found = unservable_exits(&[(vm, Some(ip))], &stored, &renamed);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains(&vm.to_string()) && found[0].contains("\"a\""),
            "{found:?}"
        );

        // Unchanged configuration: nothing to refuse.
        let kept = exits(&[("a", [192, 0, 2, 10])]);
        assert!(unservable_exits(&[(vm, Some(ip))], &stored, &kept).is_empty());
    }

    #[test]
    fn swapped_and_removed_exits_are_unservable_and_the_default_is_not() {
        let (swapped, removed, default, other) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let first = std::net::Ipv4Addr::new(192, 0, 2, 10);
        let gone = std::net::Ipv4Addr::new(192, 0, 2, 99);
        // `a` and `b` traded addresses; `swapped` still leaves from a's old one.
        let configured = exits(&[("a", [192, 0, 2, 11]), ("b", [192, 0, 2, 10])]);
        let stored = HashMap::from([(swapped, "a".to_string()), (other, "b".to_string())]);
        let found = unservable_exits(
            &[
                (swapped, Some(first)),
                (removed, Some(gone)),
                (default, None),
                (other, Some(first)),
            ],
            &stored,
            &configured,
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found
            .iter()
            .any(|line| line.contains(&swapped.to_string()) && line.contains("now 192.0.2.11")));
        assert!(found
            .iter()
            .any(|line| line.contains(&removed.to_string()) && line.contains("192.0.2.99")));
        assert!(!found
            .iter()
            .any(|line| line.contains(&default.to_string()) || line.contains(&other.to_string())));
    }

    static RECOVERY_TEST_SEQUENCE: AtomicUsize = AtomicUsize::new(0);
    pub(super) static RECOVERY_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// A database that agrees with the saved state.
    pub(super) fn saved_as_committed(state_path: &Path) -> HashMap<Uuid, CommittedEgress> {
        load_state(state_path, &HashSet::new())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|entry| {
                let policy = entry.egress?;
                Some((
                    entry.vm_id,
                    CommittedEgress {
                        allowlist: policy.declared.unwrap_or(policy.allowlist),
                        allow_existing: policy.allow_existing,
                    },
                ))
            })
            .collect()
    }

    fn egress(allowlist: &[&str], allow_existing: bool) -> CommittedEgress {
        CommittedEgress {
            allowlist: allowlist.iter().map(|rule| rule.to_string()).collect(),
            allow_existing,
        }
    }

    #[test]
    fn a_restart_adopts_the_committed_egress_policy() {
        let named = &["1.1.1.1:53/udp", "api.example.com:443/tcp"][..];
        // (saved allowlist, saved allow_existing, the names it came from),
        // committed, addresses enforced, whether the saved rules may stay
        type Saved = (
            &'static [&'static str],
            bool,
            Option<&'static [&'static str]>,
        );
        let cases: [(&str, Saved, CommittedEgress, &[&str], bool); 17] = [
            (
                "uncommitted is looser",
                (&["0.0.0.0/0"], false, None),
                egress(&["1.1.1.1"], false),
                &["1.1.1.1"],
                false,
            ),
            (
                "uncommitted is stricter",
                (&[], false, None),
                egress(&["1.1.1.1", "10.0.0.0/8:443"], false),
                &["1.1.1.1", "10.0.0.0/8:443/tcp"],
                false,
            ),
            (
                "only allow_existing was switched on",
                (&["1.1.1.1"], true, None),
                egress(&["1.1.1.1"], false),
                &["1.1.1.1"],
                false,
            ),
            (
                "only allow_existing was switched off",
                (&["1.1.1.1"], false, None),
                egress(&["1.1.1.1"], true),
                &["1.1.1.1"],
                false,
            ),
            (
                "nothing was ever committed",
                (&["1.1.1.1"], false, None),
                CommittedEgress::default(),
                &[],
                false,
            ),
            (
                "the same policy, written differently",
                (&["1.1.1.1", "10.0.0.0/8:443/tcp"], true, None),
                egress(&["10.0.0.0/8:443", "1.1.1.1"], true),
                &["1.1.1.1", "10.0.0.0/8:443/tcp"],
                true,
            ),
            (
                "the same names",
                (
                    &["1.1.1.1:53/udp", "203.0.113.7:443/tcp"],
                    false,
                    Some(named),
                ),
                egress(named, false),
                &["1.1.1.1:53/udp", "203.0.113.7:443/tcp"],
                true,
            ),
            (
                "addresses of another name",
                (
                    &["1.1.1.1:53/udp", "203.0.113.7:443/tcp"],
                    false,
                    Some(&["1.1.1.1:53/udp", "other.example.com:443/tcp"]),
                ),
                egress(named, false),
                &["1.1.1.1:53/udp"],
                false,
            ),
            (
                "names, saved by a release that did not record them",
                (&["1.1.1.1:53/udp", "8.8.4.4:443/tcp"], false, None),
                egress(named, false),
                &["1.1.1.1:53/udp", "8.8.4.4:443/tcp"],
                true,
            ),
            (
                "the same release, but an address rule is missing",
                (&["8.8.4.4:443/tcp"], false, None),
                egress(named, false),
                &["1.1.1.1:53/udp"],
                false,
            ),
            (
                "the same release, but a port that no name has",
                (&["1.1.1.1:53/udp", "8.8.4.4:22/tcp"], false, None),
                egress(named, false),
                &["1.1.1.1:53/udp"],
                false,
            ),
            (
                "the same release, but a range",
                (&["1.1.1.1:53/udp", "8.8.4.0/24:443/tcp"], false, None),
                egress(named, false),
                &["1.1.1.1:53/udp"],
                false,
            ),
            (
                "the same release, but an address no name may open",
                (&["1.1.1.1:53/udp", "10.0.0.1:443/tcp"], false, None),
                egress(named, false),
                &["1.1.1.1:53/udp"],
                false,
            ),
            (
                "the same release, but allow_existing",
                (&["1.1.1.1:53/udp", "8.8.4.4:443/tcp"], true, None),
                egress(named, false),
                &["1.1.1.1:53/udp", "8.8.4.4:443/tcp"],
                false,
            ),
            (
                "names replaced a policy of addresses, which looks like an answer",
                (
                    &["1.1.1.1:53/udp", "8.8.4.4:443/tcp"],
                    false,
                    Some(&["1.1.1.1:53/udp", "8.8.4.4:443/tcp"]),
                ),
                egress(named, false),
                &["1.1.1.1:53/udp"],
                false,
            ),
            (
                "names were added to a policy of addresses",
                (
                    &["1.1.1.1:53/udp", "203.0.113.7:443/tcp"],
                    false,
                    Some(named),
                ),
                egress(&["1.1.1.1:53/udp"], false),
                &["1.1.1.1:53/udp"],
                false,
            ),
            (
                "the same names but not allow_existing",
                (
                    &["1.1.1.1:53/udp", "203.0.113.7:443/tcp"],
                    true,
                    Some(named),
                ),
                egress(named, false),
                &["1.1.1.1:53/udp", "203.0.113.7:443/tcp"],
                false,
            ),
        ];
        for (name, (allowlist, allow_existing, declared), committed, enforced, stays) in cases {
            let vm_id = Uuid::new_v4();
            let exit = Some(std::net::Ipv4Addr::new(192, 0, 2, 9));
            let saved = EgressPolicy {
                allowlist: allowlist.iter().map(|rule| rule.to_string()).collect(),
                allow_existing,
                exit,
                declared: declared.map(|rules| rules.iter().map(|r| r.to_string()).collect()),
            };
            assert_eq!(committed.is_saved_as(&saved), stays, "{name}");
            let mut allocator = SlotAllocator::empty();
            let alloc = allocator.allocate(vm_id).unwrap();
            allocator.replace_egress_policy(&alloc, saved).unwrap();
            let database = HashMap::from([(vm_id, committed.clone())]);
            allocator.adopt_committed_egress(&HashSet::from([vm_id]), &database);
            let policy = allocator.egress_policy_for(&alloc).unwrap();
            assert_eq!(policy.allowlist, enforced, "{name}");
            assert_eq!(policy.allow_existing, committed.allow_existing, "{name}");
            assert_eq!(policy.exit, exit, "{name}");
            // Another restart finds nothing left to correct.
            assert!(committed.is_saved_as(&policy), "{name}");
        }
    }

    #[test]
    fn an_invalid_committed_policy_blocks_only_its_own_vm() {
        let mut too_many = vec!["1.1.1.1"; MAX_EGRESS_RULES];
        too_many.push("example.com:443");
        for rules in [
            &["1.1.1.1", "10.0.0.0/99"][..],
            &["1.1.1.1", "example.com:0"],
            &["example.com:443", "10.0.0.0/99"],
            &too_many,
        ] {
            let mut allocator = SlotAllocator::empty();
            let ids = [Uuid::new_v4(), Uuid::new_v4()];
            let [broken, healthy] = ids.map(|id| allocator.allocate(id).unwrap());
            for alloc in [&broken, &healthy] {
                let saved = EgressPolicy {
                    allowlist: vec!["0.0.0.0/0".into()],
                    allow_existing: true,
                    ..EgressPolicy::default()
                };
                allocator.replace_egress_policy(alloc, saved).unwrap();
            }
            let committed = HashMap::from([
                (ids[0], egress(rules, true)),
                (ids[1], egress(&["0.0.0.0/0"], true)),
            ]);
            assert!(!committed[&ids[0]].is_valid() && committed[&ids[1]].is_valid());
            // The policy of a VM that is not live is left for its cleanup.
            allocator.adopt_committed_egress(&HashSet::new(), &committed);
            let policy = allocator.egress_policy_for(&broken).unwrap();
            assert_eq!(policy.allowlist, ["0.0.0.0/0"]);

            allocator.adopt_committed_egress(&HashSet::from(ids), &committed);
            let blocked = allocator.egress_policy_for(&broken).unwrap();
            assert_eq!(blocked, EgressPolicy::default(), "{rules:?}");
            let policy = allocator.egress_policy_for(&healthy).unwrap();
            assert_eq!(policy.allowlist, ["0.0.0.0/0"]);
            assert!(policy.allow_existing);

            // Saved without a policy: recovery still refuses it.
            allocator.egress_by_vm.insert(ids[0], None);
            allocator.adopt_committed_egress(&HashSet::from(ids), &committed);
            assert!(allocator.egress_policy_for(&broken).is_err());
        }
    }

    #[test]
    fn the_declared_policy_is_optional_in_saved_state() {
        // As v0.2.2 writes it.
        let old = r#"{"allowlist":["1.1.1.1"],"allow_existing":false}"#;
        let policy: EgressPolicy = serde_json::from_str(old).unwrap();
        assert_eq!(policy.declared, None);
        assert_eq!(serde_json::to_string(&policy).unwrap(), old);
    }

    #[test]
    fn alloc_addressing_is_a_slash30() {
        let a = NetAlloc::for_idx(0);
        assert_eq!(a.host_ip, "172.16.0.1");
        assert_eq!(a.guest_ip, "172.16.0.2");
        assert_eq!(a.tap, "insta0");
        let b = NetAlloc::for_idx(1);
        assert_eq!(b.host_ip, "172.16.0.5");
        assert_eq!(b.guest_ip, "172.16.0.6");
        // 64 slots per third-octet block: idx 64 rolls to 172.16.1.x.
        let c = NetAlloc::for_idx(64);
        assert_eq!(c.host_ip, "172.16.1.1");
        let last = NetAlloc::for_idx(NET_POOL_SLOTS - 1);
        assert_eq!(last.host_ip, "172.16.255.253");
        assert_eq!(last.guest_ip, "172.16.255.254");
    }

    #[test]
    fn ip_cmdline_has_guest_gateway_and_mask() {
        let a = NetAlloc::for_idx(2);
        let c = a.ip_cmdline();
        assert!(c.starts_with("ip=172.16.0.10::172.16.0.9:255.255.255.252"));
        assert!(c.ends_with("eth0:off"));
    }

    #[test]
    fn traffic_control_argv_programs_vm_ingress_and_egress_in_correct_directions() {
        let alloc = NetAlloc::for_idx(7);
        let argv = traffic_control_argv(
            &alloc,
            &VmNetQuotaConfig {
                ingress_bps_max: Some(1_000_000),
                egress_bps_max: Some(2_000_000),
            },
        );
        assert_eq!(
            argv[0],
            vec![
                "tc",
                "qdisc",
                "replace",
                "dev",
                alloc.tap.as_str(),
                "root",
                "tbf",
                "rate",
                "1000000bps",
                "burst",
                "16384b",
                "latency",
                "50ms"
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
        );
        assert_eq!(
            argv[1],
            vec![
                "tc",
                "qdisc",
                "replace",
                "dev",
                alloc.tap.as_str(),
                "handle",
                "ffff:",
                "ingress"
            ]
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
        );
        assert!(argv[2].iter().any(|part| part == "2000000bps"));
        assert_eq!(argv[0][5], "root");
        assert_eq!(argv[1][5], "handle");
        assert_eq!(argv[2][5], "parent");
        assert!(
            traffic_control_argv(&alloc, &VmNetQuotaConfig::default()).is_empty(),
            "disabled shaping must not add qdiscs"
        );
    }

    #[test]
    fn recovered_traffic_control_removes_disabled_quotas() {
        let alloc = NetAlloc::for_idx(7);
        let cleanup = obsolete_traffic_control_argv(
            &alloc,
            &VmNetQuotaConfig::default(),
            "qdisc tbf 1: root\nqdisc ingress ffff: parent ffff:fff1",
        );
        assert_eq!(
            cleanup,
            vec![
                argv(&["tc", "qdisc", "del", "dev", &alloc.tap, "root"]),
                argv(&["tc", "qdisc", "del", "dev", &alloc.tap, "ingress"]),
            ]
        );
        assert!(validate_traffic_control_output(
            &VmNetQuotaConfig::default(),
            "qdisc tbf 1: root\nqdisc ingress ffff: parent ffff:fff1",
            "filter parent ffff: police rate 2Mbit",
        )
        .is_err());
        assert!(validate_traffic_control_output(
            &VmNetQuotaConfig::default(),
            "qdisc noqueue 0: root",
            ""
        )
        .is_ok());
    }

    #[test]
    fn jailed_tap_creation_uses_unique_identity_atomically() {
        let alloc = NetAlloc::for_idx(9);
        assert_eq!(
            tap_provision_argv(&alloc, "eth0", Some((20_009, 30_009)), &[])[0],
            argv(&[
                "ip", "tuntap", "add", "dev", &alloc.tap, "mode", "tap", "user", "20009", "group",
                "30009",
            ])
        );
    }

    #[test]
    fn recovered_tap_plan_never_uses_invalid_owner_set_command() {
        let alloc = NetAlloc::for_idx(9);
        let plan = recovered_tap_reconcile_argv(&alloc, "eth0", &denied_egress_destinations(&[]));
        let invalid_prefix = argv(&["ip", "tuntap", "set"]);
        assert!(!plan
            .iter()
            .any(|command| command.starts_with(&invalid_prefix)));
    }

    #[test]
    fn recovered_tap_owner_requires_exact_uid_and_gid() {
        let listing = r#"[{"ifname":"insta8","flags":["tap","persist"],"user":20008,"group":30008},{"ifname":"insta9","flags":["tap","persist"],"user":20009,"group":30009}]"#;
        assert_eq!(
            parse_tap_owner(listing, "insta9").unwrap(),
            Some((20_009, 30_009))
        );
        assert_eq!(parse_tap_owner(listing, "insta7").unwrap(), None);
        assert_eq!(
            parse_tap_owner(
                r#"[{"ifname":"insta9","flags":["tap","persist"],"user":20009}]"#,
                "insta9"
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn recovered_traffic_control_validation_requires_both_directions() {
        let quota = VmNetQuotaConfig {
            ingress_bps_max: Some(1_000_000),
            egress_bps_max: Some(2_000_000),
        };
        assert!(validate_traffic_control_output(
            &quota,
            "qdisc tbf 1: root\nqdisc ingress ffff: parent ffff:fff1",
            "filter parent ffff: police rate 2Mbit",
        )
        .is_ok());
        assert!(validate_traffic_control_output(
            &quota,
            "qdisc ingress ffff: parent ffff:fff1",
            "filter parent ffff: police rate 2Mbit",
        )
        .is_err());
        assert!(validate_traffic_control_output(&quota, "qdisc tbf 1: root", "",).is_err());
    }

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_string()).collect()
    }

    fn complete_policy_listings(
        alloc: &NetAlloc,
        policy: &EgressPolicy,
    ) -> (String, String, String) {
        let tap = nft_quote(&alloc.tap);
        let nat = format!(
            "iifname {tap} ip saddr {} oifname \"eth0\" masquerade comment {} # handle 0",
            alloc.guest_ip,
            nft_quote(&nft_comment(alloc))
        );
        let forward = [
            format!(
                "iifname {tap} ip saddr != {} counter drop comment {} # handle 1",
                alloc.guest_ip,
                nft_quote(&guard_comment(alloc))
            ),
            format!(
                "iifname {tap} ip saddr {} ip daddr 172.16.0.0/16 drop comment {} # handle 2",
                alloc.guest_ip,
                nft_quote(&guard_comment(alloc))
            ),
            format!(
                "iifname {tap} ip saddr {} ip daddr 169.254.0.0/16 drop comment {} # handle 3",
                alloc.guest_ip,
                nft_quote(&guard_comment(alloc))
            ),
            format!(
                "iifname {tap} ip saddr {} oifname != \"eth0\" drop comment {} # handle 4",
                alloc.guest_ip,
                nft_quote(&guard_comment(alloc))
            ),
        ]
        .into_iter()
        .chain(
            FORWARD_INBOUND_MATCHES
                .iter()
                .enumerate()
                .map(|(index, matcher)| {
                    format!(
                        "oifname {tap} {matcher} drop comment {} # handle {}",
                        nft_quote(&guard_comment(alloc)),
                        index + 5
                    )
                }),
        )
        .chain(
            egress_policy_argv(alloc, &policy.allowlist, policy.allow_existing)
                .unwrap()
                .into_iter()
                .enumerate()
                .map(|(index, rule)| format!("{} # handle {}", rule[6..].join(" "), index + 9)),
        )
        .collect::<Vec<_>>()
        .join("\n");
        let input = [
            format!(
                "iifname {tap} ip saddr != {} counter drop comment {} # handle 11",
                alloc.guest_ip,
                nft_quote(&input_comment(alloc))
            ),
            format!(
                "iifname {tap} ct state established,related accept comment {} # handle 12",
                nft_quote(&input_comment(alloc))
            ),
            format!(
                "iifname {tap} drop comment {} # handle 13",
                nft_quote(&input_comment(alloc))
            ),
        ]
        .join("\n");
        (nat, forward, input)
    }

    #[test]
    fn nft_string_quotes_are_escaped() {
        assert_eq!(
            nft_quote("uplink\"; flush ruleset"),
            "\"uplink\\\"; flush ruleset\""
        );
        assert_eq!(nft_quote(r"uplink\name"), r#""uplink\\name""#);
    }

    #[test]
    fn host_base_policy_creates_forward_and_input_chains() {
        assert_eq!(
            host_nft_base_argv(),
            vec![
                argv(&["sysctl", "-qw", "net.ipv4.ip_forward=1"]),
                argv(&["nft", "add", "table", "ip", "taritd_nat"]),
                argv(&[
                    "nft",
                    "add",
                    "chain",
                    "ip",
                    "taritd_nat",
                    "post",
                    "{ type nat hook postrouting priority 100 ; policy accept ; }",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "chain",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "{ type filter hook forward priority 0 ; policy accept ; }",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "chain",
                    "ip",
                    "taritd_nat",
                    "vm_input",
                    "{ type filter hook input priority 0 ; policy accept ; }",
                ]),
            ]
        );
    }

    #[test]
    fn existing_base_chains_must_match_the_expected_nft_topology() {
        let valid = r#"{
          "nftables": [{
            "chain": {
              "family": "ip",
              "table": "taritd_nat",
              "name": "vm_egress",
              "type": "filter",
              "hook": "forward",
              "prio": 0,
              "policy": "accept"
            }
          }]
        }"#;
        assert!(validate_nft_base_chain_topology_json(NFT_FWD_CHAIN, valid).is_ok());

        let wrong_hook = valid.replace("\"forward\"", "\"input\"");
        assert!(validate_nft_base_chain_topology_json(NFT_FWD_CHAIN, &wrong_hook).is_err());
        let unhooked = valid.replace("\"hook\": \"forward\",", "");
        assert!(validate_nft_base_chain_topology_json(NFT_FWD_CHAIN, &unhooked).is_err());
    }

    #[test]
    fn base_setup_preserves_untagged_operator_masquerade_rules() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-operator-masquerade-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:-j link show") echo '[]' ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  "nft:-a list chain ip taritd_nat post") echo 'ip saddr 172.16.0.0/16 oifname "eth0" masquerade comment "operator NAT" # handle 99' ;;
esac
"#;
        for name in ["nft", "sysctl"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        let result = ensure_host_networking();
        if let Some(ref path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");

        result.unwrap();
        let commands = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(
            !commands.contains("nft delete rule ip taritd_nat post handle 99"),
            "{commands}"
        );
    }

    #[test]
    fn input_default_deny_uses_bare_drop_and_rejects_legacy_ip_drop() {
        let alloc = NetAlloc::for_idx(0);
        let comment = nft_quote(&input_comment(&alloc));
        let expected = argv(&[
            "nft",
            "add",
            "rule",
            "ip",
            "taritd_nat",
            "vm_input",
            "iifname",
            "\"insta0\"",
            "drop",
            "comment",
            &comment,
        ]);
        for (kind, plan) in [
            (
                "provision",
                tap_provision_argv(&alloc, "eth0", None, &denied_egress_destinations(&[])),
            ),
            (
                "reconcile",
                recovered_tap_reconcile_argv(&alloc, "eth0", &denied_egress_destinations(&[])),
            ),
        ] {
            let input_rules = plan
                .into_iter()
                .filter(|rule| rule.get(5).is_some_and(|chain| chain == NFT_INPUT_CHAIN))
                .collect::<Vec<_>>();
            assert!(
                input_rules.contains(&expected),
                "{kind} input default deny must compile as: {expected:?}\nactual rules: {input_rules:?}"
            );
        }

        let listing = format!(
            concat!(
                "iifname \"insta0\" ip saddr != 172.16.0.2 counter drop comment {0} # handle 1\n",
                "iifname \"insta0\" ct state established,related accept comment {0} # handle 2\n",
                "iifname \"insta0\" drop comment {0} # handle 3"
            ),
            comment
        );
        assert!(validate_taritd_security_chain(NFT_INPUT_CHAIN, &listing).is_ok());
        let legacy = listing.replace("iifname \"insta0\" drop", "iifname \"insta0\" ip drop");
        assert!(validate_taritd_security_chain(NFT_INPUT_CHAIN, &legacy).is_err());
    }

    #[test]
    fn ingress_table_is_built_in_one_nft_transaction() {
        let alloc = NetAlloc::for_idx(0);
        let denied = denied_egress_destinations(&["10.1.0.0/16".parse().unwrap()]);
        for plan in [
            tap_provision_argv(&alloc, "eth0", None, &denied),
            recovered_tap_reconcile_argv(&alloc, "eth0", &denied),
        ] {
            let netdev = plan
                .iter()
                .filter(|argv| argv.get(3).is_some_and(|family| family == "netdev"))
                .map(|argv| argv[1..].join(" ") + "\n")
                .collect::<String>();
            let steps = tap_plan_steps(&plan);
            let transactions = steps
                .iter()
                .filter_map(|step| match step {
                    TapPlanStep::NftTransaction(script) => Some(script.clone()),
                    TapPlanStep::Command(_) => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(transactions, vec![netdev]);
            assert!(transactions[0].starts_with("add table netdev taritd_ingress_0\n"));
            assert!(steps.iter().all(|step| match step {
                TapPlanStep::Command(argv) => argv.get(3).is_none_or(|family| family != "netdev"),
                TapPlanStep::NftTransaction(_) => true,
            }));
            // Every other command keeps its place: the TAP and its sysctls
            // before the table, the address and IP rules after it.
            let position = steps
                .iter()
                .position(|step| matches!(step, TapPlanStep::NftTransaction(_)))
                .unwrap();
            assert!(steps[..position].iter().all(|step| matches!(
                step,
                TapPlanStep::Command(argv) if argv[0] != "nft"
            )));
            assert!(matches!(
                &steps[position + 1],
                TapPlanStep::Command(argv) if argv[..3] == ["ip", "addr", "add"] || argv[..3] == ["ip", "addr", "replace"]
            ));
        }
    }

    #[test]
    fn a_vm_on_an_exit_has_one_snat_rule_to_that_address() {
        let alloc = NetAlloc::for_idx(2);
        let exit: std::net::Ipv4Addr = "203.0.113.7".parse().unwrap();
        let rule = masquerade_nft_argv(&alloc, "eth0", Some(exit));
        assert_eq!(
            rule[6..rule.len() - 2].join(" "),
            "iifname \"insta2\" ip saddr 172.16.0.10 oifname \"eth0\" snat to 203.0.113.7"
        );
        let listing = |rule: &[String]| {
            format!(
                "{} comment {} # handle 9",
                rule[6..rule.len() - 2].join(" "),
                rule[rule.len() - 1]
            )
        };
        let snat = listing(&rule);
        let masquerade = listing(&masquerade_nft_argv(&alloc, "eth0", None));
        validate_complete_masquerade_policy(&alloc, "eth0", Some(exit), &snat).unwrap();
        validate_complete_masquerade_policy(&alloc, "eth0", None, &masquerade).unwrap();
        // The rule must be the one for the VM's exit, not another.
        assert!(validate_complete_masquerade_policy(&alloc, "eth0", None, &snat).is_err());
        assert!(
            validate_complete_masquerade_policy(&alloc, "eth0", Some(exit), &masquerade).is_err()
        );
        let other = listing(&masquerade_nft_argv(
            &alloc,
            "eth0",
            Some("203.0.113.8".parse().unwrap()),
        ));
        assert!(validate_complete_masquerade_policy(&alloc, "eth0", Some(exit), &other).is_err());
        validate_taritd_nat_chain(&snat).unwrap();
    }

    #[test]
    fn a_vm_whose_exit_is_gone_gets_no_network_until_it_has_one() {
        let provisioner = NetProvisioner {
            inner: Mutex::new(SlotAllocator::empty()),
            network_transactions: NetworkTransactionLock::default(),
            state_path: std::env::temp_dir().join(format!("tarit-exit-{}.json", Uuid::new_v4())),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };
        let vm = Uuid::new_v4();
        let exit: std::net::Ipv4Addr = "203.0.113.7".parse().unwrap();
        assert_eq!(provisioner.desired_exit(vm).unwrap(), None);
        provisioner.set_desired_exit(vm, Some(exit));
        assert_eq!(provisioner.desired_exit(vm).unwrap(), Some(exit));
        provisioner.block_exit(vm);
        assert!(matches!(
            provisioner.desired_exit(vm),
            Err(OrchError::Conflict(_))
        ));
        // Provisioning refuses before it allocates anything.
        assert!(provisioner
            .provision_with_owner_and_policy(vm, None, &[], &[], false)
            .is_err());
        assert!(provisioner.inner.lock().unwrap().by_vm.is_empty());
        provisioner.set_desired_exit(vm, Some(exit));
        assert_eq!(provisioner.desired_exit(vm).unwrap(), Some(exit));
        provisioner.set_desired_exit(vm, None);
        assert_eq!(provisioner.desired_exit(vm).unwrap(), None);
    }

    #[test]
    fn uplink_addresses_come_from_ip_json() {
        let listing = r#"[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.72","prefixlen":24},{"family":"inet6","local":"fe80::1"},{"family":"inet","local":"203.0.113.7","prefixlen":32}]}]"#;
        let held = uplink_addresses(listing).unwrap();
        assert_eq!(
            held,
            [
                "192.0.2.72".parse::<std::net::Ipv4Addr>().unwrap(),
                "203.0.113.7".parse().unwrap()
            ]
        );
    }

    #[test]
    fn tap_provision_plan_hardens_before_link_is_up() {
        let alloc = NetAlloc::for_idx(0);
        let denied = denied_egress_destinations(&["10.1.0.0/16".parse().unwrap()]);
        let plan = tap_provision_argv(&alloc, "eth0", None, &denied);
        let ingress_rule = |words: &[&str]| {
            let mut rule = argv(&[
                "nft",
                "add",
                "rule",
                "netdev",
                "taritd_ingress_0",
                "ingress",
            ]);
            rule.extend(argv(words));
            rule.extend(argv(&[
                "comment",
                "\"taritd-ingress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
            ]));
            rule
        };
        // Destination drops sit in the TAP's ingress hook, which runs before
        // prerouting, so they see the address the guest chose before any DNAT.
        let ingress = plan
            .iter()
            .filter(|rule| rule.get(3).is_some_and(|family| family == "netdev"))
            .filter(|rule| rule.get(2).is_some_and(|verb| verb == "rule"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            ingress,
            vec![
                ingress_rule(&["ether", "type", "arp", "accept"]),
                ingress_rule(&["ip", "saddr", "!=", "172.16.0.2", "counter", "drop"]),
                ingress_rule(&["ip", "daddr", "172.16.0.1", "accept"]),
                ingress_rule(&["ip", "daddr", "10.1.0.0/16", "drop"]),
                ingress_rule(&["ip", "daddr", "168.63.129.16", "drop"]),
                ingress_rule(&["ip", "daddr", "169.254.0.0/16", "drop"]),
                ingress_rule(&["ip", "daddr", "172.16.0.0/16", "drop"]),
                ingress_rule(&["ether", "type", "ip", "accept"]),
            ]
        );
        // Everything else, in order, with the destination rules checked above
        // left out.
        let plan = plan
            .into_iter()
            .filter(|rule| {
                !ingress
                    .iter()
                    .any(|ingress| ingress == rule && rule[6] == "ip")
            })
            .collect::<Vec<_>>();
        assert_eq!(
            plan,
            vec![
                argv(&["ip", "tuntap", "add", "dev", "insta0", "mode", "tap"]),
                argv(&["sysctl", "-qw", "net.ipv6.conf.insta0.disable_ipv6=1",]),
                argv(&["sysctl", "-qw", "net.ipv6.conf.insta0.forwarding=0"]),
                argv(&["sysctl", "-qw", "net.ipv6.conf.insta0.accept_ra=0"]),
                argv(&["sysctl", "-qw", "net.ipv6.conf.insta0.autoconf=0"]),
                argv(&["sysctl", "-qw", "net.ipv6.conf.insta0.accept_redirects=0",]),
                argv(&["sysctl", "-qw", "net.ipv4.conf.insta0.rp_filter=1"]),
                argv(&["nft", "add", "table", "netdev", "taritd_ingress_0"]),
                argv(&[
                    "nft",
                    "add",
                    "chain",
                    "netdev",
                    "taritd_ingress_0",
                    "ingress",
                    "{ type filter hook ingress device insta0 priority filter ; policy drop ; }",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "netdev",
                    "taritd_ingress_0",
                    "ingress",
                    "ether",
                    "type",
                    "arp",
                    "accept",
                    "comment",
                    "\"taritd-ingress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "netdev",
                    "taritd_ingress_0",
                    "ingress",
                    "ether",
                    "type",
                    "ip",
                    "accept",
                    "comment",
                    "\"taritd-ingress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&["ip", "addr", "add", "172.16.0.1/30", "dev", "insta0",]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "!=",
                    "172.16.0.2",
                    "counter",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "172.16.0.0/16",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "169.254.0.0/16",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "10.1.0.0/16",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "168.63.129.16",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "oifname",
                    "!=",
                    "\"eth0\"",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "state",
                    "new",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "state",
                    "invalid",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "state",
                    "untracked",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "direction",
                    "original",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_input",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "!=",
                    "172.16.0.2",
                    "counter",
                    "drop",
                    "comment",
                    "\"taritd-input slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_input",
                    "iifname",
                    "\"insta0\"",
                    "ct",
                    "state",
                    "established,related",
                    "accept",
                    "comment",
                    "\"taritd-input slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                // Only a socket taritd marked as an egress-proxy listener
                // can take a new connection from the guest.
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_input",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "172.16.0.1",
                    "tcp",
                    "dport",
                    "443",
                    "socket",
                    "mark",
                    "0x54415249",
                    "accept",
                    "comment",
                    "\"taritd-input slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_input",
                    "iifname",
                    "\"insta0\"",
                    "drop",
                    "comment",
                    "\"taritd-input slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
            ]
        );
    }

    #[test]
    fn the_input_chain_accepts_one_egress_proxy_rule_between_return_accept_and_deny() {
        let alloc = NetAlloc::for_idx(3);
        let tag = |line: &str| {
            format!(
                "{line} comment \"taritd-input slot=3 vm=00000000-0000-0000-0000-000000000000 tap=insta3\""
            )
        };
        let source =
            tag("iifname \"insta3\" ip saddr != 172.16.0.14 counter packets 0 bytes 0 drop");
        let stateful = tag("iifname \"insta3\" ct state established,related accept");
        let proxy = tag(
            "iifname \"insta3\" ip saddr 172.16.0.14 ip daddr 172.16.0.13 tcp dport 443 socket mark 0x54415249 accept",
        );
        let deny = tag("iifname \"insta3\" drop");
        let listing = |rules: &[&str]| rules.join("\n");
        // A TAP from before the egress proxy, and one with it.
        validate_complete_input_policy(&alloc, &listing(&[&source, &stateful, &deny])).unwrap();
        validate_complete_input_policy(&alloc, &listing(&[&source, &stateful, &proxy, &deny]))
            .unwrap();
        validate_taritd_security_chain(
            NFT_INPUT_CHAIN,
            &listing(&[&source, &stateful, &proxy, &deny]),
        )
        .unwrap();
        // After the default deny it would never match; twice is not a shape
        // taritd writes.
        assert!(validate_complete_input_policy(
            &alloc,
            &listing(&[&source, &stateful, &deny, &proxy])
        )
        .is_err());
        assert!(validate_taritd_security_chain(
            NFT_INPUT_CHAIN,
            &listing(&[&source, &stateful, &deny, &proxy])
        )
        .is_err());
        assert!(validate_complete_input_policy(
            &alloc,
            &listing(&[&source, &stateful, &proxy, &proxy, &deny])
        )
        .is_err());
        // The same accept without the socket mark, or toward another port,
        // is not a rule taritd recognizes.
        for forged in [
            tag("iifname \"insta3\" ip saddr 172.16.0.14 ip daddr 172.16.0.13 tcp dport 443 accept"),
            tag(
                "iifname \"insta3\" ip saddr 172.16.0.14 ip daddr 172.16.0.13 tcp dport 22 socket mark 0x54415249 accept",
            ),
        ] {
            assert!(validate_taritd_security_chain(
                NFT_INPUT_CHAIN,
                &listing(&[&source, &stateful, &forged, &deny])
            )
            .is_err());
        }
    }

    #[test]
    fn recovery_quarantine_script_covers_all_recovered_taps_atomically() {
        let first = NetAlloc::for_idx(7);
        let second = NetAlloc::for_idx(8);
        assert_eq!(
            recovery_quarantine_script(&[first.clone(), second.clone()]),
            format!(
                concat!(
                    "insert rule ip taritd_nat vm_egress iifname \"insta7\" drop comment ",
                    "\"taritd-recovery-quarantine slot=7 vm={} tap=insta7\"\n",
                    "insert rule ip taritd_nat vm_input iifname \"insta7\" drop comment ",
                    "\"taritd-recovery-quarantine slot=7 vm={} tap=insta7\"\n",
                    "insert rule ip taritd_nat vm_egress iifname \"insta8\" drop comment ",
                    "\"taritd-recovery-quarantine slot=8 vm={} tap=insta8\"\n",
                    "insert rule ip taritd_nat vm_input iifname \"insta8\" drop comment ",
                    "\"taritd-recovery-quarantine slot=8 vm={} tap=insta8\"\n"
                ),
                first.vm_id, first.vm_id, second.vm_id, second.vm_id,
            )
        );
    }

    #[test]
    fn stale_recovery_rule_selection_removes_prior_owner_but_keeps_quarantine() {
        let recovered = NetAlloc::for_idx(7);
        let prior_owner = Uuid::new_v4();
        for line in [
            format!(
                "ip saddr 172.16.0.30 masquerade comment \"taritd slot=7 vm={prior_owner} tap=insta7\""
            ),
            format!(
                "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm={prior_owner} tap=insta7\""
            ),
            format!(
                "iifname \"insta7\" drop comment \"taritd-input slot=7 vm={prior_owner} tap=insta7\""
            ),
        ] {
            assert!(is_stale_recovery_rule_for_alloc(&line, &recovered), "{line}");
        }
        assert!(!is_stale_recovery_rule_for_alloc(
            &format!(
                "iifname \"insta7\" drop comment \"{}\"",
                recovery_quarantine_comment(&recovered)
            ),
            &recovered,
        ));
        assert!(!is_stale_recovery_rule_for_alloc(
            "iifname \"insta7\" drop comment \"operator rule\"",
            &recovered,
        ));
        assert!(!is_stale_recovery_rule_for_alloc(
            &format!(
                "iifname \"insta7\" drop comment \"operator note: taritd slot=7 vm={prior_owner} tap=insta7\""
            ),
            &recovered,
        ));
        assert!(!is_stale_recovery_rule_for_alloc(
            &format!(
                "iifname \"insta7\" drop comment \"taritd-guard slot=7 vm={prior_owner} tap=insta8\""
            ),
            &recovered,
        ));
        let unknown_current_owner_shape = format!(
            "iifname \"insta7\" ip saddr {} ip daddr 198.18.0.1 drop comment \"{}\"",
            recovered.guest_ip,
            egress_comment(&recovered)
        );
        assert!(is_stale_recovery_rule_for_alloc(
            &unknown_current_owner_shape,
            &recovered,
        ));
        assert!(
            !is_recognized_taritd_rule(NFT_FWD_CHAIN, &unknown_current_owner_shape),
            "unknown current-owner shapes must be retained so closed-chain validation blocks recovery"
        );
    }

    #[test]
    fn egress_cleanup_requires_an_exact_managed_comment() {
        let alloc = NetAlloc::for_idx(7);
        assert!(is_egress_nft_rule_for_alloc(
            &format!(
                "iifname \"insta7\" ip drop comment \"{}\"",
                egress_comment(&alloc)
            ),
            &alloc,
        ));
        assert!(!is_egress_nft_rule_for_alloc(
            &format!(
                "iifname \"insta7\" ip drop comment \"operator note: {}\"",
                egress_comment(&alloc)
            ),
            &alloc,
        ));
    }

    #[test]
    fn forward_egress_guards_precede_broad_guest_allowlists() {
        let alloc = NetAlloc::for_idx(0);
        let mut forward_rules =
            tap_provision_argv(&alloc, "eth0", None, &denied_egress_destinations(&[]))
                .into_iter()
                .filter(|rule| rule.get(5).is_some_and(|chain| chain == NFT_FWD_CHAIN))
                .collect::<Vec<_>>();
        forward_rules.extend(
            egress_policy_argv(
                &alloc,
                &["0.0.0.0/0".to_string(), "172.16.0.0/16".to_string()],
                true,
            )
            .unwrap(),
        );

        assert_eq!(
            forward_rules,
            vec![
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "!=",
                    "172.16.0.2",
                    "counter",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "172.16.0.0/16",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "169.254.0.0/16",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "168.63.129.16",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "oifname",
                    "!=",
                    "\"eth0\"",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "state",
                    "new",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "state",
                    "invalid",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "state",
                    "untracked",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "oifname",
                    "\"insta0\"",
                    "ct",
                    "direction",
                    "original",
                    "drop",
                    "comment",
                    "\"taritd-guard slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ct",
                    "state",
                    "established,related",
                    "accept",
                    "comment",
                    "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "0.0.0.0/0",
                    "accept",
                    "comment",
                    "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "172.16.0.0/16",
                    "accept",
                    "comment",
                    "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "drop",
                    "comment",
                    "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
            ]
        );
    }

    #[test]
    fn forged_source_guard_counts_before_dropping() {
        let alloc = NetAlloc::for_idx(0);
        let source_guard =
            tap_provision_argv(&alloc, "eth0", None, &denied_egress_destinations(&[]))
                .into_iter()
                .find(|argv| {
                    argv.get(5).is_some_and(|chain| chain == NFT_FWD_CHAIN)
                        && argv
                            .windows(3)
                            .any(|window| window == ["ip", "saddr", "!="])
                })
                .unwrap();
        assert!(
            source_guard
                .windows(2)
                .any(|window| window == ["counter", "drop"]),
            "{source_guard:?}"
        );
    }

    #[test]
    fn broad_guest_policy_remains_bound_to_its_own_tap_and_source() {
        let guest_a = NetAlloc::for_idx(0);
        let guest_b = NetAlloc::for_idx(1);
        let policy_a = egress_policy_argv(&guest_a, &["0.0.0.0/0".to_string()], false).unwrap();
        let policy_b = egress_policy_argv(&guest_b, &["0.0.0.0/0".to_string()], false).unwrap();

        assert_eq!(
            policy_a[0],
            argv(&[
                "nft",
                "add",
                "rule",
                "ip",
                "taritd_nat",
                "vm_egress",
                "iifname",
                "\"insta0\"",
                "ip",
                "saddr",
                "172.16.0.2",
                "ip",
                "daddr",
                "0.0.0.0/0",
                "accept",
                "comment",
                "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
            ])
        );
        assert_eq!(
            policy_b[0],
            argv(&[
                "nft",
                "add",
                "rule",
                "ip",
                "taritd_nat",
                "vm_egress",
                "iifname",
                "\"insta1\"",
                "ip",
                "saddr",
                "172.16.0.6",
                "ip",
                "daddr",
                "0.0.0.0/0",
                "accept",
                "comment",
                "\"taritd-egress slot=1 vm=00000000-0000-0000-0000-000000000000 tap=insta1\"",
            ])
        );
    }

    #[test]
    fn ingress_recovery_and_teardown_only_target_owned_slot_tables() {
        let active_slots = HashSet::from([1]);
        let tables = vec![
            "taritd_ingress_0".to_string(),
            "taritd_ingress_1".to_string(),
            "taritd_ingress_16384".to_string(),
            "foreign_ingress_0".to_string(),
        ];
        assert_eq!(
            stale_ingress_tables_to_sweep(&tables, &active_slots),
            vec!["taritd_ingress_0".to_string()]
        );
        assert_eq!(
            delete_ingress_table_argv(0),
            argv(&["nft", "delete", "table", "netdev", "taritd_ingress_0"])
        );
    }

    #[test]
    fn ingress_table_cleanup_rejects_a_slot_collision_owned_by_another_vm() {
        let recovered = NetAlloc::for_idx(7);
        let colliding_vm = Uuid::new_v4();
        let owned = format!(
            r#"table netdev taritd_ingress_7 {{
 chain ingress {{
  type filter hook ingress device "insta7" priority filter; policy drop;
  ether type arp accept comment "{}"
  ether type ip accept comment "{}"
 }}
}}"#,
            ingress_comment(&recovered),
            ingress_comment(&recovered),
        );
        let collision = owned.replace(&recovered.vm_id.to_string(), &colliding_vm.to_string());
        let operator_rule = owned.replace(
            &format!(
                "  ether type ip accept comment \"{}\"",
                ingress_comment(&recovered)
            ),
            "  counter accept",
        );
        let deceptive_type_filter_rule = owned.replace(
            &format!(
                "  ether type ip accept comment \"{}\"",
                ingress_comment(&recovered)
            ),
            &format!(
                "  meta l4proto type filter drop\n  ether type ip accept comment \"{}\"",
                ingress_comment(&recovered)
            ),
        );

        assert!(ingress_table_belongs_to_alloc(&owned, &recovered));
        assert!(!ingress_table_belongs_to_alloc(&collision, &recovered));
        assert!(!ingress_table_belongs_to_alloc(&operator_rule, &recovered));
        assert!(!ingress_table_belongs_to_alloc(
            &deceptive_type_filter_rule,
            &recovered
        ));
    }

    #[test]
    fn ingress_table_cleanup_preserves_a_slot_collision() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let recovered_vm = Uuid::new_v4();
        let colliding_vm = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-ingress-collision-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "nft:list tables netdev") echo "table netdev taritd_ingress_7" ;;
  "nft:-a list table netdev taritd_ingress_7") cat <<EOF
table netdev taritd_ingress_7 {
 chain ingress {
  type filter hook ingress device "insta7" priority filter; policy drop;
  ether type arp accept comment "taritd-ingress slot=7 vm=$TARIT_TEST_COLLIDING_VM tap=insta7"
  ether type ip accept comment "taritd-ingress slot=7 vm=$TARIT_TEST_COLLIDING_VM tap=insta7"
 }
}
EOF
    ;;
esac
"#;
        let path = bin.join("nft");
        std::fs::write(&path, command).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&path, permissions).unwrap();
        }
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_COLLIDING_VM", colliding_vm.to_string());
        let result = delete_ingress_table_for_alloc(&NetAlloc::for_slot(recovered_vm, 7).unwrap());
        if let Some(ref path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");
        std::env::remove_var("TARIT_TEST_COLLIDING_VM");

        assert!(result.is_err());
        let commands = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(
            !commands.contains("nft delete table netdev taritd_ingress_7"),
            "{commands}"
        );
    }

    #[test]
    fn masquerade_rule_is_bound_to_its_tap_and_guest_source() {
        let alloc = NetAlloc::for_idx(0);
        assert_eq!(
            masquerade_nft_argv(&alloc, "eth0", None),
            argv(&[
                "nft",
                "add",
                "rule",
                "ip",
                "taritd_nat",
                "post",
                "iifname",
                "\"insta0\"",
                "ip",
                "saddr",
                "172.16.0.2",
                "oifname",
                "\"eth0\"",
                "masquerade",
                "comment",
                "\"taritd slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
            ])
        );
    }

    #[test]
    fn egress_policy_binds_state_allow_and_drop_rules_to_the_tap() {
        let alloc = NetAlloc::for_idx(0);
        assert_eq!(
            egress_policy_argv(&alloc, &["198.51.100.10:443".to_string()], true).unwrap(),
            vec![
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ct",
                    "state",
                    "established,related",
                    "accept",
                    "comment",
                    "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "ip",
                    "daddr",
                    "198.51.100.10",
                    "tcp",
                    "dport",
                    "443",
                    "accept",
                    "comment",
                    "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
                argv(&[
                    "nft",
                    "add",
                    "rule",
                    "ip",
                    "taritd_nat",
                    "vm_egress",
                    "iifname",
                    "\"insta0\"",
                    "ip",
                    "saddr",
                    "172.16.0.2",
                    "drop",
                    "comment",
                    "\"taritd-egress slot=0 vm=00000000-0000-0000-0000-000000000000 tap=insta0\"",
                ]),
            ]
        );
    }

    #[test]
    fn egress_entry_parses_cidr_port_and_proto() {
        assert_eq!(
            parse_egress_entry("10.0.0.0/8").unwrap(),
            ("10.0.0.0/8".to_string(), 0, None)
        );
        assert_eq!(
            parse_egress_entry("1.2.3.4:443").unwrap(),
            ("1.2.3.4".to_string(), 443, Some("tcp"))
        );
        assert_eq!(
            parse_egress_entry("8.8.8.8:53/udp").unwrap(),
            ("8.8.8.8".to_string(), 53, Some("udp"))
        );
        assert!(parse_egress_entry("").is_err());
        assert!(parse_egress_entry(":443").is_err());
        assert!(parse_egress_entry("1.2.3.4:443/sctp").is_err());
        assert!(parse_egress_entry("1.2.3.4:notaport").is_err());
    }

    #[test]
    fn durable_egress_policy_is_canonical_bounded_and_deduplicated() {
        let normalized = normalize_egress_allowlist(&[
            "10.1.2.3/8".into(),
            "1.2.3.4:443".into(),
            "1.2.3.4:443/tcp".into(),
            "8.8.8.8:53/udp".into(),
        ])
        .unwrap();
        assert_eq!(
            normalized,
            vec!["1.2.3.4:443/tcp", "10.0.0.0/8", "8.8.8.8:53/udp"]
        );
        assert!(normalize_egress_allowlist(&vec!["1.1.1.1".into(); 257]).is_err());
        assert!(normalize_egress_allowlist(&["x".repeat(129)]).is_err());
    }

    #[test]
    fn tenant_egress_policy_rejects_destinations_inside_the_link_local_guard() {
        for entry in [
            "169.254.169.254",
            "169.254.169.254:80",
            "169.254.0.0/16",
            "169.254.170.0/24:53/udp",
        ] {
            assert!(
                matches!(
                    normalize_tenant_egress_allowlist(&[entry.into()]),
                    Err(OrchError::BadRequest(_))
                ),
                "tenant policy accepted link-local entry {entry:?}"
            );
        }
        // Broader ranges stay valid; the forward guard drops their link-local
        // portion before any tenant accept.
        assert_eq!(
            normalize_tenant_egress_allowlist(&[
                "0.0.0.0/0".into(),
                "169.0.0.0/8:443".into(),
                "169.255.0.1".into(),
            ])
            .unwrap(),
            vec!["0.0.0.0/0", "169.0.0.0/8:443/tcp", "169.255.0.1"]
        );
        // Durable policies persisted before the guard existed still load, so a
        // stored link-local entry cannot block boot, resume, or recovery.
        assert_eq!(
            normalize_egress_allowlist(&["169.254.169.254:80".into()]).unwrap(),
            vec!["169.254.169.254:80/tcp"]
        );
    }

    #[test]
    fn recovery_rebuilds_forward_guards_programmed_without_the_link_local_drop() {
        let alloc = NetAlloc::for_idx(7);
        let policy = EgressPolicy {
            allowlist: vec!["0.0.0.0/0".into()],
            allow_existing: true,
            exit: None,
            declared: None,
        };
        let (nat, forward, input) = complete_policy_listings(&alloc, &policy);
        let legacy_forward = forward
            .lines()
            .filter(|line| !line.contains(LINK_LOCAL_CIDR))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(legacy_forward.lines().count() + 1, forward.lines().count());

        // A guard set from an earlier release is still a recognized managed
        // shape, so recovery purges and reprograms it instead of refusing it.
        validate_taritd_security_chain(NFT_FWD_CHAIN, &legacy_forward).unwrap();
        assert!(legacy_forward.lines().all(|line| {
            is_recognized_taritd_rule(NFT_FWD_CHAIN, line)
                && is_stale_recovery_rule_for_alloc(line, &alloc)
        }));
        assert!(recovered_tap_reconcile_argv(&alloc, "eth0", &denied_egress_destinations(&[]))
            .iter()
            .any(|argv| argv.join(" ").contains(&format!(
                "vm_egress iifname \"insta7\" ip saddr 172.16.0.30 ip daddr {LINK_LOCAL_CIDR} drop comment"
            ))));
        // It is never accepted as a complete policy before quarantine release.
        assert!(validate_complete_effective_security_policies(
            &[(alloc.clone(), policy.clone())],
            "eth0",
            &[],
            &nat,
            &legacy_forward,
            &input,
        )
        .is_err());
        validate_complete_effective_security_policies(
            &[(alloc, policy)],
            "eth0",
            &[],
            &nat,
            &forward,
            &input,
        )
        .unwrap();
    }

    #[test]
    fn egress_entry_rejects_injected_and_malformed_ipv4_cidrs() {
        for entry in [
            "192.0.2.0/24 accept; list chain ip taritd_nat vm_egress; #",
            "192.0.2.0/24 accept; list chain ip taritd_nat vm_egress; #:443",
            "192.0.2.0/33",
            "192.0.2/24",
            "192.0.2.0/not-a-prefix",
            "egress.example",
            "192.0.2.0/24 ",
            "192.0.2.0/24:0",
        ] {
            assert!(
                parse_egress_entry(entry).is_err(),
                "invalid egress entry was accepted: {entry:?}"
            );
        }
        for entry in ["2001:db8::/32", "2001:db8::/32:443", "[2001:db8::1]:443"] {
            assert!(matches!(
                parse_egress_entry(entry).unwrap_err(),
                OrchError::BadRequest(message) if message.contains("IPv6")
            ));
        }
    }

    #[test]
    fn compile_host_egress_rule_builds_forward_accept() {
        let alloc = NetAlloc::for_idx(0);
        let any = compile_host_egress_rule(&alloc, "10.0.0.0/8", "\"c\"").unwrap();
        assert_eq!(
            any,
            vec![
                "add",
                "rule",
                "ip",
                NFT_TABLE,
                NFT_FWD_CHAIN,
                "iifname",
                "\"insta0\"",
                "ip",
                "saddr",
                "172.16.0.2",
                "ip",
                "daddr",
                "10.0.0.0/8",
                "accept",
                "comment",
                "\"c\"",
            ]
        );
        let tcp = compile_host_egress_rule(&alloc, "1.2.3.4:443", "\"c\"").unwrap();
        assert!(tcp.windows(3).any(|w| w == ["tcp", "dport", "443"]));
        assert_eq!(tcp.last().unwrap(), "\"c\"");

        let canonical = compile_host_egress_rule(&alloc, "192.0.2.42/24:443", "\"c\"").unwrap();
        assert!(canonical
            .windows(3)
            .any(|w| w == ["ip", "daddr", "192.0.2.0/24"]));

        let host = compile_host_egress_rule(&alloc, "192.0.2.42", "\"c\"").unwrap();
        assert!(host.windows(3).any(|w| w == ["ip", "daddr", "192.0.2.42"]));
    }

    #[test]
    fn allocator_reuses_freed_slots() {
        let mut allocator = SlotAllocator::empty();
        let vm1 = Uuid::new_v4();
        let vm2 = Uuid::new_v4();
        let vm3 = Uuid::new_v4();

        let a = allocator.allocate(vm1).unwrap();
        let b = allocator.allocate(vm2).unwrap();
        assert_eq!(a.idx, 0);
        assert_eq!(b.idx, 1);

        allocator.free(&a);
        let c = allocator.allocate(vm3).unwrap();
        assert_eq!(c.idx, 0);
        assert_eq!(c.host_ip, a.host_ip);
        assert_eq!(c.guest_ip, a.guest_ip);
    }

    #[test]
    fn allocator_exhaustion_returns_overloaded() {
        let mut allocator = SlotAllocator::empty();
        for _ in 0..NET_POOL_SLOTS {
            allocator.allocate(Uuid::new_v4()).unwrap();
        }
        let err = allocator.allocate(Uuid::new_v4()).unwrap_err();
        match err {
            OrchError::Overloaded { message, .. } => {
                assert!(message.contains("network address pool exhausted"));
                assert!(message.contains(&NET_POOL_SLOTS.to_string()));
            }
            other => panic!("expected overloaded, got {other:?}"),
        }
    }

    #[test]
    fn allocator_recovers_valid_entries() {
        let live_vm = Uuid::new_v4();
        let stale_vm = Uuid::new_v4();
        let entries = vec![
            NetStateEntry {
                slot: 7,
                vm_id: live_vm,
                tap: "insta7".into(),
                egress: Some(EgressPolicy::default()),
                quarantined: false,
                cleanup_pending: false,
            },
            NetStateEntry {
                slot: 8,
                vm_id: stale_vm,
                tap: "insta8".into(),
                egress: Some(EgressPolicy::default()),
                quarantined: false,
                cleanup_pending: false,
            },
        ];
        let mut allocator = SlotAllocator::from_entries(entries).unwrap();

        assert_eq!(allocator.by_vm.get(&live_vm), Some(&7));
        assert_eq!(allocator.by_vm.get(&stale_vm), Some(&8));
        let alloc = allocator.allocate(Uuid::new_v4()).unwrap();
        assert_eq!(alloc.idx, 0);
    }

    #[test]
    fn persisted_state_rejects_ambiguous_ownership_instead_of_dropping_entries() {
        let first_vm = Uuid::new_v4();
        let second_vm = Uuid::new_v4();
        let cases = [
            (
                "malformed slot",
                format!(
                    r#"{{"version":2,"allocations":[{{"slot":{NET_POOL_SLOTS},"vm_id":"{first_vm}","tap":"insta{NET_POOL_SLOTS}","egress":{{}}}}]}}"#
                ),
            ),
            (
                "contradictory tap identity",
                format!(
                    r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{first_vm}","tap":"insta8","egress":{{}}}}]}}"#
                ),
            ),
            (
                "duplicate VM",
                format!(
                    r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{first_vm}","tap":"insta7","egress":{{}}}},{{"slot":8,"vm_id":"{first_vm}","tap":"insta8","egress":{{}}}}]}}"#
                ),
            ),
            (
                "duplicate slot",
                format!(
                    r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{first_vm}","tap":"insta7","egress":{{}}}},{{"slot":7,"vm_id":"{second_vm}","tap":"insta7","egress":{{}}}}]}}"#
                ),
            ),
        ];

        for (name, state) in cases {
            assert!(
                decode_net_state(&state, Path::new("state.json"), &HashSet::new()).is_err(),
                "{name} state was accepted"
            );
        }

        let ambiguous_entries = vec![
            NetStateEntry {
                slot: 7,
                vm_id: first_vm,
                tap: "insta7".into(),
                egress: Some(EgressPolicy::default()),
                quarantined: false,
                cleanup_pending: false,
            },
            NetStateEntry {
                slot: 8,
                vm_id: first_vm,
                tap: "insta8".into(),
                egress: Some(EgressPolicy::default()),
                quarantined: false,
                cleanup_pending: false,
            },
        ];
        assert!(
            SlotAllocator::from_entries(ambiguous_entries).is_err(),
            "allocator silently dropped an ambiguous owner"
        );
    }

    #[test]
    fn recovered_legacy_allocation_without_egress_state_fails_closed() {
        let vm_id = Uuid::new_v4();
        let allocator = SlotAllocator::from_entries(vec![NetStateEntry {
            slot: 7,
            vm_id,
            tap: "insta7".into(),
            egress: None,
            quarantined: false,
            cleanup_pending: false,
        }])
        .unwrap();
        let alloc = NetAlloc::for_slot(vm_id, 7).unwrap();

        assert!(matches!(
            allocator.egress_policy_for(&alloc),
            Err(OrchError::Internal(message)) if message.contains("missing persisted egress policy")
        ));
    }

    #[test]
    fn legacy_recovery_without_egress_state_keeps_tap_quarantined_and_down() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-legacy-egress-recovery-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let quarantine = root.join("quarantine.nft");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            &state_path,
            format!(
                r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{vm_id}","tap":"insta7"}}]}}"#
            ),
        )
        .unwrap();
        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
  "ip:-j link show") echo '[]' ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  "nft:-f -") cat > "$TARIT_TEST_QUARANTINE" ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_QUARANTINE", &quarantine);
        let result = NetProvisioner::new(state_path, [vm_id], VmNetQuotaConfig::default());
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");
        std::env::remove_var("TARIT_TEST_QUARANTINE");

        let error = match result {
            Ok(_) => panic!("legacy state without egress policy unexpectedly recovered"),
            Err(error) => error,
        };
        let commands = std::fs::read_to_string(&log).unwrap();
        let quarantine_script = std::fs::read_to_string(&quarantine).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(
            error
                .to_string()
                .contains("missing persisted egress policy"),
            "{error}"
        );
        assert!(quarantine_script.contains("taritd-recovery-quarantine slot=7"));
        assert!(commands.contains("ip link set insta7 down"), "{commands}");
        assert!(!commands.contains("ip link set insta7 up"), "{commands}");
    }

    #[test]
    fn recovered_live_allocation_restores_narrow_egress_policy_before_available() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let old_vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-recovery-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let fake_state = root.join("fake-state");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            &state_path,
            format!(
                r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{vm_id}","tap":"insta7","egress":{{"allowlist":["198.51.100.10:443"],"allow_existing":true}}}}]}}"#
            ),
        )
        .unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
  "ip:-o link show") echo "7: insta7: <BROADCAST,UP> mtu 1500" ;;
  "ip:-j link show") echo '[]' ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  "sysctl:-qn net.ipv6.conf.insta7.forwarding"|"sysctl:-qn net.ipv6.conf.insta7.accept_ra"|"sysctl:-qn net.ipv6.conf.insta7.autoconf"|"sysctl:-qn net.ipv6.conf.insta7.accept_redirects") echo 0 ;;
  "sysctl:-qn net.ipv6.conf.insta7.disable_ipv6"|"sysctl:-qn net.ipv4.conf.insta7.rp_filter") echo 1 ;;
  "tc:qdisc show dev insta7") echo "qdisc noqueue 0: root refcnt 2" ;;
  "nft:-f -")
    script=$(cat)
    case "$script" in
      *"insert rule ip taritd_nat vm_egress iifname \"insta7\" drop comment \"taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\""*)
        printf '%s\n' "$script" > "$TARIT_TEST_FAKE_STATE.quarantine-install"
        printf '%s\n' "$script" | grep -F "insert rule ip taritd_nat vm_input iifname \"insta7\" drop comment \"taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"" >/dev/null ||
          exit 1
        touch "$TARIT_TEST_FAKE_STATE.quarantine"
        ;;
      *"delete rule ip taritd_nat vm_egress handle "*)
        printf '%s\n' "$script" > "$TARIT_TEST_FAKE_STATE.quarantine-release"
        printf '%s\n' "$script" | grep -F "delete rule ip taritd_nat vm_input handle " >/dev/null ||
          exit 1
        rm -f "$TARIT_TEST_FAKE_STATE.quarantine"
        ;;
      "add table netdev taritd_ingress_7"*)
        printf '%s\n' "$script" | sed 's/^/nft /' >> "$TARIT_TEST_COMMAND_LOG"
        touch "$TARIT_TEST_FAKE_STATE.policy"
        ;;
      *) echo "unexpected nft recovery transaction: $script" >&2; exit 1 ;;
    esac
    ;;
  "nft:list tables netdev")
    if [ -e "$TARIT_TEST_FAKE_STATE.policy" ] || [ ! -e "$TARIT_TEST_FAKE_STATE.initial-ingress-removed" ]; then
      echo "table netdev taritd_ingress_7"
    fi
    ;;
  "nft:-a list table netdev taritd_ingress_7")
    # Before recovery the table has the pre-deny-list shape of an earlier
    # release; recovery must still reclaim it and install the current one.
    if [ -e "$TARIT_TEST_FAKE_STATE.initial-ingress-removed" ]; then
      echo "table netdev taritd_ingress_7 { chain ingress { type filter hook ingress device \"insta7\" priority filter; policy drop; ether type arp accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ip saddr != 172.16.0.30 counter packets 0 bytes 0 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ip daddr 172.16.0.29 accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ip daddr 168.63.129.16 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ip daddr 169.254.0.0/16 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ip daddr 172.16.0.0/16 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ether type ip accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; } }"
    else
      echo "table netdev taritd_ingress_7 { chain ingress { type filter hook ingress device \"insta7\" priority filter; policy drop; ether type arp accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ether type ip accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; } }"
    fi
    ;;
  "nft:-a list chain ip taritd_nat post")
    if [ ! -e "$TARIT_TEST_FAKE_STATE.initial-post-removed" ]; then
      echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade comment \"taritd slot=7 vm=$TARIT_TEST_OLD_VM_ID tap=insta7\" # handle 1"
    elif [ -e "$TARIT_TEST_FAKE_STATE.policy" ]; then
      echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade comment \"taritd slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 11"
    fi
    ;;
  "nft:-a list chain ip taritd_nat vm_egress")
    [ ! -e "$TARIT_TEST_FAKE_STATE.quarantine" ] || echo "iifname \"insta7\" drop comment \"taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 20"
    if [ ! -e "$TARIT_TEST_FAKE_STATE.initial-forward-removed" ]; then
      echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_OLD_VM_ID tap=insta7\" # handle 2"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm=$TARIT_TEST_OLD_VM_ID tap=insta7\" # handle 3"
    elif [ -e "$TARIT_TEST_FAKE_STATE.policy" ]; then
      echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 12"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 172.16.0.0/16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 13"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 169.254.0.0/16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 18"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 168.63.129.16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 26"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname != \"eth0\" drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 14"
      echo "oifname \"insta7\" ct state new drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 19"
      echo "oifname \"insta7\" ct state invalid drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 27"
      echo "oifname \"insta7\" ct state untracked drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 28"
      echo "oifname \"insta7\" ct direction original drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 29"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ct state established,related accept comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 15"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 198.51.100.10 tcp dport 443 accept comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 16"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 17"
    fi
    ;;
  "nft:-a list chain ip taritd_nat vm_input")
    [ ! -e "$TARIT_TEST_FAKE_STATE.quarantine" ] || echo "iifname \"insta7\" drop comment \"taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 21"
    if [ ! -e "$TARIT_TEST_FAKE_STATE.initial-input-removed" ]; then
      echo "iifname \"insta7\" drop comment \"taritd-input slot=7 vm=$TARIT_TEST_OLD_VM_ID tap=insta7\" # handle 4"
    elif [ -e "$TARIT_TEST_FAKE_STATE.policy" ]; then
      echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 15"
      echo "iifname \"insta7\" ct state established,related accept comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 16"
      echo "iifname \"insta7\" drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 17"
    fi
    ;;
  "nft:delete table netdev taritd_ingress_7") touch "$TARIT_TEST_FAKE_STATE.initial-ingress-removed" ;;
  "nft:delete rule ip taritd_nat post handle 1") touch "$TARIT_TEST_FAKE_STATE.initial-post-removed" ;;
  "nft:delete rule ip taritd_nat vm_egress handle 2"|"nft:delete rule ip taritd_nat vm_egress handle 3") touch "$TARIT_TEST_FAKE_STATE.initial-forward-removed" ;;
  "nft:delete rule ip taritd_nat vm_input handle 4") touch "$TARIT_TEST_FAKE_STATE.initial-input-removed" ;;
  "nft:delete rule ip taritd_nat vm_input handle 17") rm -f "$TARIT_TEST_FAKE_STATE.policy" ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl", "tc"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_FAKE_STATE", &fake_state);
        std::env::set_var("TARIT_TEST_OLD_VM_ID", old_vm_id.to_string());
        std::env::set_var("TARIT_TEST_VM_ID", vm_id.to_string());
        let result = NetProvisioner::new(state_path.clone(), [vm_id], VmNetQuotaConfig::default())
            .and_then(|_| NetProvisioner::new(state_path, [vm_id], VmNetQuotaConfig::default()));
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");
        std::env::remove_var("TARIT_TEST_FAKE_STATE");
        std::env::remove_var("TARIT_TEST_OLD_VM_ID");
        std::env::remove_var("TARIT_TEST_VM_ID");

        result.unwrap();
        let commands = std::fs::read_to_string(&log).unwrap();
        let quarantine_install =
            std::fs::read_to_string(fake_state.with_extension("quarantine-install")).unwrap();
        let quarantine_release =
            std::fs::read_to_string(fake_state.with_extension("quarantine-release")).unwrap();
        std::fs::remove_dir_all(&root).unwrap();

        assert!(quarantine_install.contains("insert rule ip taritd_nat vm_egress"));
        assert!(quarantine_install.contains("insert rule ip taritd_nat vm_input"));
        assert!(quarantine_install.contains(&recovery_quarantine_comment(
            &NetAlloc::for_slot(vm_id, 7).unwrap()
        )));
        assert!(quarantine_release.contains("delete rule ip taritd_nat vm_egress handle"));
        assert!(quarantine_release.contains("delete rule ip taritd_nat vm_input handle"));
        assert!(!commands.contains("ip tuntap add dev insta7 mode tap"));
        assert!(
            commands.find("nft -f -").unwrap() < commands.find("ip link set insta7 down").unwrap()
        );
        assert!(
            commands
                .find("nft delete rule ip taritd_nat post handle 1")
                .unwrap()
                < commands.find("ip link set insta7 up").unwrap()
        );
        let link_ups = commands
            .match_indices("ip link set insta7 up")
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        assert_eq!(link_ups.len(), 2, "{commands}");
        assert_eq!(
            commands
                .matches("nft delete table netdev taritd_ingress_7")
                .count(),
            1
        );
        assert!(
            commands
                .find("nft delete table netdev taritd_ingress_7")
                .unwrap()
                < link_ups[0],
            "{commands}"
        );
        for expected in [
            "nft delete rule ip taritd_nat post handle 1",
            "nft delete rule ip taritd_nat vm_egress handle 2",
            "nft delete rule ip taritd_nat vm_egress handle 3",
            "nft delete rule ip taritd_nat vm_input handle 4",
        ] {
            assert_eq!(
                commands.lines().filter(|line| *line == expected).count(),
                1,
                "{commands}"
            );
            assert!(commands.find(expected).unwrap() < link_ups[0], "{commands}");
        }
        for expected in [
            "nft delete rule ip taritd_nat post handle 11",
            "nft delete rule ip taritd_nat vm_egress handle 12",
            "nft delete rule ip taritd_nat vm_egress handle 13",
            "nft delete rule ip taritd_nat vm_egress handle 14",
            "nft delete rule ip taritd_nat vm_egress handle 18",
            "nft delete rule ip taritd_nat vm_input handle 15",
            "nft delete rule ip taritd_nat vm_input handle 16",
            "nft delete rule ip taritd_nat vm_input handle 17",
        ] {
            assert_eq!(
                commands.lines().filter(|line| *line == expected).count(),
                1,
                "{commands}"
            );
            assert!(commands.find(expected).unwrap() < link_ups[1], "{commands}");
        }
        for expected in [
            "sysctl -qw net.ipv6.conf.insta7.disable_ipv6=1",
            "nft add table netdev taritd_ingress_7",
            "nft add chain netdev taritd_ingress_7 ingress",
            "nft add rule netdev taritd_ingress_7 ingress ether type arp accept",
            "nft add rule netdev taritd_ingress_7 ingress ip daddr 172.16.0.29 accept",
            "nft add rule netdev taritd_ingress_7 ingress ip daddr 168.63.129.16 drop",
            "nft add rule netdev taritd_ingress_7 ingress ip daddr 169.254.0.0/16 drop",
            "nft add rule netdev taritd_ingress_7 ingress ip daddr 172.16.0.0/16 drop",
            "nft add rule netdev taritd_ingress_7 ingress ether type ip accept",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr != 172.16.0.30 counter drop",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 172.16.0.0/16 drop",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 169.254.0.0/16 drop",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr 172.16.0.30 oifname != \"eth0\" drop",
            "nft add rule ip taritd_nat vm_egress oifname \"insta7\" ct state new drop",
            "nft add rule ip taritd_nat vm_egress oifname \"insta7\" ct state invalid drop",
            "nft add rule ip taritd_nat vm_egress oifname \"insta7\" ct state untracked drop",
            "nft add rule ip taritd_nat vm_egress oifname \"insta7\" ct direction original drop",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 168.63.129.16 drop",
            "nft add rule netdev taritd_ingress_7 ingress ip saddr != 172.16.0.30 counter drop",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr 172.16.0.30 ct state established,related accept",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 198.51.100.10 tcp dport 443 accept",
            "nft add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr 172.16.0.30 drop",
            "nft add rule ip taritd_nat vm_input iifname \"insta7\" ip saddr != 172.16.0.30 counter drop",
            "nft add rule ip taritd_nat vm_input iifname \"insta7\" ct state established,related accept",
            "nft add rule ip taritd_nat vm_input iifname \"insta7\" drop",
            "nft add rule ip taritd_nat post iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade",
        ] {
            let additions = commands
                .match_indices(expected)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            assert_eq!(additions.len(), 2, "recovery omitted {expected:?}:\n{commands}");
            assert!(
                additions.iter().zip(&link_ups).all(|(add, up)| add < up),
                "recovery delayed required guard {expected:?}:\n{commands}"
            );
        }
    }

    #[test]
    fn recovery_sweep_failure_keeps_recovered_tap_contained_before_activation() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-recovery-sweep-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let fake_state = root.join("fake-state");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:-o link show") echo "7: insta7: <BROADCAST,UP> mtu 1500" ;;
  "nft:list tables netdev")
    calls=$(cat "$TARIT_TEST_FAKE_STATE.table-calls" 2>/dev/null || echo 0)
    calls=$((calls + 1))
    echo "$calls" > "$TARIT_TEST_FAKE_STATE.table-calls"
    [ "$calls" -eq 1 ] || { echo "simulated orphan sweep failure" >&2; exit 1; }
    echo "table netdev taritd_ingress_7"
    ;;
  "nft:-a list table netdev taritd_ingress_7") cat <<EOF
table netdev taritd_ingress_7 {
 chain ingress {
  type filter hook ingress device "insta7" priority filter; policy drop;
  ether type arp accept comment "taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7"
  ether type ip accept comment "taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7"
 }
}
EOF
    ;;
  "sysctl:-qn net.ipv6.conf.insta7.forwarding"|"sysctl:-qn net.ipv6.conf.insta7.accept_ra"|"sysctl:-qn net.ipv6.conf.insta7.autoconf"|"sysctl:-qn net.ipv6.conf.insta7.accept_redirects") echo 0 ;;
  "sysctl:-qn net.ipv6.conf.insta7.disable_ipv6"|"sysctl:-qn net.ipv4.conf.insta7.rp_filter") echo 1 ;;
  "tc:qdisc show dev insta7"|"tc:qdisc show dev insta8") echo "qdisc noqueue 0: root refcnt 2" ;;
  "nft:-a list chain ip taritd_nat "*)
    calls=$(cat "$TARIT_TEST_FAKE_STATE.chain-calls" 2>/dev/null || echo 0)
    calls=$((calls + 1))
    echo "$calls" > "$TARIT_TEST_FAKE_STATE.chain-calls"
    [ "$calls" -lt 8 ] || { echo "simulated orphan sweep failure" >&2; exit 1; }
    case "$*" in
      "-a list chain ip taritd_nat post") echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade comment \"taritd slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 1" ;;
      "-a list chain ip taritd_nat vm_egress") cat <<EOF
iifname "insta7" drop comment "taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 20
iifname "insta7" ip saddr != 172.16.0.30 counter drop comment "taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 2
iifname "insta7" ip saddr 172.16.0.30 ip daddr 172.16.0.0/16 drop comment "taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 3
iifname "insta7" ip saddr 172.16.0.30 oifname != "eth0" drop comment "taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 4
iifname "insta7" ip saddr 172.16.0.30 drop comment "taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 5
EOF
        ;;
      "-a list chain ip taritd_nat vm_input") cat <<EOF
iifname "insta7" drop comment "taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 21
iifname "insta7" ip saddr != 172.16.0.30 counter drop comment "taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 6
iifname "insta7" ct state established,related accept comment "taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 7
iifname "insta7" drop comment "taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7" # handle 8
EOF
        ;;
    esac
    ;;
  "nft:-f -") cat >/dev/null ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl", "tc"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let mut allocator = SlotAllocator::empty();
        let _alloc = allocator.allocate(vm_id).unwrap();
        allocator.by_slot.remove(&0);
        allocator.by_slot.insert(7, vm_id);
        allocator.by_vm.insert(vm_id, 7);
        let recovered = NetAlloc::for_slot(vm_id, 7).unwrap();
        let provisioner = NetProvisioner {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactionLock::default(),
            state_path: root.join("state.json"),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_FAKE_STATE", &fake_state);
        std::env::set_var("TARIT_TEST_VM_ID", vm_id.to_string());
        let result = provisioner.reconcile_recovered_allocations(
            std::slice::from_ref(&recovered),
            std::slice::from_ref(&recovered),
        );
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        for variable in [
            "TARIT_TEST_COMMAND_LOG",
            "TARIT_TEST_FAKE_STATE",
            "TARIT_TEST_VM_ID",
        ] {
            std::env::remove_var(variable);
        }

        let error = result.expect_err("an orphan sweep failure must fail recovery");
        let commands = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(
            error.to_string().contains("simulated orphan sweep failure"),
            "{error}"
        );
        assert!(!commands.contains("ip link set insta7 up"), "{commands}");
    }

    #[test]
    fn recovered_allocation_keeps_quarantine_when_link_down_fails() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-recovery-link-down-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            &state_path,
            format!(
                r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{vm_id}","tap":"insta7","egress":{{"allowlist":[],"allow_existing":false}}}}]}}"#
            ),
        )
        .unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
  "ip:link set insta7 down") echo "simulated link-down failure" >&2; exit 1 ;;
  "ip:-j link show") echo '[]' ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  "nft:-f -") cat >/dev/null ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        let result = NetProvisioner::new(state_path, [vm_id], VmNetQuotaConfig::default());
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");

        assert!(result.is_err());
        let commands = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(
            commands.find("nft -f -").unwrap() < commands.find("ip link set insta7 down").unwrap(),
            "{commands}"
        );
        assert!(!commands.contains("ip link set insta7 up"), "{commands}");
        assert!(
            !commands.contains("nft delete rule ip taritd_nat vm_egress"),
            "{commands}"
        );
    }

    #[test]
    fn failed_quarantine_installation_emergency_isolates_every_recovered_tap() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let first_vm_id = Uuid::new_v4();
        let second_vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-recovery-quarantine-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            &state_path,
            format!(
                r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{first_vm_id}","tap":"insta7","egress":{{"allowlist":[],"allow_existing":false}}}},{{"slot":8,"vm_id":"{second_vm_id}","tap":"insta8","egress":{{"allowlist":[],"allow_existing":false}}}}]}}"#,
            ),
        )
        .unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
  "ip:link set insta7 down") echo "simulated link-down failure" >&2; exit 1 ;;
  "ip:link del insta7") echo "simulated link-delete failure" >&2; exit 1 ;;
  "ip:-j link show") echo '[]' ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  "nft:-f -") cat >/dev/null; echo "simulated quarantine failure" >&2; exit 1 ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        let result = NetProvisioner::new(
            state_path,
            [first_vm_id, second_vm_id],
            VmNetQuotaConfig::default(),
        );
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");

        let error = match result {
            Ok(_) => panic!("quarantine failure unexpectedly recovered allocations"),
            Err(error) => error.to_string(),
        };
        let commands = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(error.contains("nft -f - failed"), "{error}");
        assert!(
            error.contains("emergency link-down failed for insta7"),
            "{error}"
        );
        let quarantine = commands.find("nft -f -").unwrap();
        for expected in [
            "ip link set insta7 down",
            "ip link del insta7",
            "ip link set insta8 down",
            "sysctl -qw net.ipv4.ip_forward=0",
            "sysctl -qw net.ipv6.conf.all.forwarding=0",
        ] {
            assert!(
                commands
                    .find(expected)
                    .is_some_and(|index| quarantine < index),
                "missing emergency containment {expected:?}:\n{commands}"
            );
        }
        assert!(!commands.contains("ip link set insta7 up"), "{commands}");
        assert!(!commands.contains("ip link set insta8 up"), "{commands}");
    }

    #[test]
    fn later_recovery_failure_keeps_every_recovered_tap_quarantined_and_down() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let first_vm_id = Uuid::new_v4();
        let second_vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-recovery-transaction-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let fake_state = root.join("fake-state");
        let quarantine = root.join("quarantine.nft");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            &state_path,
            format!(
                r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{first_vm_id}","tap":"insta7","egress":{{"allowlist":[],"allow_existing":false}}}},{{"slot":8,"vm_id":"{second_vm_id}","tap":"insta8","egress":{{"allowlist":[],"allow_existing":false}}}}]}}"#,
            ),
        )
        .unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
  "ip:link set insta7 down") touch "$TARIT_TEST_FAKE_STATE.insta7.down"; rm -f "$TARIT_TEST_FAKE_STATE.insta7.up" ;;
  "ip:link set insta7 up") touch "$TARIT_TEST_FAKE_STATE.insta7.up"; rm -f "$TARIT_TEST_FAKE_STATE.insta7.down" ;;
  "ip:link set insta8 down") touch "$TARIT_TEST_FAKE_STATE.insta8.down"; rm -f "$TARIT_TEST_FAKE_STATE.insta8.up" ;;
  "ip:link set insta8 up") touch "$TARIT_TEST_FAKE_STATE.insta8.up"; rm -f "$TARIT_TEST_FAKE_STATE.insta8.down" ;;
  "ip:-j link show") echo '[]' ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  "sysctl:-qn net.ipv6.conf.insta7.forwarding"|"sysctl:-qn net.ipv6.conf.insta7.accept_ra"|"sysctl:-qn net.ipv6.conf.insta7.autoconf"|"sysctl:-qn net.ipv6.conf.insta7.accept_redirects") echo 0 ;;
  "sysctl:-qn net.ipv6.conf.insta7.disable_ipv6"|"sysctl:-qn net.ipv4.conf.insta7.rp_filter") echo 1 ;;
  "tc:qdisc show dev insta7"|"tc:qdisc show dev insta8") echo "qdisc noqueue 0: root refcnt 2" ;;
  "nft:-f -")
    script=$(cat)
    case "$script" in
      "add table netdev taritd_ingress_"[78]*)
        printf '%s\n' "$script" | sed 's/^/nft /' >> "$TARIT_TEST_COMMAND_LOG"
        touch "$TARIT_TEST_FAKE_STATE.policy$(printf '%s\n' "$script" | sed -n '1s/^add table netdev taritd_ingress_//p')"
        ;;
      *) printf '%s\n' "$script" > "$TARIT_TEST_QUARANTINE" ;;
    esac
    ;;
  "nft:list tables netdev")
    [ ! -e "$TARIT_TEST_FAKE_STATE.policy7" ] || echo "table netdev taritd_ingress_7"
    [ ! -e "$TARIT_TEST_FAKE_STATE.policy8" ] || echo "table netdev taritd_ingress_8"
    ;;
  "nft:add rule ip taritd_nat vm_egress iifname \"insta8\" ip saddr !="*) touch "$TARIT_TEST_FAKE_STATE.partial8"; exit 1 ;;
  "nft:-a list table netdev taritd_ingress_7") [ ! -e "$TARIT_TEST_FAKE_STATE.policy7" ] || {
    echo "table netdev taritd_ingress_7 { chain ingress { type filter hook ingress device \"insta7\" priority filter; policy drop; ether type arp accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\"; ip saddr != 172.16.0.30 counter packets 0 bytes 0 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\"; ip daddr 172.16.0.29 accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\"; ip daddr 168.63.129.16 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\"; ip daddr 169.254.0.0/16 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\"; ip daddr 172.16.0.0/16 drop comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\"; ether type ip accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\"; } }"
  } ;;
  "nft:-a list table netdev taritd_ingress_8") [ ! -e "$TARIT_TEST_FAKE_STATE.policy8" ] || {
    echo "table netdev taritd_ingress_8 { chain ingress { type filter hook ingress device \"insta8\" priority filter; policy drop; ether type arp accept comment \"taritd-ingress slot=8 vm=$TARIT_TEST_VM_8 tap=insta8\"; ether type ip accept comment \"taritd-ingress slot=8 vm=$TARIT_TEST_VM_8 tap=insta8\"; } }"
  } ;;
  "nft:-a list chain ip taritd_nat post")
    [ ! -e "$TARIT_TEST_FAKE_STATE.policy7" ] || echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade comment \"taritd slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 11"
    ;;
  "nft:-a list chain ip taritd_nat vm_egress")
    echo "iifname \"insta7\" drop comment \"taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 20"
    echo "iifname \"insta8\" drop comment \"taritd-recovery-quarantine slot=8 vm=$TARIT_TEST_VM_8 tap=insta8\" # handle 21"
    [ ! -e "$TARIT_TEST_FAKE_STATE.policy7" ] || {
      echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 12"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 172.16.0.0/16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 15"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 169.254.0.0/16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 24"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 168.63.129.16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 26"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname != \"eth0\" drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 16"
      echo "oifname \"insta7\" ct state new drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 25"
      echo "oifname \"insta7\" ct state invalid drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 27"
      echo "oifname \"insta7\" ct state untracked drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 28"
      echo "oifname \"insta7\" ct direction original drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 29"
      echo "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 19"
    }
    [ ! -e "$TARIT_TEST_FAKE_STATE.partial8" ] || echo "iifname \"insta8\" ip saddr != 172.16.0.34 counter drop comment \"taritd-guard slot=8 vm=$TARIT_TEST_VM_8 tap=insta8\" # handle 13"
    ;;
  "nft:-a list chain ip taritd_nat vm_input")
    echo "iifname \"insta7\" drop comment \"taritd-recovery-quarantine slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 22"
    echo "iifname \"insta8\" drop comment \"taritd-recovery-quarantine slot=8 vm=$TARIT_TEST_VM_8 tap=insta8\" # handle 23"
    [ ! -e "$TARIT_TEST_FAKE_STATE.policy7" ] || {
      echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 14"
      echo "iifname \"insta7\" ct state established,related accept comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 17"
      echo "iifname \"insta7\" drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_7 tap=insta7\" # handle 18"
    }
    ;;
  "nft:delete rule ip taritd_nat post handle 11") touch "$TARIT_TEST_FAKE_STATE.policy7-nat-cleaned" ;;
  "nft:delete rule ip taritd_nat vm_egress handle 12") touch "$TARIT_TEST_FAKE_STATE.policy7-guard-cleaned" ;;
  "nft:delete rule ip taritd_nat vm_egress handle 15"|"nft:delete rule ip taritd_nat vm_egress handle 16"|"nft:delete rule ip taritd_nat vm_egress handle 24"|"nft:delete rule ip taritd_nat vm_egress handle 26") touch "$TARIT_TEST_FAKE_STATE.policy7-guard-cleaned" ;;
  "nft:delete rule ip taritd_nat vm_egress handle 19") touch "$TARIT_TEST_FAKE_STATE.policy7-egress-cleaned" ;;
  "nft:delete rule ip taritd_nat vm_egress handle 13") touch "$TARIT_TEST_FAKE_STATE.policy8-guard-cleaned" ;;
  "nft:delete rule ip taritd_nat vm_input handle 14") touch "$TARIT_TEST_FAKE_STATE.policy7-input-cleaned" ;;
  "nft:delete rule ip taritd_nat vm_input handle 17"|"nft:delete rule ip taritd_nat vm_input handle 18") touch "$TARIT_TEST_FAKE_STATE.policy7-input-cleaned" ;;
  "nft:delete rule ip taritd_nat vm_egress handle 20"|"nft:delete rule ip taritd_nat vm_egress handle 21"|"nft:delete rule ip taritd_nat vm_input handle 22"|"nft:delete rule ip taritd_nat vm_input handle 23") touch "$TARIT_TEST_FAKE_STATE.quarantine-removed" ;;
  "nft:delete table netdev taritd_ingress_7") touch "$TARIT_TEST_FAKE_STATE.policy7-ingress-cleaned" ;;
  "nft:delete table netdev taritd_ingress_8") touch "$TARIT_TEST_FAKE_STATE.policy8-ingress-cleaned" ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl", "tc"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_FAKE_STATE", &fake_state);
        std::env::set_var("TARIT_TEST_QUARANTINE", &quarantine);
        std::env::set_var("TARIT_TEST_VM_7", first_vm_id.to_string());
        std::env::set_var("TARIT_TEST_VM_8", second_vm_id.to_string());
        let result = NetProvisioner::new(
            state_path,
            [first_vm_id, second_vm_id],
            VmNetQuotaConfig::default(),
        );
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        for variable in [
            "TARIT_TEST_COMMAND_LOG",
            "TARIT_TEST_FAKE_STATE",
            "TARIT_TEST_QUARANTINE",
            "TARIT_TEST_VM_7",
            "TARIT_TEST_VM_8",
        ] {
            std::env::remove_var(variable);
        }

        assert!(result.is_err());
        let commands = std::fs::read_to_string(&log).unwrap();
        let quarantine_script = std::fs::read_to_string(&quarantine).unwrap();
        let first_cleanup = commands
            .find("nft delete rule ip taritd_nat post handle 11")
            .unwrap();
        for tap in ["insta7", "insta8"] {
            assert!(
                commands
                    .rfind(&format!("ip link set {tap} down"))
                    .is_some_and(|index| index < first_cleanup),
                "cleanup began before the late containment of {tap}:\n{commands}"
            );
        }
        for expected in [
            "taritd-recovery-quarantine slot=7",
            "taritd-recovery-quarantine slot=8",
        ] {
            assert!(quarantine_script.contains(expected), "{quarantine_script}");
        }
        for path in [
            fake_state.with_extension("insta7.down"),
            fake_state.with_extension("insta8.down"),
            fake_state.with_extension("policy7-nat-cleaned"),
            fake_state.with_extension("policy7-guard-cleaned"),
            fake_state.with_extension("policy7-egress-cleaned"),
            fake_state.with_extension("policy7-input-cleaned"),
            fake_state.with_extension("policy7-ingress-cleaned"),
            fake_state.with_extension("policy8-guard-cleaned"),
            fake_state.with_extension("policy8-ingress-cleaned"),
        ] {
            assert!(
                path.exists(),
                "missing stateful cleanup marker {}",
                path.display()
            );
        }
        assert!(
            !fake_state.with_extension("quarantine-removed").exists(),
            "failure removed the retained quarantine:\n{commands}"
        );
        std::fs::remove_dir_all(&root).unwrap();
        assert!(!commands.contains("ip link set insta7 up"), "{commands}");
        assert!(!commands.contains("ip link set insta8 up"), "{commands}");
    }

    #[test]
    fn recovered_allocation_cleans_partial_policy_and_stays_down() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-recovery-partial-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let fake_state = root.join("fake-state");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(
            &state_path,
            format!(
                r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{vm_id}","tap":"insta7","egress":{{"allowlist":[],"allow_existing":false}}}}]}}"#
            ),
        )
        .unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
  "ip:-j link show") echo '[]' ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  "nft:-f -")
    script=$(cat)
    case "$script" in
      "add table netdev taritd_ingress_7"*)
        printf '%s\n' "$script" | sed 's/^/nft /' >> "$TARIT_TEST_COMMAND_LOG"
        touch "$TARIT_TEST_FAKE_STATE.ingress"
        ;;
    esac
    ;;
  "nft:add rule ip taritd_nat vm_egress iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"") touch "$TARIT_TEST_FAKE_STATE.partial"; exit 1 ;;
  "nft:-a list chain ip taritd_nat vm_egress") [ ! -e "$TARIT_TEST_FAKE_STATE.partial" ] || echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 10" ;;
  "nft:list tables netdev") [ ! -e "$TARIT_TEST_FAKE_STATE.ingress" ] || echo "table netdev taritd_ingress_7" ;;
  "nft:-a list table netdev taritd_ingress_7") [ ! -e "$TARIT_TEST_FAKE_STATE.ingress" ] || echo "table netdev taritd_ingress_7 { chain ingress { type filter hook ingress device \"insta7\" priority filter; policy drop; ether type arp accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; ether type ip accept comment \"taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\"; } }" ;;
  "nft:delete rule ip taritd_nat vm_egress handle 10") touch "$TARIT_TEST_FAKE_STATE.guard-cleaned" ;;
  "nft:delete table netdev taritd_ingress_7") touch "$TARIT_TEST_FAKE_STATE.ingress-cleaned" ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_FAKE_STATE", &fake_state);
        std::env::set_var("TARIT_TEST_VM_ID", vm_id.to_string());
        let result = NetProvisioner::new(state_path, [vm_id], VmNetQuotaConfig::default());
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");
        std::env::remove_var("TARIT_TEST_FAKE_STATE");
        std::env::remove_var("TARIT_TEST_VM_ID");

        assert!(result.is_err());
        let commands = std::fs::read_to_string(&log).unwrap();
        assert!(fake_state.with_extension("guard-cleaned").exists());
        assert!(fake_state.with_extension("ingress-cleaned").exists());
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            commands.matches("ip link set insta7 down").count(),
            2,
            "{commands}"
        );
        assert!(!commands.contains("ip link set insta7 up"), "{commands}");
    }

    #[test]
    fn stale_sweep_selects_only_old_orphan_taritd_taps() {
        let taps = vec![
            TapCandidate {
                name: "insta0".into(),
                age: Some(Duration::from_secs(120)),
            },
            TapCandidate {
                name: "insta1".into(),
                age: Some(Duration::from_secs(120)),
            },
            TapCandidate {
                name: "insta2".into(),
                age: Some(Duration::from_secs(1)),
            },
            TapCandidate {
                name: "tap0".into(),
                age: Some(Duration::from_secs(120)),
            },
            TapCandidate {
                name: format!("insta{NET_POOL_SLOTS}"),
                age: Some(Duration::from_secs(120)),
            },
            TapCandidate {
                name: "insta3".into(),
                age: None,
            },
        ];
        let selected = stale_taps_to_sweep(&taps, &HashSet::from([1]), Duration::from_secs(30));
        assert_eq!(
            selected.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
            vec!["insta0"]
        );
    }

    #[test]
    fn orphan_nft_rule_selection_requires_taritd_comment() {
        let active_vm = Uuid::new_v4();
        let old_vm = Uuid::new_v4();
        let active = BTreeMap::from([(0, active_vm)]);
        let active_line = format!(
            "ip saddr 172.16.0.2 oif eth0 masquerade comment \"taritd slot=0 vm={active_vm} tap=insta0\" # handle 4"
        );
        let stale_line = format!(
            "ip saddr 172.16.0.6 oif eth0 masquerade comment \"taritd slot=1 vm={old_vm} tap=insta1\" # handle 5"
        );
        let stale_egress_line = format!(
            "iifname \"insta1\" ip saddr 172.16.0.6 drop comment \"taritd-egress slot=1 vm={old_vm} tap=insta1\" # handle 6"
        );
        let stale_input_line = format!(
            "iifname \"insta1\" drop comment \"taritd-input slot=1 vm={old_vm} tap=insta1\" # handle 7"
        );
        let foreign_line = "ip saddr 10.0.0.0/8 masquerade # handle 6";

        assert!(!is_orphan_taritd_nft_rule(&active_line, &active));
        assert!(is_orphan_taritd_nft_rule(&stale_line, &active));
        assert!(is_orphan_taritd_nft_rule(&stale_egress_line, &active));
        assert!(is_orphan_taritd_nft_rule(&stale_input_line, &active));
        assert!(!is_orphan_taritd_nft_rule(foreign_line, &active));
        assert_eq!(nft_handle(&stale_line).as_deref(), Some("5"));
    }

    #[test]
    fn parses_ip_link_names_and_tap_slots() {
        assert_eq!(
            parse_ip_link_name("12: insta9: <BROADCAST> mtu 1500"),
            Some("insta9".into())
        );
        assert_eq!(
            parse_ip_link_name("13: insta10@if2: <BROADCAST> mtu 1500"),
            Some("insta10".into())
        );
        assert_eq!(slot_from_tap("insta10"), Some(10));
        assert_eq!(slot_from_tap("insta"), None);
        assert_eq!(slot_from_tap("instaabc"), None);
        assert_eq!(slot_from_tap(&format!("insta{NET_POOL_SLOTS}")), None);
    }

    #[test]
    fn security_chains_reject_an_earlier_unmanaged_accept_and_accept_real_nft_handles() {
        let alloc = NetAlloc::for_idx(7);
        let managed = format!(
            concat!(
                "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"{}\" # handle 41\n",
                "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 172.16.0.0/16 drop comment \"{}\" # handle 42\n",
                "iifname \"insta7\" ip saddr 172.16.0.30 oifname != \"eth0\" drop comment \"{}\" # handle 43\n",
                "iifname \"insta7\" ip saddr 172.16.0.30 ct state established,related accept comment \"{}\" # handle 44\n",
                "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 198.51.100.10 tcp dport 443 accept comment \"{}\" # handle 45\n",
                "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"{}\" # handle 46\n",
            ),
            guard_comment(&alloc),
            guard_comment(&alloc),
            guard_comment(&alloc),
            egress_comment(&alloc),
            egress_comment(&alloc),
            egress_comment(&alloc),
        );

        assert!(validate_taritd_security_chain(NFT_FWD_CHAIN, &managed).is_ok());
        let unsafe_listing = format!(
            "iifname \"insta7\" accept comment \"operator exception\" # handle 40\n{managed}"
        );
        assert!(validate_taritd_security_chain(NFT_FWD_CHAIN, &unsafe_listing).is_err());
        let mut misordered = managed.lines().collect::<Vec<_>>();
        misordered.swap(3, 4);
        let misordered = misordered.join("\n");
        assert!(validate_taritd_security_chain(NFT_FWD_CHAIN, &misordered).is_err());
    }

    #[test]
    fn managed_ingress_table_accepts_nft_1_0_listing_with_table_handles() {
        let alloc = NetAlloc::for_idx(0);
        let listing = format!(
            "table netdev taritd_ingress_0 {{ # handle 3\n\tchain ingress {{ # handle 1\n\t\ttype filter hook ingress device \"insta0\" priority filter; policy drop;\n\t\tether type arp accept comment \"{c}\" # handle 2\n\t\tether type ip accept comment \"{c}\" # handle 3\n\t}}\n}}\n",
            c = ingress_comment(&alloc)
        );
        assert!(ingress_table_belongs_to_alloc(&listing, &alloc));
    }

    #[test]
    fn an_ingress_chain_left_without_its_device_is_recognized_only_as_unbound() {
        // What nft 1.0.2 on Linux 6.8 lists after the TAP is deleted: the
        // base chain stays, its hook without a device.
        let alloc = NetAlloc::for_idx(2);
        let c = ingress_comment(&alloc);
        let unbound = format!(
            "table netdev taritd_ingress_2 {{ # handle 8\n\tchain ingress {{ # handle 1\n\t\ttype filter hook ingress priority filter; policy drop;\n\t\tether type arp accept comment \"{c}\" # handle 2\n\t\tip saddr != {g} counter packets 0 bytes 0 drop comment \"{c}\" # handle 3\n\t\tip daddr {h} accept comment \"{c}\" # handle 4\n\t\tip daddr 172.16.0.0/16 drop comment \"{c}\" # handle 7\n\t\tether type ip accept comment \"{c}\" # handle 8\n\t}}\n}}\n",
            g = alloc.guest_ip,
            h = alloc.host_ip,
        );
        assert!(parse_unbound_ingress_table(&unbound, &alloc).is_some());
        // A live, enforcing table is always bound to its device.
        assert!(!ingress_table_belongs_to_alloc(&unbound, &alloc));
        assert!(!ingress_table_enforces(&unbound, &alloc, &[]));
        // Another allocation's rules are not this one's remains.
        assert!(parse_unbound_ingress_table(&unbound, &NetAlloc::for_idx(3)).is_none());
        let foreign = unbound.replace(&c, "operator rule");
        assert!(parse_unbound_ingress_table(&foreign, &alloc).is_none());
        // A bound table is not taken for an unbound one.
        let bound = unbound.replace(
            "hook ingress priority",
            "hook ingress device \"insta2\" priority",
        );
        assert!(ingress_table_belongs_to_alloc(&bound, &alloc));
        assert!(parse_unbound_ingress_table(&bound, &alloc).is_none());
    }

    /// Run `delete_ingress_table_for_alloc` for slot 2 against stub `nft`
    /// and `ip` commands: the slot's table lists as `listing`, and the TAP is
    /// present, absent, or cannot be looked up (`mode`). Returns the result
    /// and the commands run.
    fn delete_ingress_with(listing: &str, mode: &str) -> (Result<usize, OrchError>, String) {
        use std::os::unix::fs::PermissionsExt;
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!("net-ingress-test-{}", Uuid::new_v4()));
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(root.join("listing"), listing).unwrap();
        let script = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_INGRESS_ROOT/commands"
case "${0##*/}:$*" in
  'nft:list tables netdev') echo 'table netdev taritd_ingress_2' ;;
  'nft:-a list table netdev taritd_ingress_2') cat "$TARIT_TEST_INGRESS_ROOT/listing" ;;
  'ip:-j link show')
    [ "$TARIT_TEST_INGRESS_MODE" != link-failure ] || exit 1
    if [ "$TARIT_TEST_INGRESS_MODE" = tap-present ]; then echo '[{"ifname":"insta2"}]'; else echo '[]'; fi ;;
esac
"#;
        for name in ["ip", "nft"] {
            let path = bin.join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_INGRESS_ROOT", &root);
        std::env::set_var("TARIT_TEST_INGRESS_MODE", mode);
        let result = delete_ingress_table_for_alloc(&NetAlloc::for_idx(2));
        match old_path {
            Some(path) => std::env::set_var("PATH", path),
            None => std::env::remove_var("PATH"),
        }
        std::env::remove_var("TARIT_TEST_INGRESS_ROOT");
        std::env::remove_var("TARIT_TEST_INGRESS_MODE");
        let commands = std::fs::read_to_string(root.join("commands")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&root);
        (result, commands)
    }

    #[test]
    fn a_slot_table_left_by_its_tap_is_deleted_only_once_the_tap_is_gone() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let alloc = NetAlloc::for_idx(2);
        let c = ingress_comment(&alloc);
        let unbound = format!(
            "table netdev taritd_ingress_2 {{ # handle 8\n\tchain ingress {{ # handle 1\n\t\ttype filter hook ingress priority filter; policy drop;\n\t\tether type arp accept comment \"{c}\" # handle 2\n\t\tip saddr != {g} counter packets 0 bytes 0 drop comment \"{c}\" # handle 3\n\t\tip daddr {h} accept comment \"{c}\" # handle 4\n\t\tip daddr 172.16.0.0/16 drop comment \"{c}\" # handle 7\n\t\tether type ip accept comment \"{c}\" # handle 8\n\t}}\n}}\n",
            g = alloc.guest_ip,
            h = alloc.host_ip,
        );
        let emptied = "table netdev taritd_ingress_2 { # handle 3\n}\n".to_owned();
        let delete = "nft delete table netdev taritd_ingress_2";
        for listing in [&unbound, &emptied] {
            // TAP gone: the table is this allocation's remains and goes.
            let (result, commands) = delete_ingress_with(listing, "tap-absent");
            assert_eq!(result.unwrap(), 1, "{commands}");
            assert!(commands.contains(delete), "{commands}");
            // TAP still there: not proven remains, so it stays.
            let (result, commands) = delete_ingress_with(listing, "tap-present");
            assert!(result.is_err(), "{commands}");
            assert!(!commands.contains(delete), "{commands}");
            // The TAP cannot be looked up: nothing is deleted either.
            let (result, commands) = delete_ingress_with(listing, "link-failure");
            assert!(result.is_err(), "{commands}");
            assert!(!commands.contains(delete), "{commands}");
        }
    }

    #[test]
    fn only_a_completely_empty_slot_table_counts_as_emptied() {
        // What nft 1.0 lists once the kernel dropped the chain with its TAP.
        assert!(is_empty_netdev_table(
            "table netdev taritd_ingress_0 { # handle 3\n}\n",
            "taritd_ingress_0"
        ));
        assert!(!is_empty_netdev_table(
            "table netdev taritd_ingress_0 { # handle 3\n}\n",
            "taritd_ingress_1"
        ));
        assert!(!is_empty_netdev_table(
            "table netdev taritd_ingress_0 {\n\tchain operator {\n\t}\n}\n",
            "taritd_ingress_0"
        ));
        assert!(!is_empty_netdev_table(
            "table netdev taritd_ingress_0 {\n\tset blocked { type ipv4_addr; }\n}\n",
            "taritd_ingress_0"
        ));
    }

    #[test]
    fn managed_ingress_table_accepts_real_nft_handle_suffixes() {
        let alloc = NetAlloc::for_idx(7);
        let listing = format!(
            r#"table netdev taritd_ingress_7 {{
 chain ingress {{
  type filter hook ingress device "insta7" priority filter; policy drop;
  ether type arp accept comment "{}" # handle 10
  ether type ip accept comment "{}" # handle 11
 }}
}}"#,
            ingress_comment(&alloc),
            ingress_comment(&alloc),
        );

        assert!(ingress_table_belongs_to_alloc(&listing, &alloc));
        assert_eq!(
            nft_handle(&format!(
                "ether type ip accept comment \"{}\" # handle 11",
                ingress_comment(&alloc)
            ))
            .as_deref(),
            Some("11")
        );
    }

    #[test]
    fn denied_destinations_always_include_the_built_in_ranges() {
        let cidrs = |denied: &[Ipv4Net]| denied.iter().map(ToString::to_string).collect::<Vec<_>>();
        let built_in = denied_egress_destinations(&[]);
        assert_eq!(
            cidrs(&built_in),
            ["168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/16"]
        );
        // Operator ranges add to the built-in ones; nothing an operator
        // configures removes one.
        let configured = denied_egress_destinations(&[
            "10.1.0.0/16".parse().unwrap(),
            "169.254.0.0/16".parse().unwrap(),
            "10.1.0.0/16".parse().unwrap(),
            "10.0.0.4/32".parse().unwrap(),
        ]);
        assert_eq!(
            cidrs(&configured),
            [
                "10.0.0.4/32",
                "10.1.0.0/16",
                "168.63.129.16/32",
                "169.254.0.0/16",
                "172.16.0.0/16"
            ]
        );
    }

    #[test]
    fn ingress_policy_must_carry_the_exact_current_deny_list() {
        let alloc = NetAlloc::for_idx(7);
        let listing = |rules: &[&str]| {
            let comment = nft_quote(&ingress_comment(&alloc));
            let rules = rules
                .iter()
                .enumerate()
                .map(|(index, rule)| format!("  {rule} comment {comment} # handle {}\n", index + 2))
                .collect::<String>();
            format!(
                "table netdev taritd_ingress_7 {{\n chain ingress {{\n  type filter hook ingress device \"insta7\" priority filter; policy drop;\n{rules} }}\n}}\n"
            )
        };
        let built_in = denied_egress_destinations(&[]);
        let configured = denied_egress_destinations(&["10.1.0.0/16".parse().unwrap()]);
        let current = listing(&[
            "ether type arp accept",
            "ip saddr != 172.16.0.30 counter packets 3 bytes 252 drop",
            "ip daddr 172.16.0.29 accept",
            "ip daddr 10.1.0.0/16 drop",
            "ip daddr 168.63.129.16 drop",
            "ip daddr 169.254.0.0/16 drop",
            "ip daddr 172.16.0.0/16 drop",
            "ether type ip accept",
        ]);
        assert!(ingress_table_enforces(&current, &alloc, &configured));
        assert!(ingress_table_belongs_to_alloc(&current, &alloc));

        // Tables from an earlier release or an earlier deny list are still
        // recognized, so recovery and teardown can replace or remove them, but
        // none of them passes as the current policy.
        for (reason, rules) in [
            (
                "earlier release without destination rules",
                &["ether type arp accept", "ether type ip accept"][..],
            ),
            (
                "source check missing",
                &[
                    "ether type arp accept",
                    "ip daddr 172.16.0.29 accept",
                    "ip daddr 10.1.0.0/16 drop",
                    "ip daddr 168.63.129.16 drop",
                    "ip daddr 169.254.0.0/16 drop",
                    "ip daddr 172.16.0.0/16 drop",
                    "ether type ip accept",
                ],
            ),
            (
                "operator range missing",
                &[
                    "ether type arp accept",
                    "ip saddr != 172.16.0.30 counter packets 3 bytes 252 drop",
                    "ip daddr 172.16.0.29 accept",
                    "ip daddr 168.63.129.16 drop",
                    "ip daddr 169.254.0.0/16 drop",
                    "ip daddr 172.16.0.0/16 drop",
                    "ether type ip accept",
                ],
            ),
            (
                "a different operator range",
                &[
                    "ether type arp accept",
                    "ip saddr != 172.16.0.30 counter packets 3 bytes 252 drop",
                    "ip daddr 172.16.0.29 accept",
                    "ip daddr 10.2.0.0/16 drop",
                    "ip daddr 168.63.129.16 drop",
                    "ip daddr 169.254.0.0/16 drop",
                    "ip daddr 172.16.0.0/16 drop",
                    "ether type ip accept",
                ],
            ),
            (
                "WireServer missing",
                &[
                    "ether type arp accept",
                    "ip saddr != 172.16.0.30 counter packets 3 bytes 252 drop",
                    "ip daddr 172.16.0.29 accept",
                    "ip daddr 10.1.0.0/16 drop",
                    "ip daddr 169.254.0.0/16 drop",
                    "ip daddr 172.16.0.0/16 drop",
                    "ether type ip accept",
                ],
            ),
            (
                "host address accept missing",
                &[
                    "ether type arp accept",
                    "ip saddr != 172.16.0.30 counter packets 3 bytes 252 drop",
                    "ip daddr 10.1.0.0/16 drop",
                    "ip daddr 168.63.129.16 drop",
                    "ip daddr 169.254.0.0/16 drop",
                    "ip daddr 172.16.0.0/16 drop",
                    "ether type ip accept",
                ],
            ),
        ] {
            let table = listing(rules);
            assert!(
                !ingress_table_enforces(&table, &alloc, &configured),
                "{reason}: accepted as the current policy"
            );
            assert!(
                ingress_table_belongs_to_alloc(&table, &alloc),
                "{reason}: not recognized as this allocation's table"
            );
        }
        assert!(!ingress_table_enforces(&current, &alloc, &built_in));

        // Anything that is not Tarit's exact shape is nobody's managed table.
        for (reason, rules) in [
            (
                "destination rule after the IPv4 accept",
                &[
                    "ether type arp accept",
                    "ip daddr 172.16.0.29 accept",
                    "ip daddr 168.63.129.16 drop",
                    "ip daddr 169.254.0.0/16 drop",
                    "ether type ip accept",
                    "ip daddr 172.16.0.0/16 drop",
                ][..],
            ),
            (
                "denied range accepted instead of dropped",
                &[
                    "ether type arp accept",
                    "ip daddr 172.16.0.29 accept",
                    "ip daddr 168.63.129.16 accept",
                    "ip daddr 169.254.0.0/16 drop",
                    "ip daddr 172.16.0.0/16 drop",
                    "ether type ip accept",
                ],
            ),
            (
                "accept for another TAP's host address",
                &[
                    "ether type arp accept",
                    "ip daddr 172.16.0.33 accept",
                    "ip daddr 168.63.129.16 drop",
                    "ip daddr 169.254.0.0/16 drop",
                    "ip daddr 172.16.0.0/16 drop",
                    "ether type ip accept",
                ],
            ),
            (
                "destination that is not a canonical network",
                &[
                    "ether type arp accept",
                    "ip daddr 172.16.0.29 accept",
                    "ip daddr 10.1.2.3/16 drop",
                    "ether type ip accept",
                ],
            ),
        ] {
            let table = listing(rules);
            assert!(
                !ingress_table_belongs_to_alloc(&table, &alloc),
                "{reason}: recognized as a managed table"
            );
            assert!(!ingress_table_enforces(&table, &alloc, &configured));
        }
    }

    #[test]
    fn egress_allowlists_never_program_the_ingress_deny_chain() {
        let alloc = NetAlloc::for_idx(0);
        let denied = denied_egress_destinations(&["10.1.0.0/16".parse().unwrap()]);
        // A tenant policy naming every denied range still only adds accepts to
        // the forward chain, which a packet reaches after the TAP's ingress
        // chain has dropped those destinations.
        let allowlist = normalize_egress_allowlist(&[
            "0.0.0.0/0".into(),
            "10.1.0.0/16".into(),
            "168.63.129.16".into(),
            "172.16.0.0/16:443".into(),
        ])
        .unwrap();
        for rule in egress_policy_argv(&alloc, &allowlist, true).unwrap() {
            assert_eq!(
                rule[..6],
                argv(&["nft", "add", "rule", "ip", NFT_TABLE, NFT_FWD_CHAIN])
            );
        }
        let ingress = tap_provision_argv(&alloc, "eth0", None, &denied)
            .into_iter()
            .filter(|rule| rule.starts_with(&argv(&["nft", "add", "rule", "netdev"])))
            .map(|rule| rule[6..rule.len() - 2].join(" "))
            .collect::<Vec<_>>();
        let ipv4_accept = ingress
            .iter()
            .position(|rule| rule == "ether type ip accept")
            .unwrap();
        for cidr in &denied {
            let drop = format!("ip daddr {} drop", nft_ipv4_daddr(*cidr));
            let position = ingress.iter().position(|rule| *rule == drop);
            assert!(
                position.is_some_and(|position| position < ipv4_accept),
                "{drop:?} does not precede the IPv4 accept: {ingress:?}"
            );
        }
        // The only accepts ahead of the drops are ARP and the TAP's own host
        // address, and only the guest's own source gets past the first IPv4
        // rule.
        assert_eq!(
            ingress[..3],
            [
                "ether type arp accept",
                "ip saddr != 172.16.0.2 counter drop",
                "ip daddr 172.16.0.1 accept"
            ]
        );
        assert_eq!(ingress.len(), denied.len() + 4);
    }

    /// Real `nft`, `ip` and `sysctl` in a private network namespace: the kernel
    /// must take every generated rule and list it back in the exact form that
    /// recovery, activation and teardown compare against.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires dedicated network namespace; run test/net-guards-isolated.sh"]
    fn tap_guards_linux_namespace_round_trip_through_nft() {
        let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        let expected = std::env::var_os("TARIT_TEST_NET_ISOLATED_NS")
            .expect("use isolated namespace test script");
        let outer = std::env::var_os("TARIT_TEST_NET_OUTER_NS")
            .expect("use isolated namespace test script");
        assert_eq!(namespace.as_os_str(), expected);
        assert_ne!(
            expected, outer,
            "refusing to modify caller's network namespace"
        );
        let alloc = NetAlloc::for_slot(Uuid::new_v4(), 7).unwrap();
        let denied = denied_egress_destinations(&[
            "10.1.0.0/16".parse().unwrap(),
            "10.2.3.4/32".parse().unwrap(),
        ]);
        // Both halves of the address space: as broad as a tenant policy gets,
        // without making this check depend on how nft lists a /0 prefix.
        let policy = EgressPolicy {
            allowlist: normalize_egress_allowlist(&["0.0.0.0/1".into(), "128.0.0.0/1".into()])
                .unwrap(),
            allow_existing: true,
            exit: None,
            declared: None,
        };
        // The namespace has only loopback, which stands in for the uplink.
        ensure_host_networking().unwrap();
        run_tap_plan(&tap_provision_argv(&alloc, "lo", None, &denied)).unwrap();
        run_argv(&masquerade_nft_argv(&alloc, "lo", None)).unwrap();
        for argv in egress_policy_argv(&alloc, &policy.allowlist, policy.allow_existing).unwrap() {
            run_argv(&argv).unwrap();
        }

        let table = ingress_table_name(alloc.idx);
        let ingress = command_stdout("nft", &["-a", "list", "table", "netdev", &table]).unwrap();
        assert!(
            ingress_table_enforces(&ingress, &alloc, &denied),
            "{ingress}"
        );
        let chain = |chain: &str| {
            command_stdout("nft", &["-a", "list", "chain", "ip", NFT_TABLE, chain]).unwrap()
        };
        validate_complete_effective_security_policies(
            &[(alloc.clone(), policy)],
            "lo",
            &denied,
            &chain(NFT_CHAIN),
            &chain(NFT_FWD_CHAIN),
            &chain(NFT_INPUT_CHAIN),
        )
        .unwrap();
        // Teardown must recognize the same table as its own.
        assert_eq!(delete_ingress_table_for_alloc(&alloc).unwrap(), 1);
    }

    #[test]
    fn egress_replacement_is_one_transaction_with_final_default_deny() {
        let alloc = NetAlloc::for_idx(7);
        let listing = format!(
            "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"{}\" # handle 55",
            egress_comment(&alloc)
        );
        let script = egress_replacement_script(
            &alloc,
            &EgressPolicy {
                allowlist: vec!["198.51.100.10:443".into()],
                allow_existing: true,
                exit: None,
                declared: None,
            },
            &listing,
        )
        .unwrap();

        let delete = script
            .find("delete rule ip taritd_nat vm_egress handle 55")
            .unwrap();
        let stateful = script.find("ct state established,related accept").unwrap();
        let allow = script
            .find("ip daddr 198.51.100.10 tcp dport 443 accept")
            .unwrap();
        let deny = script
            .rfind("iifname \"insta7\" ip saddr 172.16.0.30 drop")
            .unwrap();
        assert!(
            delete < stateful && stateful < allow && allow < deny,
            "{script}"
        );
    }

    #[test]
    fn startup_tap_discovery_uses_strict_structured_link_names() {
        let links = r#"[
          {"ifindex":7,"ifname":"insta7","flags":["UP"]},
          {"ifindex":8,"ifname":"insta8@if7","flags":["UP"]},
          {"ifindex":9,"ifname":"insta-not-a-slot","flags":["UP"]},
          {"ifindex":10,"ifname":"operator0","flags":["UP"]}
        ]"#;

        assert_eq!(
            strict_tap_names_from_link_json(links).unwrap(),
            vec!["insta7".to_string()]
        );
    }

    #[test]
    fn network_state_v2_only_migrates_v1_without_live_allocations() {
        assert_eq!(NET_STATE_VERSION, 3);
        let live_vm = Uuid::new_v4();
        let live_v1 = format!(
            r#"{{"version":1,"allocations":[{{"slot":7,"vm_id":"{live_vm}","tap":"insta7"}}]}}"#
        );
        assert!(
            decode_net_state(&live_v1, Path::new("state.json"), &HashSet::from([live_vm])).is_err()
        );

        let empty_v1 = r#"{"version":1,"allocations":[]}"#;
        assert!(decode_net_state(empty_v1, Path::new("state.json"), &HashSet::new()).is_ok());
        let v2 = r#"{"version":2,"allocations":[]}"#;
        assert!(decode_net_state(v2, Path::new("state.json"), &HashSet::new()).is_ok());
        assert!(legacy_v1_reader_accepts_version(2).is_err());
    }

    #[test]
    fn corrupt_state_contains_existing_strict_taps_before_anything_else_runs() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-corrupt-state-containment-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        let original_state = "not JSON";
        std::fs::write(&state_path, original_state).unwrap();
        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:-j link show") echo '[{"ifname":"insta7"},{"ifname":"operator0"}]' ;;
  "ip:link set insta7 down") ;;
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
esac
"#;
        let path = bin.join("ip");
        std::fs::write(&path, command).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&path).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&path, permissions).unwrap();
        }
        std::fs::copy(&path, bin.join("conntrack")).unwrap();
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        let result = NetProvisioner::new(
            state_path.clone(),
            std::iter::empty(),
            VmNetQuotaConfig::default(),
        );
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");

        let commands = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            std::fs::read_to_string(&state_path).unwrap(),
            original_state
        );
        std::fs::remove_dir_all(&root).unwrap();
        assert!(result.is_err());
        assert!(
            commands.find("ip link set insta7 down").unwrap()
                < commands.find("ip route get 8.8.8.8").unwrap(),
            "{commands}"
        );
        assert!(!commands.contains("operator0"), "{commands}");
    }

    #[test]
    fn duplicate_state_is_contained_and_not_rewritten_before_recovery() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let second_vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-duplicate-state-containment-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        let original_state = format!(
            r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{vm_id}","tap":"insta7","egress":{{}}}},{{"slot":7,"vm_id":"{second_vm_id}","tap":"insta7","egress":{{}}}}]}}"#
        );
        std::fs::write(&state_path, &original_state).unwrap();
        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:-j link show") echo '[{"ifname":"insta7"}]' ;;
  "ip:link set insta7 down") ;;
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
esac
"#;
        for name in ["conntrack", "ip", "nft", "sysctl"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        let result = NetProvisioner::new(state_path.clone(), [vm_id], VmNetQuotaConfig::default());
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");

        let commands = std::fs::read_to_string(&log).unwrap();
        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(&state_path).unwrap(),
            original_state
        );
        assert!(
            commands.find("ip link set insta7 down").unwrap()
                < commands.find("ip route get 8.8.8.8").unwrap(),
            "{commands}"
        );
        assert!(
            !commands.contains("nft "),
            "ambiguous state reached host policy recovery:\n{commands}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn live_egress_update_replaces_rules_atomically_while_quarantined() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-egress-transaction-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let scripts = root.join("scripts.log");
        let state = root.join("fake-state");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
forward_rules() {
  [ ! -e "$TARIT_TEST_STATE.quarantine" ] ||
    echo "iifname \"insta7\" drop comment \"taritd-egress-update-quarantine slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 99"
  echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 11"
  echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 172.16.0.0/16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 12"
  echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 169.254.0.0/16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 14"
  echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 168.63.129.16 drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 16"
  echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname != \"eth0\" drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 13"
  echo "oifname \"insta7\" ct state new drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 15"
  echo "oifname \"insta7\" ct state invalid drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 17"
  echo "oifname \"insta7\" ct state untracked drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 18"
  echo "oifname \"insta7\" ct direction original drop comment \"taritd-guard slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 19"
  if [ -e "$TARIT_TEST_STATE.replaced" ]; then
    echo "iifname \"insta7\" ip saddr 172.16.0.30 ct state established,related accept comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 21"
    echo "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr 198.51.100.10 tcp dport 443 accept comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 22"
    echo "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 23"
  else
    echo "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 55"
  fi
}
case "${0##*/}:$*" in
  "nft:-f -")
    script=$(cat)
    printf '%s\n---\n' "$script" >> "$TARIT_TEST_SCRIPTS"
    case "$script" in
      *"taritd-egress-update-quarantine"*) touch "$TARIT_TEST_STATE.quarantine" ;;
      *"delete rule ip taritd_nat vm_egress handle 55"*) touch "$TARIT_TEST_STATE.replaced" ;;
      *"delete rule ip taritd_nat vm_egress handle 21"*)
        [ "${TARIT_TEST_FAIL_REPLACEMENT:-0}" = 1 ] && exit 1
        ;;
      *"delete rule ip taritd_nat vm_egress handle 99"*) rm -f "$TARIT_TEST_STATE.quarantine" ;;
      *) echo "unexpected nft transaction: $script" >&2; exit 1 ;;
    esac
    ;;
  "nft:-a list chain ip taritd_nat post")
    echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade comment \"taritd slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 1"
    ;;
  "nft:-a list chain ip taritd_nat vm_egress") forward_rules ;;
  "nft:-a list chain ip taritd_nat vm_input")
    echo "iifname \"insta7\" ip saddr != 172.16.0.30 counter drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 31"
    echo "iifname \"insta7\" ct state established,related accept comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 32"
    echo "iifname \"insta7\" drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 33"
    ;;
esac
"#;
        for name in ["conntrack", "ip", "nft"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }
        let mut allocator = SlotAllocator::empty();
        let _ = allocator.allocate(vm_id).unwrap();
        allocator.by_slot.remove(&0);
        allocator.by_slot.insert(7, vm_id);
        allocator.by_vm.insert(vm_id, 7);
        let provisioner = NetProvisioner {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactionLock::default(),
            state_path: root.join("state.json"),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_SCRIPTS", &scripts);
        std::env::set_var("TARIT_TEST_STATE", &state);
        std::env::set_var("TARIT_TEST_VM_ID", vm_id.to_string());
        let result = provisioner.apply_egress(
            &NetAlloc::for_slot(vm_id, 7).unwrap(),
            &[],
            &["198.51.100.10:443".into()],
            true,
        );
        if let Some(ref path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        for variable in [
            "TARIT_TEST_COMMAND_LOG",
            "TARIT_TEST_SCRIPTS",
            "TARIT_TEST_STATE",
            "TARIT_TEST_VM_ID",
        ] {
            std::env::remove_var(variable);
        }

        result.unwrap();
        let commands = std::fs::read_to_string(&log).unwrap();
        let scripts_text = std::fs::read_to_string(&scripts).unwrap();
        assert!(!state.with_extension("quarantine").exists());
        assert_eq!(commands.matches("nft -f -").count(), 3, "{commands}");
        assert!(!commands.contains("nft delete rule"), "{commands}");
        assert!(scripts_text.contains("insert rule ip taritd_nat vm_egress"));
        assert!(scripts_text.contains("delete rule ip taritd_nat vm_egress handle 55"));
        let replacement = scripts_text
            .split("---")
            .find(|script| script.contains("handle 55"))
            .unwrap();
        assert!(
            replacement.find("handle 55").unwrap()
                < replacement
                    .find("ct state established,related accept")
                    .unwrap()
                && replacement
                    .find("ct state established,related accept")
                    .unwrap()
                    < replacement
                        .find("ip daddr 198.51.100.10 tcp dport 443 accept")
                        .unwrap()
                && replacement
                    .find("ip daddr 198.51.100.10 tcp dport 443 accept")
                    .unwrap()
                    < replacement
                        .rfind("iifname \"insta7\" ip saddr 172.16.0.30 drop")
                        .unwrap(),
            "{replacement}"
        );

        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_SCRIPTS", &scripts);
        std::env::set_var("TARIT_TEST_STATE", &state);
        std::env::set_var("TARIT_TEST_VM_ID", vm_id.to_string());
        std::env::set_var("TARIT_TEST_FAIL_REPLACEMENT", "1");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        let failure = provisioner.apply_egress(
            &NetAlloc::for_slot(vm_id, 7).unwrap(),
            &[],
            &["203.0.113.10:443".into()],
            true,
        );
        if let Some(ref path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        for variable in [
            "TARIT_TEST_COMMAND_LOG",
            "TARIT_TEST_SCRIPTS",
            "TARIT_TEST_STATE",
            "TARIT_TEST_VM_ID",
            "TARIT_TEST_FAIL_REPLACEMENT",
        ] {
            std::env::remove_var(variable);
        }
        let commands = std::fs::read_to_string(&log).unwrap();
        assert!(failure.is_err());
        assert!(state.with_extension("quarantine").exists());
        assert!(commands.contains("ip link set insta7 down"), "{commands}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// A fake nft that keeps the NAT chain in a file and applies `-f -`
    /// transactions to it; `TARIT_TEST_EXIT_FAIL_NFT=N` fails the Nth one.
    /// Returns the provisioner and the fixture root; the caller holds
    /// `RECOVERY_TEST_LOCK` and restores `PATH`.
    fn exit_fixture(name: &str, state_path_blocked: bool) -> (NetProvisioner, PathBuf, NetAlloc) {
        use std::os::unix::fs::PermissionsExt;
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!("net-exit-{name}-{}", Uuid::new_v4()));
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let script = r##"#!/bin/sh
root=$TARIT_TEST_EXIT_ROOT
printf '%s %s\n' "${0##*/}" "$*" >> "$root/commands"
case "${0##*/}:$*" in
  'nft:-f -')
    n=$(cat "$root/nft-count" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$root/nft-count"
    script=$(cat)
    printf '%s\n---\n' "$script" >> "$root/scripts"
    [ "$n" != "${TARIT_TEST_EXIT_FAIL_NFT:-}" ] || exit 1
    printf '%s\n' "$script" | while IFS= read -r line; do
      case "$line" in
        'delete rule ip taritd_nat post handle '*)
          handle=${line##* }
          grep -v "# handle $handle\$" "$root/post" > "$root/post.next" || true
          mv "$root/post.next" "$root/post" ;;
        'add rule ip taritd_nat post '*)
          handle=$(( $(cat "$root/handle" 2>/dev/null || echo 100) + 1 )); echo "$handle" > "$root/handle"
          printf '%s # handle %s\n' "${line#add rule ip taritd_nat post }" "$handle" >> "$root/post" ;;
      esac
    done ;;
  'nft:-a list chain ip taritd_nat post') cat "$root/post" ;;
esac
"##;
        for command in ["ip", "nft", "conntrack", "sysctl", "tc"] {
            let path = bin.join(command);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let vm_id = Uuid::new_v4();
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(vm_id).unwrap();
        let rule = masquerade_nft_argv(&alloc, "eth0", None);
        std::fs::write(
            root.join("post"),
            format!("{} # handle 9\n", rule[6..].join(" ")),
        )
        .unwrap();
        // A state path under a regular file cannot be written.
        let state_path = if state_path_blocked {
            std::fs::write(root.join("blocker"), b"").unwrap();
            root.join("blocker").join("state.json")
        } else {
            root.join("state.json")
        };
        let provisioner = NetProvisioner {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactionLock::default(),
            state_path,
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        );
        std::env::set_var("TARIT_TEST_EXIT_ROOT", &root);
        (provisioner, root, alloc)
    }

    fn exit_fixture_done(root: &Path, old_path: Option<std::ffi::OsString>) {
        match old_path {
            Some(path) => std::env::set_var("PATH", path),
            None => std::env::remove_var("PATH"),
        }
        std::env::remove_var("TARIT_TEST_EXIT_ROOT");
        std::env::remove_var("TARIT_TEST_EXIT_FAIL_NFT");
        let _ = std::fs::remove_dir_all(root);
    }

    /// An exit change whose policy cannot be persisted after nft took it
    /// puts the previous NAT rule back: the VM keeps leaving from the
    /// address the stored policy names.
    #[test]
    fn an_exit_change_that_cannot_be_persisted_puts_the_previous_rule_back() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let old_path = std::env::var_os("PATH");
        let (provisioner, root, alloc) = exit_fixture("persist", true);
        let exit: std::net::Ipv4Addr = "203.0.113.7".parse().unwrap();
        let result = provisioner.apply_exit(&alloc, Some(exit));
        let post = std::fs::read_to_string(root.join("post")).unwrap_or_default();
        let commands = std::fs::read_to_string(root.join("commands")).unwrap_or_default();
        exit_fixture_done(&root, old_path);
        assert!(result.is_err(), "{result:?}");
        assert_eq!(provisioner.applied_exit(&alloc), None);
        validate_complete_masquerade_policy(&alloc, "eth0", None, &post)
            .unwrap_or_else(|error| panic!("{error}: {post}"));
        assert!(!commands.contains("link set"), "{commands}");
    }

    /// If the previous rule cannot be put back either, the VM's TAP is taken
    /// down rather than left leaving from an address nothing records.
    #[test]
    fn an_exit_change_that_cannot_be_undone_contains_the_tap() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let old_path = std::env::var_os("PATH");
        let (provisioner, root, alloc) = exit_fixture("contain", true);
        std::env::set_var("TARIT_TEST_EXIT_FAIL_NFT", "2");
        let exit: std::net::Ipv4Addr = "203.0.113.7".parse().unwrap();
        let result = provisioner.apply_exit(&alloc, Some(exit));
        let commands = std::fs::read_to_string(root.join("commands")).unwrap_or_default();
        exit_fixture_done(&root, old_path);
        assert!(result.is_err(), "{result:?}");
        assert!(
            commands.contains(&format!("ip link set {} down", alloc.tap)),
            "{commands}"
        );
    }

    #[test]
    fn catastrophic_fallback_disables_both_forwarding_families() {
        assert_eq!(
            emergency_forwarding_disable_argv(),
            vec![
                argv(&["sysctl", "-qw", "net.ipv4.ip_forward=0"]),
                argv(&["sysctl", "-qw", "net.ipv6.conf.all.forwarding=0"]),
            ]
        );
    }

    #[test]
    fn security_chain_accepts_real_nft_counter_output() {
        let alloc = NetAlloc::for_idx(7);
        let listing = format!(
            "iifname \"insta7\" ip saddr != 172.16.0.30 counter packets 17 bytes 4096 drop comment \"{}\" # handle 41",
            guard_comment(&alloc)
        );

        assert!(validate_taritd_security_chain(NFT_FWD_CHAIN, &listing).is_ok());
    }

    #[test]
    fn unknown_tagged_egress_shape_is_not_selected_for_deletion() {
        let alloc = NetAlloc::for_idx(7);
        let listing = format!(
            "iifname \"insta7\" ip saddr 172.16.0.30 tcp flags syn accept comment \"{}\" # handle 55",
            egress_comment(&alloc)
        );

        let replacement = egress_replacement_script(
            &alloc,
            &EgressPolicy {
                allowlist: Vec::new(),
                allow_existing: false,
                exit: None,
                declared: None,
            },
            &listing,
        )
        .unwrap();

        assert!(!replacement.contains("handle 55"), "{replacement}");
        assert!(validate_taritd_security_chain(NFT_FWD_CHAIN, &listing).is_err());

        let malformed_nat = format!(
            "iifname \"insta7\" ip saddr 172.16.0.30 accept comment \"{}\" # handle 56",
            nft_comment(&alloc)
        );
        assert!(!is_recognized_taritd_rule(NFT_CHAIN, &malformed_nat));
        assert!(validate_taritd_nat_chain(&malformed_nat).is_err());
    }

    #[test]
    fn persisted_network_state_is_private_and_has_no_leftover_temp_file() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-state-persistence-test-{}-{sequence}",
                std::process::id()
            ));
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);

        persist_entries(&state_path, Vec::new()).unwrap();

        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(&state_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(std::fs::read_to_string(&state_path)
            .unwrap()
            .contains("\"version\": 3"));
        assert!(!state_write_path(&state_path).exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn egress_update_lock_serializes_concurrent_transactions() {
        let lock = std::sync::Arc::new(NetworkTransactionLock::default());
        let in_flight = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let maximum = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let mut workers = Vec::new();

        for _ in 0..2 {
            let lock = std::sync::Arc::clone(&lock);
            let in_flight = std::sync::Arc::clone(&in_flight);
            let maximum = std::sync::Arc::clone(&maximum);
            let barrier = std::sync::Arc::clone(&barrier);
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                lock.run(|| {
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(now, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(20));
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                })
                .unwrap();
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }

        assert_eq!(maximum.load(Ordering::SeqCst), 1);
    }

    /// The listing nft would print for `plan` in `chain`, one rule per line.
    fn generated_chain_listing(plan: &[Vec<String>], chain: &str) -> String {
        plan.iter()
            .filter(|argv| argv.get(3).is_some_and(|family| family == "ip"))
            .filter(|argv| argv.get(5).is_some_and(|name| name == chain))
            .enumerate()
            .map(|(index, argv)| format!("{} # handle {}\n", argv[6..].join(" "), index + 1))
            .collect()
    }

    #[test]
    fn translated_destinations_are_checked_against_the_current_deny_list() {
        let alloc = NetAlloc::for_idx(7);
        let configured = denied_egress_destinations(&["10.1.0.0/16".parse().unwrap()]);
        let policy = EgressPolicy {
            allowlist: normalize_egress_allowlist(&["0.0.0.0/0".into()]).unwrap(),
            allow_existing: true,
            exit: None,
            declared: None,
        };
        let listings = |denied: &[Ipv4Net]| {
            let mut plan = tap_provision_argv(&alloc, "eth0", None, denied);
            plan.push(masquerade_nft_argv(&alloc, "eth0", None));
            plan.extend(
                egress_policy_argv(&alloc, &policy.allowlist, policy.allow_existing).unwrap(),
            );
            (
                generated_chain_listing(&plan, NFT_CHAIN),
                generated_chain_listing(&plan, NFT_FWD_CHAIN),
                generated_chain_listing(&plan, NFT_INPUT_CHAIN),
            )
        };
        let validate = |denied: &[Ipv4Net], (nat, forward, input): &(String, String, String)| {
            validate_complete_effective_security_policies(
                &[(alloc.clone(), policy.clone())],
                "eth0",
                denied,
                nat,
                forward,
                input,
            )
        };

        let current = listings(&configured);
        validate(&configured, &current).unwrap();
        // WireServer and every operator range get a forward drop on the
        // translated destination, ahead of the broadest allow.
        for daddr in ["10.1.0.0/16", "168.63.129.16"] {
            let guard = format!(
                "iifname \"insta7\" ip saddr 172.16.0.30 ip daddr {daddr} drop comment {}",
                nft_quote(&guard_comment(&alloc))
            );
            let guard = current.1.find(&guard).unwrap();
            let allow = current.1.find("ip daddr 0.0.0.0/0 accept").unwrap();
            assert!(guard < allow, "{}", current.1);
        }

        // Rules written under an earlier deny list are recognized, so recovery
        // can delete them, but they never pass as the current policy.
        let earlier = listings(&denied_egress_destinations(&[]));
        assert!(earlier
            .1
            .lines()
            .all(|line| is_recognized_taritd_rule(NFT_FWD_CHAIN, line)));
        assert!(validate(&configured, &earlier).is_err());
        let different = listings(&denied_egress_destinations(&["10.2.0.0/16"
            .parse()
            .unwrap()]));
        assert!(different
            .1
            .lines()
            .all(|line| is_recognized_taritd_rule(NFT_FWD_CHAIN, line)));
        assert!(validate(&configured, &different).is_err());
        assert!(validate(&denied_egress_destinations(&[]), &current).is_err());

        // A denied-range drop is not accepted under any other tag.
        let retagged = current.1.replacen(
            &format!(
                "ip daddr 168.63.129.16 drop comment {}",
                nft_quote(&guard_comment(&alloc))
            ),
            &format!(
                "ip daddr 168.63.129.16 drop comment {}",
                nft_quote(&egress_comment(&alloc))
            ),
            1,
        );
        assert!(validate(
            &configured,
            &(current.0.clone(), retagged, current.2.clone())
        )
        .is_err());
    }

    #[test]
    fn complete_policy_validation_rejects_each_missing_reordered_or_duplicated_rule() {
        let alloc = NetAlloc::for_idx(7);
        let policy = EgressPolicy {
            allowlist: vec!["198.51.100.10:443".into(), "203.0.113.20:53/udp".into()],
            allow_existing: true,
            exit: None,
            declared: None,
        };
        let (nat, forward, input) = complete_policy_listings(&alloc, &policy);
        assert!(validate_complete_effective_security_policies(
            &[(alloc.clone(), policy.clone())],
            "eth0",
            &[],
            &nat,
            &forward,
            &input,
        )
        .is_ok());

        for (chain, marker) in [
            ("forward", "ip saddr != 172.16.0.30 counter drop"),
            ("forward", "ip daddr 172.16.0.0/16 drop"),
            ("forward", "ip daddr 169.254.0.0/16 drop"),
            ("forward", "oifname != \"eth0\" drop"),
            ("forward", "oifname \"insta7\" ct state new drop"),
            ("forward", "oifname \"insta7\" ct state invalid drop"),
            ("forward", "oifname \"insta7\" ct state untracked drop"),
            ("forward", "oifname \"insta7\" ct direction original drop"),
            ("forward", "ct state established,related accept"),
            ("forward", "ip daddr 198.51.100.10 tcp dport 443 accept"),
            ("forward", "ip daddr 203.0.113.20 udp dport 53 accept"),
            ("forward", "ip saddr 172.16.0.30 drop"),
            ("input", "ip saddr != 172.16.0.30 counter drop"),
            ("input", "ct state established,related accept"),
            ("input", "iifname \"insta7\" drop"),
        ] {
            let mut candidate_forward = forward.clone();
            let mut candidate_input = input.clone();
            let lines = if chain == "forward" {
                &mut candidate_forward
            } else {
                &mut candidate_input
            };
            let position = lines
                .lines()
                .position(|line| line.contains(marker))
                .expect("baseline policy contains rule");
            *lines = lines
                .lines()
                .enumerate()
                .filter(|(index, _)| *index != position)
                .map(|(_, line)| line)
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                validate_complete_effective_security_policies(
                    &[(alloc.clone(), policy.clone())],
                    "eth0",
                    &[],
                    &nat,
                    &candidate_forward,
                    &candidate_input,
                )
                .is_err(),
                "missing {chain} rule {marker:?} was accepted"
            );
        }

        for (chain, marker) in [
            ("forward", "ip saddr != 172.16.0.30 counter drop"),
            ("forward", "ip daddr 172.16.0.0/16 drop"),
            ("forward", "ip daddr 169.254.0.0/16 drop"),
            ("forward", "oifname != \"eth0\" drop"),
            ("forward", "oifname \"insta7\" ct state new drop"),
            ("forward", "oifname \"insta7\" ct state invalid drop"),
            ("forward", "oifname \"insta7\" ct state untracked drop"),
            ("forward", "oifname \"insta7\" ct direction original drop"),
            ("forward", "ct state established,related accept"),
            ("forward", "ip daddr 198.51.100.10 tcp dport 443 accept"),
            ("forward", "ip daddr 203.0.113.20 udp dport 53 accept"),
            ("forward", "ip saddr 172.16.0.30 drop"),
            ("input", "ip saddr != 172.16.0.30 counter drop"),
            ("input", "ct state established,related accept"),
            ("input", "iifname \"insta7\" drop"),
        ] {
            let mut candidate_forward = forward.clone();
            let mut candidate_input = input.clone();
            let lines = if chain == "forward" {
                &mut candidate_forward
            } else {
                &mut candidate_input
            };
            let duplicate = lines
                .lines()
                .find(|line| line.contains(marker))
                .expect("baseline policy contains rule")
                .to_owned();
            lines.push('\n');
            lines.push_str(&duplicate);
            assert!(
                validate_complete_effective_security_policies(
                    &[(alloc.clone(), policy.clone())],
                    "eth0",
                    &[],
                    &nat,
                    &candidate_forward,
                    &candidate_input,
                )
                .is_err(),
                "duplicate {chain} rule {marker:?} was accepted"
            );
        }

        for (chain, marker, move_to_end) in [
            ("forward", "ip saddr != 172.16.0.30 counter drop", true),
            ("forward", "ip daddr 172.16.0.0/16 drop", true),
            ("forward", "ip daddr 169.254.0.0/16 drop", true),
            ("forward", "oifname != \"eth0\" drop", true),
            ("forward", "oifname \"insta7\" ct state new drop", true),
            ("forward", "oifname \"insta7\" ct state invalid drop", true),
            (
                "forward",
                "oifname \"insta7\" ct state untracked drop",
                true,
            ),
            (
                "forward",
                "oifname \"insta7\" ct direction original drop",
                true,
            ),
            ("forward", "ct state established,related accept", false),
            (
                "forward",
                "ip daddr 198.51.100.10 tcp dport 443 accept",
                false,
            ),
            (
                "forward",
                "ip daddr 203.0.113.20 udp dport 53 accept",
                false,
            ),
            ("forward", "ip saddr 172.16.0.30 drop", false),
            ("input", "ip saddr != 172.16.0.30 counter drop", true),
            ("input", "ct state established,related accept", false),
            ("input", "iifname \"insta7\" drop", false),
        ] {
            let mut candidate_forward = forward.clone();
            let mut candidate_input = input.clone();
            let lines = if chain == "forward" {
                &mut candidate_forward
            } else {
                &mut candidate_input
            };
            let mut reordered = lines.lines().map(str::to_owned).collect::<Vec<_>>();
            let position = reordered
                .iter()
                .position(|line| line.contains(marker))
                .expect("baseline policy contains rule");
            let moved = reordered.remove(position);
            if move_to_end {
                reordered.push(moved);
            } else {
                reordered.insert(0, moved);
            }
            *lines = reordered.join("\n");
            assert!(
                validate_complete_effective_security_policies(
                    &[(alloc.clone(), policy.clone())],
                    "eth0",
                    &[],
                    &nat,
                    &candidate_forward,
                    &candidate_input,
                )
                .is_err(),
                "reordered {chain} rule {marker:?} was accepted"
            );
        }
    }

    #[test]
    fn complete_policy_validation_rejects_wrong_provisioner_uplink() {
        let alloc = NetAlloc::for_idx(7);
        let policy = EgressPolicy {
            allowlist: vec!["198.51.100.10:443".into()],
            allow_existing: true,
            exit: None,
            declared: None,
        };
        let (nat, forward, input) = complete_policy_listings(&alloc, &policy);
        let wrong_guard_uplink = forward.replace("oifname != \"eth0\"", "oifname != \"wlan0\"");

        assert!(
            validate_complete_effective_security_policies(
                &[(alloc.clone(), policy.clone())],
                "eth0",
                &[],
                &nat,
                &wrong_guard_uplink,
                &input,
            )
            .is_err(),
            "a complete forward policy accepted a guard for the wrong uplink"
        );
        let wrong_nat_uplink = nat.replace("oifname \"eth0\"", "oifname \"wlan0\"");
        assert!(
            validate_complete_effective_security_policies(
                &[(alloc, policy)],
                "eth0",
                &[],
                &wrong_nat_uplink,
                &forward,
                &input,
            )
            .is_err(),
            "a complete policy accepted masquerade for the wrong uplink"
        );
    }

    #[test]
    fn masquerade_validation_rejects_wrong_provisioner_uplink() {
        let alloc = NetAlloc::for_idx(7);
        let wrong_uplink = format!(
            "iifname \"{}\" ip saddr {} oifname \"wlan0\" masquerade",
            alloc.tap, alloc.guest_ip
        );

        assert!(
            !valid_masquerade_rule_for_uplink(
                &wrong_uplink,
                &nft_quote(&alloc.tap),
                &alloc.guest_ip,
                "eth0",
            ),
            "a masquerade rule for the wrong uplink was accepted"
        );
    }

    struct ConntrackFixture {
        root: PathBuf,
        old_path: Option<std::ffi::OsString>,
    }

    impl ConntrackFixture {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../target")
                .join(format!("net-conntrack-test-{}", Uuid::new_v4()));
            let bin = root.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let script = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_CT_ROOT/commands"
if [ "${0##*/}" = nft ] && [ "$TARIT_TEST_CT_MODE" = nft-failure ]; then exit 1; fi
case "${0##*/}:$*" in
  'ip:-j link show')
    if [ -e "$TARIT_TEST_CT_ROOT/tap" ]; then echo '[{"ifname":"insta0"}]'; else echo '[]'; fi ;;
  'ip:link del insta0')
    [ "$TARIT_TEST_CT_MODE" != 'delete-failure' ] || exit 1
    rm -f "$TARIT_TEST_CT_ROOT/tap" ;;
  'ip:link set insta0 down'|'ip:link show dev insta0')
    if [ "$TARIT_TEST_CT_MODE" = no-device ] && [ ! -e "$TARIT_TEST_CT_ROOT/tap" ]; then
      echo 'Cannot find device "insta0"' >&2; exit 1
    fi
    [ "$TARIT_TEST_CT_MODE" != down-failure ] || exit 1 ;;
  'ip:route get 8.8.8.8') echo '8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2' ;;
  'nft:-j list chain ip taritd_nat post') echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  'nft:-j list chain ip taritd_nat vm_egress') echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  'nft:-j list chain ip taritd_nat vm_input') echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  'nft:add rule ip taritd_nat '*)
    shift 4; chain=$1; shift
    printf '%s\n' "$*" >> "$TARIT_TEST_CT_ROOT/$chain" ;;
  'nft:-a list chain ip taritd_nat '*)
    shift 5
    if [ -f "$TARIT_TEST_CT_ROOT/$1" ]; then cat "$TARIT_TEST_CT_ROOT/$1"; fi ;;
  conntrack:*)
    case "$TARIT_TEST_CT_MODE" in
      timeout) exec /bin/sleep 10 ;;
      overflow) i=0; while [ "$i" -lt 2048 ]; do printf 'diagnostic diagnostic diagnostic\n' >&2; i=$((i+1)); done; exit 1 ;;
      no-match) echo 'conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.' >&2; exit 1 ;;
      failure) echo 'conntrack: Operation not permitted' >&2; exit 1 ;;
    esac
    case "$*" in
      *"$TARIT_TEST_CT_FAIL_SELECTOR"*)
        if [ -n "$TARIT_TEST_CT_FAIL_SELECTOR" ]; then echo 'conntrack: injected failure' >&2; exit 1; fi ;;
    esac ;;
esac
"#;
            for name in ["ip", "nft", "conntrack", "sysctl", "tc"] {
                let path = bin.join(name);
                std::fs::write(&path, script).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let old_path = std::env::var_os("PATH");
            std::env::set_var(
                "PATH",
                format!(
                    "{}:{}",
                    bin.display(),
                    old_path.as_deref().unwrap_or_default().to_string_lossy()
                ),
            );
            std::env::set_var("TARIT_TEST_CT_ROOT", &root);
            Self { root, old_path }
        }

        fn provisioner(&self, allocator: SlotAllocator) -> NetProvisioner {
            let state_path = self.root.join("state.json");
            persist_allocator(&state_path, &allocator).unwrap();
            NetProvisioner {
                inner: Mutex::new(allocator),
                network_transactions: NetworkTransactionLock::default(),
                state_path,
                uplink: "eth0".into(),
                quota: VmNetQuotaConfig::default(),
                denied_destinations: denied_egress_destinations(&[]),
                recovered_tap_owners: HashMap::new(),
                fail_closed: AtomicBool::new(false),
                retry_cursor: AtomicU32::new(0),
                exits: Mutex::new(HashMap::new()),
            }
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.root.join("commands")).unwrap_or_default()
        }

        fn persisted(&self) -> NetStateFile {
            serde_json::from_slice(&std::fs::read(self.root.join("state.json")).unwrap()).unwrap()
        }
    }

    impl Drop for ConntrackFixture {
        fn drop(&mut self) {
            if let Some(path) = &self.old_path {
                std::env::set_var("PATH", path);
            } else {
                std::env::remove_var("PATH");
            }
            for name in [
                "TARIT_TEST_CT_ROOT",
                "TARIT_TEST_CT_MODE",
                "TARIT_TEST_CT_FAIL_SELECTOR",
            ] {
                std::env::remove_var(name);
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires dedicated network namespace; run test/conntrack-reuse-isolated.sh"]
    fn conntrack_linux_namespace_invalidation_preserves_unrelated_flows() {
        let namespace = std::fs::read_link("/proc/self/ns/net").unwrap();
        let expected = std::env::var_os("TARIT_TEST_CT_ISOLATED_NS")
            .expect("use isolated namespace test script");
        let outer =
            std::env::var_os("TARIT_TEST_CT_OUTER_NS").expect("use isolated namespace test script");
        assert_eq!(namespace.as_os_str(), expected);
        assert_ne!(
            expected, outer,
            "refusing to modify caller's network namespace"
        );
        let alloc = NetAlloc::for_slot(Uuid::new_v4(), 0).unwrap();
        let guest = alloc.guest_ip.as_str();
        // INSERT infers family from tuple addresses; conntrack-tools 1.4.8
        // rejects --family for INSERT (it remains supported for DELETE/LIST).
        // Include noninverse NAT reply tuples: each of the four selectors must
        // delete a flow that none of the preceding selectors would match.
        for (index, (protocol, source, destination, reply_source, reply_destination, zone)) in [
            (
                "tcp",
                guest,
                "203.0.113.10",
                "203.0.113.10",
                "198.51.100.1",
                "0",
            ),
            (
                "udp",
                "192.0.2.10",
                guest,
                "198.51.100.2",
                "192.0.2.10",
                "0",
            ),
            (
                "udp",
                "192.0.2.11",
                "198.51.100.3",
                guest,
                "192.0.2.11",
                "0",
            ),
            (
                "tcp",
                "198.51.100.4",
                "203.0.113.11",
                "203.0.113.11",
                guest,
                "0",
            ),
            (
                "udp",
                "172.16.0.6",
                "203.0.113.12",
                "203.0.113.12",
                "172.16.0.6",
                "0",
            ),
            ("udp", guest, "203.0.113.13", "203.0.113.13", guest, "7"),
        ]
        .into_iter()
        .enumerate()
        {
            let port = (20_000 + index).to_string();
            let mut args = vec![
                "-I",
                "-p",
                protocol,
                "--orig-src",
                source,
                "--orig-dst",
                destination,
                "--reply-src",
                reply_source,
                "--reply-dst",
                reply_destination,
                "--sport",
                &port,
                "--dport",
                "443",
                "--reply-port-src",
                "443",
                "--reply-port-dst",
                &port,
                "--timeout",
                "300",
                "--zone",
                zone,
            ];
            if protocol == "tcp" {
                args.extend(["--state", "ESTABLISHED"]);
            }
            run("conntrack", &args).unwrap();
        }
        run(
            "conntrack",
            &[
                "-I",
                "-p",
                "icmp",
                "--orig-src",
                guest,
                "--orig-dst",
                "203.0.113.14",
                "--icmp-type",
                "8",
                "--icmp-code",
                "0",
                "--icmp-id",
                "1234",
                "--timeout",
                "300",
                "--zone",
                "0",
            ],
        )
        .unwrap();
        run(
            "conntrack",
            &[
                "-I",
                "-p",
                "udp",
                "--orig-src",
                "2001:db8::2",
                "--orig-dst",
                "2001:db8::10",
                "--sport",
                "23000",
                "--dport",
                "443",
                "--timeout",
                "300",
                "--zone",
                "0",
            ],
        )
        .unwrap();
        let before = command_stdout("conntrack", &["-L", "-f", "ipv4", "--zone", "0"]).unwrap();
        assert_eq!(
            before.lines().count(),
            6,
            "kernel fixtures must exist before invalidation"
        );
        flush_guest_conntrack(&alloc).unwrap();
        flush_guest_conntrack(&alloc).unwrap(); // A second cleanup must accept zero matches.
        let remaining = command_stdout("conntrack", &["-L", "-f", "ipv4", "--zone", "0"]).unwrap();
        assert_eq!(remaining.lines().count(), 1, "{remaining}");
        assert!(remaining.contains("src=172.16.0.6"));
        let other_zone = command_stdout("conntrack", &["-L", "-f", "ipv4", "--zone", "7"]).unwrap();
        assert_eq!(other_zone.lines().count(), 1);
        assert!(other_zone.contains(guest));
        let ipv6 = command_stdout("conntrack", &["-L", "-f", "ipv6", "--zone", "0"]).unwrap();
        assert_eq!(ipv6.lines().count(), 1);
        assert!(ipv6.contains("2001:db8::2"));
    }

    #[test]
    fn conntrack_filters_cover_both_directions_without_other_slots_or_zones() {
        let alloc = NetAlloc::for_slot(Uuid::new_v4(), 7).unwrap();
        let commands = conntrack_delete_argv(&alloc).unwrap();
        assert_eq!(commands.len(), 4);
        for (args, selector) in
            commands
                .iter()
                .zip(["--orig-src", "--orig-dst", "--reply-src", "--reply-dst"])
        {
            assert_eq!(
                args,
                &command_argv(&["-D", "-f", "ipv4", "--zone", "0", selector, "172.16.0.30"])
            );
        }
        let mut forged = alloc;
        forged.guest_ip = "172.16.0.34; flush ruleset".into();
        assert!(conntrack_delete_argv(&forged).is_err());
    }

    #[test]
    fn conntrack_teardown_flushes_before_free_and_stale_cleanup_cannot_touch_reused_slot() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let mut allocator = SlotAllocator::empty();
        let old = allocator.allocate(Uuid::new_v4()).unwrap();
        let other = allocator.allocate(Uuid::new_v4()).unwrap();
        let provisioner = fixture.provisioner(allocator);
        std::fs::write(fixture.root.join("tap"), "").unwrap();
        provisioner.teardown(&old).unwrap();
        let log = fixture.log();
        assert!(log.find("ip link del insta0").unwrap() < log.find("conntrack -D").unwrap());
        assert!(log.rfind("conntrack -D").unwrap() < log.find("nft -a list chain").unwrap());
        assert_eq!(log.matches("conntrack -D").count(), 4);
        assert_eq!(fixture.persisted().allocations.len(), 1);
        assert_eq!(fixture.persisted().allocations[0].vm_id, other.vm_id);
        provisioner.teardown(&old).unwrap();
        assert_eq!(fixture.log(), log, "repeated free cleanup must be a no-op");

        let replacement = provisioner
            .inner
            .lock()
            .unwrap()
            .allocate(Uuid::new_v4())
            .unwrap();
        assert_eq!(replacement.idx, old.idx);
        assert!(matches!(
            provisioner.teardown(&old),
            Err(OrchError::Conflict(_))
        ));
        assert_eq!(
            fixture.log(),
            log,
            "stale cleanup must not flush new owner's flows"
        );
        provisioner
            .prepare_slot_for_provision(&replacement)
            .unwrap();
        assert_eq!(
            fixture.log().matches("conntrack -D").count(),
            8,
            "reuse also requires a fresh flush barrier"
        );
        assert!(!fixture
            .log()
            .contains(&format!("--orig-src {}", other.guest_ip)));
    }

    #[test]
    fn conntrack_failure_at_each_tuple_selector_quarantines_the_persisted_slot() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for selector in ["--orig-src", "--orig-dst", "--reply-src", "--reply-dst"] {
            let fixture = ConntrackFixture::new();
            let mut allocator = SlotAllocator::empty();
            let alloc = allocator.allocate(Uuid::new_v4()).unwrap();
            let provisioner = fixture.provisioner(allocator);
            std::fs::write(fixture.root.join("tap"), "").unwrap();
            std::env::set_var("TARIT_TEST_CT_FAIL_SELECTOR", selector);
            let error = provisioner.teardown(&alloc).unwrap_err();
            assert!(error.to_string().contains("retaining allocation"));
            assert!(!fixture.root.join("tap").exists());
            assert_eq!(fixture.persisted().allocations[0].vm_id, alloc.vm_id);
            let next = provisioner
                .inner
                .lock()
                .unwrap()
                .allocate(Uuid::new_v4())
                .unwrap();
            assert_eq!(next.idx, 1, "failed slot cannot be reused");
            assert!(fixture.persisted().allocations[0].quarantined);
            assert!(provisioner
                .allocation_for_vm(alloc.vm_id)
                .unwrap()
                .is_none());
            assert!(
                fixture.log().contains("nft -a list chain"),
                "remove inert policy before transferring ownership"
            );
            // A later successful cleanup releases only the failed reservation.
            std::env::remove_var("TARIT_TEST_CT_FAIL_SELECTOR");
            provisioner.teardown(&alloc).unwrap();
            assert!(provisioner.inner.lock().unwrap().free.contains(&0));
        }
    }

    #[test]
    fn conntrack_empty_delete_is_idempotent_but_permission_errors_are_not_success() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let alloc = NetAlloc::for_slot(Uuid::new_v4(), 0).unwrap();
        std::env::set_var("TARIT_TEST_CT_MODE", "no-match");
        flush_guest_conntrack(&alloc).unwrap();
        flush_guest_conntrack(&alloc).unwrap();
        assert_eq!(fixture.log().matches("conntrack -D").count(), 8);
        std::env::set_var("TARIT_TEST_CT_MODE", "failure");
        assert!(flush_guest_conntrack(&alloc).is_err());
    }

    #[test]
    fn conntrack_preprovision_failure_retains_reservation_and_never_creates_tap() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let provisioner = fixture.provisioner(SlotAllocator::empty());
        let vm = Uuid::new_v4();
        std::env::set_var("TARIT_TEST_CT_MODE", "failure");
        assert!(provisioner.provision(vm).is_err());
        assert_eq!(fixture.persisted().allocations[0].vm_id, vm);
        assert_eq!(provisioner.inner.lock().unwrap().by_vm[&vm], 0);
        assert!(!fixture.log().contains("ip tuntap"));
        assert!(!fixture.log().contains(" up"));
        // Missing conntrack is also a closed barrier, never a best-effort skip.
        std::fs::remove_file(fixture.root.join("bin/conntrack")).unwrap();
        std::env::set_var("PATH", fixture.root.join("bin"));
        let error = provisioner.provision(Uuid::new_v4()).unwrap_err();
        assert!(error.to_string().contains("conntrack"));
        assert_eq!(fixture.persisted().allocations.len(), 2);
        assert!(!fixture.log().contains("ip tuntap"));
    }

    #[test]
    fn conntrack_failed_create_does_not_poison_another_tenants_create() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let provisioner = fixture.provisioner(SlotAllocator::empty());
        let failed_vm = Uuid::new_v4();
        std::env::set_var("TARIT_TEST_CT_MODE", "failure");
        assert!(provisioner.provision(failed_vm).is_err());
        assert!(fixture.persisted().allocations[0].quarantined);
        // Failure may persist for this slot while new addresses still work.
        std::env::remove_var("TARIT_TEST_CT_MODE");
        std::env::set_var("TARIT_TEST_CT_FAIL_SELECTOR", "172.16.0.2");
        let healthy = provisioner.provision(Uuid::new_v4()).unwrap();
        assert_eq!(healthy.idx, 1);
        assert!(fixture.log().contains("ip link set insta1 up"));
        assert!(provisioner.allocation_for_vm(failed_vm).unwrap().is_none());
        // Existing policy for the healthy tenant remains valid during retry.
        provisioner.retry_pending_cleanup();
        provisioner
            .validate_complete_effective_policies(None)
            .unwrap();
        assert_eq!(provisioner.inner.lock().unwrap().by_vm[&failed_vm], 0);
    }

    #[test]
    fn conntrack_quarantine_survives_restart_and_retry_releases_only_flushed_slots() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let provisioner = fixture.provisioner(SlotAllocator::empty());
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        std::env::set_var("TARIT_TEST_CT_MODE", "failure");
        assert!(provisioner.provision(first).is_err());
        assert!(provisioner.provision(second).is_err());
        drop(provisioner);
        std::env::remove_var("TARIT_TEST_CT_MODE");
        // A selective deletion fault does not fail the read-only startup probe.
        std::env::set_var("TARIT_TEST_CT_FAIL_SELECTOR", "172.16.0.2");
        let recovered = NetProvisioner::new(
            fixture.root.join("state.json"),
            [first, second],
            VmNetQuotaConfig::default(),
        )
        .unwrap();
        assert_eq!(fixture.persisted().allocations.len(), 2);
        assert!(recovered.allocation_for_vm(first).unwrap().is_none());
        recovered.retry_pending_cleanup(); // first continues failing
        recovered.retry_pending_cleanup(); // second succeeds despite first
        let remaining = fixture.persisted();
        assert_eq!(remaining.allocations.len(), 1);
        assert_eq!(remaining.allocations[0].vm_id, first);
        assert!(remaining.allocations[0].quarantined);
        std::env::remove_var("TARIT_TEST_CT_FAIL_SELECTOR");
        recovered.retry_pending_cleanup();
        assert!(fixture.persisted().allocations.is_empty());
        assert_eq!(
            recovered
                .inner
                .lock()
                .unwrap()
                .allocate(Uuid::new_v4())
                .unwrap()
                .idx,
            0
        );
    }

    #[test]
    fn conntrack_deferred_teardown_requires_confirmed_isolation_and_persistence() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(Uuid::new_v4()).unwrap();
        let provisioner = fixture.provisioner(allocator);
        std::fs::write(fixture.root.join("tap"), "").unwrap();
        std::env::set_var("TARIT_TEST_CT_MODE", "failure");
        provisioner.teardown_or_defer(&alloc).unwrap();
        assert!(!fixture.root.join("tap").exists());
        assert!(fixture.persisted().allocations[0].quarantined);
        // An earlier quarantine marker is not proof of current isolation.
        std::fs::write(fixture.root.join("tap"), "").unwrap();
        std::env::set_var("TARIT_TEST_CT_MODE", "delete-failure");
        assert!(provisioner.teardown_or_defer(&alloc).is_err());
        assert!(fixture.root.join("tap").exists());
        std::env::set_var("TARIT_TEST_CT_MODE", "failure");
        std::fs::remove_file(&provisioner.state_path).unwrap();
        std::fs::create_dir(&provisioner.state_path).unwrap();
        assert!(
            provisioner.teardown_or_defer(&alloc).is_err(),
            "a failed durable handoff cannot report terminal cleanup success"
        );
    }

    #[test]
    fn conntrack_cleanup_retry_owns_nft_failures_before_quarantine_completes() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(Uuid::new_v4()).unwrap();
        let provisioner = fixture.provisioner(allocator);
        std::env::set_var("TARIT_TEST_CT_MODE", "nft-failure");
        assert!(provisioner.teardown_or_defer(&alloc).is_err());
        let entry = fixture.persisted().allocations.remove(0);
        assert!(entry.cleanup_pending);
        assert!(!entry.quarantined);
        assert!(provisioner
            .allocation_for_vm(alloc.vm_id)
            .unwrap()
            .is_none());
        std::env::remove_var("TARIT_TEST_CT_MODE");
        provisioner.retry_pending_cleanup();
        assert!(fixture.persisted().allocations.is_empty());
    }

    #[test]
    fn conntrack_background_retry_does_not_hold_host_lock_for_foreground_timeout() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(Uuid::new_v4()).unwrap();
        allocator.quarantined.insert(alloc.vm_id);
        allocator.cleanup_pending.insert(alloc.vm_id);
        let provisioner = fixture.provisioner(allocator);
        std::env::set_var("TARIT_TEST_CT_MODE", "timeout");
        let start = std::time::Instant::now();
        provisioner.retry_pending_cleanup();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(fixture.persisted().allocations[0].quarantined);
        assert!(!provisioner.inner.lock().unwrap().free.contains(&alloc.idx));
    }

    /// taritd was killed after it persisted a new VM's slot and before the TAP
    /// existed. The next start used to fail on that slot every time, with every
    /// VM of the node contained.
    #[test]
    fn a_slot_persisted_without_its_tap_does_not_stop_startup() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fixture = ConntrackFixture::new();
        let vm_id = Uuid::new_v4();
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(vm_id).unwrap();
        persist_allocator(&fixture.root.join("state.json"), &allocator).unwrap();
        std::env::set_var("TARIT_TEST_CT_MODE", "no-device");

        let start = || {
            NetProvisioner::new(
                fixture.root.join("state.json"),
                [vm_id],
                VmNetQuotaConfig::default(),
            )
        };
        start().unwrap();
        let provisioner = start().unwrap();
        let log = fixture.log();
        assert!(!log.contains("ip_forward=0"), "{log}");
        assert!(!log.contains("ip link set insta0 up"), "{log}");
        // The slot is still this VM's: only confirmed VMM death releases it.
        let persisted = fixture.persisted().allocations;
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].vm_id, vm_id);
        assert_eq!(
            provisioner.allocation_for_vm(vm_id).unwrap().as_ref(),
            Some(&alloc)
        );
        provisioner
            .validate_complete_effective_policies(None)
            .unwrap();

        // Neither a policy change nor its containment may touch the host.
        for error in [
            provisioner
                .apply_egress(&alloc, &[], &[], false)
                .unwrap_err(),
            provisioner
                .apply_exit(&alloc, Some([192, 0, 2, 9].into()))
                .unwrap_err(),
        ] {
            assert!(matches!(error, OrchError::Conflict(_)), "{error}");
        }
        provisioner.contain(&alloc, OrchError::Internal("undo failed".into()));
        assert!(!fixture.log().contains("ip_forward=0"));

        provisioner.teardown_vm_id(vm_id).unwrap();
        assert!(fixture.persisted().allocations.is_empty());
        assert!(!provisioner.is_tap_lost(&alloc).unwrap());
    }

    #[test]
    fn a_tap_that_is_listed_or_found_by_name_is_never_set_aside() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fixture = ConntrackFixture::new();
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(Uuid::new_v4()).unwrap();
        let provisioner = fixture.provisioner(allocator);
        for (tap_listed, mode) in [
            (true, "no-device"),
            (true, "down-failure"),
            // Not listed, but found by name.
            (false, ""),
        ] {
            let tap = fixture.root.join("tap");
            let _ = std::fs::remove_file(&tap);
            if tap_listed {
                std::fs::write(&tap, "").unwrap();
            }
            std::env::set_var("TARIT_TEST_CT_MODE", mode);
            assert_eq!(
                provisioner
                    .set_aside_lost_taps(vec![alloc.clone()])
                    .unwrap(),
                std::slice::from_ref(&alloc),
                "{tap_listed} {mode}"
            );
            assert!(!provisioner.is_tap_lost(&alloc).unwrap());
        }
    }

    #[test]
    fn conntrack_startup_failure_does_not_mutate_live_networking() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let fixture = ConntrackFixture::new();
        std::fs::write(fixture.root.join("tap"), "").unwrap();
        std::env::set_var("TARIT_TEST_CT_MODE", "failure");
        assert!(startup_preflight().is_err());
        assert!(fixture.root.join("tap").exists());
        assert!(!fixture.log().contains("ip link set"));
        assert!(!fixture.log().contains("ip link del"));
        assert!(!fixture.log().contains("nft "));
        assert!(!fixture.log().contains("sysctl "));
        std::fs::remove_file(fixture.root.join("bin/conntrack")).unwrap();
        std::env::set_var("PATH", fixture.root.join("bin"));
        assert!(startup_preflight().is_err());
        assert!(fixture.root.join("tap").exists());
        assert!(!fixture.log().contains("ip link set"));
        assert!(!fixture.log().contains("ip link del"));
    }

    #[test]
    fn conntrack_process_deadline_and_diagnostic_limit_fail_closed() {
        let _guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let _fixture = ConntrackFixture::new();
        std::env::set_var("TARIT_TEST_CT_MODE", "timeout");
        let started = std::time::Instant::now();
        let error = run_conntrack_delete(&[], Duration::from_millis(30)).unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(1));
        std::env::set_var("TARIT_TEST_CT_MODE", "overflow");
        let error = run_conntrack_delete(&[], Duration::from_secs(1)).unwrap_err();
        assert!(error.to_string().contains("diagnostics exceeded limit"));
    }

    #[test]
    fn teardown_link_delete_failure_retains_policy_and_slot() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-teardown-link-delete-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:-j link show") echo '[{"ifname":"insta7"}]' ;;
  "ip:link set insta7 down") ;;
  "ip:link del insta7") echo "simulated link-delete failure" >&2; exit 1 ;;
  "nft:-a list chain ip taritd_nat post") echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade comment \"taritd slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 1" ;;
  "nft:-a list chain ip taritd_nat vm_egress") echo "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 2" ;;
  "nft:-a list chain ip taritd_nat vm_input") echo "iifname \"insta7\" drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 3" ;;
  "nft:list tables netdev") echo "table netdev taritd_ingress_7" ;;
  "nft:-a list table netdev taritd_ingress_7") cat <<EOF
table netdev taritd_ingress_7 {
 chain ingress {
  type filter hook ingress device "insta7" priority filter; policy drop;
  ether type arp accept comment "taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7"
  ether type ip accept comment "taritd-ingress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7"
 }
}
EOF
  ;;
esac
"#;
        for name in ["conntrack", "ip", "nft"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let mut allocator = SlotAllocator::empty();
        let alloc = NetAlloc::for_slot(vm_id, 7).unwrap();
        allocator.free.remove(&7);
        allocator.by_slot.insert(7, vm_id);
        allocator.by_vm.insert(vm_id, 7);
        allocator
            .egress_by_vm
            .insert(vm_id, Some(EgressPolicy::default()));
        persist_allocator(&state_path, &allocator).unwrap();
        let provisioner = NetProvisioner {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactionLock::default(),
            state_path: state_path.clone(),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_VM_ID", vm_id.to_string());
        let error = provisioner
            .teardown(&alloc)
            .expect_err("a failed TAP deletion must fail teardown for callers");
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");
        std::env::remove_var("TARIT_TEST_VM_ID");

        let commands = std::fs::read_to_string(&log).unwrap();
        assert!(
            error.to_string().contains("cannot delete contained TAP"),
            "{error}"
        );
        assert!(provisioner.is_current_allocation(&alloc).unwrap());
        assert!(provisioner.is_cleanup_pending(&alloc).unwrap());
        assert!(provisioner.require_active_allocation(&alloc).is_err());
        assert!(std::fs::read_to_string(&state_path)
            .unwrap()
            .contains(&vm_id.to_string()));
        std::fs::remove_dir_all(&root).unwrap();
        assert!(commands.contains("ip link set insta7 down"), "{commands}");
        assert!(commands.contains("ip link del insta7"), "{commands}");
        assert!(
            !commands.contains("nft delete rule") && !commands.contains("nft delete table"),
            "teardown removed policy after link deletion failed:\n{commands}"
        );
    }

    #[test]
    fn teardown_keeps_ownership_when_an_unknown_exact_tagged_rule_remains() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let vm_id = Uuid::new_v4();
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-teardown-unknown-residual-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();

        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:-j link show")
    [ -e "$TARIT_TEST_STATE.tap-deleted" ] && echo '[]' || echo '[{"ifname":"insta7"}]'
    ;;
  "ip:link set insta7 down") ;;
  "ip:link del insta7") touch "$TARIT_TEST_STATE.tap-deleted" ;;
  "nft:-a list chain ip taritd_nat post")
    echo "iifname \"insta7\" ip saddr 172.16.0.30 oifname \"eth0\" masquerade comment \"taritd slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 1"
    ;;
  "nft:-a list chain ip taritd_nat vm_egress")
    echo "iifname \"insta7\" ip saddr 172.16.0.30 drop comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 2"
    echo "iifname \"insta7\" ip saddr 172.16.0.30 tcp flags syn accept comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 55"
    ;;
  "nft:-a list chain ip taritd_nat vm_input")
    echo "iifname \"insta7\" drop comment \"taritd-input slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 3"
    ;;
  "nft:list tables netdev") ;;
  "nft:-a list table ip taritd_nat")
    echo "table ip taritd_nat {"
    echo " chain vm_egress {"
    echo "  iifname \"insta7\" ip saddr 172.16.0.30 tcp flags syn accept comment \"taritd-egress slot=7 vm=$TARIT_TEST_VM_ID tap=insta7\" # handle 55"
    echo " }"
    echo "}"
    ;;
esac
"#;
        for name in ["conntrack", "ip", "nft"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }

        let mut allocator = SlotAllocator::empty();
        let alloc = NetAlloc::for_slot(vm_id, 7).unwrap();
        allocator.free.remove(&7);
        allocator.by_slot.insert(7, vm_id);
        allocator.by_vm.insert(vm_id, 7);
        allocator
            .egress_by_vm
            .insert(vm_id, Some(EgressPolicy::default()));
        persist_allocator(&state_path, &allocator).unwrap();
        let provisioner = NetProvisioner {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactionLock::default(),
            state_path: state_path.clone(),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };

        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        std::env::set_var("TARIT_TEST_STATE", root.join("fake-state"));
        std::env::set_var("TARIT_TEST_VM_ID", vm_id.to_string());
        let error = provisioner
            .teardown(&alloc)
            .expect_err("an unknown tagged residual must retain ownership");
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        for variable in [
            "TARIT_TEST_COMMAND_LOG",
            "TARIT_TEST_STATE",
            "TARIT_TEST_VM_ID",
        ] {
            std::env::remove_var(variable);
        }

        let commands = std::fs::read_to_string(&log).unwrap();
        assert!(
            error.to_string().contains("tagged policy remains"),
            "{error}"
        );
        assert!(provisioner.is_current_allocation(&alloc).unwrap());
        assert!(provisioner.is_cleanup_pending(&alloc).unwrap());
        assert!(provisioner.require_active_allocation(&alloc).is_err());
        assert!(std::fs::read_to_string(&state_path)
            .unwrap()
            .contains(&vm_id.to_string()));
        assert!(
            commands.contains("nft delete rule ip taritd_nat post handle 1")
                && commands.contains("nft delete rule ip taritd_nat vm_egress handle 2")
                && commands.contains("nft delete rule ip taritd_nat vm_input handle 3"),
            "exact tagged policy was not cleaned first:\n{commands}"
        );
        assert!(
            !commands.contains("handle 55"),
            "unknown tagged policy was deleted automatically:\n{commands}"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn provisioning_retains_old_policy_when_existing_tap_cannot_be_deleted() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-provision-existing-tap-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let bin = root.join("bin");
        let log = root.join("commands.log");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&bin).unwrap();
        let command = r#"#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TARIT_TEST_COMMAND_LOG"
case "${0##*/}:$*" in
  "ip:-j link show") echo '[{"ifname":"insta7"}]' ;;
  "ip:link set insta7 down") ;;
  "ip:link del insta7") echo "simulated link-delete failure" >&2; exit 1 ;;
esac
"#;
        for name in ["conntrack", "ip", "nft"] {
            let path = bin.join(name);
            std::fs::write(&path, command).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = std::fs::metadata(&path).unwrap().permissions();
                permissions.set_mode(0o755);
                std::fs::set_permissions(&path, permissions).unwrap();
            }
        }
        let provisioner = NetProvisioner {
            inner: Mutex::new(SlotAllocator::empty()),
            network_transactions: NetworkTransactionLock::default(),
            state_path: root.join("state.json"),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };
        let alloc = NetAlloc::for_slot(Uuid::new_v4(), 7).unwrap();
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                bin.display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_TEST_COMMAND_LOG", &log);
        let error = provisioner
            .prepare_slot_for_provision(&alloc)
            .expect_err("a surviving strict TAP must abort provisioning");
        if let Some(path) = old_path {
            std::env::set_var("PATH", path);
        } else {
            std::env::remove_var("PATH");
        }
        std::env::remove_var("TARIT_TEST_COMMAND_LOG");

        let commands = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert!(
            error.to_string().contains("pre-existing strict TAP"),
            "{error}"
        );
        assert!(
            !commands.contains("nft "),
            "old slot policy was touched before TAP deletion was confirmed:\n{commands}"
        );
    }

    #[test]
    fn network_transaction_serializes_update_against_release_and_slot_reuse() {
        use std::sync::mpsc;

        let lock = std::sync::Arc::new(NetworkTransactionLock::default());
        let allocator = std::sync::Arc::new(Mutex::new(SlotAllocator::empty()));
        let vm_id = Uuid::new_v4();
        let released = allocator.lock().unwrap().allocate(vm_id).unwrap();
        let update_entered = std::sync::Arc::new(std::sync::Barrier::new(2));
        let release_attempted = std::sync::Arc::new(std::sync::Barrier::new(2));
        let (update_done_tx, update_done_rx) = mpsc::channel();
        let (reuse_tx, reuse_rx) = mpsc::channel();

        let update_lock = std::sync::Arc::clone(&lock);
        let update_entered_worker = std::sync::Arc::clone(&update_entered);
        let update = std::thread::spawn(move || {
            update_lock
                .run(|| {
                    update_entered_worker.wait();
                    update_done_rx.recv().unwrap();
                })
                .unwrap();
        });

        let release_lock = std::sync::Arc::clone(&lock);
        let release_allocator = std::sync::Arc::clone(&allocator);
        let release_attempted_worker = std::sync::Arc::clone(&release_attempted);
        let released_for_worker = released.clone();
        let release = std::thread::spawn(move || {
            release_attempted_worker.wait();
            release_lock
                .run(|| {
                    let mut allocator = release_allocator.lock().unwrap();
                    allocator.free(&released_for_worker);
                    reuse_tx
                        .send(allocator.allocate(Uuid::new_v4()).unwrap().idx)
                        .unwrap();
                })
                .unwrap();
        });

        update_entered.wait();
        release_attempted.wait();
        assert!(
            reuse_rx.recv_timeout(Duration::from_millis(20)).is_err(),
            "release/reuse ran while the update transaction held the network lock"
        );
        update_done_tx.send(()).unwrap();
        assert_eq!(reuse_rx.recv().unwrap(), released.idx);
        update.join().unwrap();
        release.join().unwrap();
    }

    #[test]
    fn ambiguous_directory_sync_retains_slot_and_fails_closed_provisioning() {
        let _environment_guard = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-state-directory-sync-failure-test-{}-{sequence}",
                std::process::id()
            ));
        let state_path = root.join("state.json");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let vm_id = Uuid::new_v4();
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(vm_id).unwrap();
        persist_allocator(&state_path, &allocator).unwrap();
        let provisioner = NetProvisioner {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactionLock::default(),
            state_path: state_path.clone(),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        };

        FAIL_NEXT_STATE_DIRECTORY_SYNC.store(true, Ordering::SeqCst);
        let error = provisioner
            .free_allocation_locked(&alloc)
            .expect_err("directory-sync ambiguity must retain the allocation");

        assert!(
            error.to_string().contains("fail-closed"),
            "unexpected persistence error: {error}"
        );
        assert!(provisioner.require_active_allocation(&alloc).is_ok());
        assert!(
            !std::fs::read_to_string(&state_path)
                .unwrap()
                .contains(&vm_id.to_string()),
            "the rename completed before the injected directory-sync failure"
        );
        assert!(matches!(
            provisioner.provision(Uuid::new_v4()),
            Err(OrchError::Internal(message)) if message.contains("fail-closed")
        ));

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn stale_fixed_new_state_file_does_not_block_unique_persistence() {
        let sequence = RECOVERY_TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!(
                "net-state-stale-temp-test-{}-{sequence}",
                std::process::id()
            ));
        let state_path = root.join("state.json");
        let stale = state_write_path(&state_path);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&stale, "unrelated stale writer").unwrap();

        persist_entries(&state_path, Vec::new()).unwrap();

        assert!(
            stale.exists(),
            "persistence must not select a fixed .new path"
        );
        assert!(std::fs::read_to_string(&state_path)
            .unwrap()
            .contains("\"version\": 3"));
        assert!(
            std::fs::read_dir(&root).unwrap().all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".tmp-")),
            "failed persistence cleanup left a generated temporary file"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
