//! Shared work for many VM networks at once.
//!
//! Every nft transaction waits for the kernel to retire the old rule set, and
//! a listing, a conntrack scan or a durable state write costs the same for one
//! VM as for twenty. So a caller queues what it needs and takes the lock; the
//! caller that gets the lock serves everyone who queued while it waited. A
//! caller that is alone pays for its own request and nothing else.
use super::*;
use std::collections::VecDeque;
use std::sync::{Arc, MutexGuard};

/// Most requests one caller serves at a time.
const BATCH_REQUESTS: usize = 32;
/// Most rule lines in one nft transaction; a request longer than this goes
/// alone. An unprivileged netlink socket refuses a few thousand.
const BATCH_RULE_LINES: usize = 600;
const VM_GATES: usize = 64;

/// The locks of the network layer. Take them in this order: a VM's gate, the
/// rule lock ([`Self::run`]) or the conntrack lock, the state writer, and last
/// `NetProvisioner::inner`. Nothing waits for a gate while holding another.
pub(super) struct NetworkTransactions {
    /// One change at a time to the nft rules.
    ///
    /// Holds the table as it was after the last change that listed it, which
    /// is how it still is unless someone else changed it. nft refuses a stale
    /// handle, and then it is read again.
    rules: Mutex<Option<RuleListing>>,
    rule_changes: Queue<RuleChange, Result<(), OrchError>>,
    conntrack: Mutex<()>,
    conntrack_flushes: Queue<ConntrackFlush, Result<(), OrchError>>,
    /// Generation of the allocator that is on disk.
    recorded: Mutex<u64>,
    /// Setup, update and teardown of one VM's network exclude each other.
    vm_gates: Vec<Mutex<()>>,
}

impl Default for NetworkTransactions {
    fn default() -> Self {
        Self {
            rules: Mutex::new(None),
            rule_changes: Queue::default(),
            conntrack: Mutex::new(()),
            conntrack_flushes: Queue::default(),
            recorded: Mutex::new(0),
            vm_gates: (0..VM_GATES).map(|_| Mutex::new(())).collect(),
        }
    }
}

impl NetworkTransactions {
    /// Run `work` with no other change to the rules in progress.
    pub(super) fn run<T>(&self, work: impl FnOnce() -> T) -> Result<T, OrchError> {
        let mut listing = self
            .rules
            .lock()
            .map_err(|_| OrchError::Internal("net rule lock poisoned".into()))?;
        *listing = None;
        Ok(work())
    }

    /// Run `work` with no other operation on this VM's network in progress.
    pub(super) fn for_vm<T>(
        &self,
        vm_id: Uuid,
        work: impl FnOnce() -> Result<T, OrchError>,
    ) -> Result<T, OrchError> {
        let gate = (vm_id.as_u128() % VM_GATES as u128) as usize;
        let _guard = self.vm_gates[gate]
            .lock()
            .map_err(|_| OrchError::Internal("net VM gate poisoned".into()))?;
        work()
    }
}

struct Queued<T, R> {
    request: T,
    answer: Arc<Mutex<Option<R>>>,
}

/// Requests waiting for whoever next holds the lock that guards their work.
struct Queue<T, R>(Mutex<VecDeque<Queued<T, R>>>);

impl<T, R> Default for Queue<T, R> {
    fn default() -> Self {
        Self(Mutex::new(VecDeque::new()))
    }
}

fn poisoned<G>(_: std::sync::PoisonError<G>) -> OrchError {
    OrchError::Internal("net queue poisoned".into())
}

impl<T, R> Queue<T, R> {
    fn waiting(&self) -> Result<MutexGuard<'_, VecDeque<Queued<T, R>>>, OrchError> {
        self.0.lock().map_err(poisoned)
    }

    /// Queue `request`, wait for `lock`, and return its answer. `serve`
    /// answers a batch in order; `weight` bounds how much goes in one.
    fn submit<S>(
        &self,
        request: T,
        lock: &Mutex<S>,
        weight: impl Fn(&T) -> usize,
        limit: usize,
        serve: impl Fn(&mut S, &[T]) -> Vec<R>,
    ) -> Result<R, OrchError> {
        let answer = Arc::new(Mutex::new(None));
        self.waiting()?.push_back(Queued {
            request,
            answer: Arc::clone(&answer),
        });
        let mut state = lock.lock().map_err(poisoned)?;
        loop {
            if let Some(answer) = answer.lock().map_err(poisoned)?.take() {
                return Ok(answer);
            }
            // The request is still queued, so there is a batch to serve.
            let (mut requests, mut answers, mut total) = (Vec::new(), Vec::new(), 0);
            {
                let mut waiting = self.waiting()?;
                while let Some(next) = waiting.front() {
                    total += weight(&next.request);
                    if !requests.is_empty() && (total > limit || requests.len() == BATCH_REQUESTS) {
                        break;
                    }
                    let Some(next) = waiting.pop_front() else {
                        break;
                    };
                    requests.push(next.request);
                    answers.push(next.answer);
                }
            }
            if requests.is_empty() {
                return Err(OrchError::Internal("net request was not answered".into()));
            }
            for (slot, result) in answers.iter().zip(serve(&mut state, &requests)) {
                *slot.lock().map_err(poisoned)? = Some(result);
            }
        }
    }
}

/// One VM's part of an nft transaction.
#[derive(Debug, Clone)]
pub(super) enum RuleChange {
    /// Everything a new TAP needs before it may come up. Rules an earlier
    /// owner left on the slot are removed.
    Install {
        alloc: NetAlloc,
        policy: EgressPolicy,
    },
    /// Every rule of the allocation, or of whoever had its slot, and its
    /// ingress policy where it still has one.
    Remove {
        alloc: NetAlloc,
        whole_slot: bool,
        ingress: Vec<IngressHome>,
    },
    /// New egress rules for a policy that is recorded. They go in behind a
    /// drop of all the VM's traffic, which is lifted once they are checked.
    ReplaceEgress {
        alloc: NetAlloc,
        policy: EgressPolicy,
    },
}

impl RuleChange {
    fn alloc(&self) -> &NetAlloc {
        match self {
            Self::Install { alloc, .. }
            | Self::Remove { alloc, .. }
            | Self::ReplaceEgress { alloc, .. } => alloc,
        }
    }

    /// Whether the rules must be checked before the change counts as made.
    fn activates(&self) -> bool {
        matches!(self, Self::Install { .. } | Self::ReplaceEgress { .. })
    }

    /// About how many lines the change adds to a transaction.
    fn lines(&self) -> usize {
        match self {
            Self::Install { policy, .. } => 32 + policy.allowlist.len(),
            Self::Remove { .. } => 24,
            Self::ReplaceEgress { policy, .. } => 8 + policy.allowlist.len(),
        }
    }
}

/// `nft -a list table ip taritd_nat`, by chain.
pub(super) struct RuleListing {
    pub(super) nat: String,
    pub(super) forward: String,
    pub(super) input: String,
}

impl RuleListing {
    fn read() -> Result<Self, OrchError> {
        Self::parse(&command_stdout(
            "nft",
            &["-a", "list", "table", "ip", NFT_TABLE],
        )?)
    }

    fn parse(listing: &str) -> Result<Self, OrchError> {
        let (mut nat, mut forward, mut input) = (None, None, None);
        let mut chain: Option<&mut String> = None;
        for line in listing.lines() {
            let text = line.trim();
            if let Some(rest) = text.strip_prefix("chain ") {
                chain = match rest.split_whitespace().next() {
                    Some(NFT_CHAIN) => Some(nat.get_or_insert_with(String::new)),
                    Some(NFT_FWD_CHAIN) => Some(forward.get_or_insert_with(String::new)),
                    Some(NFT_INPUT_CHAIN) => Some(input.get_or_insert_with(String::new)),
                    _ => None,
                };
            } else if text == "}" {
                chain = None;
            } else if let Some(chain) = chain.as_deref_mut() {
                chain.push_str(text);
                chain.push('\n');
            }
        }
        match (nat, forward, input) {
            (Some(nat), Some(forward), Some(input)) => Ok(Self {
                nat,
                forward,
                input,
            }),
            _ => Err(OrchError::Internal(format!(
                "net: table ip {NFT_TABLE} has lost one of its chains"
            ))),
        }
    }

    fn chains(&self) -> [(&'static str, &str); 3] {
        [
            (NFT_CHAIN, &self.nat),
            (NFT_FWD_CHAIN, &self.forward),
            (NFT_INPUT_CHAIN, &self.input),
        ]
    }

    /// Script lines that delete the managed rules of `slot` that `select` picks.
    fn deletions(&self, slot: u32, select: impl Fn(&TaritdNftRuleTag) -> bool) -> Vec<String> {
        // Most rules belong to other slots; do not parse those.
        let tagged = format!(" slot={slot} ");
        self.chains()
            .into_iter()
            .flat_map(|(chain, rules)| rules.lines().map(move |line| (chain, line)))
            .filter(|(_, line)| line.contains(&tagged))
            .filter(|(chain, line)| {
                parse_taritd_nft_rule_tag(line).is_some_and(|tag| select(&tag))
                    && is_recognized_taritd_rule(chain, line)
            })
            .filter_map(|(chain, line)| {
                nft_handle(line)
                    .map(|handle| format!("delete rule ip {NFT_TABLE} {chain} handle {handle}"))
            })
            .collect()
    }

    fn validate_ownership(&self) -> Result<(), OrchError> {
        validate_taritd_nat_chain(&self.nat)?;
        validate_taritd_security_chain(NFT_FWD_CHAIN, &self.forward)?;
        validate_taritd_security_chain(NFT_INPUT_CHAIN, &self.input)
    }
}

/// Lift the drops that egress replacements which passed their check are
/// behind, all in one transaction. One that stays fails its change.
fn release_replaced_egress(
    listing: &mut RuleListing,
    changes: &[RuleChange],
    results: &mut [Result<(), OrchError>],
) {
    let mut script = Vec::new();
    let mut released = Vec::new();
    for (change, result) in changes.iter().zip(results) {
        let (RuleChange::ReplaceEgress { alloc, .. }, Ok(())) = (change, &result) else {
            continue;
        };
        let drops = listing.deletions(alloc.idx, |tag| is_update_quarantine_of(tag, alloc));
        if drops.is_empty() {
            *result = Err(OrchError::Internal(format!(
                "net: missing egress update quarantine for {}",
                alloc.tap
            )));
            continue;
        }
        script.extend(drops);
        released.push((alloc, result));
    }
    if script.is_empty() {
        return;
    }
    match run_nft_script(&(script.join("\n") + "\n")) {
        Ok(()) => {
            listing.forward = listing
                .forward
                .lines()
                .filter(|line| {
                    !parse_taritd_nft_rule_tag(line).is_some_and(|tag| {
                        released
                            .iter()
                            .any(|(alloc, _)| is_update_quarantine_of(&tag, alloc))
                    })
                })
                .flat_map(|line| [line, "\n"])
                .collect();
        }
        Err(error) => {
            for (alloc, result) in released {
                *result = Err(OrchError::Internal(format!(
                    "net: release the new egress rules of {}: {error}",
                    alloc.tap
                )));
            }
        }
    }
}

fn is_update_quarantine_of(tag: &TaritdNftRuleTag, alloc: &NetAlloc) -> bool {
    tag.kind == TaritdNftRuleKind::EgressUpdateQuarantine && owned_by(tag, alloc)
}

fn owned_by(tag: &TaritdNftRuleTag, alloc: &NetAlloc) -> bool {
    tag.slot == alloc.idx && tag.vm_id == alloc.vm_id && tag.tap == alloc.tap
}

impl NetProvisioner {
    /// Make one change to the nft rules, with whatever else is waiting.
    pub(super) fn change_rules(&self, change: RuleChange) -> Result<(), OrchError> {
        self.network_transactions.rule_changes.submit(
            change,
            &self.network_transactions.rules,
            RuleChange::lines,
            BATCH_RULE_LINES,
            |known, changes| self.apply_rule_changes(known, changes),
        )?
    }

    /// Apply `changes` in one transaction. If nft refuses it, nothing was
    /// changed and each goes on its own, so one bad change fails alone.
    pub(super) fn apply_rule_changes(
        &self,
        known: &mut Option<RuleListing>,
        changes: &[RuleChange],
    ) -> Vec<Result<(), OrchError>> {
        // The listing may be out of date, or nft may have taken the script and
        // failed only then, so everything is tried once more. The scripts
        // replace what is there and can be repeated.
        let committed = known
            .take()
            .map_or_else(RuleListing::read, Ok)
            .and_then(|before| self.commit_rule_changes(&before, changes))
            .or_else(|_| self.commit_rule_changes(&RuleListing::read()?, changes));
        match committed {
            Ok(()) => self.check_rule_changes(known, changes),
            Err(_) if changes.len() > 1 => changes
                .iter()
                .flat_map(|change| self.apply_rule_changes(known, std::slice::from_ref(change)))
                .collect(),
            Err(error) => vec![Err(error)],
        }
    }

    fn commit_rule_changes(
        &self,
        before: &RuleListing,
        changes: &[RuleChange],
    ) -> Result<(), OrchError> {
        if changes
            .iter()
            .any(|change| matches!(change, RuleChange::ReplaceEgress { .. }))
        {
            before.validate_ownership()?;
        }
        let mut script = Vec::new();
        for change in changes {
            script.extend(self.rule_change_script(change, before)?);
        }
        if !script.is_empty() {
            run_nft_script(&(script.join("\n") + "\n"))?;
        }
        for change in changes {
            if let RuleChange::Remove { alloc, ingress, .. } = change {
                if ingress.contains(&IngressHome::OwnTable) {
                    self.forget_own_ingress_table(alloc.idx);
                }
            }
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        for change in changes {
            let vm_id = change.alloc().vm_id;
            match change {
                // The recorded policy is the one just installed.
                RuleChange::Install { .. } => {
                    inner.installed.remove(&vm_id);
                }
                RuleChange::Remove { .. } => {
                    inner.installed.insert(vm_id, None);
                }
                RuleChange::ReplaceEgress { policy, .. } => {
                    inner.set_installed(vm_id, Some(policy.clone()));
                }
            }
        }
        Ok(())
    }

    fn rule_change_script(
        &self,
        change: &RuleChange,
        before: &RuleListing,
    ) -> Result<Vec<String>, OrchError> {
        match change {
            RuleChange::Install { alloc, policy } => {
                let mut script = before.deletions(alloc.idx, |tag| tag.slot == alloc.idx);
                script.extend(self.install_script(alloc, policy)?);
                Ok(script)
            }
            RuleChange::Remove {
                alloc,
                whole_slot,
                ingress,
            } => {
                let mut script = before.deletions(alloc.idx, |tag| {
                    owned_by(tag, alloc) || (*whole_slot && tag.slot == alloc.idx)
                });
                script.extend(ingress.iter().flat_map(|home| home.deletion(alloc.idx)));
                Ok(script)
            }
            RuleChange::ReplaceEgress { alloc, policy } => Ok(vec![
                egress_update_quarantine_rule(alloc),
                egress_replacement_script(alloc, policy, &before.forward)?
                    .trim_end()
                    .to_owned(),
            ]),
        }
    }

    /// The rules of a new TAP: its ingress table, guards, NAT and egress.
    pub(super) fn install_script(
        &self,
        alloc: &NetAlloc,
        policy: &EgressPolicy,
    ) -> Result<Vec<String>, OrchError> {
        let guards = tap_provision_argv(alloc, &self.uplink, None, &self.denied_destinations);
        Ok(guards
            .into_iter()
            .filter(|argv| is_nft(argv))
            .chain([masquerade_nft_argv(alloc, &self.uplink, policy.exit)])
            .chain(egress_policy_argv(
                alloc,
                &policy.allowlist,
                policy.allow_existing,
            )?)
            .map(|argv| argv[1..].join(" "))
            .collect())
    }

    /// Check a transaction nft took: removed rules are gone, and every active
    /// VM has exactly its policy. Then let replaced egress rules take effect.
    fn check_rule_changes(
        &self,
        known: &mut Option<RuleListing>,
        changes: &[RuleChange],
    ) -> Vec<Result<(), OrchError>> {
        let mut after = RuleListing::read();
        let policies = match &after {
            Ok(after) if changes.iter().any(RuleChange::activates) => self.validate_listing(after),
            _ => Ok(()),
        };
        let activations = changes.iter().filter(|change| change.activates()).count();
        if policies.is_err() {
            if let Ok(after) = &after {
                self.undo_installs(after, changes);
            }
        }
        let mut results = changes
            .iter()
            .map(|change| match (change, &after) {
                (_, Err(error)) => Err(OrchError::Internal(format!(
                    "net: check the rules of {}: {error}",
                    change.alloc().tap
                ))),
                (RuleChange::Remove { alloc, .. }, Ok(after)) => {
                    if after
                        .chains()
                        .iter()
                        .any(|(_, rules)| has_exact_allocation_tag(rules, alloc))
                    {
                        Err(OrchError::Internal(format!(
                            "net: tagged policy remains for {} after exact cleanup; retaining allocation ownership",
                            alloc.tap
                        )))
                    } else {
                        Ok(())
                    }
                }
                (_, Ok(_)) => match &policies {
                    Ok(()) => Ok(()),
                    // Someone else's change may be the bad one.
                    Err(_) if activations > 1 => self
                        .apply_rule_changes(&mut None, std::slice::from_ref(change))
                        .remove(0),
                    Err(error) => Err(OrchError::Internal(error.to_string())),
                },
            })
            .collect::<Vec<_>>();
        if let (Ok(after), Ok(())) = (&mut after, &policies) {
            release_replaced_egress(after, changes, &mut results);
        }
        *known = after.ok().filter(|_| policies.is_ok());
        results
    }

    /// Take back rules that did not pass the check. Their TAPs are down, and
    /// the callers clean up again; this keeps the rules from failing the
    /// check for everyone else in the meantime.
    fn undo_installs(&self, after: &RuleListing, changes: &[RuleChange]) {
        let removals = changes
            .iter()
            .filter_map(|change| match change {
                RuleChange::Install { alloc, .. } => Some(RuleChange::Remove {
                    alloc: alloc.clone(),
                    whole_slot: true,
                    ingress: vec![IngressHome::Shared],
                }),
                _ => None,
            })
            .collect::<Vec<_>>();
        if removals.is_empty() {
            return;
        }
        if let Err(error) = self.commit_rule_changes(after, &removals) {
            tracing::error!(%error, "net: rules that failed their check could not be removed yet");
        }
    }

    pub(super) fn validate_listing(&self, listing: &RuleListing) -> Result<(), OrchError> {
        validate_complete_effective_security_policies(
            &self.installed_policies()?,
            &self.uplink,
            &self.denied_destinations,
            &listing.nat,
            &listing.forward,
            &listing.input,
        )
    }

    /// The policy each allocation's rules must have now. An allocation whose
    /// rules are not installed yet, or were removed, must have none.
    fn installed_policies(&self) -> Result<Vec<(NetAlloc, EgressPolicy)>, OrchError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))?;
        inner
            .by_slot
            .iter()
            .filter(|(_, vm_id)| !inner.quarantined.contains(vm_id))
            .filter_map(|(slot, vm_id)| {
                let alloc = match NetAlloc::for_slot(*vm_id, *slot) {
                    Ok(alloc) => alloc,
                    Err(error) => return Some(Err(error)),
                };
                match inner.installed.get(vm_id) {
                    Some(None) => None,
                    Some(Some(policy)) => Some(Ok((alloc, policy.clone()))),
                    None => Some(
                        inner
                            .egress_policy_for(&alloc)
                            .map(|policy| (alloc, policy)),
                    ),
                }
            })
            .collect()
    }

    /// Change the allocator and return once the change is durable. Callers
    /// that arrive while a write is in progress share the next one. If the
    /// write fails, `undo` takes the change back before anyone else writes.
    pub(super) fn record<T>(
        &self,
        operation: &str,
        change: impl FnOnce(&mut SlotAllocator) -> Result<T, OrchError>,
        undo: impl FnOnce(&mut SlotAllocator, T),
    ) -> Result<T, OrchError> {
        let allocator = || {
            self.inner
                .lock()
                .map_err(|_| OrchError::Internal("net allocator lock poisoned".into()))
        };
        let (value, generation) = {
            let mut inner = allocator()?;
            let value = change(&mut inner)?;
            inner.generation += 1;
            (value, inner.generation)
        };
        let mut recorded = self
            .network_transactions
            .recorded
            .lock()
            .map_err(|_| OrchError::Internal("net state writer poisoned".into()))?;
        if *recorded >= generation {
            return Ok(value);
        }
        let (entries, generation) = {
            let inner = allocator()?;
            (inner.entries(), inner.generation)
        };
        match persist_entries(&self.state_path, entries) {
            Ok(()) => {
                *recorded = generation;
                Ok(value)
            }
            Err(error) => {
                undo(&mut *allocator()?, value);
                Err(self.persistence_failure(operation, error))
            }
        }
    }

    /// Remove every connection-tracking entry of a guest address, with
    /// whatever else is waiting. The TAP must be absent.
    pub(super) fn flush_conntrack(
        &self,
        alloc: &NetAlloc,
        timeout: Duration,
    ) -> Result<(), OrchError> {
        self.network_transactions.conntrack_flushes.submit(
            ConntrackFlush {
                alloc: alloc.clone(),
                timeout,
            },
            &self.network_transactions.conntrack,
            |_| 1,
            BATCH_REQUESTS,
            |(), flushes| flush_guests_conntrack(flushes),
        )?
    }
}
