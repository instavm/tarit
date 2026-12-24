//! Startup check that lets a recovered TAP keep forwarding.
//!
//! Recovery contains a TAP because it cannot assume anything about the rules
//! a previous taritd left behind. This module reads what is installed and
//! names the TAPs whose live state is exactly what this binary would program
//! now from the persisted policy. Only those skip containment. Anything
//! missing, extra, out of order, unreadable or ambiguous is not named, and
//! recovery contains and rebuilds it as if this module did not exist.
//!
//! It only reads: it never changes a TAP, a rule or the persisted state.

use super::*;
use std::time::Instant;

/// What the installed state is compared with. The identity fields are `None`
/// before the database is open; the check is then repeated once they are
/// known, before recovery relies on it.
#[derive(Clone)]
pub(super) struct Expected {
    pub state_path: PathBuf,
    pub quota: VmNetQuotaConfig,
    pub denied: Vec<Ipv4Net>,
    pub exits: BTreeMap<String, std::net::Ipv4Addr>,
    pub identity: Option<Identity>,
}

#[derive(Clone)]
pub(super) struct Identity {
    pub live_vm_ids: HashSet<Uuid>,
    pub tap_owners: HashMap<Uuid, (u32, u32)>,
    pub stored_exits: HashMap<Uuid, String>,
    pub committed_egress: HashMap<Uuid, CommittedEgress>,
}

/// The whole check reads local state and normally takes well under a second.
/// TAPs that would fail it stay up until it ends, so it must end.
pub(super) const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Text and comment of one rule, without counters and handle.
type Rule = (String, String);
/// One slot's rules in the NAT, forward and input chains, in order.
type SlotRules = [Vec<Rule>; 3];

const CHAINS: [&str; 3] = [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN];

/// A saved allocation and its policy.
pub(super) type Candidate = (NetAlloc, EgressPolicy);

/// Allocations the state file assigns to a VM that may still be live, with
/// the committed policy once that is known. Only these can be verified. Reads nothing but the state file.
pub(super) fn candidates(expected: &Expected, deadline: Instant) -> Vec<Candidate> {
    let expected = expected.clone();
    before(deadline, move || saved_candidates(&expected)).unwrap_or_else(|error| {
        tracing::warn!(%error, "net: saved network state not usable; containing every TAP");
        Vec::new()
    })
}

/// Run a read-only step that may hang on a file system or a command. A step
/// that is given up on keeps its thread, but nobody uses its result.
fn before<T: Send + 'static>(
    deadline: Instant,
    step: impl FnOnce() -> Result<T, OrchError> + Send + 'static,
) -> Result<T, OrchError> {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("net-verify".into())
        .spawn(move || done.send(step()))
        .map_err(|error| unproven(format!("start the check: {error}")))?;
    result
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_else(|_| {
            Err(unproven(format!(
                "the check did not finish within {CHECK_TIMEOUT:?}"
            )))
        })
}

fn saved_candidates(expected: &Expected) -> Result<Vec<Candidate>, OrchError> {
    let no_vms = HashSet::new();
    let deny_all = CommittedEgress::default();
    let live = expected.identity.as_ref().map(|id| &id.live_vm_ids);
    load_state(&expected.state_path, live.unwrap_or(&no_vms))?
        .into_iter()
        .filter(|entry| !entry.quarantined && !entry.cleanup_pending)
        .filter(|entry| live.is_none_or(|live| live.contains(&entry.vm_id)))
        .filter_map(|entry| Some((entry.slot, entry.vm_id, entry.egress?)))
        .filter(|(_, vm_id, policy)| {
            expected.identity.as_ref().is_none_or(|id| {
                let committed = id.committed_egress.get(vm_id);
                committed.unwrap_or(&deny_all).is_saved_as(policy)
            })
        })
        .map(|(slot, vm_id, policy)| Ok((NetAlloc::for_slot(vm_id, slot)?, policy)))
        .collect()
}

/// The TAPs of `candidates` proven to carry exactly their persisted policy.
/// Empty when the shared part of the ruleset, or anything the check needs, is
/// not as expected, or when the check does not finish in time.
pub(super) fn verified_taps(
    expected: Expected,
    candidates: Vec<Candidate>,
    deadline: Instant,
) -> BTreeSet<String> {
    before(deadline, move || try_verified_taps(&expected, &candidates)).unwrap_or_else(|error| {
        tracing::warn!(%error, "net: installed rules not verified; containing every TAP");
        BTreeSet::new()
    })
}

fn try_verified_taps(
    expected: &Expected,
    candidates: &[Candidate],
) -> Result<BTreeSet<String>, OrchError> {
    if candidates.is_empty() {
        return Ok(BTreeSet::new());
    }
    // `tc` prints rates rounded, so a configured quota cannot be proven here.
    if expected.quota.is_configured() {
        return Err(unproven("per-VM bandwidth quotas are configured".into()));
    }

    let uplink = default_uplink()?;
    check_exits_on_uplink(&uplink, &expected.exits)?;
    let no_exits = HashMap::new();
    let stored_exits = expected
        .identity
        .as_ref()
        .map_or(&no_exits, |id| &id.stored_exits);
    let leaving = candidates
        .iter()
        .map(|(alloc, policy)| (alloc.vm_id, policy.exit))
        .collect::<Vec<_>>();
    let unservable = unservable_exits(&leaving, stored_exits, &expected.exits);
    if !unservable.is_empty() {
        return Err(unproven(unservable.join("; ")));
    }

    // One listing, so all chains and ingress tables are from one ruleset
    // generation.
    let tables = split_tables(&command_stdout("nft", &["-a", "list", "ruleset"])?)?;
    let slots = slot_rules(
        tables
            .get(&format!("ip {NFT_TABLE}"))
            .ok_or_else(|| unproven(format!("table ip {NFT_TABLE} is missing")))?,
    )?;
    let ingress = ingress_policies(&tables)?;
    let links = links(&command_stdout("ip", &["-j", "-d", "addr", "show"])?)?;
    let qdiscs = command_stdout("tc", &["qdisc", "show"])?;
    let owners = expected
        .identity
        .as_ref()
        .filter(|id| !id.tap_owners.is_empty())
        .map(|id| {
            command_stdout("ip", &["-json", "tuntap", "show"]).map(|text| (&id.tap_owners, text))
        })
        .transpose()?;

    let mut verified = Vec::new();
    for (alloc, policy) in candidates {
        let check = || {
            let planned = planned_rules(alloc, &plan(alloc, policy, &uplink, expected)?)?;
            if slots.get(&alloc.idx) != Some(&planned.slot) {
                return Err(unproven("its rules are not its persisted policy".into()));
            }
            // After a downgrade and an upgrade a slot can have both homes. A
            // frame has to pass each of them.
            let ingress = ingress.get(&alloc.idx).map_or(&[][..], Vec::as_slice);
            if ingress.is_empty()
                || !ingress.iter().all(|(home, text)| {
                    ingress_enforces(*home, text, alloc, &expected.denied)
                        && ingress_rules(text).as_ref() == Some(&planned.ingress)
                })
            {
                return Err(unproven("its ingress policy is not the current one".into()));
            }
            check_link(links.get(&alloc.tap), alloc)?;
            check_unshaped(&qdiscs, &alloc.tap)?;
            if let Some((owners, listing)) = &owners {
                if let Some(owner) = owners.get(&alloc.vm_id) {
                    if parse_tap_owner(listing, &alloc.tap)? != Some(*owner) {
                        return Err(unproven("it belongs to another uid or gid".into()));
                    }
                }
            }
            Ok(())
        };
        match check() {
            Ok(()) => verified.push(alloc),
            Err(error) => {
                tracing::warn!(tap = %alloc.tap, vm = %alloc.vm_id, %error,
                "net: installed state not verified; containing this TAP")
            }
        }
    }
    let mut taps = BTreeSet::new();
    // Read many settings per process, within the argument length limit.
    for chunk in verified.chunks(256) {
        taps.extend(taps_with_expected_sysctls(chunk)?);
    }
    Ok(taps)
}

fn unproven(reason: String) -> OrchError {
    OrchError::Internal(format!("net: not verified: {reason}"))
}

/// Split `nft -a list ruleset` into its tables, keyed `<family> <name>`.
fn split_tables(listing: &str) -> Result<HashMap<String, String>, OrchError> {
    let mut tables = HashMap::new();
    let mut open: Option<(String, String)> = None;
    for line in listing.lines() {
        if let Some((key, mut text)) = open.take() {
            text.push_str(line);
            text.push('\n');
            if line != "}" {
                open = Some((key, text));
            } else if tables.insert(key.clone(), text).is_some() {
                return Err(unproven(format!("table {key} is listed twice")));
            }
        } else if let Some(header) = line.strip_prefix("table ") {
            let words = without_handle(header).split_whitespace();
            let &[family, name, "{"] = words.collect::<Vec<_>>().as_slice() else {
                return Err(unproven(format!("unreadable table header {line:?}")));
            };
            open = Some((format!("{family} {name}"), format!("{line}\n")));
        } else if !line.trim().is_empty() && !line.starts_with('#') {
            return Err(unproven(format!("unreadable ruleset line {line:?}")));
        }
    }
    match open {
        Some((key, _)) => Err(unproven(format!("table {key} is cut short"))),
        None => Ok(tables),
    }
}

/// The ingress policy of every slot, each as `nft -a` lists it on its own. The
/// shared table must hold nothing but the chains of TAPs: a flag on it, such as
/// `dormant`, would apply to all of them.
fn ingress_policies(
    tables: &HashMap<String, String>,
) -> Result<HashMap<u32, Vec<(IngressHome, String)>>, OrchError> {
    let mut policies = HashMap::<u32, Vec<(IngressHome, String)>>::new();
    for (key, text) in tables {
        let Some(name) = key.strip_prefix("netdev ") else {
            continue;
        };
        if name == NFT_INGRESS_TABLE {
            for (slot, listing) in shared_ingress_chains(text)? {
                policies
                    .entry(slot)
                    .or_default()
                    .push((IngressHome::Shared, listing));
            }
        } else if let Some(slot) = slot_of_own_ingress_table(name) {
            policies
                .entry(slot)
                .or_default()
                .push((IngressHome::OwnTable, text.clone()));
        }
    }
    Ok(policies)
}

fn shared_ingress_chains(table: &str) -> Result<Vec<(u32, String)>, OrchError> {
    let mut chains = Vec::new();
    let mut open: Option<(u32, String)> = None;
    let lines = table.lines().collect::<Vec<_>>();
    // The first and last line are the table's own.
    for line in lines.get(1..lines.len() - 1).unwrap_or_default() {
        let text = line.trim();
        if let Some((slot, mut listing)) = open.take() {
            listing.push_str(line);
            listing.push('\n');
            if text == "}" {
                listing.push('}');
                chains.push((slot, listing));
            } else {
                open = Some((slot, listing));
            }
        } else if !text.is_empty() {
            let slot = without_handle(text)
                .strip_prefix("chain ")
                .and_then(|rest| rest.strip_suffix(" {"))
                .and_then(slot_from_tap)
                .ok_or_else(|| {
                    unproven(format!("unexpected {text:?} in table {NFT_INGRESS_TABLE}"))
                })?;
            open = Some((
                slot,
                format!("table netdev {NFT_INGRESS_TABLE} {{\n{line}\n"),
            ));
        }
    }
    match open {
        Some(_) => Err(unproven(format!("table {NFT_INGRESS_TABLE} is cut short"))),
        None => Ok(chains),
    }
}

fn without_handle(line: &str) -> &str {
    line.rsplit_once(" # handle ")
        .map_or(line, |(text, _)| text)
        .trim()
}

/// Check the shared part of Tarit's table and group its rules by slot. The
/// table must hold exactly its three base chains, and every rule in them must
/// be one Tarit writes, bound to the slot it is tagged with.
fn slot_rules(table: &str) -> Result<HashMap<u32, SlotRules>, OrchError> {
    let mut slots = HashMap::<u32, SlotRules>::new();
    let mut seen = [false; 3];
    let mut chain: Option<usize> = None;
    let mut hooked = false;
    let lines = table.lines().collect::<Vec<_>>();
    // The first and last line are the table's own.
    for line in lines.get(1..lines.len() - 1).unwrap_or_default() {
        let text = line.trim();
        let Some(index) = chain else {
            if text.is_empty() {
                continue;
            }
            let index = CHAINS
                .iter()
                .position(|name| without_handle(text) == format!("chain {name} {{"))
                .filter(|index| !std::mem::replace(&mut seen[*index], true))
                .ok_or_else(|| unproven(format!("unexpected {text:?} in table {NFT_TABLE}")))?;
            chain = Some(index);
            hooked = false;
            continue;
        };
        if !hooked {
            let hooks: [&str; 2] = [
                [
                    "type nat hook postrouting priority srcnat; policy accept;",
                    "type nat hook postrouting priority 100; policy accept;",
                ],
                [
                    "type filter hook forward priority filter; policy accept;",
                    "type filter hook forward priority 0; policy accept;",
                ],
                [
                    "type filter hook input priority filter; policy accept;",
                    "type filter hook input priority 0; policy accept;",
                ],
            ][index];
            if !hooks.contains(&text) {
                return Err(unproven(format!(
                    "chain {} is hooked as {text:?}",
                    CHAINS[index]
                )));
            }
            hooked = true;
            continue;
        }
        if text == "}" {
            chain = None;
            continue;
        }
        let tag = parse_taritd_nft_rule_tag(text)
            .filter(|_| is_recognized_taritd_rule(CHAINS[index], text))
            .ok_or_else(|| unproven(format!("unrecognized rule in {}: {text:?}", CHAINS[index])))?;
        let rule = split_rule(without_handle(text))
            .ok_or_else(|| unproven(format!("unreadable rule {text:?}")))?;
        slots.entry(tag.slot).or_default()[index].push(rule);
    }
    if chain.is_some() || seen != [true; 3] {
        return Err(unproven(format!("table {NFT_TABLE} is incomplete")));
    }
    Ok(slots)
}

fn split_rule(line: &str) -> Option<Rule> {
    let (_, comment) = line.rsplit_once(" comment ")?;
    Some((security_chain_rule_text(line)?, comment.to_string()))
}

/// Everything provisioning this allocation now would run, from the functions
/// that provision it.
fn plan(
    alloc: &NetAlloc,
    policy: &EgressPolicy,
    uplink: &str,
    expected: &Expected,
) -> Result<Vec<Vec<String>>, OrchError> {
    let mut plan = tap_provision_argv(alloc, uplink, None, &expected.denied);
    plan.push(masquerade_nft_argv(alloc, uplink, policy.exit));
    plan.extend(egress_policy_argv(
        alloc,
        &policy.allowlist,
        policy.allow_existing,
    )?);
    plan.extend(traffic_control_argv(alloc, &expected.quota));
    Ok(plan)
}

#[derive(Debug, Default)]
struct PlannedRules {
    slot: SlotRules,
    /// Without comments: those depend on where the policy lives, and
    /// `ingress_enforces` checks them.
    ingress: Vec<String>,
}

/// The rules a plan installs. Every other step must be one this module checks
/// in another way. A step it does not know, such as one a later release adds,
/// proves nothing: the TAP is rebuilt, which runs that step.
fn planned_rules(alloc: &NetAlloc, plan: &[Vec<String>]) -> Result<PlannedRules, OrchError> {
    let tap = alloc.tap.as_str();
    let ingress_hook =
        format!("{{ type filter hook ingress device {tap} priority filter ; policy drop ; }}");
    let address = format!("{}/{}", alloc.host_ip, alloc.prefix);
    let sysctls = tap_sysctl_settings(tap).map(|(setting, value)| format!("{setting}={value}"));
    let mut rules = PlannedRules::default();
    let rule = |body: &[&str]| {
        split_rule(&body.join(" "))
            .ok_or_else(|| unproven(format!("a planned rule has no comment: {body:?}")))
    };
    for argv in plan {
        let words = argv.iter().map(String::as_str).collect::<Vec<_>>();
        match words.as_slice() {
            ["nft", "add", "rule", "ip", NFT_TABLE, chain, body @ ..] => {
                let index = CHAINS
                    .iter()
                    .position(|name| name == chain)
                    .ok_or_else(|| unproven(format!("plan uses unknown chain {chain}")))?;
                rules.slot[index].push(rule(body)?);
            }
            ["nft", "add", "rule", "netdev", NFT_INGRESS_TABLE, chain, body @ ..]
                if *chain == tap =>
            {
                rules.ingress.push(rule(body)?.0);
            }
            // `ingress_enforces`
            ["nft", "add", "table", "netdev", NFT_INGRESS_TABLE] => {}
            ["nft", "add", "chain", "netdev", NFT_INGRESS_TABLE, chain, hook]
                if *chain == tap && *hook == ingress_hook => {}
            ["nft", "flush", "chain", "netdev", NFT_INGRESS_TABLE, chain] if *chain == tap => {}
            // `check_link`
            ["ip", "tuntap", "add", "dev", name, "mode", "tap"] if *name == tap => {}
            ["ip", "addr", "add", planned, "dev", name] if *planned == address && *name == tap => {}
            // `taps_with_expected_sysctls`
            ["sysctl", "-qw", settings @ ..]
                if settings
                    .iter()
                    .all(|setting| sysctls.iter().any(|known| known == setting)) => {}
            _ => {
                return Err(unproven(format!(
                    "provisioning has a step this check does not know: {}",
                    argv.join(" ")
                )))
            }
        }
    }
    Ok(rules)
}

/// The rules of a slot's ingress policy, in order and without comments.
fn ingress_rules(listing: &str) -> Option<Vec<String>> {
    listing
        .lines()
        .filter(|line| line.contains(" comment "))
        .map(|line| Some(split_rule(without_handle(line))?.0))
        .collect()
}

fn links(listing: &str) -> Result<HashMap<String, serde_json::Value>, OrchError> {
    let entries = serde_json::from_str::<Vec<serde_json::Value>>(listing)
        .map_err(|error| unproven(format!("parse ip addr JSON: {error}")))?;
    let mut links = HashMap::new();
    for entry in entries {
        let Some(name) = entry.get("ifname").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if links.insert(name.to_string(), entry.clone()).is_some() {
            return Err(unproven(format!("link {name} is listed twice")));
        }
    }
    Ok(links)
}

/// The link is an administratively up TAP, attached to no bridge (which would
/// carry frames past the IP chains), with exactly the slot's host address.
fn check_link(link: Option<&serde_json::Value>, alloc: &NetAlloc) -> Result<(), OrchError> {
    let link = link.ok_or_else(|| unproven("the TAP is missing".into()))?;
    let up = link["flags"]
        .as_array()
        .is_some_and(|flags| flags.iter().any(|flag| flag == "UP"));
    let tap = link["linkinfo"]["info_kind"] == "tun"
        && link["linkinfo"]["info_data"]["type"] == "tap"
        && link.get("master").is_none();
    let addresses = link["addr_info"]
        .as_array()
        .ok_or_else(|| unproven("the TAP's addresses are unreadable".into()))?
        .iter()
        .map(|address| (address["local"].as_str(), address["prefixlen"].as_u64()))
        .collect::<Vec<_>>();
    if !up || !tap || addresses != [(Some(alloc.host_ip.as_str()), Some(alloc.prefix.into()))] {
        return Err(unproven(format!(
            "link state: up={up}, plain TAP={tap}, addresses={addresses:?}"
        )));
    }
    Ok(())
}

/// Without a quota a TAP has no shaper and no ingress hook.
fn check_unshaped(qdiscs: &str, tap: &str) -> Result<(), OrchError> {
    for line in qdiscs.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        if words.windows(2).any(|pair| pair == ["dev", tap])
            && !matches!(
                words.get(1),
                Some(&("fq_codel" | "pfifo_fast" | "noqueue" | "mq" | "fq" | "pfifo"))
            )
        {
            return Err(unproven(format!("unexpected qdisc {line:?}")));
        }
    }
    Ok(())
}

fn taps_with_expected_sysctls(allocations: &[&NetAlloc]) -> Result<Vec<String>, OrchError> {
    if allocations.is_empty() {
        return Ok(Vec::new());
    }
    let settings = allocations
        .iter()
        .flat_map(|alloc| tap_sysctl_settings(&alloc.tap))
        .map(|(setting, _)| setting)
        .collect::<Vec<_>>();
    let listing = command_stdout(
        "sysctl",
        &settings.iter().map(String::as_str).collect::<Vec<_>>(),
    )?;
    let values = listing
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(setting, value)| (setting.trim(), value.trim()))
        .collect::<HashMap<_, _>>();
    Ok(allocations
        .iter()
        .filter(|alloc| {
            let matches = tap_sysctl_settings(&alloc.tap)
                .iter()
                .all(|(setting, value)| values.get(setting.as_str()) == Some(value));
            if !matches {
                tracing::warn!(tap = %alloc.tap, vm = %alloc.vm_id,
                    "net: interface settings changed; containing this TAP");
            }
            matches
        })
        .map(|alloc| alloc.tap.clone())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Two running VMs whose host state is exactly what `nft`, `ip`, `tc` and
    /// `sysctl` print for a freshly provisioned TAP; tests then alter it.
    struct Host {
        _lock: std::sync::MutexGuard<'static, ()>,
        root: PathBuf,
        old_path: Option<std::ffi::OsString>,
        vms: [NetAlloc; 2],
        owners: HashMap<Uuid, (u32, u32)>,
        exits: BTreeMap<String, std::net::Ipv4Addr>,
        stored_exits: HashMap<Uuid, String>,
        committed_egress: HashMap<Uuid, CommittedEgress>,
    }

    const COMMAND: &str = r#"#!/bin/sh
R="${0%/bin/*}"
printf '%s %s\n' "${0##*/}" "$*" >> "$R/log"
case "${0##*/}:$*" in
  "ip:route get 8.8.8.8") echo "8.8.8.8 via 192.0.2.1 dev eth0 src 192.0.2.2" ;;
  "ip:-j -4 addr show dev eth0") echo '[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.9"},{"family":"inet","local":"192.0.2.10"}]}]' ;;
  "ip:-j link show") cat "$R/addr" ;;
  "ip:-o link show") echo "7: insta0: <BROADCAST,UP> mtu 1500" ;;
  "ip:-j -d addr show") cat "$R/addr" ;;
  "ip:-json tuntap show") cat "$R/tuntap" ;;
  "tc:qdisc show") cat "$R/qdisc" ;;
  "nft:-a list ruleset") cat "$R/ruleset" ;;
  "nft:-a list chain ip taritd_nat "*) sed -n "/^.chain $6 {/,/^.}/p" "$R/ruleset" ;;
  "nft:-j list chain ip taritd_nat post") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"post","type":"nat","hook":"postrouting","prio":100,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_egress") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_egress","type":"filter","hook":"forward","prio":0,"policy":"accept"}}]}' ;;
  "nft:-j list chain ip taritd_nat vm_input") echo '{"nftables":[{"chain":{"family":"ip","table":"taritd_nat","name":"vm_input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}' ;;
  sysctl:-*) ;;
  sysctl:*) cat "$R/sysctl" ;;
esac
"#;

    impl Host {
        fn new() -> Self {
            let lock = super::super::tests::RECOVERY_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../target")
                .join(format!("net-verify-test-{}", Uuid::new_v4()));
            let bin = root.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            for name in ["conntrack", "ip", "nft", "sysctl", "tc"] {
                let path = bin.join(name);
                std::fs::write(&path, COMMAND).unwrap();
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
            let vms = [0, 1].map(|slot| NetAlloc::for_slot(Uuid::new_v4(), slot).unwrap());
            let host = Self {
                _lock: lock,
                root,
                old_path,
                owners: HashMap::from([(vms[0].vm_id, (200, 200)), (vms[1].vm_id, (201, 201))]),
                exits: BTreeMap::new(),
                stored_exits: HashMap::new(),
                committed_egress: vms.iter().map(|vm| (vm.vm_id, Self::committed())).collect(),
                vms,
            };
            host.write_state(NET_STATE_VERSION, "");
            host.install(&[IngressHome::Shared]);
            let addr = host.vms.iter().map(|vm| format!(
                r#"{{"ifname":"{}","flags":["BROADCAST","UP"],"linkinfo":{{"info_kind":"tun","info_data":{{"type":"tap"}}}},"addr_info":[{{"family":"inet","local":"{}","prefixlen":30}}]}}"#,
                vm.tap, vm.host_ip
            )).collect::<Vec<_>>().join(",");
            std::fs::write(host.root.join("addr"), format!("[{addr}]")).unwrap();
            std::fs::write(
                host.root.join("tuntap"),
                r#"[{"ifname":"insta0","user":200,"group":200},{"ifname":"insta1","user":201,"group":201}]"#,
            )
            .unwrap();
            std::fs::write(
                host.root.join("qdisc"),
                "qdisc noqueue 0: dev lo root refcnt 2\nqdisc fq_codel 0: dev insta0 root refcnt 2\nqdisc fq_codel 0: dev insta1 root refcnt 2\n",
            )
            .unwrap();
            let sysctls = host
                .vms
                .iter()
                .flat_map(|vm| tap_sysctl_settings(&vm.tap))
                .map(|(setting, value)| format!("{setting} = {value}\n"))
                .collect::<String>();
            std::fs::write(host.root.join("sysctl"), sysctls).unwrap();
            host
        }

        fn policy() -> EgressPolicy {
            EgressPolicy {
                allowlist: vec!["198.51.100.10:443".into(), "192.0.2.0/24".into()],
                allow_existing: true,
                exit: None,
                declared: None,
            }
        }

        fn committed() -> CommittedEgress {
            CommittedEgress {
                allowlist: Self::policy().allowlist,
                allow_existing: Self::policy().allow_existing,
            }
        }

        /// Persist both allocations; `extra` is added to the second one.
        fn write_state(&self, version: u32, extra: &str) {
            let entries = self
                .vms
                .iter()
                .map(|vm| {
                    format!(
                        r#"{{"slot":{},"vm_id":"{}","tap":"{}","egress":{}{}}}"#,
                        vm.idx,
                        vm.vm_id,
                        vm.tap,
                        serde_json::to_string(&Self::policy()).unwrap(),
                        if vm.idx == 1 { extra } else { "" }
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            std::fs::write(
                self.root.join("state.json"),
                format!(r#"{{"version":{version},"allocations":[{entries}]}}"#),
            )
            .unwrap();
        }

        /// Install every VM's policy, its ingress part in each of `homes`.
        fn install(&self, homes: &[IngressHome]) {
            std::fs::write(self.root.join("ruleset"), self.ruleset(homes)).unwrap();
        }

        /// The ruleset as nft lists it, with counters and handles.
        fn ruleset(&self, homes: &[IngressHome]) -> String {
            let denied = denied_egress_destinations(&[]);
            let mut chains = [String::new(), String::new(), String::new()];
            let mut shared = String::new();
            let mut own = String::new();
            for vm in &self.vms {
                let mut plan = tap_provision_argv(vm, "eth0", None, &denied);
                plan.push(masquerade_nft_argv(vm, "eth0", None));
                let policy = Self::policy();
                plan.extend(
                    egress_policy_argv(vm, &policy.allowlist, policy.allow_existing).unwrap(),
                );
                let listed = |body: &[String]| {
                    format!(
                        "\t\t{} # handle 9\n",
                        body.join(" ")
                            .replace("counter drop", "counter packets 3 bytes 180 drop")
                    )
                };
                let mut ingress = format!(
                    "\t\ttype filter hook ingress device \"{}\" priority filter; policy drop;\n",
                    vm.tap
                );
                for argv in plan
                    .iter()
                    .filter(|argv| argv.get(2).is_some_and(|w| w == "rule"))
                {
                    if argv[3] == "netdev" {
                        ingress += &listed(&argv[6..]);
                    } else {
                        let index = CHAINS.iter().position(|chain| *chain == argv[5]).unwrap();
                        chains[index] += &listed(&argv[6..]);
                    }
                }
                ingress += "\t}\n";
                shared += &format!("\tchain {} {{ # handle 1\n{ingress}\n", vm.tap);
                let ingress =
                    ingress.replace(IngressHome::Shared.tag(), IngressHome::OwnTable.tag());
                own += &format!(
                    "table netdev taritd_ingress_{} {{ # handle 4\n\tchain ingress {{ # handle 1\n{ingress}}}\n",
                    vm.idx
                );
            }
            let mut ingress = String::new();
            for home in homes {
                ingress += &match home {
                    IngressHome::Shared => {
                        format!("table netdev taritd_ingress {{ # handle 3\n{shared}}}\n")
                    }
                    IngressHome::OwnTable => own.clone(),
                };
            }
            format!(
                "table ip operator {{ # handle 1\n\tchain x {{ # handle 1\n\t\taccept # handle 2\n\t}}\n}}\n\
                 table ip taritd_nat {{ # handle 2\n\
                 \tchain post {{ # handle 1\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n{}\t}}\n\n\
                 \tchain vm_egress {{ # handle 2\n\t\ttype filter hook forward priority filter; policy accept;\n{}\t}}\n\n\
                 \tchain vm_input {{ # handle 3\n\t\ttype filter hook input priority filter; policy accept;\n{}\t}}\n}}\n{ingress}",
                chains[0], chains[1], chains[2]
            )
        }

        fn edit(&self, file: &str, change: impl FnOnce(String) -> String) {
            let path = self.root.join(file);
            let before = std::fs::read_to_string(&path).unwrap();
            let after = change(before.clone());
            assert_ne!(before, after, "the test changed nothing in {file}");
            std::fs::write(path, after).unwrap();
        }

        fn verified_with(&self, quota: &VmNetQuotaConfig, deny: &[Ipv4Net]) -> Vec<String> {
            let expected = Expected {
                quota: quota.clone(),
                denied: denied_egress_destinations(deny),
                ..self.expected()
            };
            let deadline = Instant::now() + CHECK_TIMEOUT;
            let candidates = candidates(&expected, deadline);
            verified_taps(expected, candidates, deadline)
                .into_iter()
                .collect()
        }

        fn expected(&self) -> Expected {
            Expected {
                state_path: self.root.join("state.json"),
                quota: VmNetQuotaConfig::default(),
                denied: denied_egress_destinations(&[]),
                exits: self.exits.clone(),
                identity: Some(Identity {
                    live_vm_ids: self.vms.iter().map(|vm| vm.vm_id).collect(),
                    tap_owners: self.owners.clone(),
                    stored_exits: self.stored_exits.clone(),
                    committed_egress: self.committed_egress.clone(),
                }),
            }
        }

        /// What startup does after its preflight.
        fn hold(&self, expected: Expected) -> HeldTaps {
            let taps = discover_startup_taps().unwrap();
            HeldTaps::contain_unverified(taps, expected).unwrap()
        }

        fn config(&self) -> crate::config::Config {
            crate::config::Config {
                enable_net: true,
                net_state_path: self.root.join("state.json"),
                socket_dir: self.root.join("sockets"),
                images_dir: self.root.join("images"),
                db_path: self.root.join("fleet.db"),
                ..crate::tests::test_config()
            }
        }

        fn lowered(&self, tap: &str) -> bool {
            self.log().contains(&format!("ip link set {tap} down"))
        }

        fn replace_command(&self, name: &str, script: &str) {
            let path = self.root.join("bin").join(name);
            std::fs::write(&path, script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn verified(&self) -> Vec<String> {
            self.verified_with(&VmNetQuotaConfig::default(), &[])
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.root.join("log")).unwrap_or_default()
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            match &self.old_path {
                Some(path) => std::env::set_var("PATH", path),
                None => std::env::remove_var("PATH"),
            }
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn exact_state_keeps_every_tap_up_through_recovery() {
        // The current layout, that of the release before it, and what a
        // downgrade and another upgrade leave.
        for homes in [
            &[IngressHome::Shared][..],
            &[IngressHome::OwnTable],
            &[IngressHome::OwnTable, IngressHome::Shared],
        ] {
            keeps_every_tap_up(homes);
        }
    }

    fn keeps_every_tap_up(homes: &[IngressHome]) {
        let host = Host::new();
        host.install(homes);
        let provisioner = NetProvisioner::new_with_tap_owners(
            host.root.join("state.json"),
            host.vms.iter().map(|vm| vm.vm_id),
            VmNetQuotaConfig::default(),
            host.owners.clone(),
            &[],
            &BTreeMap::new(),
            &HashMap::new(),
            &host.committed_egress,
        )
        .unwrap();
        assert_eq!(provisioner.all_allocations().unwrap(), host.vms);
        let log = host.log();
        for change in [
            "ip link set",
            "nft -f",
            "nft add rule",
            "nft delete",
            "tc qdisc replace",
        ] {
            assert!(!log.contains(change), "{change:?} ran:\n{log}");
        }
    }

    #[test]
    fn a_changed_slot_is_contained_and_the_other_keeps_its_network() {
        type Change = fn(String) -> String;
        // The comment tail is unique to insta1's rules.
        let ruleset: [(&str, Change); 16] = [
            ("a missing default deny", |text| {
                drop_line(&text, "iifname \"insta1\" ip saddr 172.16.0.6 drop")
            }),
            ("a missing source guard", |text| {
                drop_line(&text, "iifname \"insta1\" ip saddr != 172.16.0.6")
            }),
            ("a missing NAT rule", |text| {
                drop_line(
                    &text,
                    "iifname \"insta1\" ip saddr 172.16.0.6 oifname \"eth0\" masquerade",
                )
            }),
            ("a missing input deny", |text| {
                drop_line(&text, "iifname \"insta1\" drop")
            }),
            ("no egress-proxy accept, as before it existed", |text| {
                drop_line(
                    &text,
                    "iifname \"insta1\" ip saddr 172.16.0.6 ip daddr 172.16.0.5 tcp",
                )
            }),
            ("a duplicated allow", |text| {
                repeat_line(
                    &text,
                    "iifname \"insta1\" ip saddr 172.16.0.6 ip daddr 192.0.2.0/24",
                )
            }),
            ("a widened allow", |text| {
                text.replace(
                    "iifname \"insta1\" ip saddr 172.16.0.6 ip daddr 192.0.2.0/24",
                    "iifname \"insta1\" ip saddr 172.16.0.6 ip daddr 0.0.0.0/0",
                )
            }),
            ("a deny ahead of its guards", |text| {
                move_line_first(
                    &text,
                    "iifname \"insta1\" ip saddr 172.16.0.6 drop",
                    "vm_egress",
                )
            }),
            ("another uplink", |text| {
                text.replace(
                    "iifname \"insta1\" ip saddr 172.16.0.6 oifname \"eth0\"",
                    "iifname \"insta1\" ip saddr 172.16.0.6 oifname \"eth1\"",
                )
            }),
            ("an interrupted egress update", |text| {
                let tag = text
                    .split("comment \"taritd-egress ")
                    .map(|rest| rest.split('"').next().unwrap())
                    .find(|tag| tag.ends_with("tap=insta1"))
                    .unwrap()
                    .to_string();
                insert_first(
                    &text,
                    "vm_egress",
                    &format!("iifname \"insta1\" drop comment \"taritd-egress-update-quarantine {tag}\" # handle 90"),
                )
            }),
            ("a missing ingress chain", |text| {
                text.replace("\tchain insta1 {", "\tchain insta9 {")
            }),
            ("an ingress chain that lost its device", |text| {
                text.replace(" device \"insta1\"", "")
            }),
            ("a missing ingress drop", |text| {
                let chain = text.find("\tchain insta1 {").unwrap();
                text[..chain].to_owned() + &drop_line(&text[chain..], "ip daddr 169.254.0.0/16")
            }),
            ("an extra ingress accept", |text| {
                let chain = text.find("\tchain insta1 {").unwrap();
                text[..chain].to_owned() + &repeat_line(&text[chain..], "ether type ip accept")
            }),
            ("the ingress chain of the slot's previous VM", |text| {
                let chain = text.find("\tchain insta1 {").unwrap();
                let (_, rest) = text[chain..].split_once(" vm=").unwrap();
                let vm = rest.split(' ').next().unwrap();
                text[..chain].to_owned()
                    + &text[chain..].replace(vm, "6f0f7f7e-0d0c-4d5e-9d0f-1f7f6e0c0a01")
            }),
            ("an ingress chain that accepts by default", |text| {
                text.replace(
                    "device \"insta1\" priority filter; policy drop;",
                    "device \"insta1\" priority filter; policy accept;",
                )
            }),
        ];
        for (name, change) in ruleset {
            let host = Host::new();
            host.edit("ruleset", change);
            assert_eq!(host.verified(), ["insta0"], "{name}");
        }
        // One home that enforces the policy does not make up for another that
        // has something else.
        for (homes, from, to) in [
            (
                &[IngressHome::OwnTable][..],
                "table netdev taritd_ingress_1 {",
                "table netdev taritd_ingress_9 {",
            ),
            (
                &[IngressHome::OwnTable, IngressHome::Shared],
                "device \"insta1\" priority filter; policy drop;",
                "device \"insta1\" priority filter; policy accept;",
            ),
        ] {
            let host = Host::new();
            host.install(homes);
            assert_eq!(host.verified(), ["insta0", "insta1"], "{homes:?}");
            host.edit("ruleset", |text| replace_last(&text, from, to));
            assert_eq!(host.verified(), ["insta0"], "{homes:?}");
        }
        let other: [(&str, &str, Change); 9] = [
            ("a TAP that is down", "addr", |text| {
                replace_last(&text, "\"UP\"", "\"DOWN\"")
            }),
            ("a TAP in a bridge", "addr", |text| {
                replace_last(&text, "\"flags\"", "\"master\":\"br0\",\"flags\"")
            }),
            ("a link that is no TAP", "addr", |text| {
                replace_last(&text, "\"tun\"", "\"veth\"")
            }),
            ("another host address", "addr", |text| {
                text.replace("172.16.0.5", "172.16.0.6")
            }),
            ("a missing TAP", "addr", |text| {
                text.replace("insta1", "eth9")
            }),
            ("another owner", "tuntap", |text| text.replace("201", "999")),
            ("a shaper", "qdisc", |text| {
                replace_last(&text, "fq_codel", "tbf")
            }),
            ("IPv6 switched on", "sysctl", |text| {
                text.replace("insta1.disable_ipv6 = 1", "insta1.disable_ipv6 = 0")
            }),
            ("an unreadable setting", "sysctl", |text| {
                text.replace("net.ipv4.conf.insta1.rp_filter = 1\n", "")
            }),
        ];
        for (name, file, change) in other {
            let host = Host::new();
            host.edit(file, change);
            assert_eq!(host.verified(), ["insta0"], "{name}");
        }
        for extra in [
            r#","cleanup_pending":true"#,
            r#","quarantined":true,"cleanup_pending":true"#,
        ] {
            let host = Host::new();
            host.write_state(NET_STATE_VERSION, extra);
            assert_eq!(host.verified(), ["insta0"], "{extra}");
        }
    }

    #[test]
    fn a_rule_of_the_slots_previous_vm_contains_the_slot() {
        let host = Host::new();
        let old = NetAlloc::for_slot(Uuid::new_v4(), 1).unwrap();
        host.edit("ruleset", |text| {
            insert_first(
                &text,
                "vm_egress",
                &format!(
                    "iifname \"insta1\" ip saddr 172.16.0.6 ip daddr 0.0.0.0/0 accept comment \"{}\" # handle 90",
                    egress_comment(&old)
                ),
            )
        });
        assert_eq!(host.verified(), ["insta0"]);
    }

    #[test]
    fn a_wrong_shared_ruleset_contains_every_tap() {
        type Change = fn(String) -> String;
        let changes: [(&str, Change); 13] = [
            ("an operator's accept", |text| {
                insert_first(&text, "vm_egress", "accept # handle 90")
            }),
            ("a forged tag on a rule Tarit never writes", |text| {
                insert_first(&text, "vm_input", "iifname \"insta0\" accept comment \"taritd-input slot=0 vm=6f0f7f7e-0d0c-4d5e-9d0f-1f7f6e0c0a01 tap=insta0\" # handle 90")
            }),
            ("another chain", |text| {
                text.replace(
                    "\tchain post {",
                    "\tchain extra { # handle 8\n\t}\n\n\tchain post {",
                )
            }),
            ("a dormant table", |text| {
                text.replace(
                    "table ip taritd_nat { # handle 2\n",
                    "table ip taritd_nat { # handle 2\n\tflags dormant\n",
                )
            }),
            ("a chain on another hook", |text| {
                text.replace(
                    "hook forward priority filter",
                    "hook output priority filter",
                )
            }),
            ("a chain at another priority", |text| {
                text.replace(
                    "hook input priority filter",
                    "hook input priority filter + 1",
                )
            }),
            ("a dormant ingress table", |text| {
                text.replace(
                    "table netdev taritd_ingress { # handle 3\n",
                    "table netdev taritd_ingress { # handle 3\n\tflags dormant\n",
                )
            }),
            ("an operator's chain among the ingress chains", |text| {
                text.replace("\tchain insta0 {", "\tchain x {\n\t}\n\n\tchain insta0 {")
            }),
            ("a missing ingress table", |text| {
                text.replace("table netdev taritd_ingress {", "table netdev other {")
            }),
            ("a missing chain", |text| {
                let start = text.find("\tchain vm_input {").unwrap();
                let end = start + text[start..].find("\t}\n").unwrap() + 3;
                format!("{}{}", &text[..start], &text[end..])
            }),
            ("a missing table", |text| {
                text.replace("table ip taritd_nat {", "table ip other {")
            }),
            ("a listing that is cut short", |text| {
                text[..text.len() - 2].to_string()
            }),
            ("no listing at all", |_| String::new()),
        ];
        for (name, change) in changes {
            let host = Host::new();
            host.edit("ruleset", change);
            assert!(host.verified().is_empty(), "{name}");
        }
    }

    #[test]
    fn changed_configuration_or_unreadable_state_contains_every_tap() {
        let host = Host::new();
        assert_eq!(host.verified(), ["insta0", "insta1"]);
        assert!(host
            .verified_with(
                &VmNetQuotaConfig::default(),
                &["10.0.0.0/8".parse().unwrap()]
            )
            .is_empty());
        let quota = VmNetQuotaConfig {
            ingress_bps_max: Some(1_000_000),
            ..VmNetQuotaConfig::default()
        };
        assert!(host.verified_with(&quota, &[]).is_empty());
        host.write_state(99, "");
        assert!(host.verified().is_empty());
        std::fs::write(host.root.join("state.json"), "not JSON").unwrap();
        assert!(host.verified().is_empty());
        drop(host);

        let mut host = Host::new();
        host.stored_exits = HashMap::from([(host.vms[0].vm_id, "gone".to_string())]);
        assert!(host.verified().is_empty(), "a VM's exit is not configured");
        drop(host);

        let host = Host::new();
        host.replace_command("tc", "#!/bin/sh\nexit 1\n");
        assert!(host.verified().is_empty(), "tc failed");
    }

    #[test]
    fn only_unverified_taps_go_down_and_an_unfinished_start_contains_the_rest() {
        let host = Host::new();
        host.edit("ruleset", |text| {
            drop_line(&text, "iifname \"insta1\" drop")
        });
        let held = host.hold(host.expected());
        assert_eq!(held.all, ["insta0", "insta1"]);
        assert!(host.log().contains("ip link set insta1 down"));
        assert!(!host.log().contains("ip link set insta0 down"));
        // Startup stops before recovery finished, for example on the database.
        drop(held);
        assert!(host.log().contains("ip link set insta0 down"));
    }

    #[test]
    fn a_failing_start_contains_kept_taps_even_if_conntrack_fails_too() {
        let host = Host::new();
        host.replace_command(
            "conntrack",
            "#!/bin/sh\nR=\"${0%/bin/*}\"\n[ -e \"$R/conntrack-ran\" ] && exit 1\ntouch \"$R/conntrack-ran\"\n",
        );
        let held = HeldTaps::before_discovery(&host.config()).unwrap();
        assert_eq!(held.kept.len(), 2);
        let recovery = NetProvisioner::new_with_tap_owners(
            host.root.join("state.json"),
            host.vms.iter().map(|vm| vm.vm_id),
            VmNetQuotaConfig::default(),
            host.owners.clone(),
            &[],
            &BTreeMap::new(),
            &HashMap::new(),
            &host.committed_egress,
        );
        assert!(recovery.is_err_and(|error| error.to_string().contains("conntrack")));
        assert!(!host.log().contains("ip link set"), "{}", host.log());
        drop(held);
        assert!(host.lowered("insta0") && host.lowered("insta1"));
    }

    #[test]
    fn the_first_check_runs_without_the_database_and_live_ids_narrow_it() {
        let host = Host::new();
        let mut held = host.hold(Expected {
            identity: None,
            ..host.expected()
        });
        assert!(!host.log().contains("ip link set"), "{}", host.log());
        held.keep_live(&[host.vms[0].vm_id]).unwrap();
        assert!(host.log().contains("ip link set insta1 down"));
        assert!(!host.log().contains("ip link set insta0 down"));
        held.release();
        drop(held);
        assert!(!host.log().contains("ip link set insta0 down"));
    }

    #[test]
    fn a_vm_that_is_not_live_is_contained_before_the_check_runs() {
        let host = Host::new();
        let mut expected = host.expected();
        let identity = expected.identity.as_mut().unwrap();
        identity.live_vm_ids.remove(&host.vms[1].vm_id);
        let mut held = host.hold(expected);
        held.release();
        let log = host.log();
        assert!(!log.contains("ip link set insta0 down"), "{log}");
        assert!(
            log.find("ip link set insta1 down").unwrap() < log.find("nft -a list ruleset").unwrap(),
            "{log}"
        );
    }

    #[test]
    fn a_check_that_hangs_contains_every_tap() {
        let host = Host::new();
        host.replace_command("nft", "#!/bin/sh\nexec /bin/sleep 20\n");
        let started = std::time::Instant::now();
        let mut held = HeldTaps::before_discovery(&host.config()).unwrap();
        held.release();
        assert!(started.elapsed() < CHECK_TIMEOUT * 2);
        assert!(host.lowered("insta0") && host.lowered("insta1"));
    }

    #[test]
    fn a_start_that_fails_on_its_database_contains_the_kept_taps() {
        let host = Host::new();
        let config = host.config();
        std::fs::create_dir_all(&config.db_path).unwrap();
        let held = HeldTaps::before_discovery(&config).unwrap();
        assert_eq!(held.kept.len(), 2);
        assert!(!host.log().contains("ip link set"), "{}", host.log());
        let error = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(crate::run_server(
                config,
                held,
                Default::default(),
                Default::default(),
            ))
            .unwrap_err();
        assert!(format!("{error:#}").contains("open store"), "{error:#}");
        assert!(host.lowered("insta0") && host.lowered("insta1"));
    }

    #[test]
    fn rules_of_a_policy_that_was_never_committed_are_contained() {
        // taritd was killed after it wrote insta1's rules and saved state, and
        // before it committed the update: only allow_existing differs.
        let mut host = Host::new();
        host.committed_egress
            .get_mut(&host.vms[1].vm_id)
            .unwrap()
            .allow_existing = false;

        // As soon as the database is read, before anything slow.
        let mut held = HeldTaps::before_discovery(&host.config()).unwrap();
        assert_eq!(held.kept.len(), 2);
        held.keep_committed_egress(&host.committed_egress).unwrap();
        assert!(host.lowered("insta1") && !host.lowered("insta0"));
        held.release();

        // Recovery checks for itself, without inspecting that TAP's rules.
        assert_eq!(host.verified(), ["insta0"]);
        // A VM without a stored policy is denied everything.
        host.committed_egress.remove(&host.vms[0].vm_id);
        assert!(host.verified().is_empty());
    }

    #[test]
    fn slow_containment_leaves_the_check_of_the_others_its_time() {
        let mut host = Host::new();
        host.committed_egress.remove(&host.vms[1].vm_id);
        host.replace_command(
            "ip",
            &COMMAND.replace(
                "case \"${0##*/}:$*\" in",
                "[ \"$*\" = \"link set insta1 down\" ] && sleep 5.5\ncase \"${0##*/}:$*\" in",
            ),
        );
        let started = Instant::now();
        let mut held = host.hold(host.expected());
        assert!(started.elapsed() > CHECK_TIMEOUT);
        assert!(host.lowered("insta1") && !host.lowered("insta0"));
        held.release();
    }

    #[test]
    fn known_taps_are_contained_even_if_links_cannot_be_listed() {
        let host = Host::new();
        let held = host.hold(host.expected());
        host.replace_command(
            "ip",
            "#!/bin/sh\nprintf 'ip %s\\n' \"$*\" >> \"${0%/bin/*}/log\"\n[ \"$1\" = -j ] && exit 1\nexit 0\n",
        );
        drop(held);
        assert!(host.lowered("insta0") && host.lowered("insta1"));
        assert!(host.log().contains("net.ipv4.ip_forward=0"));
    }

    #[test]
    fn a_saved_slot_without_a_tap_does_not_decide_about_the_others() {
        let mut host = Host::new();
        host.edit("addr", |text| text.replace("insta1", "eth9"));
        // Its exit is gone, which would refuse every VM if it had a network.
        host.stored_exits = HashMap::from([(host.vms[1].vm_id, "gone".into())]);
        let mut held = host.hold(host.expected());
        assert_eq!(held.kept.keys().collect::<Vec<_>>(), ["insta0"]);
        held.release();
        assert!(!host.log().contains("ip link set"), "{}", host.log());
    }

    #[test]
    fn an_exit_renamed_in_the_configuration_contains_every_tap_once_it_is_known() {
        let host = Host::new();
        let exits = BTreeMap::from([("new".to_string(), "192.0.2.9".parse().unwrap())]);
        let mut held = host.hold(host.expected());
        let live = host.vms.clone().map(|vm| vm.vm_id);
        held.keep_servable_exits(&HashMap::from([(live[0], "new".into())]), &exits)
            .unwrap();
        assert!(!host.log().contains("ip link set"));
        held.keep_servable_exits(&HashMap::from([(live[0], "old".into())]), &exits)
            .unwrap();
        assert!(host.lowered("insta0") && host.lowered("insta1"));
    }

    #[test]
    fn a_link_step_that_a_later_release_adds_is_run_when_a_tap_is_rebuilt() {
        let alloc = NetAlloc::for_slot(Uuid::new_v4(), 3).unwrap();
        let mtu = argv("ip link set insta3 mtu 1400");
        let mut plan = tap_provision_argv(&alloc, "eth0", None, &[]);
        plan.extend([mtu.clone(), argv("ip link set insta3 up")]);
        let planned = plan.len();
        let recovery = recovery_steps(&alloc, plan);
        assert!(recovery.contains(&mtu));
        // Everything but creating and raising the TAP.
        assert_eq!(recovery.len(), planned - 2);
    }

    fn argv(command: &str) -> Vec<String> {
        command.split(' ').map(String::from).collect()
    }

    #[test]
    fn a_vm_on_a_configured_exit_is_verified_only_on_that_exit() {
        let mut host = Host::new();
        let exit: std::net::Ipv4Addr = "192.0.2.9".parse().unwrap();
        host.edit("state.json", |text| {
            let (first, second) = text.split_once("\"allow_existing\":true").unwrap();
            format!("{first}\"allow_existing\":true,\"exit\":\"{exit}\"{second}")
        });
        host.exits = BTreeMap::from([("office".into(), exit)]);
        host.stored_exits = HashMap::from([(host.vms[0].vm_id, "office".into())]);
        assert_eq!(
            host.verified(),
            ["insta1"],
            "the NAT rule still masquerades"
        );
        host.edit("ruleset", |text| {
            text.replacen("masquerade", &format!("snat to {exit}"), 1)
        });
        assert_eq!(host.verified(), ["insta0", "insta1"]);
        // The address is still an exit, but the VM's exit is another one now.
        host.exits = BTreeMap::from([
            ("office".into(), "192.0.2.10".parse().unwrap()),
            ("other".into(), exit),
        ]);
        assert!(host.verified().is_empty(), "the exit moved");
    }

    #[test]
    fn a_provisioning_step_the_check_does_not_know_proves_nothing() {
        let alloc = NetAlloc::for_slot(Uuid::new_v4(), 3).unwrap();
        let expected = Expected {
            state_path: PathBuf::new(),
            quota: VmNetQuotaConfig::default(),
            denied: denied_egress_destinations(&[]),
            exits: BTreeMap::new(),
            identity: None,
        };
        let known = plan(&alloc, &Host::policy(), "eth0", &expected).unwrap();
        planned_rules(&alloc, &known).unwrap();
        for step in [
            "ip link set insta3 mtu 1400",
            "sysctl -qw net.ipv4.conf.insta3.arp_ignore=1",
            "sysctl -qw net.ipv4.conf.insta3.rp_filter=2",
            "sysctl -qw net.ipv4.conf.insta3.rp_filter=1 net.ipv4.conf.insta3.arp_ignore=1",
            "nft add set ip taritd_nat blocked",
            "nft add chain ip taritd_nat extra",
            "nft add rule ip other vm_egress drop comment \"x\"",
            "nft add rule ip taritd_nat extra drop comment \"x\"",
            "nft add rule netdev taritd_ingress insta4 drop comment \"x\"",
            "nft add rule netdev other insta3 drop comment \"x\"",
            "nft flush chain netdev taritd_ingress insta4",
            "nft flush table netdev taritd_ingress",
            "tc qdisc replace dev insta3 root tbf",
        ] {
            let mut later = known.clone();
            later.push(argv(step));
            assert!(planned_rules(&alloc, &later).is_err(), "{step}");
        }
        // A new rule in a known chain changes what is expected instead.
        let mut later = known.clone();
        later.push(
            "nft add rule netdev taritd_ingress insta3 ip ttl 1 drop comment \"x\""
                .split(' ')
                .map(String::from)
                .collect(),
        );
        assert_ne!(
            planned_rules(&alloc, &later).unwrap().ingress,
            planned_rules(&alloc, &known).unwrap().ingress
        );
    }

    fn drop_line(text: &str, start: &str) -> String {
        let mut dropped = false;
        text.split_inclusive('\n')
            .filter(|line| {
                let drop = !dropped && line.trim().starts_with(start);
                dropped |= drop;
                !drop
            })
            .collect()
    }

    fn repeat_line(text: &str, start: &str) -> String {
        text.split_inclusive('\n')
            .map(|line| line.repeat(1 + usize::from(line.trim().starts_with(start))))
            .collect()
    }

    fn insert_first(text: &str, chain: &str, rule: &str) -> String {
        let chain = text.find(&format!("\tchain {chain} {{")).unwrap();
        let hook = chain + text[chain..].find("policy accept;\n").unwrap() + 15;
        format!("{}\t\t{rule}\n{}", &text[..hook], &text[hook..])
    }

    fn move_line_first(text: &str, start: &str, chain: &str) -> String {
        let line = text.lines().find(|line| line.trim().starts_with(start));
        insert_first(&drop_line(text, start), chain, line.unwrap().trim())
    }

    fn replace_last(text: &str, from: &str, to: &str) -> String {
        let (before, after) = text.rsplit_once(from).unwrap();
        format!("{before}{to}{after}")
    }
}
