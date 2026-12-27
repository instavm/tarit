//! The provisioner against `fake_host.sh`, a stateful stand-in for the host's
//! networking tools.
use super::tests::{saved_as_committed, RECOVERY_TEST_LOCK};
use super::*;
use std::sync::MutexGuard;

const TOOLS: [&str; 5] = ["ip", "nft", "sysctl", "tc", "conntrack"];

pub(crate) struct FakeHost {
    root: PathBuf,
    old_path: Option<std::ffi::OsString>,
    _environment: MutexGuard<'static, ()>,
}

impl FakeHost {
    pub(crate) fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let environment = RECOVERY_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../target")
            .join(format!("net-fake-host-{}", Uuid::new_v4()));
        for directory in ["addresses", "bin", "taps"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        let root = root.canonicalize().unwrap();
        let mut rules = format!("H 100\nT ip {NFT_TABLE}\n");
        for (chain, hook) in [
            (NFT_CHAIN, "nat hook postrouting priority srcnat"),
            (NFT_FWD_CHAIN, "filter hook forward priority filter"),
            (NFT_INPUT_CHAIN, "filter hook input priority filter"),
        ] {
            rules += &format!("C ip {NFT_TABLE} {chain} type {hook}; policy accept;\n");
        }
        std::fs::write(root.join("rules"), rules).unwrap();
        std::fs::write(root.join("flows"), "").unwrap();
        for tool in TOOLS {
            let path = root.join("bin").join(tool);
            std::fs::write(&path, include_str!("fake_host.sh")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let old_path = std::env::var_os("PATH");
        std::env::set_var(
            "PATH",
            format!(
                "{}:{}",
                root.join("bin").display(),
                old_path.as_deref().unwrap_or_default().to_string_lossy()
            ),
        );
        std::env::set_var("TARIT_FAKE_HOST", &root);
        Self {
            root,
            old_path,
            _environment: environment,
        }
    }

    pub(crate) fn state_path(&self) -> PathBuf {
        self.root.join("state/net.json")
    }

    fn provisioner(&self, allocator: SlotAllocator) -> NetProvisioner {
        persist_allocator(&self.state_path(), &allocator).unwrap();
        NetProvisioner {
            inner: Mutex::new(allocator),
            network_transactions: NetworkTransactions::default(),
            state_path: self.state_path(),
            uplink: "eth0".into(),
            quota: VmNetQuotaConfig::default(),
            denied_destinations: denied_egress_destinations(&[]),
            recovered_tap_owners: HashMap::new(),
            old_ingress_tables: Mutex::default(),
            fail_closed: AtomicBool::new(false),
            retry_cursor: AtomicU32::new(0),
            exits: Mutex::new(HashMap::new()),
        }
    }

    /// A provisioner that recovers what is on disk, as a restarted taritd does.
    /// The database has the policies that are on disk.
    fn restart(&self, live: &[Uuid]) -> Result<NetProvisioner, OrchError> {
        self.restart_with(live, &saved_as_committed(&self.state_path()))
    }

    pub(crate) fn restart_with(
        &self,
        live: &[Uuid],
        committed_egress: &HashMap<Uuid, CommittedEgress>,
    ) -> Result<NetProvisioner, OrchError> {
        NetProvisioner::new_with_tap_owners(
            self.state_path(),
            live.iter().copied(),
            VmNetQuotaConfig::default(),
            HashMap::new(),
            &[],
            &BTreeMap::new(),
            &HashMap::new(),
            committed_egress,
        )
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.root.join("log")).unwrap_or_default()
    }

    pub(crate) fn clear_log(&self) {
        let _ = std::fs::remove_file(self.root.join("log"));
    }

    pub(crate) fn count(&self, command: &str) -> usize {
        self.log()
            .lines()
            .filter(|line| line.starts_with(command))
            .count()
    }

    fn state_file(&self) -> NetStateFile {
        serde_json::from_slice(&std::fs::read(self.state_path()).unwrap()).unwrap()
    }

    /// Commands and transactions that contain `pattern` fail from now on.
    pub(crate) fn fail(&self, pattern: &str) {
        std::fs::write(self.root.join("fail"), format!("{pattern}\n")).unwrap();
    }

    /// The next transaction that contains `pattern` is applied and then
    /// reported as failed.
    fn fail_late(&self, pattern: &str) {
        std::fs::write(self.root.join("late"), format!("{pattern}\n")).unwrap();
    }

    /// Whether the ingress chain of `alloc` is exactly its policy.
    fn ingress_is_complete(&self, alloc: &NetAlloc) -> bool {
        IngressHome::Shared
            .listing(alloc.idx)
            .unwrap()
            .is_some_and(|listing| {
                ingress_enforces(
                    IngressHome::Shared,
                    &listing,
                    alloc,
                    &denied_egress_destinations(&[]),
                )
            })
    }

    /// `ip -j link show` leaves this TAP out.
    fn unlisted(&self, tap: &str) {
        std::fs::write(self.root.join("unlisted"), tap).unwrap();
    }

    pub(crate) fn heal(&self) {
        let _ = std::fs::remove_file(self.root.join("fail"));
    }

    /// No state can be written while `broken`; nothing is lost.
    fn break_state(&self, broken: bool) {
        let (state, aside) = (self.root.join("state"), self.root.join("state-aside"));
        if broken {
            std::fs::rename(&state, &aside).unwrap();
            std::fs::write(&state, "").unwrap();
        } else {
            std::fs::remove_file(&state).unwrap();
            std::fs::rename(&aside, &state).unwrap();
        }
    }

    fn conntrack(&self, mode: &str) {
        std::fs::write(self.root.join("conntrack"), mode).unwrap();
    }

    /// Four flows that name `guest`, one in each position of the tuples.
    fn track(&self, guest: &str) {
        let mut flows = std::fs::read_to_string(self.root.join("flows")).unwrap();
        for [source, destination, reply_source, reply_destination] in [
            [guest, "203.0.113.10", "203.0.113.10", "198.51.100.1"],
            ["192.0.2.10", guest, "198.51.100.2", "192.0.2.10"],
            ["192.0.2.11", "198.51.100.3", guest, "192.0.2.11"],
            ["198.51.100.4", "203.0.113.11", "203.0.113.11", guest],
        ] {
            flows += &format!(
                "udp      17 29 src={source} dst={destination} sport=1 dport=2 [UNREPLIED] src={reply_source} dst={reply_destination} sport=2 dport=1 mark=0 use=1\n"
            );
        }
        std::fs::write(self.root.join("flows"), flows).unwrap();
    }

    fn flows(&self) -> String {
        std::fs::read_to_string(self.root.join("flows")).unwrap()
    }

    fn add_tap(&self, tap: &str) {
        std::fs::write(self.root.join("taps").join(tap), "down\n").unwrap();
    }

    /// `up`, `down`, or `None` if there is no such TAP.
    pub(crate) fn tap(&self, tap: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join("taps").join(tap))
            .ok()
            .map(|state| state.trim().to_owned())
    }

    /// The rules of one chain of the IPv4 table, as nft lists them.
    fn rules(&self, chain: &str) -> String {
        let prefix = format!("R ip {NFT_TABLE} {chain} ");
        std::fs::read_to_string(self.root.join("rules"))
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .map(|line| format!("{line}\n"))
            .collect()
    }

    /// Everything in the rule set that is tagged with `vm_id`.
    fn rule_set(&self) -> String {
        std::fs::read_to_string(self.root.join("rules")).unwrap()
    }

    pub(crate) fn rules_of(&self, vm_id: Uuid) -> Vec<String> {
        std::fs::read_to_string(self.root.join("rules"))
            .unwrap()
            .lines()
            .filter(|line| line.contains(&vm_id.to_string()))
            .map(str::to_owned)
            .collect()
    }

    fn install_as_an_earlier_release(&self, alloc: &NetAlloc) {
        self.add_tap(&alloc.tap);
        std::fs::write(self.root.join("taps").join(&alloc.tap), "up\n").unwrap();
        run_nft_script(&rules_of_an_earlier_release(alloc, "eth0")).unwrap();
    }
}

impl Drop for FakeHost {
    fn drop(&mut self) {
        match &self.old_path {
            Some(path) => std::env::set_var("PATH", path),
            None => std::env::remove_var("PATH"),
        }
        std::env::remove_var("TARIT_FAKE_HOST");
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Move the ingress policy of a running VM into a table of its own, where the
/// release before the shared table had the same rules.
fn ingress_of_the_previous_release(provisioner: &NetProvisioner, alloc: &NetAlloc) -> String {
    let (slot, tap) = (alloc.idx, &alloc.tap);
    let own = provisioner
        .install_script(alloc, &EgressPolicy::default())
        .unwrap()
        .into_iter()
        .filter(|line| line.contains(" netdev ") && !line.starts_with("flush "))
        .map(|line| {
            line.replace(
                &format!("{NFT_INGRESS_TABLE} {tap} "),
                &format!("{NFT_INGRESS_TABLE_PREFIX}{slot} {NFT_INGRESS_CHAIN} "),
            )
            .replace(IngressHome::Shared.tag(), IngressHome::OwnTable.tag())
        })
        .map(|line| match line.strip_suffix(NFT_INGRESS_TABLE) {
            Some(add_table) => format!("{add_table}{NFT_INGRESS_TABLE_PREFIX}{slot}"),
            None => line,
        });
    let script = IngressHome::Shared.deletion(slot).into_iter().chain(own);
    script.collect::<Vec<_>>().join("\n") + "\n"
}

/// The rules of a running VM as a release before the shared ingress table
/// left them, which also had fewer guards.
fn rules_of_an_earlier_release(alloc: &NetAlloc, uplink: &str) -> String {
    let (table, tap) = (IngressHome::OwnTable.table(alloc.idx), &alloc.tap);
    let comment = nft_quote(&ingress_comment(IngressHome::OwnTable, alloc));
    format!(
        "add table netdev {table}\n\
         add chain netdev {table} ingress {{ type filter hook ingress device {tap} priority filter ; policy drop ; }}\n\
         add rule netdev {table} ingress ether type arp accept comment {comment}\n\
         add rule netdev {table} ingress ether type ip accept comment {comment}\n\
         {}\n\
         add rule ip {NFT_TABLE} {NFT_FWD_CHAIN} iifname \"{tap}\" ip saddr {} drop comment {}\n\
         add rule ip {NFT_TABLE} {NFT_INPUT_CHAIN} iifname \"{tap}\" drop comment {}\n",
        masquerade_nft_argv(alloc, uplink, None)[1..].join(" "),
        alloc.guest_ip,
        nft_quote(&egress_comment(alloc)),
        nft_quote(&input_comment(alloc)),
    )
}

fn allocated(count: usize) -> (SlotAllocator, Vec<NetAlloc>) {
    let mut allocator = SlotAllocator::empty();
    let allocations = (0..count)
        .map(|_| allocator.allocate(Uuid::new_v4()).unwrap())
        .collect();
    (allocator, allocations)
}

fn install(alloc: &NetAlloc) -> RuleChange {
    RuleChange::Install {
        alloc: alloc.clone(),
        policy: EgressPolicy::default(),
    }
}

fn holds(provisioner: &NetProvisioner, slot: u32) -> bool {
    !provisioner.inner.lock().unwrap().free.contains(&slot)
}

#[test]
fn a_tap_comes_up_with_its_whole_policy_and_leaves_nothing_behind() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let vm = Uuid::new_v4();
    let alloc = provisioner
        .provision_with_owner_and_policy(
            vm,
            Some((20_009, 30_009)),
            &["198.51.100.10:443".into()],
            &["198.51.100.10:443".into()],
            true,
        )
        .unwrap();
    let log = host.log();
    assert_eq!(host.tap("insta0").as_deref(), Some("up"));
    provisioner.validate_complete_effective_policies().unwrap();
    let ingress = IngressHome::Shared.listing(alloc.idx).unwrap().unwrap();
    assert!(
        ingress_enforces(
            IngressHome::Shared,
            &ingress,
            &alloc,
            &provisioner.denied_destinations
        ),
        "{ingress}"
    );
    // All rules go in at once, after the address, before the link comes up.
    assert_eq!(log.matches("nft -f -").count(), 1, "{log}");
    let position = |text: &str| {
        log.find(text)
            .unwrap_or_else(|| panic!("no {text:?} in {log}"))
    };
    assert!(
        position("conntrack -L")
            < position("ip tuntap add dev insta0 mode tap user 20009 group 30009")
    );
    assert!(position("sysctl -qw net.ipv6.conf.insta0.disable_ipv6=1") < position("nft -f -"));
    assert!(position("ip addr add 172.16.0.1/30") < position("nft -f -"));
    assert!(log.rfind("list table ip taritd_nat").unwrap() > position("nft -f -"));
    assert!(
        log.rfind("nft").unwrap() < position("ip link set insta0 up"),
        "{log}"
    );

    host.track(&alloc.guest_ip);
    provisioner.teardown(&alloc).unwrap();
    assert_eq!(host.tap("insta0"), None);
    assert_eq!(host.rules_of(vm), Vec::<String>::new());
    assert_eq!(host.flows(), "");
    assert!(host.state_file().allocations.is_empty());
    assert!(!holds(&provisioner, 0));
}

#[test]
fn many_vms_set_up_update_and_tear_down_together() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let start = std::sync::Barrier::new(16);
    let kept = std::thread::scope(|scope| {
        let workers = (0..16)
            .map(|index| {
                let (provisioner, start) = (&provisioner, &start);
                scope.spawn(move || {
                    let vm = Uuid::new_v4();
                    start.wait();
                    let alloc = provisioner.provision(vm).unwrap();
                    if index % 2 == 0 {
                        provisioner
                            .apply_egress(
                                &alloc,
                                &[format!("198.51.100.{index}:443")],
                                &[format!("198.51.100.{index}:443")],
                                true,
                            )
                            .unwrap();
                    }
                    if index % 4 == 1 {
                        provisioner.teardown(&alloc).unwrap();
                        return None;
                    }
                    Some((alloc, index))
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .filter_map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(kept.len(), 12);
    provisioner.validate_complete_effective_policies().unwrap();
    let forward = host.rules("vm_egress");
    assert!(!forward.contains("quarantine"), "{forward}");
    for (alloc, index) in &kept {
        assert_eq!(host.tap(&alloc.tap).as_deref(), Some("up"));
        assert_eq!(
            forward.contains(&format!("ip daddr 198.51.100.{index} tcp dport 443 accept")),
            index % 2 == 0
        );
    }
    let slots = kept
        .iter()
        .map(|(alloc, _)| alloc.idx)
        .collect::<BTreeSet<_>>();
    assert_eq!(slots.len(), 12, "two VMs share a slot");
    let recorded = host.state_file().allocations;
    assert_eq!(
        recorded
            .iter()
            .map(|entry| entry.slot)
            .collect::<BTreeSet<_>>(),
        slots
    );
    // 16 setups, 8 two-step updates and 4 teardowns, but fewer transactions.
    let transactions = host.count("nft -f -");
    assert!(
        transactions < 36,
        "{transactions} transactions, so none were shared"
    );

    // A restart finds everything as it was recorded.
    drop(provisioner);
    let vms = kept
        .iter()
        .map(|(alloc, _)| alloc.vm_id)
        .collect::<Vec<_>>();
    let recovered = host.restart(&vms).unwrap();
    recovered.validate_complete_effective_policies().unwrap();
    std::thread::scope(|scope| {
        for (alloc, _) in &kept {
            scope.spawn(|| recovered.teardown(alloc).unwrap());
        }
    });
    assert!(host.state_file().allocations.is_empty());
    assert!(kept
        .iter()
        .all(|(alloc, _)| host.rules_of(alloc.vm_id).is_empty()));
}

#[test]
fn a_change_nft_refuses_fails_alone() {
    let host = FakeHost::new();
    let (allocator, allocations) = allocated(3);
    let provisioner = host.provisioner(allocator);
    for alloc in &allocations {
        host.add_tap(&alloc.tap);
    }
    host.fail("device insta1 ");
    // None of them has its rules yet.
    for alloc in &allocations {
        let mut inner = provisioner.inner.lock().unwrap();
        inner.installed.insert(alloc.vm_id, None);
    }
    let changes = allocations.iter().map(install).collect::<Vec<_>>();
    let results = provisioner.apply_rule_changes(&mut None, &changes);
    assert!(results[0].is_ok() && results[2].is_ok(), "{results:?}");
    assert!(results[1].is_err(), "{results:?}");
    assert!(host.rules_of(allocations[1].vm_id).is_empty());
    assert!(!host.rules_of(allocations[2].vm_id).is_empty());
}

#[test]
fn rules_someone_else_changed_are_read_again() {
    let host = FakeHost::new();
    let (allocator, allocations) = allocated(2);
    let provisioner = host.provisioner(allocator);
    for alloc in &allocations {
        host.add_tap(&alloc.tap);
    }
    let mut known = None;
    let changes = allocations.iter().map(install).collect::<Vec<_>>();
    for result in provisioner.apply_rule_changes(&mut known, &changes) {
        result.unwrap();
    }
    assert!(known.is_some());
    // The remembered handle of this rule no longer exists.
    let rule = host
        .rules("post")
        .lines()
        .find(|line| line.contains("insta0"))
        .map(str::to_owned)
        .unwrap();
    run_nft_script(&format!(
        "delete rule ip {NFT_TABLE} {NFT_CHAIN} handle {}\n",
        nft_handle(&rule).unwrap()
    ))
    .unwrap();
    let results = provisioner.apply_rule_changes(
        &mut known,
        &[RuleChange::Remove {
            alloc: allocations[0].clone(),
            whole_slot: false,
            ingress: vec![IngressHome::Shared],
        }],
    );
    assert!(results[0].is_ok(), "{results:?}");
    assert!(host.rules_of(allocations[0].vm_id).is_empty());
    assert!(!host.rules_of(allocations[1].vm_id).is_empty());
}

#[test]
fn a_tap_stays_down_while_an_unknown_rule_is_in_a_closed_chain() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let running = provisioner.provision(Uuid::new_v4()).unwrap();
    run_nft_script("insert rule ip taritd_nat vm_egress accept\n").unwrap();
    let refused = Uuid::new_v4();
    let error = provisioner.provision(refused).unwrap_err().to_string();
    assert!(error.contains("unrecognized rule in closed"), "{error}");
    assert_eq!(host.tap("insta1"), None);
    assert!(!host.log().contains("ip link set insta1 up"));
    assert!(host.rules_of(refused).is_empty());
    assert!(provisioner.allocation_for_vm(refused).unwrap().is_none());
    assert!(host.state_file().allocations[1].quarantined);
    // An egress change is refused too, and takes its TAP down.
    assert!(provisioner.apply_egress(&running, &[], &[], true).is_err());
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    // Teardown never depends on what else is in the chain.
    provisioner.teardown(&running).unwrap();
    assert!(host.rules_of(running.vm_id).is_empty());

    let foreign = host
        .rules("vm_egress")
        .lines()
        .find_map(|line| {
            line.starts_with("accept")
                .then(|| nft_handle(line).unwrap())
        })
        .unwrap();
    run_nft_script(&format!(
        "delete rule ip taritd_nat vm_egress handle {foreign}\n"
    ))
    .unwrap();
    // The same VM can try again, and uses the slot it still holds.
    assert_eq!(provisioner.provision(refused).unwrap().idx, 1);
    assert_eq!(host.tap("insta1").as_deref(), Some("up"));
    provisioner.validate_complete_effective_policies().unwrap();
}

#[test]
fn an_egress_update_is_closed_until_it_is_recorded() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    host.clear_log();
    provisioner
        .apply_egress(
            &alloc,
            &["198.51.100.10:443".into()],
            &["198.51.100.10:443".into()],
            true,
        )
        .unwrap();
    let log = host.log();
    assert_eq!(host.count("nft -f -"), 2, "{log}");
    let position = |text: &str| {
        log.find(text)
            .unwrap_or_else(|| panic!("no {text:?} in {log}"))
    };
    let closed = position("insert rule ip taritd_nat vm_egress iifname \"insta0\" drop comment \"taritd-egress-update-quarantine");
    let replaced = position("delete rule ip taritd_nat vm_egress handle");
    let stateful = position("ct state established,related accept");
    let allow = position("ip daddr 198.51.100.10 tcp dport 443 accept");
    let deny = position("ip saddr 172.16.0.2 drop comment \"taritd-egress ");
    let checked = position("nft -a list table ip taritd_nat");
    let opened = log
        .rfind("delete rule ip taritd_nat vm_egress handle")
        .unwrap();
    assert!(
        closed < replaced && replaced < stateful && stateful < allow && allow < deny,
        "{log}"
    );
    assert!(deny < checked && checked < opened, "{log}");
    assert!(!host.rules("vm_egress").contains("quarantine"));
    assert!(!log.contains("ip link set"), "{log}");
    provisioner.validate_complete_effective_policies().unwrap();
    assert_eq!(
        host.state_file().allocations[0]
            .egress
            .as_ref()
            .unwrap()
            .allowlist,
        ["198.51.100.10:443"]
    );

    // nft refuses the next one: the old policy stays, the TAP goes down.
    host.fail("203.0.113.10");
    let error = provisioner
        .apply_egress(
            &alloc,
            &["203.0.113.10:443".into()],
            &["203.0.113.10:443".into()],
            true,
        )
        .unwrap_err();
    assert!(error.to_string().contains("simulated failure"), "{error}");
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    assert!(!host.rules("vm_egress").contains("quarantine"));
    assert_eq!(
        provisioner.applied_egress(&alloc).unwrap(),
        ["198.51.100.10:443"]
    );
    let recorded = host.state_file().allocations[0].egress.clone().unwrap();
    assert_eq!(recorded.allowlist, ["198.51.100.10:443"]);
    provisioner.validate_complete_effective_policies().unwrap();
}

#[test]
fn an_egress_update_that_cannot_be_recorded_changes_nothing() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    let before = host.rules("vm_egress");
    host.clear_log();
    host.break_state(true);
    assert!(provisioner
        .apply_egress(
            &alloc,
            &["198.51.100.10:443".into()],
            &["198.51.100.10:443".into()],
            true
        )
        .is_err());
    host.break_state(false);
    assert_eq!(host.log(), "");
    assert_eq!(host.rules("vm_egress"), before);
    assert_eq!(
        provisioner.applied_egress(&alloc).unwrap(),
        Vec::<String>::new()
    );
    provisioner.validate_complete_effective_policies().unwrap();
}

/// Replace the egress rules of `alloc` so that nft takes them and they then
/// cannot be checked.
fn fail_the_check_of_an_egress_update(host: &FakeHost, net: &NetProvisioner, alloc: &NetAlloc) {
    // The rules as they are now, so that only the check has to list them.
    net.apply_egress(alloc, &[], &[], true).unwrap();
    host.fail("nft -a list table ip taritd_nat");
    let error = net
        .apply_egress(
            alloc,
            &["198.51.100.10:443".into()],
            &["198.51.100.10:443".into()],
            true,
        )
        .unwrap_err();
    host.heal();
    assert!(error.to_string().contains("check the rules"), "{error}");
}

#[test]
fn an_egress_update_that_cannot_be_checked_contains_only_its_vm() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    fail_the_check_of_an_egress_update(&host, &provisioner, &alloc);
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    assert!(host
        .rules("vm_egress")
        .contains("taritd-egress-update-quarantine"));
    // The previous policy is the recorded one, so whoever compares it with
    // the policy that is wanted sees that there is something left to do.
    assert_eq!(
        provisioner.applied_egress(&alloc).unwrap(),
        Vec::<String>::new()
    );
    let recorded = host.state_file().allocations[0].egress.clone().unwrap();
    assert!(recorded.allowlist.is_empty());
    // The rules differ from it, but only this VM is affected.
    provisioner.provision(Uuid::new_v4()).unwrap();
    // A later update settles it.
    provisioner.apply_egress(&alloc, &[], &[], false).unwrap();
    assert_eq!(host.tap("insta0").as_deref(), Some("up"));
    provisioner.validate_complete_effective_policies().unwrap();
    assert!(!host.rules("vm_egress").contains("quarantine"));
}

#[test]
fn egress_updates_take_effect_together_and_a_bad_one_fails_alone() {
    let host = FakeHost::new();
    let (allocator, allocations) = allocated(3);
    let provisioner = host.provisioner(allocator);
    for alloc in &allocations {
        host.add_tap(&alloc.tap);
    }
    let changes = allocations.iter().map(install).collect::<Vec<_>>();
    let mut known = None;
    for result in provisioner.apply_rule_changes(&mut known, &changes) {
        result.unwrap();
    }
    let updates = |port: u16| {
        allocations
            .iter()
            .map(|alloc| {
                let policy = EgressPolicy {
                    allowlist: vec![format!("198.51.100.{}:{port}", alloc.idx)],
                    ..EgressPolicy::default()
                };
                provisioner
                    .persist_egress_policy(alloc, policy.clone())
                    .unwrap();
                RuleChange::ReplaceEgress {
                    alloc: alloc.clone(),
                    policy,
                }
            })
            .collect::<Vec<_>>()
    };
    host.clear_log();
    for result in provisioner.apply_rule_changes(&mut known, &updates(443)) {
        result.unwrap();
    }
    // One transaction with the rules, one listing, one transaction that lifts
    // the drops. What is remembered afterwards is what nft has.
    assert_eq!(host.count("nft -f -"), 2, "{}", host.log());
    assert_eq!(host.count("nft -a list"), 1, "{}", host.log());
    let remembered = &known.as_ref().unwrap().forward;
    assert!(remembered.ends_with(&host.rules("vm_egress")));
    assert!(!remembered.contains("quarantine"));
    provisioner.validate_complete_effective_policies().unwrap();

    host.fail("ip daddr 198.51.100.1 tcp dport 80 ");
    let results = provisioner.apply_rule_changes(&mut known, &updates(80));
    host.heal();
    assert!(results[0].is_ok() && results[2].is_ok(), "{results:?}");
    assert!(results[1].is_err(), "{results:?}");
    let rules = host.rules("vm_egress");
    assert!(!rules.contains("quarantine"), "{rules}");
    assert!(rules.contains("ip daddr 198.51.100.1 tcp dport 443 accept"));
    assert!(rules.contains("ip daddr 198.51.100.2 tcp dport 80 accept"));
}

#[test]
fn an_egress_update_that_succeeds_brings_a_contained_vm_back() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    let allowlist = ["198.51.100.10:443".to_owned()];
    // An update that does not concern a contained VM leaves the link alone.
    host.clear_log();
    provisioner
        .apply_egress(&alloc, &allowlist, &allowlist, true)
        .unwrap();
    assert!(!host.log().contains("ip link set"));

    fail_the_check_of_an_egress_update(&host, &provisioner, &alloc);
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    // If it cannot be raised, the update failed and the next one tries again.
    host.fail("ip link set insta0 up");
    assert!(provisioner
        .apply_egress(&alloc, &allowlist, &allowlist, true)
        .is_err());
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    host.heal();
    provisioner
        .apply_egress(&alloc, &allowlist, &allowlist, true)
        .unwrap();
    assert_eq!(host.tap("insta0").as_deref(), Some("up"));
    provisioner.validate_complete_effective_policies().unwrap();

    // Which exit is right is not for an egress update to settle, not even
    // after another one failed.
    provisioner.contain(&alloc, OrchError::Internal("exit".into()));
    provisioner
        .apply_egress(&alloc, &allowlist, &allowlist, true)
        .unwrap();
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    fail_the_check_of_an_egress_update(&host, &provisioner, &alloc);
    provisioner
        .apply_egress(&alloc, &allowlist, &allowlist, true)
        .unwrap();
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
}

#[test]
fn a_policy_is_in_force_only_with_its_rules_installed_and_its_tap_up() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    let list = [
        "198.51.100.10/32:443".to_owned(),
        "203.0.113.0/24".to_owned(),
    ];
    let apply = |allow_existing| provisioner.apply_egress(&alloc, &list, &list, allow_existing);
    assert!(provisioner.enforces(&alloc, &[]));
    assert!(!provisioner.enforces(&alloc, &list));
    apply(false).unwrap();
    assert!(provisioner.enforces(&alloc, &list));
    assert!(!provisioner.enforces(&alloc, &list[..1]));
    assert!(!provisioner.enforces(&alloc, &[]));
    apply(true).unwrap();
    assert!(!provisioner.enforces(&alloc, &list));
    apply(false).unwrap();

    // A failed change leaves the list on record and the network cut off.
    host.fail("nft");
    provisioner
        .apply_egress(&alloc, &[], &[], false)
        .unwrap_err();
    assert_eq!(
        provisioner.applied_egress(&alloc).as_deref(),
        Some(&list[..])
    );
    assert!(!provisioner.enforces(&alloc, &list));
    assert!(!provisioner.enforces(&alloc, &[]));
    host.heal();
    apply(false).unwrap();
    assert!(provisioner.enforces(&alloc, &list));

    // The rules are right, but the TAP stays down.
    provisioner.contain(&alloc, OrchError::Internal("exit".into()));
    apply(false).unwrap();
    assert!(!provisioner.enforces(&alloc, &list));

    provisioner.teardown(&alloc).unwrap();
    assert!(!provisioner.enforces(&alloc, &list));
}

#[test]
fn an_exit_change_never_hides_which_rules_are_installed() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    let exit = Some(std::net::Ipv4Addr::new(192, 0, 2, 7));
    fail_the_check_of_an_egress_update(&host, &provisioner, &alloc);
    // It would record a policy that is not the one in nft.
    let error = provisioner.apply_exit(&alloc, exit).unwrap_err();
    assert!(matches!(error, OrchError::Conflict(_)), "{error}");
    provisioner.provision(Uuid::new_v4()).unwrap();
    provisioner.apply_egress(&alloc, &[], &[], true).unwrap();
    provisioner.apply_exit(&alloc, exit).unwrap();
    provisioner.validate_complete_effective_policies().unwrap();

    // Neither the change nor its undoing can be recorded.
    host.break_state(true);
    assert!(provisioner.apply_exit(&alloc, None).is_err());
    host.break_state(false);
    assert_eq!(provisioner.applied_exit(&alloc), exit);
    provisioner.provision(Uuid::new_v4()).unwrap();
    // The rule cannot be put back either: only this VM is affected.
    host.break_state(true);
    host.fail("snat to 192.0.2.7");
    let error = provisioner.apply_exit(&alloc, None).unwrap_err();
    host.heal();
    host.break_state(false);
    assert!(error.to_string().contains("taken down"), "{error}");
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    let other = provisioner.provision(Uuid::new_v4()).unwrap();
    provisioner.apply_egress(&other, &[], &[], true).unwrap();
    provisioner.teardown(&alloc).unwrap();
    provisioner.validate_complete_effective_policies().unwrap();
}

#[test]
fn a_transaction_that_failed_after_it_was_applied_can_be_repeated() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    // With and without a remembered listing.
    for _ in 0..2 {
        host.fail_late("add chain netdev");
        let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
        assert!(!host.root.join("late").exists());
        assert!(host.ingress_is_complete(&alloc));
        provisioner.validate_complete_effective_policies().unwrap();
        host.fail_late("add rule");
        provisioner
            .apply_egress(
                &alloc,
                &["198.51.100.10:443".into()],
                &["198.51.100.10:443".into()],
                true,
            )
            .unwrap();
        assert!(!host.root.join("late").exists());
        host.fail_late("delete chain netdev");
        provisioner.teardown(&alloc).unwrap();
        assert!(!host.root.join("late").exists());
        assert!(host.rules_of(alloc.vm_id).is_empty());
        assert_eq!(IngressHome::Shared.listing(alloc.idx).unwrap(), None);
        // Other VMs do not notice.
        provisioner.provision(Uuid::new_v4()).unwrap();
    }
}

#[test]
fn recovery_replaces_an_ingress_chain_an_earlier_owner_of_the_slot_left() {
    // Taritd was rolled back to a release without the shared table. That one
    // removed a VM, left its chain, and gave the slot to another VM.
    for survived in [true, false] {
        let host = FakeHost::new();
        let provisioner = host.provisioner(SlotAllocator::empty());
        let before = provisioner.provision(Uuid::new_v4()).unwrap();
        run("ip", &["link", "del", &before.tap]).unwrap();
        for chain in [NFT_CHAIN, NFT_FWD_CHAIN, NFT_INPUT_CHAIN] {
            delete_nft_rules_in_chain(chain, |line| line.contains(&before.vm_id.to_string()))
                .unwrap();
        }
        drop(provisioner);
        let mut allocator = SlotAllocator::empty();
        let alloc = allocator.allocate(Uuid::new_v4()).unwrap();
        assert_eq!(alloc.idx, before.idx);
        persist_allocator(&host.state_path(), &allocator).unwrap();
        host.install_as_an_earlier_release(&alloc);

        let live = survived.then_some(alloc.vm_id);
        let recovered = host.restart(live.as_slice()).unwrap();
        recovered.validate_complete_effective_policies().unwrap();
        assert!(host.rules_of(before.vm_id).is_empty());
        if survived {
            assert_eq!(host.tap(&alloc.tap).as_deref(), Some("up"));
            assert!(host.ingress_is_complete(&alloc));
            recovered.teardown(&alloc).unwrap();
        }
        assert!(host.rules_of(alloc.vm_id).is_empty());
        assert_eq!(host.tap(&alloc.tap), None);
        assert!(slots_with_own_ingress_table().unwrap().is_empty());
        assert_eq!(recovered.provision(Uuid::new_v4()).unwrap().idx, 0);
    }
}

#[test]
fn a_failed_state_write_takes_back_only_its_own_change() {
    let host = FakeHost::new();
    let (allocator, allocations) = allocated(2);
    let provisioner = host.provisioner(allocator);
    host.break_state(true);
    assert!(provisioner.free_allocation(&allocations[0]).is_err());
    assert!(provisioner.set_quarantined(&allocations[1], true).is_err());
    assert!(provisioner
        .require_active_allocation(&allocations[0])
        .is_ok());
    assert!(provisioner
        .require_active_allocation(&allocations[1])
        .is_ok());
    assert!(holds(&provisioner, 0));
    host.break_state(false);
    provisioner.free_allocation(&allocations[0]).unwrap();
    let recorded = host.state_file().allocations;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].vm_id, allocations[1].vm_id);
    assert!(!recorded[0].quarantined);
    assert!(!holds(&provisioner, 0));
}

#[test]
fn recovery_replaces_the_policy_of_an_earlier_release_before_the_tap_is_up() {
    let host = FakeHost::new();
    let vm = Uuid::new_v4();
    let alloc = NetAlloc::for_slot(vm, 7).unwrap();
    std::fs::create_dir_all(host.root.join("state")).unwrap();
    std::fs::write(
        host.state_path(),
        format!(
            r#"{{"version":2,"allocations":[{{"slot":7,"vm_id":"{vm}","tap":"insta7","egress":{{"allowlist":["198.51.100.10:443"],"allow_existing":true}}}}]}}"#
        ),
    )
    .unwrap();
    host.install_as_an_earlier_release(&alloc);
    // The slot's rules can also carry the tag of a VM that had it before.
    let previous = NetAlloc::for_slot(Uuid::new_v4(), 7).unwrap();
    run_nft_script(&format!(
        "{}\n",
        masquerade_nft_argv(&previous, "eth0", None)[1..].join(" ")
    ))
    .unwrap();
    for restart in 1..=2 {
        host.clear_log();
        // Something is wrong with the rules again.
        run_nft_script(&format!(
            "add rule ip {NFT_TABLE} {NFT_INPUT_CHAIN} iifname \"insta7\" drop comment {}\n",
            nft_quote(&input_comment(&alloc))
        ))
        .unwrap();
        let provisioner = host.restart(&[vm]).unwrap();
        provisioner.validate_complete_effective_policies().unwrap();
        let ingress = IngressHome::Shared.listing(7).unwrap().unwrap();
        assert!(
            ingress_enforces(
                IngressHome::Shared,
                &ingress,
                &alloc,
                &provisioner.denied_destinations
            ),
            "{ingress}"
        );
        assert_eq!(IngressHome::OwnTable.listing(7).unwrap(), None);
        assert!(host.rules_of(previous.vm_id).is_empty());
        assert!(host
            .rules("vm_egress")
            .contains("ip daddr 198.51.100.10 tcp dport 443 accept"));
        assert!(!host.rules("vm_egress").contains("quarantine"));
        assert!(!host.rules("vm_input").contains("quarantine"));
        assert_eq!(host.tap("insta7").as_deref(), Some("up"));

        let log = host.log();
        let position = |text: &str| {
            log.find(text)
                .unwrap_or_else(|| panic!("no {text:?} in {log}"))
        };
        let quarantined = position("insert rule ip taritd_nat vm_egress iifname \"insta7\" drop comment \"taritd-recovery-quarantine");
        let isolated = log[quarantined..].find("ip link set insta7 down").unwrap() + quarantined;
        let programmed = position("add chain netdev taritd_ingress insta7");
        let raised = position("ip link set insta7 up");
        assert!(
            isolated < programmed && programmed < raised,
            "restart {restart}: {log}"
        );
        let released = log
            .rfind("delete rule ip taritd_nat vm_input handle")
            .unwrap();
        assert!(raised < released, "restart {restart}: {log}");
        assert!(!log.contains("ip tuntap"), "{log}");
        assert!(!log.contains("ip_forward=0"), "{log}");
    }
}

#[test]
fn a_recovery_that_fails_part_way_leaves_every_tap_closed_and_down() {
    for failure in [
        // The second VM's rules are refused after the first VM's went in.
        "add chain netdev taritd_ingress insta8",
        // Rules are in, but the TAP's traffic limits cannot be read.
        "tc qdisc show dev insta8",
        // Every VM is programmed, then the sweep for leftovers fails.
        "ip -o link show",
    ] {
        let host = FakeHost::new();
        let mut allocator = SlotAllocator::empty();
        let allocations = [7, 8].map(|slot| {
            let alloc = NetAlloc::for_slot(Uuid::new_v4(), slot).unwrap();
            allocator.free.remove(&slot);
            allocator.by_slot.insert(slot, alloc.vm_id);
            allocator.by_vm.insert(alloc.vm_id, slot);
            allocator
                .egress_by_vm
                .insert(alloc.vm_id, Some(EgressPolicy::default()));
            alloc
        });
        persist_allocator(&host.state_path(), &allocator).unwrap();
        for alloc in &allocations {
            host.install_as_an_earlier_release(alloc);
        }
        host.fail(failure);
        host.clear_log();
        let vms = allocations.clone().map(|alloc| alloc.vm_id);
        let error = host
            .restart(&vms)
            .err()
            .unwrap_or_else(|| panic!("{failure}: recovered"));
        assert!(error.to_string().contains("simulated failure"), "{error}");
        assert_eq!(
            host.count("ip link set insta7 up"),
            0,
            "{failure}: {}",
            host.log()
        );
        assert_eq!(
            host.count("ip link set insta8 up"),
            0,
            "{failure}: {}",
            host.log()
        );
        for alloc in &allocations {
            assert_eq!(host.tap(&alloc.tap).as_deref(), Some("down"), "{failure}");
            // Nothing is left of the policy but the drop that contains the VM.
            let rules = host.rules_of(alloc.vm_id);
            assert_eq!(rules.len(), 2, "{failure}: {rules:#?}");
            assert!(
                rules
                    .iter()
                    .all(|rule| rule.contains("taritd-recovery-quarantine")),
                "{failure}: {rules:#?}"
            );
        }
        for family in ["net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0"] {
            assert!(host.log().contains(family), "{failure}");
        }
        // The next start succeeds once the cause is gone.
        host.heal();
        host.restart(&vms)
            .unwrap()
            .validate_complete_effective_policies()
            .unwrap();
        assert_eq!(host.tap("insta8").as_deref(), Some("up"));
    }
}

#[test]
fn only_managed_ingress_policy_of_the_slot_is_deleted() {
    for home in [IngressHome::Shared, IngressHome::OwnTable] {
        let host = FakeHost::new();
        let provisioner = host.provisioner(SlotAllocator::empty());
        provisioner.old_ingress_tables.lock().unwrap().insert(7);
        host.add_tap("insta7");
        let owner = NetAlloc::for_slot(Uuid::new_v4(), 7).unwrap();
        let other = NetAlloc::for_slot(Uuid::new_v4(), 7).unwrap();
        let (table, chain) = (home.table(7), home.chain(7));
        let policy = |last: &str| {
            let comment = nft_quote(&ingress_comment(home, &owner));
            format!(
                "add table netdev {table}\n\
                 add chain netdev {table} {chain} {{ type filter hook ingress device insta7 priority filter ; policy drop ; }}\n\
                 add rule netdev {table} {chain} ether type arp accept comment {comment}\n\
                 add rule netdev {table} {chain} {last}\n"
            )
        };
        let whole = format!(
            "ether type ip accept comment {}",
            nft_quote(&ingress_comment(home, &owner))
        );
        // The slot belongs to one VM at a time, so an earlier owner's policy
        // is a leftover.
        for alloc in [&owner, &other] {
            provisioner.old_ingress_tables.lock().unwrap().insert(7);
            run_nft_script(&policy(&whole)).unwrap();
            assert!(provisioner.delete_ingress(alloc).unwrap());
            assert_eq!(home.listing(7).unwrap(), None);
            assert!(!provisioner.delete_ingress(alloc).unwrap());
        }

        // Not Tarit's policy, whatever its tags say, or not of one VM.
        let mixed = format!(
            "ether type ip accept comment {}",
            nft_quote(&ingress_comment(home, &other))
        );
        for last in ["counter accept", &mixed] {
            provisioner.old_ingress_tables.lock().unwrap().insert(7);
            run_nft_script(&policy(last)).unwrap();
            assert!(provisioner.delete_ingress(&owner).is_err());
            assert!(provisioner.delete_ingress(&other).is_err());
            assert!(home.listing(7).unwrap().is_some());
            run_nft_script(&format!("delete table netdev {table}\n")).unwrap();
        }
    }
}

#[test]
fn ingress_left_by_a_tap_can_be_deleted() {
    for home in [IngressHome::Shared, IngressHome::OwnTable] {
        for emptied in [false, true] {
            if emptied && home == IngressHome::Shared {
                continue;
            }
            let host = FakeHost::new();
            let provisioner = host.provisioner(SlotAllocator::empty());
            provisioner.old_ingress_tables.lock().unwrap().insert(2);
            let alloc = NetAlloc::for_idx(2);
            let (table, chain) = (home.table(2), home.chain(2));
            let comment = nft_quote(&ingress_comment(home, &alloc));
            host.add_tap("insta2");
            run_nft_script(&format!(
                "add table netdev {table}\n\
                 add chain netdev {table} {chain} {{ type filter hook ingress device insta2 priority filter ; policy drop ; }}\n\
                 add rule netdev {table} {chain} ether type arp accept comment {comment}\n\
                 add rule netdev {table} {chain} ether type ip accept comment {comment}\n"
            ))
            .unwrap();
            run("ip", &["link", "del", "insta2"]).unwrap();
            if emptied {
                run_nft_script(&format!("delete chain netdev {table} {chain}\n")).unwrap();
            }
            if emptied {
                // Nothing says whose this was: a TAP of that name is back, or
                // cannot be looked up.
                host.add_tap("insta2");
                assert!(provisioner.delete_ingress(&alloc).is_err());
                run("ip", &["link", "del", "insta2"]).unwrap();
                host.fail("link show dev insta2");
                assert!(provisioner.delete_ingress(&alloc).is_err());
                assert!(home.listing(2).unwrap().is_some());
                host.heal();
            }
            assert!(provisioner.delete_ingress(&alloc).unwrap());
            assert_eq!(home.listing(2).unwrap(), None);
        }
    }
}

#[test]
fn only_slot_tables_of_an_earlier_release_are_taken_for_them() {
    let host = FakeHost::new();
    for table in [
        "taritd_ingress",
        "taritd_ingress_1",
        "taritd_ingress_07",
        "taritd_ingress_16383",
        "taritd_ingress_16384",
        "taritd_ingress_x",
        "foreign_ingress_0",
    ] {
        run("nft", &["add", "table", "netdev", table]).unwrap();
    }
    assert_eq!(
        slots_with_own_ingress_table().unwrap(),
        BTreeSet::from([1, 16383])
    );
    drop(host);
}

#[test]
fn a_tap_that_cannot_be_deleted_keeps_its_policy_and_slot() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    let rules = host.rules_of(alloc.vm_id);
    host.fail("ip link del insta0");
    let error = provisioner.teardown(&alloc).unwrap_err();
    assert!(
        error.to_string().contains("cannot delete contained TAP"),
        "{error}"
    );
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    assert!(provisioner.is_current_allocation(&alloc).unwrap());
    assert!(provisioner.is_cleanup_pending(&alloc).unwrap());
    assert!(provisioner.require_active_allocation(&alloc).is_err());
    assert!(host.state_file().allocations[0].cleanup_pending);
    assert_eq!(host.rules_of(alloc.vm_id), rules);
    // Nor is the slot set up again over a TAP that will not go.
    let error = provisioner.provision(alloc.vm_id).unwrap_err();
    assert!(
        error.to_string().contains("pre-existing strict TAP"),
        "{error}"
    );
    assert_eq!(host.rules_of(alloc.vm_id), rules);
    // Other VMs are not held up, and the retry finishes the job.
    provisioner.provision(Uuid::new_v4()).unwrap();
    host.heal();
    provisioner.retry_pending_cleanup();
    assert!(host.rules_of(alloc.vm_id).is_empty());
    assert!(!holds(&provisioner, 0));
}

#[test]
fn teardown_keeps_the_slot_while_an_unknown_rule_carries_its_tag() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    run_nft_script(&format!(
        "add rule ip taritd_nat vm_egress iifname \"insta0\" ip saddr 172.16.0.2 tcp flags syn accept comment {}\n",
        nft_quote(&egress_comment(&alloc))
    ))
    .unwrap();
    let error = provisioner.teardown(&alloc).unwrap_err();
    assert!(
        error.to_string().contains("tagged policy remains"),
        "{error}"
    );
    assert!(provisioner.is_current_allocation(&alloc).unwrap());
    assert!(provisioner.is_cleanup_pending(&alloc).unwrap());
    // What is Tarit's went; the rule nobody wrote is reported, not deleted.
    let rules = host.rules_of(alloc.vm_id);
    assert_eq!(rules.len(), 1, "{rules:#?}");
    assert!(rules[0].contains("tcp flags syn accept"));
}

#[test]
fn conntrack_flushes_before_a_slot_is_freed_and_again_before_it_is_used() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let old = provisioner.provision(Uuid::new_v4()).unwrap();
    let other = provisioner.provision(Uuid::new_v4()).unwrap();
    host.track(&old.guest_ip);
    host.track(&other.guest_ip);
    host.clear_log();
    provisioner.teardown(&old).unwrap();
    let log = host.log();
    assert!(log.find("ip link del insta0").unwrap() < log.find("conntrack -L").unwrap());
    assert!(log.rfind("conntrack -D").unwrap() < log.find("nft").unwrap());
    // One scan, and one deletion for each way a flow can name the guest.
    assert_eq!(
        (host.count("conntrack -L"), host.count("conntrack -D")),
        (1, 4)
    );
    assert!(!host.flows().contains(&format!("={} ", old.guest_ip)));
    assert_eq!(host.flows().lines().count(), 4);
    assert_eq!(host.state_file().allocations.len(), 1);

    provisioner.teardown(&old).unwrap();
    assert_eq!(host.log(), log, "a repeated cleanup must be a no-op");
    let replacement = provisioner.provision(Uuid::new_v4()).unwrap();
    assert_eq!(replacement.idx, old.idx);
    assert_eq!(host.count("conntrack -L"), 2, "reuse needs a fresh flush");
    host.clear_log();
    assert!(matches!(
        provisioner.teardown(&old),
        Err(OrchError::Conflict(_))
    ));
    assert_eq!(host.log(), "", "stale cleanup must not touch the new owner");
}

#[test]
fn conntrack_scans_once_for_several_guests() {
    let host = FakeHost::new();
    let (_, allocations) = allocated(3);
    host.track(&allocations[0].guest_ip);
    host.track(&allocations[2].guest_ip);
    // One flow between two guests goes with either.
    let flows = host.flows();
    std::fs::write(
        host.root.join("flows"),
        flows
            + &format!(
                "tcp 6 9 CLOSE src={0} dst={1} sport=1 dport=2 src={1} dst={0} sport=2 dport=1 use=1\n",
                allocations[1].guest_ip, "192.0.2.9"
            ),
    )
    .unwrap();
    let flush = |alloc: &NetAlloc| ConntrackFlush {
        alloc: alloc.clone(),
        timeout: Duration::from_secs(5),
    };
    let results = flush_guests_conntrack(&allocations.iter().map(flush).collect::<Vec<_>>());
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(host.flows(), "");
    assert_eq!(
        (host.count("conntrack -L"), host.count("conntrack -D")),
        (1, 9)
    );

    // Nothing left: the scan alone answers.
    let results = flush_guests_conntrack(&allocations.iter().map(flush).collect::<Vec<_>>());
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(
        (host.count("conntrack -L"), host.count("conntrack -D")),
        (2, 9)
    );

    let mut forged = flush(&allocations[0]);
    forged.alloc.guest_ip = "172.16.0.34; flush ruleset".into();
    let results = flush_guests_conntrack(&[forged, flush(&allocations[1])]);
    assert!(results[0].is_err() && results[1].is_ok(), "{results:?}");
    assert_eq!(host.count("conntrack -D"), 9);
}

#[test]
fn conntrack_failure_at_any_selector_quarantines_the_slot() {
    for selector in CONNTRACK_SELECTORS {
        let host = FakeHost::new();
        let provisioner = host.provisioner(SlotAllocator::empty());
        let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
        host.track(&alloc.guest_ip);
        host.fail(&format!("{selector} "));
        let error = provisioner.teardown(&alloc).unwrap_err();
        assert!(
            error.to_string().contains("retaining allocation"),
            "{error}"
        );
        assert_eq!(host.tap("insta0"), None);
        // The rules no longer matter without the TAP; only the address waits.
        assert!(host.rules_of(alloc.vm_id).is_empty());
        let recorded = host.state_file().allocations;
        assert_eq!(recorded[0].vm_id, alloc.vm_id);
        assert!(recorded[0].quarantined);
        assert!(provisioner
            .allocation_for_vm(alloc.vm_id)
            .unwrap()
            .is_none());
        assert_eq!(
            provisioner.provision(Uuid::new_v4()).unwrap().idx,
            1,
            "a failed slot cannot be reused"
        );
        host.heal();
        provisioner.teardown(&alloc).unwrap();
        assert!(!holds(&provisioner, 0));
    }
}

#[test]
fn conntrack_failure_before_setup_never_creates_a_tap() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let vm = Uuid::new_v4();
    host.conntrack("failure");
    let error = provisioner.provision(vm).unwrap_err();
    assert!(
        error.to_string().contains("Operation not permitted"),
        "{error}"
    );
    assert_eq!(host.state_file().allocations[0].vm_id, vm);
    assert!(holds(&provisioner, 0));
    // A missing tool is a failure too, never a step to skip.
    std::fs::remove_file(host.root.join("bin/conntrack")).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    std::env::set_var(
        "PATH",
        format!("{}:/bin:/usr/bin", host.root.join("bin").display()),
    );
    let error = provisioner.provision(Uuid::new_v4()).unwrap_err();
    std::env::set_var("PATH", path);
    assert!(error.to_string().contains("conntrack"), "{error}");
    assert_eq!(host.state_file().allocations.len(), 2);
    assert!(!host.log().contains("ip tuntap"));
    assert!(!host.log().contains(" up"));
}

#[test]
fn conntrack_quarantine_survives_a_restart_and_is_retried_slot_by_slot() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let [first, second] = [Uuid::new_v4(), Uuid::new_v4()];
    host.conntrack("failure");
    assert!(provisioner.provision(first).is_err());
    assert!(provisioner.provision(second).is_err());
    host.conntrack("");
    // Another VM is not affected, before the restart or after it.
    let healthy = provisioner.provision(Uuid::new_v4()).unwrap();
    assert_eq!(healthy.idx, 2);
    drop(provisioner);
    host.track("172.16.0.2");
    host.fail("--orig-src 172.16.0.2");
    let recovered = host.restart(&[first, second, healthy.vm_id]).unwrap();
    assert_eq!(host.state_file().allocations.len(), 3);
    assert!(recovered.allocation_for_vm(first).unwrap().is_none());
    recovered.retry_pending_cleanup(); // the first still fails
    recovered.retry_pending_cleanup(); // the second does not wait for it
    let waiting = host.state_file().allocations;
    assert_eq!(waiting.len(), 2);
    assert_eq!(waiting[0].vm_id, first);
    assert!(waiting[0].quarantined);
    recovered.validate_complete_effective_policies().unwrap();
    host.heal();
    recovered.retry_pending_cleanup();
    assert_eq!(host.state_file().allocations.len(), 1);
    assert_eq!(recovered.provision(Uuid::new_v4()).unwrap().idx, 0);
}

#[test]
fn a_deferred_teardown_needs_confirmed_isolation_and_a_durable_record() {
    let host = FakeHost::new();
    let provisioner = host.provisioner(SlotAllocator::empty());
    let alloc = provisioner.provision(Uuid::new_v4()).unwrap();
    host.conntrack("failure");
    provisioner.teardown_or_defer(&alloc).unwrap();
    assert_eq!(host.tap("insta0"), None);
    assert!(host.state_file().allocations[0].quarantined);
    // An earlier quarantine marker is not proof of current isolation.
    host.add_tap("insta0");
    host.fail("ip link del insta0");
    assert!(provisioner.teardown_or_defer(&alloc).is_err());
    assert!(host.tap("insta0").is_some());
    host.heal();
    host.break_state(true);
    assert!(
        provisioner.teardown_or_defer(&alloc).is_err(),
        "a handoff that is not durable cannot report success"
    );
    host.break_state(false);

    // nft fails before the quarantine: the cleanup is still owned.
    host.conntrack("");
    let next = provisioner.provision(Uuid::new_v4()).unwrap();
    host.fail("nft");
    assert!(provisioner.teardown_or_defer(&next).is_err());
    let entry = &host.state_file().allocations[1];
    assert!(entry.cleanup_pending && !entry.quarantined);
    assert!(provisioner.allocation_for_vm(next.vm_id).unwrap().is_none());
    host.heal();
    provisioner.retry_pending_cleanup();
    provisioner.retry_pending_cleanup();
    assert!(host.state_file().allocations.is_empty());
}

#[test]
fn a_stuck_conntrack_retry_does_not_hold_up_other_networks() {
    let host = FakeHost::new();
    let (mut allocator, allocations) = allocated(2);
    allocator.quarantined.insert(allocations[0].vm_id);
    allocator.cleanup_pending.insert(allocations[0].vm_id);
    let provisioner = host.provisioner(allocator);
    host.conntrack("timeout");
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(|| provisioner.retry_pending_cleanup());
        std::thread::sleep(Duration::from_millis(200));
        host.add_tap("insta1");
        provisioner.change_rules(install(&allocations[1])).unwrap();
        assert!(started.elapsed() < Duration::from_millis(950));
    });
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(host.state_file().allocations[0].quarantined);
    assert!(holds(&provisioner, 0));
}

#[test]
fn a_failed_conntrack_check_leaves_live_networking_alone() {
    let host = FakeHost::new();
    host.add_tap("insta0");
    host.conntrack("failure");
    assert!(startup_preflight().is_err());
    assert_eq!(host.tap("insta0").as_deref(), Some("down"));
    for changed in ["ip link set", "ip link del", "nft", "sysctl"] {
        assert_eq!(host.count(changed), 0, "{}", host.log());
    }
}

#[test]
fn conntrack_has_a_deadline_and_a_limit_on_diagnostics() {
    let host = FakeHost::new();
    host.conntrack("timeout");
    let started = std::time::Instant::now();
    let error = run_conntrack_delete(&[], Duration::from_millis(30)).unwrap_err();
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(started.elapsed() < Duration::from_secs(1));
    host.conntrack("overflow");
    let error = run_conntrack_delete(&[], Duration::from_secs(5)).unwrap_err();
    assert!(
        error.to_string().contains("diagnostics exceeded limit"),
        "{error}"
    );
}

/// Three running networks, the second with an egress policy that replaced
/// another.
fn running(host: &FakeHost) -> (NetProvisioner, Vec<NetAlloc>) {
    let provisioner = host.provisioner(SlotAllocator::empty());
    let allocations = (0..3)
        .map(|_| provisioner.provision(Uuid::new_v4()).unwrap())
        .collect::<Vec<_>>();
    for allowlist in [
        &["198.51.100.10:443".to_owned()][..],
        &["192.0.2.0/24".to_owned()],
    ] {
        provisioner
            .apply_egress(&allocations[1], allowlist, allowlist, true)
            .unwrap();
    }
    (provisioner, allocations)
}

fn vm_ids(allocations: &[NetAlloc]) -> Vec<Uuid> {
    allocations.iter().map(|alloc| alloc.vm_id).collect()
}

#[test]
fn a_restart_changes_nothing_about_networks_that_carry_their_policy() {
    let host = FakeHost::new();
    let (provisioner, allocations) = running(&host);
    drop(provisioner);
    let before = host.rule_set();
    host.clear_log();
    let provisioner = host.restart(&vm_ids(&allocations)).unwrap();
    assert_eq!(host.rule_set(), before);
    let log = host.log();
    assert!(
        !log.contains("ip link set") && !log.contains("nft -f"),
        "{log}"
    );
    // They are this process's to change and to remove.
    provisioner
        .apply_egress(
            &allocations[0],
            &["198.51.100.11:443".into()],
            &["198.51.100.11:443".into()],
            false,
        )
        .unwrap();
    for alloc in &allocations {
        assert_eq!(host.tap(&alloc.tap).as_deref(), Some("up"));
        provisioner.teardown(alloc).unwrap();
        assert!(host.rules_of(alloc.vm_id).is_empty());
    }
    assert!(host.state_file().allocations.is_empty());
}

#[test]
fn an_upgrade_from_the_previous_release_keeps_networks_up_and_can_remove_them() {
    let host = FakeHost::new();
    let (provisioner, allocations) = running(&host);
    for alloc in &allocations {
        run_nft_script(&ingress_of_the_previous_release(&provisioner, alloc)).unwrap();
    }
    drop(provisioner);
    let before = host.rule_set();
    host.clear_log();
    let provisioner = host.restart(&vm_ids(&allocations)).unwrap();
    assert_eq!(host.rule_set(), before);
    assert!(!host.log().contains("ip link set"), "{}", host.log());
    provisioner
        .apply_egress(
            &allocations[0],
            &["198.51.100.11:443".into()],
            &["198.51.100.11:443".into()],
            false,
        )
        .unwrap();
    // A new VM's policy goes into the shared table next to theirs.
    let new = provisioner.provision(Uuid::new_v4()).unwrap();
    assert!(host.ingress_is_complete(&new));
    for alloc in &allocations {
        assert!(IngressHome::OwnTable.listing(alloc.idx).unwrap().is_some());
        provisioner.teardown(alloc).unwrap();
        assert!(host.rules_of(alloc.vm_id).is_empty());
        assert_eq!(IngressHome::OwnTable.listing(alloc.idx).unwrap(), None);
    }
    assert!(host.ingress_is_complete(&new));
}

/// The policy is recorded, then installed, then committed to the database.
#[test]
fn a_crash_during_an_egress_update_rebuilds_that_network_only() {
    for (installed, committed) in [(false, false), (true, false), (false, true)] {
        let host = FakeHost::new();
        let (provisioner, allocations) = running(&host);
        let mut database = saved_as_committed(&host.state_path());
        let new = vec!["203.0.113.7".to_string()];
        if installed {
            provisioner
                .apply_egress(&allocations[1], &new, &new, true)
                .unwrap();
        } else {
            let mut inner = provisioner.inner.lock().unwrap();
            let mut policy = inner.egress_policy_for(&allocations[1]).unwrap();
            policy.allowlist = new.clone();
            policy.declared = Some(new.clone());
            inner
                .replace_egress_policy(&allocations[1], policy)
                .unwrap();
            persist_allocator(&host.state_path(), &inner).unwrap();
        }
        if committed {
            database.get_mut(&allocations[1].vm_id).unwrap().allowlist = new;
        }
        drop(provisioner);
        host.clear_log();
        let provisioner = host.restart_with(&vm_ids(&allocations), &database).unwrap();
        provisioner.validate_complete_effective_policies().unwrap();
        let forward = host.rules(NFT_FWD_CHAIN);
        assert_eq!(forward.contains("ip daddr 203.0.113.7"), committed);
        let rules = host.rules_of(allocations[1].vm_id).concat();
        assert_eq!(rules.contains("192.0.2.0/24"), !committed, "{rules}");
        assert!(host.count("ip link set insta1 down") > 0);
        for (untouched, alloc) in [(true, 0), (false, 1), (true, 2)] {
            let tap = &allocations[alloc].tap;
            assert_eq!(host.tap(tap).as_deref(), Some("up"));
            assert_eq!(
                !host.log().contains(&format!("ip link set {tap}")),
                untouched
            );
        }
    }
}

/// taritd was killed after it persisted a new VM's slot and before the TAP
/// existed. The next start used to fail on that slot every time, with every
/// VM of the node contained.
#[test]
fn a_slot_persisted_without_its_tap_does_not_stop_startup() {
    let host = FakeHost::new();
    let (provisioner, healthy) = running(&host);
    let vm_id = Uuid::new_v4();
    let alloc = {
        let mut inner = provisioner.inner.lock().unwrap();
        let alloc = inner.allocate(vm_id).unwrap();
        persist_allocator(&host.state_path(), &inner).unwrap();
        alloc
    };
    drop(provisioner);
    // Rules another owner of the slot left are no reason to refuse it either.
    let previous = NetAlloc::for_slot(Uuid::new_v4(), alloc.idx).unwrap();
    run_nft_script(&format!(
        "{}\n",
        masquerade_nft_argv(&previous, "eth0", None)[1..].join(" ")
    ))
    .unwrap();
    host.clear_log();

    let live = [vm_ids(&healthy), vec![vm_id]].concat();
    host.restart(&live).unwrap();
    let provisioner = host.restart(&live).unwrap();
    assert!(!host.log().contains("ip_forward=0"), "{}", host.log());
    assert!(!host.log().contains("ip link set"), "{}", host.log());
    assert!(host.rules_of(previous.vm_id).is_empty());
    // The slot is still this VM's: only confirmed VMM death releases it.
    let persisted = host.state_file().allocations;
    assert_eq!(persisted.len(), 4);
    assert!(persisted.iter().any(|entry| entry.vm_id == vm_id));
    assert_eq!(
        provisioner.allocation_for_vm(vm_id).unwrap().as_ref(),
        Some(&alloc)
    );
    provisioner.validate_complete_effective_policies().unwrap();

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
    assert!(!host.log().contains("ip_forward=0"));
    // The networks around it can still change.
    provisioner
        .apply_egress(&healthy[0], &[], &[], true)
        .unwrap();
    let another = provisioner.provision(Uuid::new_v4()).unwrap();
    assert_ne!(another.idx, alloc.idx);

    // Setting its network up again makes it whole.
    provisioner.provision(vm_id).unwrap();
    assert!(!provisioner.is_tap_lost(&alloc).unwrap());
    provisioner.apply_egress(&alloc, &[], &[], true).unwrap();
    provisioner.teardown_vm_id(vm_id).unwrap();
    assert_eq!(host.state_file().allocations.len(), 4);
}

#[test]
fn a_vm_without_its_tap_can_be_deleted() {
    let host = FakeHost::new();
    let (allocator, allocations) = allocated(1);
    persist_allocator(&host.state_path(), &allocator).unwrap();
    let provisioner = host.restart(&vm_ids(&allocations)).unwrap();
    assert!(provisioner.is_tap_lost(&allocations[0]).unwrap());
    provisioner.teardown_vm_id(allocations[0].vm_id).unwrap();
    assert!(host.state_file().allocations.is_empty());
    assert!(!provisioner.is_tap_lost(&allocations[0]).unwrap());
    assert!(!holds(&provisioner, 0));
}

#[test]
fn a_tap_that_is_listed_or_found_by_name_is_never_set_aside() {
    let host = FakeHost::new();
    let (allocator, allocations) = allocated(1);
    let alloc = &allocations[0];
    let provisioner = host.provisioner(allocator);
    host.add_tap(&alloc.tap);
    let set_aside = || provisioner.set_aside_lost_taps(allocations.clone());
    // Listed, although it cannot be found by name.
    host.fail("link show dev");
    assert_eq!(set_aside().unwrap(), allocations);
    host.heal();
    // Found by name, although it is not listed.
    host.unlisted(&alloc.tap);
    assert_eq!(set_aside().unwrap(), allocations);
    // Neither, and no clear answer that it does not exist.
    host.fail("link show dev");
    assert!(set_aside().is_err());
    assert!(!provisioner.is_tap_lost(alloc).unwrap());
}

/// The same against the kernel's own nft, conntrack and TAPs.
#[cfg(target_os = "linux")]
mod isolated {
    use super::*;

    /// Refuses to run anywhere but in the namespace the script made.
    fn state_path() -> PathBuf {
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
        // An uplink for the default route; it goes with the namespace.
        if run("ip", &["link", "add", "uplink0", "type", "dummy"]).is_ok() {
            for args in [
                &["addr", "add", "192.0.2.2/24", "dev", "uplink0"][..],
                &["link", "set", "uplink0", "up"],
                &["route", "add", "default", "via", "192.0.2.1"],
            ] {
                run("ip", args).unwrap();
            }
        }
        std::env::temp_dir().join(format!("tarit-net-isolated-{}.json", Uuid::new_v4()))
    }

    fn restart(state: &Path, live: &[Uuid]) -> NetProvisioner {
        NetProvisioner::new(
            state.to_owned(),
            live.iter().copied(),
            VmNetQuotaConfig::default(),
        )
        .unwrap()
    }

    fn leftovers() -> String {
        let mut left = command_stdout("ip", &["-o", "link", "show"]).unwrap();
        left += &command_stdout("nft", &["-a", "list", "table", "ip", NFT_TABLE]).unwrap();
        left += &command_stdout("nft", &["list", "tables", "netdev"]).unwrap();
        for table in command_stdout("nft", &["list", "tables", "netdev"])
            .unwrap()
            .lines()
        {
            let table = table.rsplit(' ').next().unwrap();
            left += &command_stdout("nft", &["-a", "list", "table", "netdev", table]).unwrap();
        }
        left.lines()
            .filter(|line| line.contains("insta") || line.contains("taritd_ingress_"))
            .map(|line| format!("{line}\n"))
            .collect()
    }

    #[test]
    #[ignore = "requires dedicated network namespace; run test/net-guards-isolated.sh"]
    fn networks_change_together_through_nft() {
        let state = state_path();
        let provisioner = restart(&state, &[]);
        // Both halves of the address space: as broad as a tenant policy gets,
        // without making this check depend on how nft lists a /0 prefix.
        let broad = ["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()];
        let start = std::sync::Barrier::new(48);
        let kept = std::thread::scope(|scope| {
            let workers = (0..48)
                .map(|index| {
                    let (provisioner, start, broad) = (&provisioner, &start, &broad);
                    scope.spawn(move || {
                        start.wait();
                        let alloc = provisioner
                            .provision_with_owner_and_policy(
                                Uuid::new_v4(),
                                None,
                                broad,
                                broad,
                                true,
                            )
                            .unwrap();
                        let own = [format!("198.51.100.{index}:443")];
                        provisioner
                            .apply_egress(&alloc, &own, &own, index % 2 == 0)
                            .unwrap();
                        if index % 3 == 0 {
                            provisioner.teardown(&alloc).unwrap();
                            return None;
                        }
                        Some(alloc)
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .filter_map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(kept.len(), 32);
        provisioner.validate_complete_effective_policies().unwrap();
        for alloc in &kept {
            let ingress = IngressHome::Shared.listing(alloc.idx).unwrap().unwrap();
            assert!(
                ingress_enforces(
                    IngressHome::Shared,
                    &ingress,
                    alloc,
                    &provisioner.denied_destinations
                ),
                "{ingress}"
            );
        }
        // A restarted process finds the same policies, leaves them alone and
        // can remove them.
        drop(provisioner);
        let rules = || command_stdout("nft", &["-a", "list", "ruleset"]).unwrap();
        let before = rules();
        let provisioner = restart(&state, &vm_ids(&kept));
        assert_eq!(rules(), before);
        provisioner.validate_complete_effective_policies().unwrap();
        std::thread::scope(|scope| {
            for alloc in &kept {
                scope.spawn(|| provisioner.teardown(alloc).unwrap());
            }
        });
        assert_eq!(leftovers(), "");
        std::fs::remove_file(&state).unwrap();
    }

    #[test]
    #[ignore = "requires dedicated network namespace; run test/net-guards-isolated.sh"]
    fn an_upgrade_leaves_current_policies_in_their_own_tables_through_nft() {
        let state = state_path();
        let provisioner = restart(&state, &[]);
        let allocations = (0..3)
            .map(|_| provisioner.provision(Uuid::new_v4()).unwrap())
            .collect::<Vec<_>>();
        for alloc in &allocations {
            run_nft_script(&ingress_of_the_previous_release(&provisioner, alloc)).unwrap();
        }
        // One of them has lost a guard.
        let listing = IngressHome::OwnTable.listing(1).unwrap().unwrap();
        let guard = listing.lines().find(|line| line.contains("saddr !="));
        run_nft_script(&format!(
            "delete rule netdev taritd_ingress_1 ingress handle {}\n",
            nft_handle(guard.unwrap()).unwrap()
        ))
        .unwrap();
        drop(provisioner);
        let provisioner = restart(&state, &vm_ids(&allocations));
        provisioner.validate_complete_effective_policies().unwrap();
        for (alloc, own_table) in allocations.iter().zip([true, false, true]) {
            let (home, other) = if own_table {
                (IngressHome::OwnTable, IngressHome::Shared)
            } else {
                (IngressHome::Shared, IngressHome::OwnTable)
            };
            let ingress = home.listing(alloc.idx).unwrap().unwrap();
            assert!(
                ingress_enforces(home, &ingress, alloc, &provisioner.denied_destinations),
                "{ingress}"
            );
            assert_eq!(other.listing(alloc.idx).unwrap(), None);
        }
        for alloc in &allocations {
            provisioner.teardown(alloc).unwrap();
        }
        assert_eq!(leftovers(), "");
        std::fs::remove_file(&state).unwrap();
    }

    #[test]
    #[ignore = "requires dedicated network namespace; run test/net-guards-isolated.sh"]
    fn an_upgrade_moves_running_vms_to_the_shared_ingress_table_through_nft() {
        let state = state_path();
        ensure_host_networking().unwrap();
        let (mut allocator, allocations) = allocated(3);
        for alloc in &allocations {
            allocator
                .replace_egress_policy(alloc, EgressPolicy::default())
                .unwrap();
            run("ip", &["tuntap", "add", "dev", &alloc.tap, "mode", "tap"]).unwrap();
            run_nft_script(&rules_of_an_earlier_release(alloc, "uplink0")).unwrap();
        }
        persist_allocator(&state, &allocator).unwrap();
        // The last VM did not survive the upgrade.
        let live = [allocations[0].vm_id, allocations[1].vm_id];
        let provisioner = restart(&state, &live);
        provisioner.validate_complete_effective_policies().unwrap();
        for alloc in &allocations[..2] {
            assert_eq!(IngressHome::OwnTable.listing(alloc.idx).unwrap(), None);
            let ingress = IngressHome::Shared.listing(alloc.idx).unwrap().unwrap();
            assert!(
                ingress_enforces(
                    IngressHome::Shared,
                    &ingress,
                    alloc,
                    &provisioner.denied_destinations
                ),
                "{ingress}"
            );
        }
        for alloc in &allocations[..2] {
            provisioner.teardown(alloc).unwrap();
        }
        assert_eq!(leftovers(), "");
        std::fs::remove_file(&state).unwrap();
    }
}
