"""Offline tests for the PR #203 phase. No host commands, sockets or KVM."""
import json
import random
import subprocess
import unittest
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

if __package__:
    from .soak_phases import network_guards as ng
else:
    from soak_phases import network_guards as ng


VM = "00000000-0000-0000-0000-000000000008"
OTHER = "00000000-0000-0000-0000-000000000009"
TAG = f'slot=7 vm={VM} tap=insta7'
DENIED = tuple(sorted((ng.WIRE_SERVER, ng.LINK_LOCAL, ng.POOL, IPv4Network("198.18.0.0/24"))))
SENDER = ng.Allocation(VM, 7)
SIBLING = ng.Allocation(OTHER, 8)
POLICY = (("203.0.113.10:443/tcp",), True)
INGRESS = f'''table netdev taritd_ingress {{
 chain insta7 {{
 type filter hook ingress device "insta7" priority filter; policy drop;
 ether type arp accept comment "taritd-tap-ingress {TAG}"
 ip saddr != 172.16.0.30 counter packets 17 bytes 3000 drop comment "taritd-tap-ingress {TAG}"
 ip daddr 172.16.0.29 accept comment "taritd-tap-ingress {TAG}"
 ip daddr 168.63.129.16 drop comment "taritd-tap-ingress {TAG}"
 ip daddr 169.254.0.0/16 drop comment "taritd-tap-ingress {TAG}"
 ip daddr 172.16.0.0/16 drop comment "taritd-tap-ingress {TAG}"
 ip daddr 198.18.0.0/24 drop comment "taritd-tap-ingress {TAG}"
 ether type ip accept comment "taritd-tap-ingress {TAG}"
 }}
}}
'''
EMPTY_NAT = '''table ip taritd_nat {
 chain post {
 type nat hook postrouting priority srcnat; policy accept;
 }
 chain vm_egress {
 type filter hook forward priority filter; policy accept;
 }
 chain vm_input {
 type filter hook input priority filter; policy accept;
 }
}
'''
NAT = f'''table ip taritd_nat {{
 chain post {{
 type nat hook postrouting priority srcnat; policy accept;
 iifname "insta7" ip saddr 172.16.0.30 oifname "eth0" masquerade comment "taritd {TAG}"
 }}
 chain vm_egress {{
 type filter hook forward priority filter; policy accept;
 iifname "insta7" ip saddr != 172.16.0.30 counter packets 0 bytes 0 drop comment "taritd-guard {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 ip daddr 172.16.0.0/16 drop comment "taritd-guard {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 ip daddr 169.254.0.0/16 drop comment "taritd-guard {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 ip daddr 168.63.129.16 drop comment "taritd-guard {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 ip daddr 198.18.0.0/24 drop comment "taritd-guard {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 oifname != "eth0" drop comment "taritd-guard {TAG}"
 oifname "insta7" ct state new drop comment "taritd-guard {TAG}"
 oifname "insta7" ct state invalid drop comment "taritd-guard {TAG}"
 oifname "insta7" ct state untracked drop comment "taritd-guard {TAG}"
 oifname "insta7" ct direction original drop comment "taritd-guard {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 ct state established,related accept comment "taritd-egress {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 ip daddr 203.0.113.10 tcp dport 443 accept comment "taritd-egress {TAG}"
 iifname "insta7" ip saddr 172.16.0.30 drop comment "taritd-egress {TAG}"
 }}
 chain vm_input {{
 type filter hook input priority filter; policy accept;
 iifname "insta7" ip saddr != 172.16.0.30 counter packets 0 bytes 0 drop comment "taritd-input {TAG}"
 iifname "insta7" ct state established,related accept comment "taritd-input {TAG}"
 iifname "insta7" drop comment "taritd-input {TAG}"
 }}
}}
'''


def verify(nat=NAT, ingress=INGRESS):
    ng.verify_tables({VM: (SENDER, POLICY)}, DENIED, "eth0", nat, ingress)


def run_state():
    return ng.Run(DENIED, IPv4Address("203.0.113.10"), 443, "eth0", Path("unused"))


class RulesTest(unittest.TestCase):
    def test_complete_listing(self):
        verify()
        verify(NAT.replace("priority filter;", "priority 0;"))

    def test_rejects_broken_tables(self):
        lines = NAT.splitlines()
        guard = next(i for i, line in enumerate(lines) if "ct direction original" in line)
        allow = next(i for i, line in enumerate(lines) if "tcp dport 443" in line)
        reordered = lines.copy()
        reordered[guard], reordered[allow] = reordered[allow], reordered[guard]
        for damaged in (NAT.replace(VM, OTHER, 1), NAT.replace("priority srcnat", "priority 0"),
                        NAT.replace("tcp dport 443", "udp dport 443"),
                        NAT.replace(lines[guard], ""), NAT.replace(lines[guard], (lines[guard] + "\n") * 2),
                        NAT.replace(lines[guard], " accept\n" + lines[guard]), "\n".join(reordered),
                        NAT.replace('oifname != "eth0"', 'oifname != "eth1"'),
                        NAT.replace(" chain post {", " chain orphan {\n }\n chain post {")):
            with self.subTest(listing=damaged), self.assertRaises(AssertionError):
                verify(nat=damaged)
        for before, after in (("policy drop", "policy accept"), ("ip saddr !=", "ip saddr"),
                              ("ip daddr 198.18.0.0/24", "ip daddr 198.18.0.0/25"),
                              ("ether type ip accept", "ip protocol tcp accept"), (VM, OTHER)):
            with self.subTest(rule=before), self.assertRaises(AssertionError):
                verify(ingress=INGRESS.replace(before, after))

    def test_addresses_and_witness_hooks(self):
        self.assertEqual(str(ng.Allocation(VM, 16383).guest), "172.16.255.254")
        with self.assertRaises(AssertionError):
            ng.Allocation(VM, 16384)
        denied = (*DENIED, IPv4Network("198.19.0.0/31"), IPv4Network("10.0.0.17/32"))
        probes = ng.probes_for(SENDER, [SIBLING], denied)
        for address in ("169.254.169.254", "169.254.42.42", "168.63.129.16", "198.18.0.1",
                        "198.19.0.0", "10.0.0.17", str(SIBLING.guest)):
            self.assertIn(ng.Probe(IPv4Address(address), "tcp", 31337), probes)
        self.assertIn(ng.Probe(SIBLING.guest, "udp", 31338), probes)
        self.assertEqual(len(probes), len(set(probes)))
        script = ng.witness_script("fixture", SENDER, probes)
        for i, p in enumerate(probes):
            chain = "host" if p.ip == SENDER.gateway and not p.wrong_source else "tap"
            for stage in ("before", "after"):
                line, = [s for s in script.splitlines() if f'comment "{stage}_{i}"' in s]
                self.assertIn(f"{chain}_{stage} ", line)
                self.assertEqual("counter drop" in line, stage == "after")

    def test_measured_packet_required_for_every_denial(self):
        probes = ng.probes_for(SENDER, [SIBLING], DENIED)
        rules = [{"rule": {"comment": f"{stage}_{i}", "expr": [
            {"counter": {"packets": int(stage == "before"), "bytes": 42}}]}}
                 for i in range(len(probes)) for stage in ("before", "after")]
        counts = ng.witness_counts({"nftables": rules})
        ng.verify_probes(SENDER, probes, counts, 1)
        udp = next(i for i, p in enumerate(probes) if p.protocol == "udp")
        for bad, delta in (({**counts, "before_0": 0}, 1), ({**counts, f"after_{udp}": 1}, 1),
                           ({}, 1), (counts, 0)):
            with self.assertRaises(AssertionError):
                ng.verify_probes(SENDER, probes, bad, delta)

    def test_policies_include_overlapping_deny_rules_and_external_controls(self):
        rng = random.Random(203)
        policies = {ng.random_policy(run_state(), rng) for _ in range(150)}
        self.assertIn((("0.0.0.0/0",), False), policies)
        self.assertIn((("203.0.113.10:443/tcp",), True), policies)
        self.assertIn((("198.18.0.0/24", "203.0.113.10:443/tcp"), False), policies)
        self.assertIn(((), False), policies)


class OwnershipTest(unittest.TestCase):
    def test_seeded_churn_keeps_a_probe_sender_and_respects_capacity(self):
        for limit in (2, 4):
            run = run_state()
            ctx = SimpleNamespace(network_guards=run, vms={}, max_vms=limit)
            actions = set()
            sequence = 0

            def new_vm(ctx, *, policy=((), False), source=None):
                nonlocal sequence
                sequence += 1
                actions.add("create" if source is None else "fork")
                vm = str(sequence)
                if source is not None:
                    self.assertEqual(ctx.vms[source].status, "running")
                    policy = run.owned[source].policy
                ctx.vms[vm] = ng.Vm("running", "")
                run.owned[vm] = ng.Owned(policy)
                self.assertLessEqual(len(ctx.vms), limit)
                return vm

            def delete_vm(ctx, vm):
                actions.add("delete-" + ctx.vms.pop(vm).status)
                del run.owned[vm]

            def transition(vm, action):
                actions.add(action)
                old, new = ("running", "hibernated") if action == "hibernate" else ("hibernated", "running")
                self.assertEqual(ctx.vms[vm].status, old)
                ctx.vms[vm].status = new

            def probe(ctx, sender, siblings):
                awake = {vm for vm, model in ctx.vms.items() if model.status == "running"}
                self.assertIn(sender, awake)
                self.assertEqual(set(siblings), awake - {sender})

            new_vm(ctx)
            new_vm(ctx)
            ctx.transition = transition
            ctx.request = lambda *args: (200, list(ctx.vms))
            rng = random.Random(203)
            with patch.multiple(ng, new_vm=new_vm, delete_vm=delete_vm, probe_guest=probe,
                                set_policy=Mock(), remember_runtime=Mock(),
                                audit_network=lambda ctx: {v: (v, None) for v in ctx.vms
                                                           if ctx.vms[v].status == "running"}):
                for _ in range(300):
                    ng.step(ctx, rng)
            self.assertEqual(actions, {"create", "fork", "delete-running", "delete-hibernated",
                                       "hibernate", "resume"})

    def test_orphan_interface_table_and_chain_fail_after_delete(self):
        ctx = SimpleNamespace(network_guards=run_state())
        for link_output, tables, extra_chain, message in (
            ([{"ifname": "insta7"}], "", False, "TAPs"),
            ([], "table netdev taritd_ingress_7", False, "ingress tables"),
            ([], "", True, "taritd_nat chains"),
            ([], "table netdev taritd_ingress", False, "ingress chains"),
        ):
            def host(*args):
                if args[0] == "ip":
                    return json.dumps(link_output)
                if args[-1] == "tables":
                    return tables
                if args[-1] == "taritd_ingress":
                    return "table netdev taritd_ingress {\nchain insta7 {\n}\n}"
                if not extra_chain:
                    return EMPTY_NAT
                return 'table ip taritd_nat {\nchain stale {\n}\n}'
            with patch.object(ng, "allocations", return_value={}), patch.object(ng, "host", host):
                with self.assertRaisesRegex(AssertionError, message):
                    ng.audit_network(ctx)

    def test_identity_registered_before_create_and_fork(self):
        for options in ({"policy": POLICY}, {"source": VM}):
            ctx = SimpleNamespace(network_guards=run_state())
            ctx.network_guards.owned[VM] = ng.Owned(POLICY)

            def lose_reply(method, path, body, expected):
                self.assertIn(body["id"], ctx.network_guards.owned)
                self.assertEqual(ctx.network_guards.owned[body["id"]].policy, POLICY)
                raise TimeoutError("lost reply")

            ctx.request = lose_reply
            with self.assertRaises(TimeoutError):
                ng.new_vm(ctx, **options)
            self.assertEqual(len(ctx.network_guards.owned), 2)

    def test_observation_failure_still_deletes_vm(self):
        ctx = SimpleNamespace(network_guards=run_state(), request=Mock(), deleted=set(),
                              vms={VM: ng.Vm("running", "")})
        ctx.network_guards.owned[VM] = ng.Owned()
        with patch.object(ng, "remember_runtime", side_effect=OSError), self.assertRaises(OSError):
            ng.delete_vm(ctx, VM, cleanup=True)
        ctx.request.assert_called_once_with("DELETE", f"/v1/vms/{VM}", expected={204, 404})
        self.assertIn(VM, ctx.network_guards.owned)  # cleanup still needs verification

    def test_teardown_retries_and_only_touches_owned_ids(self):
        ctx = SimpleNamespace(network_guards=run_state(), vms={"unrelated": ng.Vm("running", "")})
        ctx.network_guards.owned = {VM: ng.Owned(), OTHER: ng.Owned()}
        attempts = []

        def delete(ctx, vm, *, cleanup):
            self.assertTrue(cleanup)
            attempts.append(vm)
            if len(attempts) == 1:
                raise TimeoutError("injected delete failure")
            del ctx.network_guards.owned[vm]

        with patch.object(ng, "delete_vm", delete), patch.object(ng.time, "sleep"):
            ng.teardown(ctx)
            ng.teardown(ctx)
        self.assertEqual(attempts, [OTHER, VM, OTHER])
        self.assertEqual(list(ctx.vms), ["unrelated"])

    def test_guest_failure_removes_witness(self):
        ctx = SimpleNamespace(network_guards=run_state(), exec=Mock(side_effect=[{}, AssertionError("exec")]))
        with patch.object(ng, "source_drops", return_value=2), patch.object(ng, "host") as host:
            def listing(*args, script=None):
                if args == ("nft", "list", "tables") and host.call_count == 2:
                    return "table inet " + ctx.network_guards.witness + "\n"
                return ""
            host.side_effect = listing
            with self.assertRaisesRegex(AssertionError, "exec"):
                ng.probe_guest(ctx, SENDER, [SIBLING])
            self.assertEqual(host.call_args_list[2].args[:4], ("nft", "delete", "table", "inet"))
        self.assertIsNone(ctx.network_guards.witness)

    def test_rejected_atomic_create_does_not_delete_existing_table(self):
        ctx = SimpleNamespace(network_guards=run_state(), exec=Mock())
        with patch.object(ng, "source_drops", return_value=2), patch.object(ng, "host") as host:
            host.side_effect = subprocess.CalledProcessError(1, "nft")
            with self.assertRaises(subprocess.CalledProcessError):
                ng.probe_guest(ctx, SENDER, [SIBLING])
            self.assertEqual(host.call_count, 1)
        self.assertIsNone(ctx.network_guards.witness)


if __name__ == "__main__":
    unittest.main()
