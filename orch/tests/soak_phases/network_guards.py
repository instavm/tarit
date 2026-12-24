#!/usr/bin/env python3
"""PR #203 TAP isolation soak for an already running, single-host taritd.

Run as root in taritd's Linux network, PID and mount namespaces. Export the
daemon's TARIT_DENY_EGRESS_CIDRS and TARIT_NET_STATE (default <database>.net.json).
EGRESS_TEST_IP and EGRESS_TEST_PORT identify a reachable IPv4 HTTPS fixture on
the production uplink, as in e2e_egress_recovery.sh. Operator ranges need a
guest-routable test address. Guests need ip, nc (-z/-u/-w), timeout, ping and curl.
Use a tenant key, networking enabled, and capacity for at least two guests.
Run checks between lifecycle operations on the host. Each probe uses an atomic,
short-lived nft witness table. No service, relay, or guest listener is needed.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

if __package__ and "." in __package__:
    from ..lifecycle_state_machine import Gate, Vm
else:
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from lifecycle_state_machine import Gate, Vm


PHASE = "network_guards"
REQUIRES = {"net"}
POOL = IPv4Network("172.16.0.0/16")
LINK_LOCAL = IPv4Network("169.254.0.0/16")
WIRE_SERVER = IPv4Network("168.63.129.16/32")
COUNTER = re.compile(r"\bcounter packets (\d+) bytes \d+\b")
Policy = tuple[tuple[str, ...], bool]


def require(condition, message):
    if not condition:
        raise AssertionError(f"{PHASE}: {message}")


def host(*args, script=None):
    try:
        return subprocess.run(args, input=script, text=True, check=True,
                              capture_output=True, timeout=30).stdout
    except subprocess.CalledProcessError as error:
        # Keep the command's exit status (in particular, transactional nft
        # rejection versus an interrupted client whose commit is uncertain).
        print(f"{args}: {error.stderr.strip()}", file=sys.stderr)
        raise


INGRESS_TABLE = "taritd_ingress"


def nft_address(net):
    return str(net.network_address) if net.prefixlen == 32 else str(net)


@dataclass(frozen=True)
class Allocation:
    vm: str
    slot: int

    def __post_init__(self):
        require(self.vm == str(uuid.UUID(self.vm)) and 0 <= self.slot < 16384,
                f"invalid allocation {self.vm} slot {self.slot}")

    @property
    def tap(self):
        return f"insta{self.slot}"

    @property
    def gateway(self):
        return POOL.network_address + self.slot * 4 + 1

    @property
    def guest(self):
        return self.gateway + 1

    def tagged(self, rule, kind):
        return f'{rule} comment "taritd{kind} slot={self.slot} vm={self.vm} tap={self.tap}"'


def expected_chains(a, denied, uplink, policy):
    """The rule bodies and precedence in net.rs::validate_complete_*_policy."""
    src = f'iifname "{a.tap}"'
    dst = f'oifname "{a.tap}"'
    guest = f"{src} ip saddr {a.guest}"
    ingress = ["ether type arp accept", f"ip saddr != {a.guest} counter drop",
               f"ip daddr {a.gateway} accept"]
    ingress.extend(f"ip daddr {nft_address(net)} drop" for net in denied)
    ingress.append("ether type ip accept")
    guards = [f"{src} ip saddr != {a.guest} counter drop",
              f"{guest} oifname != {uplink} drop"]
    guards.extend(f"{guest} ip daddr {nft_address(net)} drop" for net in denied)
    guards.extend(f"{dst} ct {match} drop" for match in
                  ("state new", "state invalid", "state untracked", "direction original"))
    allows, stateful = policy
    egress = [f"{guest} ct state established,related accept"] if stateful else []
    for entry in allows:
        address, _, ports = entry.partition(":")
        rule = f"{guest} ip daddr {nft_address(IPv4Network(address))}"
        if ports:
            port, proto = ports.split("/")
            rule += f" {proto} dport {port}"
        egress.append(rule + " accept")
    egress.append(guest + " drop")
    input_rules = [f"{src} ip saddr != {a.guest} counter drop",
                   f"{src} ct state established,related accept", f"{src} drop"]
    return {
        "ingress": [a.tagged(rule, "-tap-ingress") for rule in ingress],
        "guards": [a.tagged(rule, "-guard") for rule in guards],
        "egress": [a.tagged(rule, "-egress") for rule in egress],
        "vm_input": [a.tagged(rule, "-input") for rule in input_rules],
        "post": [a.tagged(f"{guest} oifname {uplink} masquerade", "")],
    }


def table_chains(listing, family, table):
    """Parse the closed Tarit tables in ordinary nft list output, preserving order."""
    lines = [line.strip() for line in listing.splitlines() if line.strip()]
    require(lines and lines[0] == f"table {family} {table} {{" and lines[-1] == "}",
            f"invalid table header/trailer for {family} {table}")
    chains = {}
    current = None
    for line in lines[1:-1]:
        if current is None:
            match = re.fullmatch(r"chain (\w+) \{", line)
            require(match and match[1] not in chains, f"{table}: unexpected object {line}")
            current = match[1]
            chains[current] = []
        elif line == "}":
            current = None
        else:
            chains[current].append(COUNTER.sub("counter", line).rstrip(";"))
    require(current is None, f"{table}: unclosed chain {current}")
    return chains


def consume_header(chains, name, expected, priorities):
    lines = chains[name]
    headers = {expected.format(priority=p) for p in priorities}
    require(lines and lines[0] in headers, f"{name}: expected {headers}, got {lines[:1]}")
    return lines[1:]


def verify_tables(allocations, denied, uplink, shared, ingress):
    """Reject unknown objects, untagged rules, stale owners and misplaced verdicts."""
    expected = {a.tap: expected_chains(a, denied, json.dumps(uplink), policy)
                for a, policy in allocations.values()}
    chains = table_chains(shared, "ip", "taritd_nat")
    require(set(chains) == {"post", "vm_input", "vm_egress"}, f"taritd_nat chains {list(chains)}")
    for name, kind, hook, priority in (("post", "nat", "postrouting", ("srcnat", "100")),
                                       ("vm_input", "filter", "input", ("filter", "0")),
                                       ("vm_egress", "filter", "forward", ("filter", "0"))):
        header = f"type {kind} hook {hook} priority {{priority}}; policy accept"
        by_tap = {tap: [] for tap in expected}
        for line in consume_header(chains, name, header, priority):
            tap = re.match(r'^[io]ifname "(insta[0-9]+)" ', line)
            require(tap and tap[1] in by_tap, f"unowned or global {name} rule: {line}")
            by_tap[tap[1]].append(line)
        for tap, actual in by_tap.items():
            rules = expected[tap]
            if name == "vm_egress":
                n = len(rules["guards"])
                require(sorted(actual[:n]) == sorted(rules["guards"]),
                        f"{tap}: incomplete or misplaced forward guards: {actual[:n]}")
                wanted = rules["egress"]
                actual = actual[n:]
            else:
                wanted = rules[name]
            require(actual == wanted, f"{tap}/{name}: expected {wanted}, got {actual}")

    # The shared table stays when its last TAP goes, and is absent before the first.
    chains = table_chains(ingress, "netdev", INGRESS_TABLE) if ingress else {}
    require(set(chains) == set(expected), f"ingress chains {list(chains)}, TAPs {list(expected)}")
    for a, _ in allocations.values():
        header = f'type filter hook ingress device "{a.tap}" priority {{priority}}; policy drop'
        actual = consume_header(chains, a.tap, header, ("filter", "0"))
        wanted = expected[a.tap]["ingress"]
        require(actual == wanted, f"{a.tap}/ingress: expected {wanted}, got {actual}")


@dataclass
class Owned:
    policy: Policy = ((), False)
    paths: set[Path] = field(default_factory=set)
    pids: set[tuple[int, str]] = field(default_factory=set)


@dataclass
class Run:
    denied: tuple[IPv4Network, ...]
    endpoint: IPv4Address
    port: int
    uplink: str
    state_file: Path
    owned: dict[str, Owned] = field(default_factory=dict)
    witness: str | None = None
    observation: tuple | None = None


def allocations(run):
    require(run.state_file.is_file(), f"missing taritd network state: {run.state_file}")
    entries = json.loads(run.state_file.read_text())["allocations"]
    result = {}
    slots = set()
    for entry in entries:
        a = Allocation(entry["vm_id"], entry["slot"])
        require(entry["tap"] == a.tap and a.slot not in slots and a.vm not in result,
                f"inconsistent persisted allocation {entry}")
        require(not (entry.get("quarantined") or entry.get("cleanup_pending")),
                f"allocation still pending cleanup: {entry}")
        slots.add(a.slot)
        policy = entry.get("egress") or {"allowlist": [], "allow_existing": False}
        result[a.vm] = (a, (tuple(policy["allowlist"]), policy["allow_existing"]))
    return result


def audit_network(ctx):
    run = ctx.network_guards
    active = allocations(run)
    links = {link["ifname"]: link for link in json.loads(host("ip", "-j", "addr", "show"))
             if re.fullmatch(r"insta[0-9]+", link["ifname"])}
    tables = set(re.findall(r"^table netdev (taritd_ingress\S*)$",
                            host("nft", "list", "tables"), re.M))
    require(set(links) == {a.tap for a, _ in active.values()},
            f"TAPs {list(links)}, allocations {active}")
    for a, _ in active.values():
        link = links[a.tap]
        addrs = [(addr["local"], addr["prefixlen"]) for addr in link["addr_info"]]
        require("UP" in link["flags"] and (str(a.gateway), 30) in addrs,
                f"{a.tap}: expected UP with {a.gateway}/30, got {link}")
    require(tables <= {INGRESS_TABLE}, f"ingress tables of an earlier release: {tables}")
    for vm, owned in run.owned.items():
        resident = vm in ctx.vms and ctx.vms[vm].status == "running"
        require(resident == (vm in active), f"{vm}: resident={resident}, allocation={active.get(vm)}")
        if resident:
            require(active[vm][1] == owned.policy,
                    f"{vm}: expected policy {owned.policy}, allocator has {active[vm][1]}")
    verify_tables(active, run.denied, run.uplink, host("nft", "list", "table", "ip", "taritd_nat"),
                  host("nft", "list", "table", "netdev", INGRESS_TABLE) if tables else "")
    return active


def start_ticks(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (FileNotFoundError, ProcessLookupError):
        return None


def remember_runtime(ctx, vm):
    owned = ctx.network_guards.owned[vm]
    for row in ctx.database_rows(
        "select pid, runtime_jail_path, runtime_overlay_path, runtime_artifact_paths, socket_path "
        "from vms where id=?", (vm,)
    ):
        if row["pid"]:
            ticks = start_ticks(row["pid"])
            if ticks is not None:
                owned.pids.add((row["pid"], ticks))
        owned.paths.update(Path(row[key]) for key in ("runtime_jail_path", "runtime_overlay_path",
                                                       "socket_path") if row[key])
        owned.paths.update(Path(path) for path in json.loads(row["runtime_artifact_paths"] or "[]"))
    for row in ctx.database_rows(
        "select path, overlay_path from snapshots where ephemeral_owner_vm_id=?", (vm,)
    ):
        owned.paths.update(Path(path) for path in row.values() if path)
        owned.paths.add(Path(row["path"] + ".integrity"))


def new_vm(ctx, *, policy=((), False), source=None):
    # Register the client-supplied ID before any request, including a lost reply.
    vm = str(uuid.uuid4())
    run = ctx.network_guards
    run.owned[vm] = Owned(policy)
    if source is None:
        entries, existing = policy
        _, row = ctx.request("POST", "/v1/vms", {"id": vm, "memory_mib": 256, "vcpus": 1,
                             "egress": {"allowlist": entries, "allow_existing": existing}}, 201)
        ctx.check_public_vm(row, "running")
        require(row["id"] == vm, f"requested {vm}, create returned {row['id']}")
        ctx.vms[vm] = Vm("running", "")
        ctx.write_proof(vm, f"net-{vm}")
    else:
        run.owned[vm].policy = run.owned[source].policy
        _, row = ctx.request("POST", f"/v1/vms/{source}/fork", {"id": vm}, 201)
        require(row["source_vm_id"] == source and row["vm"]["id"] == vm,
                f"{source}: unexpected fork response {row}")
        ctx.check_public_vm(row["vm"], "running")
        ctx.vms[vm] = Vm("running", ctx.vms[source].proof)
        ctx.assert_proof(vm, ctx.vms[source].proof)
    remember_runtime(ctx, vm)
    return vm


def set_policy(ctx, vm, policy):
    entries, existing = policy
    _, row = ctx.request("PATCH", f"/v1/egress/vm/{vm}",
                         {"allowlist": entries, "allow_existing": existing})
    require(row["rules_applied"] == len(entries), f"{vm}: egress update {row}")
    ctx.network_guards.owned[vm].policy = policy


def random_policy(run, rng):
    direct = f"{run.endpoint}:{run.port}/tcp"
    eligible = [nft_address(net) for net in run.denied if not net.subnet_of(LINK_LOCAL)]
    choice = rng.choice([(), (direct,), ("0.0.0.0/0",), (direct, rng.choice(eligible))])
    return tuple(sorted(set(choice))), rng.choice([False, True])


def delete_vm(ctx, vm, *, cleanup=False):
    run = ctx.network_guards
    owned = run.owned[vm]
    # A failed observation must never prevent the API cleanup.
    try:
        remember_runtime(ctx, vm)
    finally:
        ctx.request("DELETE", f"/v1/vms/{vm}", expected={204, 404} if cleanup else 204)
        ctx.vms.pop(vm, None)
        ctx.deleted.add(vm)
    ctx.request("GET", f"/v1/vms/{vm}", expected=404)
    require(vm not in allocations(run), f"deleted {vm} retains a network allocation")
    require(not ctx.database_rows("select path from snapshots where ephemeral_owner_vm_id=?", (vm,)),
            f"deleted {vm} retains a managed snapshot")
    require(not ctx.database_rows("select vm_id from hibernations where vm_id=?", (vm,)),
            f"deleted {vm} retains a hibernation")
    require(not any(os.path.lexists(p) for p in owned.paths),
            f"deleted {vm} retains paths {[str(p) for p in owned.paths if os.path.lexists(p)]}")
    require(all(start_ticks(pid) != ticks for pid, ticks in owned.pids),
            f"deleted {vm} retains a recorded VMM process")
    audit_network(ctx)
    del run.owned[vm]


def setup(ctx: Gate) -> None:
    require(not hasattr(ctx, "network_guards"), "setup called with an active phase")
    require(sys.platform.startswith("linux") and os.geteuid() == 0, "requires root on the KVM host")
    require(Path(ctx.database).is_file(), f"taritd database missing: {ctx.database}")
    operator = [IPv4Network(s.strip()) for s in
                os.environ["TARIT_DENY_EGRESS_CIDRS"].split(",") if s.strip()]
    require(operator, "set TARIT_DENY_EGRESS_CIDRS to taritd's operator deny list")
    denied = tuple(sorted({*operator, POOL, LINK_LOCAL, WIRE_SERVER}))
    endpoint = IPv4Address(os.environ["EGRESS_TEST_IP"])
    port = int(os.environ["EGRESS_TEST_PORT"])
    require(1 <= port <= 65535 and all(endpoint not in net for net in denied),
            f"invalid or denied external fixture {endpoint}:{port}")
    def route(ip):
        return json.loads(host("ip", "-j", "-4", "route", "get", str(ip)))[0]["dev"]

    uplink = route("8.8.8.8")
    require(route(endpoint) == uplink, f"{endpoint} must route over {uplink}")
    _, listed = ctx.request("GET", "/v1/vms")
    require(ctx.max_vms - len(listed) >= 2, "two free VM slots required")
    run = Run(denied, endpoint, port, uplink,
              Path(os.environ.get("TARIT_NET_STATE", f"{ctx.database}.net.json")))
    ctx.network_guards = run
    try:
        audit_network(ctx)
        new_vm(ctx, policy=(("0.0.0.0/0",), True))
        new_vm(ctx, policy=((f"{endpoint}:{port}/tcp",), False))
        audit_network(ctx)
    except BaseException:
        teardown(ctx)
        raise


@dataclass(frozen=True)
class Probe:
    ip: IPv4Address
    protocol: str
    port: int = 0
    wrong_source: bool = False


def probes_for(a, siblings, denied):
    # Take a routed host in each CIDR. For an operator /32 naming the gateway,
    # vm_input (not ingress) owns the denial.
    own_subnet = IPv4Network(f"{a.guest}/30", strict=False)
    targets = {IPv4Address("169.254.169.254"), IPv4Address("169.254.42.42")}
    for net in denied:
        address = next((ip for ip in net.hosts() if ip not in own_subnet), None)
        if address is None:
            require(a.gateway in net, f"no guest-routable test address in {net} on {a.tap}")
            address = a.gateway
        targets.add(address)
    targets.update(peer.guest for peer in siblings)
    probes = [Probe(ip, "tcp", 31337) for ip in sorted(targets)]
    probes.extend(Probe(peer.guest, "udp", 31338) for peer in siblings)
    probes.extend((Probe(a.gateway, "tcp", 31337), Probe(a.gateway, "tcp", 31339),
                   Probe(a.gateway, "icmp", wrong_source=True)))
    return list(dict.fromkeys(probes))


def witness_script(table, a, probes):
    # Two ingress hooks bracket taritd's priority 0. Gateway traffic is allowed
    # at ingress, so bracket its input hook instead. A late match counts AND
    # drops: even a broken guard cannot deliver the test packet to a destination.
    base = f"inet {table}"
    script = [f"create table {base}"]
    for chain, hook, priority in (("tap_before", "ingress", -1), ("tap_after", "ingress", 1),
                                  ("host_before", "input", -1), ("host_after", "input", 1)):
        device = f' device "{a.tap}"' if hook == "ingress" else ""
        script.append(f"add chain {base} {chain} {{ type filter hook {hook}{device} "
                      f"priority {priority}; policy accept; }}")
    for i, p in enumerate(probes):
        hook = "host" if p.ip == a.gateway and not p.wrong_source else "tap"
        match = f'iifname "{a.tap}" ip daddr {p.ip} '
        if p.wrong_source:
            match += "ip saddr 192.0.2.254 icmp type echo-request"
        else:
            match += f"ip saddr {a.guest} {p.protocol} dport {p.port}"
        for stage, verdict in (("before", ""), ("after", " drop")):
            script.append(f"add rule {base} {hook}_{stage} {match} counter{verdict} "
                          f'comment "{stage}_{i}"')
    return "\n".join(script) + "\n"


def remove_witness(run):
    if run.witness is None:
        return
    name = run.witness
    if f"table inet {name}" in host("nft", "list", "tables").splitlines():
        host("nft", "delete", "table", "inet", name)
    require(f"table inet {name}" not in host("nft", "list", "tables").splitlines(),
            f"probe table {name} survived delete")
    run.witness = None


def witness_counts(listing):
    counts = {}
    for entry in listing["nftables"]:
        if "rule" in entry:
            rule = entry["rule"]
            key = rule["comment"]
            values = [e["counter"]["packets"] for e in rule["expr"] if "counter" in e]
            require(len(values) == 1 and key not in counts, f"invalid witness rule {rule}")
            counts[key] = values[0]
    return counts


def verify_probes(a, probes, counts, source_delta):
    for i, p in enumerate(probes):
        require(counts.get(f"before_{i}", 0) > 0,
                f"{a.tap}: guest {p} never reached the expected guard")
        require(counts.get(f"after_{i}") == 0,
                f"{a.tap}: {p} crossed the guard ({counts.get(f'after_{i}')} packets)")
    require(source_delta > 0, f"{a.tap}: real ingress source-drop counter did not advance")


def source_drops(a):
    listing = host("nft", "list", "chain", "netdev", INGRESS_TABLE, a.tap)
    prefix = f"ip saddr != {a.guest} "
    for line in listing.splitlines():
        match = COUNTER.search(line)
        if match and COUNTER.sub("counter", line.strip()) == a.tagged(prefix + "counter drop", "-tap-ingress"):
            return int(match[1])
    raise AssertionError(f"{a.tap}: missing identified ingress source counter")


def probe_guest(ctx, a, siblings):
    run = ctx.network_guards
    probes = probes_for(a, siblings, run.denied)
    ctx.exec(a.vm, "command -v nc && command -v ping && command -v ip && command -v timeout")
    before = source_drops(a)
    table = f"tarit_soak_{uuid.uuid4().hex}"
    require(run.witness is None, "probe table left over from previous step")
    run.witness = table
    try:
        try:
            host("nft", "-f", "-", script=witness_script(table, a, probes))
        except subprocess.CalledProcessError as error:
            if error.returncode > 0:
                # Atomic batch rejected, possibly EEXIST. We own no such table.
                run.witness = None
            raise
        for p in probes:
            if p.wrong_source:
                # Use a fixed documentation address on this guest and its own
                # gateway only. The host counter distinguishes drop from no reply.
                cmd = ("set -e; ip addr add 192.0.2.254/32 dev eth0; "
                       "trap 'ip addr del 192.0.2.254/32 dev eth0' EXIT; "
                       f"ping -I 192.0.2.254 -c 1 -W 1 {a.gateway} >/dev/null")
            elif p.protocol == "udp":
                # sendto success alone cannot establish UDP delivery or denial.
                cmd = (f"printf x | timeout 3 nc -u -w 1 {p.ip} {p.port}; "
                       'rc=$?; test "$rc" = 0 || test "$rc" = 1 || test "$rc" = 124')
            else:
                cmd = f"nc -z -w 1 {p.ip} {p.port}"
            ctx.exec(a.vm, cmd, expected_exit=0 if p.protocol == "udp" else 1)
        counts = witness_counts(json.loads(host("nft", "-j", "list", "table", "inet", table)))
        return a, probes, counts, source_drops(a) - before
    finally:
        remove_witness(run)


def step(ctx: Gate, rng: random.Random) -> None:
    run = ctx.network_guards
    running = [vm for vm in run.owned if ctx.vms[vm].status == "running"]
    sleeping = [vm for vm in run.owned if ctx.vms[vm].status == "hibernated"]
    _, listed = ctx.request("GET", "/v1/vms")
    capacity = len(listed) < ctx.max_vms and len(run.owned) < 4
    actions = ["policy"]
    if capacity:
        actions.extend(("create", "fork"))
    if len(running) > 1:
        actions.extend(("hibernate", "delete"))
    if sleeping:
        actions.extend(("wake", "delete_sleeping"))
    action = rng.choice(actions)
    if action == "create":
        new_vm(ctx, policy=random_policy(run, rng))
    elif action == "fork":
        new_vm(ctx, source=rng.choice(running))
    elif action == "policy":
        set_policy(ctx, rng.choice(list(run.owned)), random_policy(run, rng))
    elif action in ("wake", "hibernate"):
        vm = rng.choice(sleeping if action == "wake" else running)
        remember_runtime(ctx, vm)
        ctx.transition(vm, "resume" if action == "wake" else "hibernate")
        remember_runtime(ctx, vm)
    else:
        delete_vm(ctx, rng.choice(sleeping if action == "delete_sleeping" else running))

    active = audit_network(ctx)
    residents = [active[vm][0] for vm in run.owned if vm in active]
    sender = rng.choice(residents)
    run.observation = probe_guest(ctx, sender, [a for a in residents if a != sender])


def check(ctx: Gate) -> None:
    run = ctx.network_guards
    if run.observation is not None:
        verify_probes(*run.observation)
    audit_network(ctx)
    for vm, owned in run.owned.items():
        _, row = ctx.request("GET", f"/v1/vms/{vm}")
        ctx.check_public_vm(row, ctx.vms[vm].status)
        _, policy = ctx.request("GET", f"/v1/vms/{vm}/egress-policy")
        require((tuple(policy["allowlist"]), policy["allow_existing"]) == owned.policy,
                f"{vm}: durable policy differs from {owned.policy}: {policy}")
        if ctx.vms[vm].status != "running":
            continue
        allows, _ = owned.policy
        if "0.0.0.0/0" in allows or f"{run.endpoint}:{run.port}/tcp" in allows:
            ctx.exec(vm, "curl --noproxy '*' --insecure --silent --show-error --fail "
                     f"--connect-timeout 3 --max-time 8 -o /dev/null https://{run.endpoint}:{run.port}/")


def teardown(ctx: Gate) -> None:
    run = getattr(ctx, "network_guards", None)
    if run is None:
        return
    # Retry transient API/host observation failures. Keep pending ownership
    # until cleanup is confirmed and try every VM even when one delete fails.
    for attempt in range(3):
        errors = []
        try:
            remove_witness(run)
        except Exception as error:
            errors.append(str(error))
        for vm in reversed(list(run.owned)):
            try:
                delete_vm(ctx, vm, cleanup=True)
            except Exception as error:
                errors.append(f"{vm}: {error}")
        if not errors:
            del ctx.network_guards
            return
        if attempt < 2:
            time.sleep(0.5)
    raise AssertionError(f"{PHASE} cleanup failed: " + "; ".join(errors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("base-url", "api-key", "database", "vmm"):
        parser.add_argument("--" + arg, required=True)
    for arg in ("jail-uid-base", "jail-uid-count"):
        parser.add_argument("--" + arg, type=int, required=True)
    parser.add_argument("--max-vms", type=int, default=4)
    parser.add_argument("--max-snapshots", type=int, default=8)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--steps", type=int, default=20)
    args = parser.parse_args()
    if args.steps < 1:
        parser.error("--steps must be positive")
    ctx = Gate(args.base_url, args.api_key, args.database, args.vmm, args.jail_uid_base,
               args.jail_uid_count, args.max_vms, args.max_snapshots)
    rng = random.Random(args.seed)

    # Let an in-flight create/fork finish publishing its caller-chosen UUID
    # before cleanup. An immediate interrupt could race DELETE against creation.
    stop_signal = None

    def terminate(signum, frame):
        nonlocal stop_signal
        stop_signal = signum

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    try:
        setup(ctx)
        for n in range(args.steps):
            if stop_signal is not None:
                break
            print(f"{PHASE} seed={args.seed} step={n + 1}/{args.steps}", flush=True)
            step(ctx, rng)
            check(ctx)
    finally:
        teardown(ctx)
    if stop_signal is not None:
        raise SystemExit(128 + stop_signal)
    print(f"NETWORK_GUARDS_PASS seed={args.seed} steps={args.steps}", flush=True)


if __name__ == "__main__":
    main()
