#!/usr/bin/env python3
"""Real-KVM ownership and quota soak for PRs #205 and #206.

Run as root beside a single-node taritd with its local SQLite database, jailed
VMM, writable guest rootfs with vmm-agent and dd, local_block provider, networking and
warm pool off. Allow at least six 1-vCPU / 256-MiB VMs and six jail IDs.
Private shares use only the management API. No share listener is required.

Supply an admin --api-key outside the service namespace. Export
TARIT_SOAK_KEY_A, TARIT_SOAK_KEY_B, TARIT_SOAK_SERVICE_KEY and
TARIT_SOAK_SERVICE_NAMESPACE (e.g. soak-svc) to this driver. Start taritd with

    TARIT_API_KEY=$admin
    TARIT_API_KEYS=$TARIT_SOAK_KEY_A:soak-a:user:2,$TARIT_SOAK_KEY_B:soak-b:user:2,$TARIT_SOAK_SERVICE_KEY:$TARIT_SOAK_SERVICE_NAMESPACE:service:2
    TARIT_SERVICE_SHELL_ACCESS=1

Reserve soak-a, soak-b, <namespace>.a and <namespace>.b exclusively for this
phase. Give the delegated tenants no direct keys. Setup requires empty tenant
inventories (old revoked shares are fine). The database must be on this host
and belong to the target daemon. Cleanup uses it to recover server-issued IDs
after partial responses. Share revocation and execution/audit history persist
by design. The mixed soak provisions disposable fixtures when
TARIT_SOAK_TENANT_ISOLATION=1. For standalone usage see --help.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import random
import re
import signal
import sys
import time
import uuid
from dataclasses import dataclass

if __package__ and "." in __package__:
    from ..lifecycle_state_machine import Gate, Vm
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from lifecycle_state_machine import Gate, Vm

PHASE = "tenant_isolation"
REQUIRES = {
    "TARIT_SOAK_KEY_A", "TARIT_SOAK_KEY_B", "TARIT_SOAK_SERVICE_KEY",
    "TARIT_SOAK_SERVICE_NAMESPACE", "admin_key", "local_sqlite", "local_block",
    "TARIT_SERVICE_SHELL_ACCESS", "exclusive_tenants_with_quota_2",
}

VM_DENIED = "forbidden: VM does not belong to this tenant"
ANCESTRY_DENIED = "forbidden: VM ancestry belongs to another tenant"
SNAPSHOT_MISSING = "not found: snapshot not found"
VOLUME_MISSING = "not found: record not found"
HEADER = "x-tarit-on-behalf-of"


@dataclass
class Tenant:
    name: str
    gate: Gate
    primary: str = ""
    snapshot: str = ""
    volume: str = ""
    share: str = ""
    volume_initialized: bool = False


@dataclass
class Run:
    tenants: list[Tenant]
    invalid_headers: list
    admin_target: str = ""
    admin_candidate: str = ""
    full: Tenant | None = None
    extra_vm: str = ""
    extra_has_volume: bool = False


def client(ctx, key, assertion=None):
    return Gate(ctx.base_url, key, ctx.database, ctx.vmm, ctx.jail_uid_base,
                ctx.jail_uid_count, ctx.max_vms, ctx.max_snapshots,
                tenant_assertion=assertion)


def denied(gate, method, path, body, status, message):
    # An exact envelope also catches a refusal that includes stdout, a path,
    # ownership metadata, or an object serialized inside the error string.
    _, reply = gate.request(method, path, body, status)
    assert reply == {"error": message}, f"{method} {path}: unexpected HTTP {status} error body"


def ids(rows, field="id"):
    assert isinstance(rows, list), "expected a collection"
    found = {row[field] for row in rows}
    assert len(found) == len(rows), f"duplicate {field} in collection"
    return found


def listed(gate, collection):
    return gate.request("GET", "/v1/" + collection)[1]


OWNED = {
    "vms": "SELECT id FROM vms WHERE owner_key=? AND status != 'stopped'",
    "shares": "SELECT id FROM shares WHERE owner_key=? AND revoked_at IS NULL",
    "snapshots": "SELECT snapshot_id AS id FROM snapshots WHERE owner_key=?",
    "volumes": "SELECT id FROM volumes WHERE owner_key=?",
}


def inventory(ctx, owner):
    # These dedicated tenants were checked empty before the first mutation.
    # Never use a potentially leaking HTTP list to select cleanup targets.
    return {kind: ids(ctx.database_rows(query, (owner,))) for kind, query in OWNED.items()}


def new_share(t):
    _, row = t.gate.request("POST", "/v1/shares", {
        "vm_id": t.primary, "visibility": "private", "guest_port": 8080,
    }, 201)
    assert (row["owner_key"], row["vm_id"], row["visibility"], row["revoked_at"]) == (
        t.name, t.primary, "private", None), f"{t.name}: incorrect private share"
    t.share = row["id"]


def setup(ctx):
    assert not hasattr(ctx, "_tenant_isolation"), "phase already active"
    assert Path(ctx.database).is_file(), "expected the target daemon's local SQLite database"
    keys = [os.environ[name] for name in (
        "TARIT_SOAK_KEY_A", "TARIT_SOAK_KEY_B", "TARIT_SOAK_SERVICE_KEY")]
    assert all(keys) and len(set([ctx.api_key, *keys])) == 4, "four distinct keys required"
    namespace = os.environ["TARIT_SOAK_SERVICE_NAMESPACE"]
    assert re.fullmatch(r"[A-Za-z0-9._-]{1,254}", namespace), "invalid service namespace"
    tenants = [Tenant("soak-a", client(ctx, keys[0])), Tenant("soak-b", client(ctx, keys[1]))]
    for suffix in (".a", ".b"):
        name = namespace + suffix
        tenants.append(Tenant(name, client(ctx, keys[2], name)))
    invalid = [
        (None, 403, f"forbidden: a service key must name a tenant in {HEADER}"),
        ("", 400, f"bad request: {HEADER} is not a valid tenant id"),
        ((namespace + ".").ljust(257, "x"), 400, f"bad request: {HEADER} is not a valid tenant id"),
        ("soak-a", 403, f"forbidden: tenant is outside this service key's namespace '{namespace}.'"),
    ]
    ctx.request("GET", "/v1/cluster")  # Prove the control credential is an admin.
    run = Run(tenants, [(client(ctx, keys[2], header), status, msg)
                        for header, status, msg in invalid])
    for t in tenants:
        assert not any(inventory(ctx, t.name).values()), f"{t.name}: fixture already in use"
        for collection in ("vms", "snapshots", "volumes"):
            assert not listed(t.gate, collection), f"{t.name}: expected empty {collection} list"
        assert all(s["revoked_at"] is not None for s in listed(t.gate, "shares")), (
            f"{t.name}: fixture has active shares")
    ctx._tenant_isolation = run
    try:
        for t in tenants:
            t.primary = str(uuid.uuid4())
            t.gate.create("tenant-" + uuid.uuid4().hex, t.primary)
            rows = ctx.database_rows("SELECT owner_key FROM vms WHERE id=?", (t.primary,))
            assert rows == [{"owner_key": t.name}], f"{t.name}: API key and database disagree on VM owner"
            _, volume = t.gate.request("POST", "/v1/volumes", {
                "name": "soak-" + uuid.uuid4().hex, "size_bytes": 1024 * 1024,
            }, 201)
            t.volume = volume["id"]
            assert volume["status"] == "available", f"{t.name}: local volume unavailable"
            t.snapshot = t.gate.snapshot(t.primary)
            assert t.snapshot, f"{t.name}: no owner snapshot"
            new_share(t)
        # Fill both delegated tenants in succession with the SAME service key.
        # Each new owner reaches two while the previous owner is still full.
        for t in tenants:
            allocate(run, t, "attach")
            quota(t)
            allocate(run, t, "restore")  # Positive control for denied tenant/admin restores.
    except BaseException:
        teardown(ctx)
        raise


def quota(t):
    denied(t.gate, "POST", "/v1/vms", {"memory_mib": 256, "vcpus": 1}, 403,
           f"forbidden: tenant {t.name} VM quota exceeded: max_vms 2")
    active = ids(t.gate.database_rows(OWNED["vms"], (t.name,)))
    assert active == set(t.gate.vms) and len(active) == 2, f"{t.name}: wrong VMs at quota"


def attached_vm(t):
    _, row = t.gate.request("POST", "/v1/vms", {
        "memory_mib": 256, "vcpus": 1,
        "volumes": [{"volume_id": t.volume, "mode": "read_write"}],
    }, 201)
    t.gate.check_public_vm(row, "running")
    vm_id = row["id"]
    t.gate.vms[vm_id] = Vm("running", "")
    marker = t.gate.vms[t.primary].proof
    if not t.volume_initialized:
        t.gate.exec(vm_id, f"test -b /dev/vdb && printf %s {marker} | "
                           "dd of=/dev/vdb bs=1 seek=4096 conv=fsync")
        t.volume_initialized = True
    read = t.gate.exec(vm_id, f"dd if=/dev/vdb bs=1 skip=4096 count={len(marker)} 2>/dev/null")
    assert read["stdout"].rstrip("\r\n") == marker, f"{t.name}: wrong attached volume contents"
    return vm_id


def runtime_files(ctx, vm_id):
    rows = ctx.database_rows(
        "SELECT runtime_jail_path, runtime_overlay_path, socket_path, pid FROM vms WHERE id=?",
        (vm_id,))
    paths = []
    for row in rows:
        paths.extend(row[key] for key in ("runtime_jail_path", "runtime_overlay_path", "socket_path")
                     if row[key])
        if row["pid"]:
            paths.append(f"/proc/{row['pid']}/exe")
    return paths


def gone(paths):
    for path in paths:
        assert not os.path.exists(path), f"resource survived release: {path}"


def snapshot_files(ctx, column, resource_id):
    assert column in {"snapshot_id", "ephemeral_owner_vm_id"}
    rows = ctx.database_rows(f"SELECT path, overlay_path FROM snapshots WHERE {column}=?",
                             (resource_id,))
    paths = [path for row in rows for path in row.values() if path]
    paths.extend(row["path"] + ".integrity" for row in rows if os.path.exists(row["path"] + ".integrity"))
    return paths


def delete_vm(gate, vm_id):
    paths = runtime_files(gate, vm_id) + snapshot_files(gate, "ephemeral_owner_vm_id", vm_id)
    gate.request("DELETE", f"/v1/vms/{vm_id}", expected={204, 404})
    gate.vms.pop(vm_id, None)
    gone(paths)


def delete_snapshot(gate, snapshot):
    paths = snapshot_files(gate, "snapshot_id", snapshot)
    gate.request("DELETE", f"/v1/snapshots/{snapshot}", expected=204)
    gate.snapshots.pop(snapshot, None)
    gate.snapshot_balloon_targets.pop(snapshot, None)
    gone(paths)


def allocate(run, t, action):
    # Keep quota and host capacity independent. Peak is six VMs.
    if run.full is t:
        delete_vm(t.gate, run.extra_vm)
        run.full = None
    if action == "attach":
        new_id = attached_vm(t)
    elif action == "fork":
        new_id = t.gate.fork(t.primary)
    elif action == "restore":
        new_id = t.gate.restore(t.snapshot)
    else:
        new_id = t.gate.create("child-" + uuid.uuid4().hex)
    assert new_id, f"{t.name}: {action} produced no VM"
    if run.full is not None:
        delete_vm(run.full.gate, run.extra_vm)
    run.full, run.extra_vm, run.extra_has_volume = t, new_id, action == "attach"


def foreign_action(actor, victim, action, vm=None):
    vm = vm or victim.primary
    vm_path = "/v1/vms/" + vm
    snapshot_path = "/v1/snapshots/" + victim.snapshot
    volume_path = "/v1/volumes/" + victim.volume
    share_path = "/v1/shares/" + victim.share
    actions = {
        "read_vm": ("GET", vm_path, None, 403, VM_DENIED),
        "delete_vm": ("DELETE", vm_path, None, 403, VM_DENIED),
        "exec": ("POST", "/v1/execute", {"vm_id": vm, "command": "true"}, 403, VM_DENIED),
        "fork": ("POST", vm_path + "/fork", {}, 403, ANCESTRY_DENIED),
        "snapshot": ("POST", vm_path + "/snapshot", {"diff": False}, 403, ANCESTRY_DENIED),
        "restore": ("POST", "/v1/restore", {"snapshot_id": victim.snapshot}, 404, SNAPSHOT_MISSING),
        "delete_snapshot": ("DELETE", snapshot_path, None, 404, SNAPSHOT_MISSING),
        "attach": ("POST", "/v1/vms", {"memory_mib": 256, "vcpus": 1, "volumes": [
            {"volume_id": victim.volume, "mode": "read_write"}]}, 404, VOLUME_MISSING),
        "read_volume": ("GET", volume_path, None, 404, VOLUME_MISSING),
        "delete_volume": ("DELETE", volume_path, None, 404, VOLUME_MISSING),
        "read_share": ("GET", share_path, None, 403, "forbidden"),
        "delete_share": ("DELETE", share_path, None, 403, "forbidden"),
    }
    if action == "result":
        # Use a fresh completed result: retention/expiry must not pass this test.
        result = victim.gate.exec(vm, "cat /root/tarit-state-proof")
        path = "/v1/executions/" + result["id"]
        _, own = victim.gate.request("GET", path)
        assert own["stdout"].rstrip("\r\n") == victim.gate.vms[vm].proof, "wrong execution result"
        denied(actor.gate, "GET", path, None, 403, "forbidden: execution belongs to another tenant")
    else:
        denied(actor.gate, *actions[action])


def step(ctx, rng):
    run = ctx._tenant_isolation
    t = rng.choice(run.tenants)
    action = rng.choice(("create", "fork", "restore", "attach", "exec", "snapshot", "share", "hibernate"))
    print(f"tenant={t.name} action={action}", flush=True)
    if action in ("create", "fork", "restore", "attach"):
        allocate(run, t, action)
    elif action == "exec":
        t.gate.assert_proof(t.primary, t.gate.vms[t.primary].proof)
    elif action == "snapshot":
        previous = t.snapshot
        t.snapshot = t.gate.snapshot(t.primary)
        assert t.snapshot and t.snapshot != previous, f"{t.name}: no fresh snapshot"
        delete_snapshot(t.gate, previous)
    elif action == "share":
        previous = t.share
        new_share(t)
        t.gate.request("DELETE", f"/v1/shares/{previous}", expected=204)
    elif action == "hibernate":
        paths = runtime_files(ctx, t.primary)
        t.gate.transition(t.primary, "hibernate")
        gone(paths)
        saved = snapshot_files(ctx, "ephemeral_owner_vm_id", t.primary)
        assert saved and all(os.path.isfile(p) for p in saved), "missing hibernation image"
        t.gate.transition(t.primary, "resume")
        t.gate.assert_proof(t.primary, t.gate.vms[t.primary].proof)
        gone(saved)

    actor = rng.choice([a for a in run.tenants if a is not run.full])
    victim = rng.choice([v for v in run.tenants if v is not actor])
    cross = rng.choice(("read_vm", "delete_vm", "exec", "fork", "snapshot", "restore", "delete_snapshot",
                        "attach", "read_volume", "delete_volume", "read_share", "delete_share", "result"))
    vm = victim.primary if cross == "result" else rng.choice(list(victim.gate.vms))
    print(f"caller={actor.name} target={victim.name} vm={vm} probe={cross}", flush=True)
    foreign_action(actor, victim, cross, vm)
    run.admin_target = victim.snapshot


def check(ctx):
    run = ctx._tenant_isolation
    for t in run.tenants:
        gate = t.gate
        for collection, key, expected in [
            ("vms", "id", set(gate.vms)), ("volumes", "id", {t.volume}),
            ("snapshots", "snapshot_id", {t.snapshot}),
        ]:
            rows = listed(gate, collection)
            assert ids(rows, key) == expected, f"{t.name}: wrong {collection} inventory"
            if collection == "vms":
                for row in rows:
                    gate.check_public_vm(row, gate.vms[row["id"]].status)
            elif collection == "snapshots":
                assert rows[0]["source_vm_id"] == t.primary, f"{t.name}: wrong snapshot source"
        shares = listed(gate, "shares")
        assert all(s["owner_key"] == t.name for s in shares), f"{t.name}: foreign share listed"
        active = [s for s in shares if s["revoked_at"] is None]
        assert ids(active) == {t.share} and active[0]["vm_id"] == t.primary, f"{t.name}: wrong live share"
        bindings = ctx.database_rows(
            "SELECT vm_id, volume_id, mode FROM vm_volume_attachments WHERE owner_key=?", (t.name,))
        expected = []
        if t is run.full and run.extra_has_volume:
            expected.append({"vm_id": run.extra_vm, "volume_id": t.volume, "mode": "read_write"})
        assert bindings == expected, f"{t.name}: wrong durable volume attachment"

    quota(run.full)
    for gate, status, message in run.invalid_headers:
        denied(gate, "GET", "/v1/vms", None, status, message)
    # An in-namespace sibling is a valid assertion but cannot see this VM.
    foreign_action(run.tenants[2], run.tenants[3], "read_vm")
    check_admin_snapshot(ctx, run)


def check_admin_snapshot(ctx, run):
    target = run.admin_target or run.tenants[0].snapshot
    admin_visible = ids(listed(ctx, "snapshots"), "snapshot_id")
    for t in run.tenants:
        tenant_snapshots = ids(ctx.database_rows(OWNED["snapshots"], (t.name,)))
        assert admin_visible.isdisjoint(tenant_snapshots | {t.snapshot}), "admin snapshot list leaked"
    run.admin_candidate = str(uuid.uuid4())
    denied(ctx, "POST", "/v1/restore", {"snapshot_id": target, "id": run.admin_candidate},
           404, SNAPSHOT_MISSING)
    assert not ctx.database_rows("SELECT id FROM vms WHERE id=? AND status != 'stopped'",
                                 (run.admin_candidate,)), "admin restore created a VM despite refusal"
    run.admin_candidate = ""
    denied(ctx, "DELETE", f"/v1/snapshots/{target}", None, 404, SNAPSHOT_MISSING)
    # A 404 with a destructive side effect must fail even on the final step.
    owner = next(t for t in run.tenants if t.snapshot == target)
    assert target in ids(listed(owner.gate, "snapshots"), "snapshot_id"), "admin removed tenant snapshot"


def teardown(ctx):
    run = getattr(ctx, "_tenant_isolation", None)
    if run is None:
        return
    errors = []
    # A timed-out HTTP create/fork/restore may still hold its admission
    # reservation. Wait for that transaction before discovering its VM.
    owners = tuple(t.name for t in run.tenants)
    deadline = time.monotonic() + 185
    while ctx.database_rows(
            "SELECT id FROM vm_quota_reservations WHERE owner_key IN (?,?,?,?) OR id=?",
            (*owners, run.admin_candidate)):
        if time.monotonic() >= deadline:
            errors.append("VM quota reservations did not drain before teardown")
            break
        time.sleep(0.2)
    if run.admin_candidate:
        try:
            delete_vm(ctx, run.admin_candidate)
        except Exception as error:
            errors.append(str(error))
    for t in run.tenants:
        # The primary ID was chosen here before sending create, so even a
        # mismatched fixture database or key can be unwound by exact ID.
        if t.primary and not ctx.database_rows(
                "SELECT id FROM vms WHERE owner_key=? AND id=?", (t.name, t.primary)):
            try:
                delete_vm(ctx, t.primary)
            except Exception as error:
                errors.append(f"{t.name} primary VM: {error}")
        for kind in ("vms", "shares", "snapshots", "volumes"):
            # VM deletion serializes with its in-flight operations and retires
            # internal snapshots. Discover dependants after this barrier.
            owned = ids(ctx.database_rows(OWNED[kind], (t.name,)))
            for identifier in sorted(owned):
                try:
                    if kind == "vms":
                        delete_vm(t.gate, identifier)
                    elif kind == "snapshots":
                        delete_snapshot(t.gate, identifier)
                    else:
                        t.gate.request("DELETE", f"/v1/{kind}/{identifier}", expected=204)
                except Exception as error:
                    errors.append(f"{t.name} {kind}/{identifier}: {error}")
        remaining = inventory(ctx, t.name)
        if any(remaining.values()):
            errors.append(f"{t.name}: resources survived teardown: {remaining}")
    if errors:
        raise AssertionError("tenant isolation cleanup failed: " + " | ".join(errors))
    del ctx._tenant_isolation


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for arg in ("base-url", "api-key", "database", "vmm"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--jail-uid-base", type=int, default=300000)
    parser.add_argument("--jail-uid-count", type=int, default=6)
    parser.add_argument("--max-vms", type=int, default=6)
    parser.add_argument("--max-snapshots", type=int, default=8)
    parser.add_argument("--seed", "--seeds", type=int, default=7)
    parser.add_argument("--steps", type=int, default=40)
    args = parser.parse_args()
    if args.steps < 0:
        parser.error("--steps must be non-negative")
    ctx = Gate(args.base_url, args.api_key, args.database, args.vmm, args.jail_uid_base,
               args.jail_uid_count, args.max_vms, args.max_snapshots)
    rng = random.Random(args.seed)
    stopped = []

    def stop(signum, _frame):
        stopped.append(signum)  # Finish the in-flight mutation before inventory and cleanup.

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    try:
        setup(ctx)
        for i in range(args.steps):
            if stopped:
                break
            print(f"tenant_isolation seed={args.seed} step={i + 1}", flush=True)
            step(ctx, rng)
            check(ctx)
    finally:
        teardown(ctx)
    if stopped:
        raise SystemExit(128 + stopped[0])
    print(f"TENANT_ISOLATION_PASS seed={args.seed} steps={args.steps}", flush=True)


if __name__ == "__main__":
    main()
