#!/usr/bin/env python3
"""Fleet failover and HA chaos test.

Starts several taritd nodes on one KVM host against one PostgreSQL, creates
real microVMs on every node, keeps client traffic flowing through every node,
and injects faults one at a time: a killed or frozen taritd, a stopped or
unresponsive PostgreSQL, a killed leader, a killed VMM, a taritd restart that
must keep its VMs, and hibernated-VM failover. Each scenario ends with the
cluster healthy again and is judged by explicit checks. The exit status is 0
only when every check passes; a failed check is a behaviour to fix or a
documented limit to revisit, not a flaky test.

Run as root on an x86_64 Linux host with /dev/kvm, after building release
binaries and guest assets as a regular user:

    sudo python3 orch/tests/fleet_chaos.py \
        --taritd orch/target/release/taritd --vmm vmm/target/release/vmm \
        --kernel /tmp/vmlinux.microvm --rootfs /tmp/vsock-rootfs.ext4 \
        --vmm-agent vmm/guest/agent/vmm-agent --oci-image ubuntu:24.04

Use a dedicated host. Every taritd start contains the Tarit TAP devices it
finds on the host, so the test refuses to start while any Tarit TAP, nft
table or taritd or VMM process is present, and takes a host-wide lock.

The hibernate scenarios need --oci-image: in fleet mode only a VM booted
from an admitted image can hibernate. orch/docs/RESILIENCE.md lists every
scenario and its checks.

PostgreSQL runs in a throwaway Docker container unless --database-url names
an existing, empty database. Peers talk plain HTTP on loopback
(TARIT_ALLOW_INSECURE_PEER_HTTP=1); the test is about failure handling, not
transport security. Guest memory is bounded by --nodes x --vms-per-node x
--memory-mib, and the run refuses to start if that plus overhead exceeds half
of the host's available memory.
"""
import argparse
import concurrent.futures
import fcntl
import json
import os
import random
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

# A node is stale after 15 s without a heartbeat (tarit-fleet), and the
# leader lease lasts 30 s with a 10 s renewal (autoscale.rs). The limits
# below allow one extra heartbeat or renewal of slack.
DETECT_LIMIT_S = 25
LEADER_LIMIT_S = 50
RECOVER_LIMIT_S = 30
IMAGE_NAME = "chaos-image"
LOCK_PATH = "/run/lock/tarit-fleet-chaos.lock"
TAP_PREFIX = "insta"  # taritd's TAP names (net.rs)
ALL_SCENARIOS = [
    "taritd_sigkill", "node_freeze", "pg_stop", "pg_blackhole", "leader_kill",
    "vmm_kill", "restart_keeps_vms", "hibernate_failover", "deleted_vm_stays_deleted",
    "cordon_drain", "pg_partition",
]


class PgProxy:
    """TCP relay in front of PostgreSQL for one node, so a scenario can cut
    that node off the database while the other nodes keep it."""

    def __init__(self, port):
        self.target = ("127.0.0.1", port)
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(128)
        self.port = self.server.getsockname()[1]
        self.is_cut = threading.Event()
        self.lock = threading.Lock()
        self.open = set()
        threading.Thread(target=self.accept_loop, daemon=True).start()

    def accept_loop(self):
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            if self.is_cut.is_set():
                client.close()
                continue
            try:
                upstream = socket.create_connection(self.target, timeout=5)
                upstream.settimeout(None)
            except OSError:
                client.close()
                continue
            with self.lock:
                self.open |= {client, upstream}
            for src, dst in ((client, upstream), (upstream, client)):
                threading.Thread(target=self.pipe, args=(src, dst), daemon=True).start()

    def pipe(self, src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (src, dst):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def cut(self):
        """Drop every open connection and refuse new ones."""
        self.is_cut.set()
        with self.lock:
            conns, self.open = list(self.open), set()
        for sock in conns:
            try:
                sock.shutdown(socket.SHUT_RDWR)
                sock.close()
            except OSError:
                pass

    def restore(self):
        self.is_cut.clear()


class Fleet:
    def __init__(self, a):
        self.a = a
        # A private work directory: setup creates it and teardown removes it,
        # so a run never deletes a directory it did not create.
        self.run = os.path.abspath(a.work_dir or os.path.join(
            "/var/tmp", f"tarit-fleet-chaos-{os.getpid()}-{secrets.token_hex(4)}"))
        self.lock_file = None
        # Nodes run a private copy, so --upgrade-vmm can replace it in place.
        self.vmm_bin = f"{self.run}/vmm"
        self.out = os.path.abspath(a.out_dir)
        self.n = a.nodes
        self.api = [a.base_port + i for i in range(self.n)]
        self.peer = [a.base_port + 100 + i for i in range(self.n)]
        self.hosts = [f"chaos-n{i + 1}" for i in range(self.n)]
        self.key = "chaos-" + secrets.token_hex(16)
        self.peer_secret = "chaos-peer-" + secrets.token_hex(24)
        self.procs = [None] * self.n
        self.node_env = [{} for _ in range(self.n)]
        self.binary = [os.path.abspath(a.taritd)] * self.n
        self.vms = {}  # vm id -> node index that created it
        self.fault = None  # node index under fault, for traffic attribution
        self.samples, self.events, self.checks, self.scenarios = [], [], [], []
        self.lock = threading.Lock()
        self.stop_load = threading.Event()
        self.t0 = time.monotonic()
        self.pg_container = None if a.database_url else f"tarit-chaos-pg-{os.getpid()}"
        self.db = a.database_url or f"postgres://tarit:tarit@127.0.0.1:{a.pg_port}/tarit"
        # Node 1 reaches PostgreSQL through a relay that pg_partition can cut.
        self.proxy = None
        if self.pg_container and "pg_partition" in a.scenarios:
            self.proxy = PgProxy(a.pg_port)

    def db_for(self, i):
        if i == 0 and self.proxy:
            return f"postgres://tarit:tarit@127.0.0.1:{self.proxy.port}/tarit"
        return self.db

    # ------------------------------------------------------------ helpers
    def now(self):
        return round(time.monotonic() - self.t0, 2)

    def log(self, msg):
        line = f"[{self.now():8.2f}] {msg}"
        print(line, flush=True)
        with self.lock:
            self.events.append(line)

    def check(self, scenario, name, ok, detail=""):
        self.checks.append({"scenario": scenario, "check": name, "pass": bool(ok), "detail": detail})
        self.log(f"{'PASS' if ok else 'FAIL'} [{scenario}] {name}{': ' + str(detail) if detail != '' else ''}")

    @staticmethod
    def sh(cmd, check=False, timeout=120):
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        if check and r.returncode:
            raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
        return r

    def req(self, node, method, path, body=None, timeout=20):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(
            f"http://127.0.0.1:{self.api[node]}{path}", data=data, method=method,
            headers={"X-API-Key": self.key, "Content-Type": "application/json"})
        start = time.monotonic()
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                raw = resp.read()
                return resp.status, (json.loads(raw) if raw else None), time.monotonic() - start
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                body = json.loads(raw)
            except Exception:
                body = raw.decode(errors="replace")[:200]
            return e.code, body, time.monotonic() - start
        except Exception as e:  # connection refused, timeout
            return 0, f"{type(e).__name__}: {e}"[:200], time.monotonic() - start

    def wait(self, pred, timeout, step=0.5):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            v = pred()
            if v:
                return v
            time.sleep(step)
        return None

    def alive(self, i):
        return self.procs[i] is not None and self.procs[i].poll() is None

    def live_nodes(self):
        return [i for i in range(self.n) if self.alive(i)]

    def psql(self, query):
        """The query's output, "" when it returns no row, or None when psql
        failed. Callers must not read None as "no row"."""
        if self.pg_container:
            cmd = f"docker exec {self.pg_container} psql -U tarit -d tarit -qAtc \"{query}\""
        else:
            cmd = f"psql '{self.db}' -qAtc \"{query}\""
        r = self.sh(cmd, timeout=15)
        return r.stdout.strip() if r.returncode == 0 else None

    def fleet_owner(self, vm):
        return self.psql(f"select host_id from fleet_vms where id='{vm}'")

    def leader(self):
        return self.psql("select leader_id from fleet_leader where id=1 and expires_at>now()")

    def vmm_pids(self, node=None, vm=None):
        """`vmm serve` processes started by this run, by node or by VM id."""
        out = self.sh("ps -eo pid=,args=").stdout.splitlines()
        tag = f"{self.run}/node{node + 1}/" if node is not None else f"{self.run}/"
        return [int(l.split()[0]) for l in out
                if " serve " in f" {l} " and tag in l and (vm is None or vm in l)]

    # ------------------------------------------------------------ nodes
    def start_node(self, i, **extra):
        nd = f"{self.run}/node{i + 1}"
        os.makedirs(f"{nd}/sockets", exist_ok=True)
        env = dict(
            os.environ,
            TARIT_API_KEY=self.key, TARIT_PEER_SECRET=self.peer_secret, TARIT_DATABASE_URL=self.db_for(i),
            TARIT_LISTEN=f"127.0.0.1:{self.api[i]}", TARIT_PEER_LISTEN=f"127.0.0.1:{self.peer[i]}",
            TARIT_RPC_ADDR=f"http://127.0.0.1:{self.peer[i]}", TARIT_ALLOW_INSECURE_PEER_HTTP="1",
            TARIT_HOST_ID=self.hosts[i], TARIT_SOCKET_DIR=f"{nd}/sockets", TARIT_DB=f"{nd}/taritd.sqlite",
            TARIT_IMAGES_DIR=f"{nd}/images", TARIT_VMM_BIN=self.vmm_bin,
            TARIT_KERNEL=os.path.abspath(self.a.kernel), TARIT_ROOTFS=f"{self.run}/rootfs.ext4",
            TARIT_CONFIG=f"{nd}/none.toml", TARIT_WARM_POOL="0",
            # Networking stays off whatever the caller's environment says.
            TARIT_ENABLE_NET="0",
            TARIT_MAX_VMS=str(self.a.vms_per_node + 2),
            TARIT_MAX_MEMORY_MIB=str((self.a.vms_per_node + 2) * self.a.memory_mib),
            TARIT_ADMISSION_TIMEOUT_MS="10000",
            TARIT_AUTOSCALE="1", TARIT_AUTOSCALE_MIN="1", TARIT_AUTOSCALE_MAX="10",
            # One zone per node, and every artifact on two of them, so a
            # hibernated VM survives the loss of its owner. This is the
            # TARIT_PRODUCTION default; the development default is one copy.
            TARIT_ZONE=f"chaos-zone-{i + 1}", TARIT_ARTIFACT_MIN_REPLICAS=str(self.a.artifact_replicas),
            TARIT_ARTIFACT_MIN_FAILURE_DOMAINS=str(self.a.artifact_replicas),
            RUST_LOG="taritd=info,tarit_fleet=info,tower_http=warn")
        if self.a.vmm_agent:
            env["TARIT_VMM_AGENT"] = os.path.abspath(self.a.vmm_agent)
        self.node_env[i] = dict(extra)
        env.update(extra)
        logf = open(f"{nd}/taritd.log", "a")
        self.procs[i] = subprocess.Popen([self.binary[i]], env=env, stdout=logf,
                                         stderr=subprocess.STDOUT, start_new_session=True)
        self.log(f"started {self.hosts[i]} pid={self.procs[i].pid}"
                 + (f" env={extra}" if extra else "") + f" binary={self.binary[i]}")

    def kill_node(self, i, sig=signal.SIGKILL, timeout=60):
        p = self.procs[i]
        if p is None:
            return
        try:
            p.send_signal(sig)
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
        self.procs[i] = None

    def cluster(self, i):
        s, j, _ = self.req(i, "GET", "/v1/cluster", timeout=8)
        return j if s == 200 and isinstance(j, dict) else None

    def healthy(self, i):
        c = self.cluster(i)
        return c.get("healthy_nodes", -1) if c else -1

    def all_healthy(self):
        return all(self.alive(i) and self.healthy(i) == self.n for i in range(self.n))

    def ensure_healthy(self, scenario):
        """Restart any stopped node and wait until every node sees all peers."""
        for i in range(self.n):
            if not self.alive(i):
                self.start_node(i)
        ok = self.wait(self.all_healthy, 90)
        if not ok:
            self.check(scenario, "cluster healthy again after the scenario", False,
                       {self.hosts[i]: self.healthy(i) for i in range(self.n)})
        return ok

    # ------------------------------------------------------------ VMs
    def exec_vm(self, node, vm, cmd="echo ok", timeout=20):
        s, j, dt = self.req(node, "POST", "/v1/execute",
                            {"vm_id": vm, "command": cmd, "timeout_ms": 10000}, timeout=timeout)
        ok = s == 200 and isinstance(j, dict) and j.get("exit_code") == 0
        return ok, s, j, dt

    def vm_exec(self, node, vm, cmd="echo ok", timeout=20):
        """POST /v1/vms/{id}/exec, which keeps no fleet-wide record and so is
        served for a running VM while the fleet store is down. It needs the
        current guest agent (422 otherwise), which only image VMs get."""
        s, j, dt = self.req(node, "POST", f"/v1/vms/{vm}/exec",
                            {"command": cmd, "timeout_ms": 10000}, timeout=timeout)
        ok = s == 200 and isinstance(j, dict) and j.get("exit_code") == 0
        return ok, s, j, dt

    def create_vm(self, node, marker=True, image=None, track=True):
        """Create a VM and wait for exec. Tracked VMs get background traffic,
        which wakes a hibernated VM, so a VM that must stay hibernated is not
        tracked."""
        body = {"memory_mib": self.a.memory_mib, "vcpus": 1}
        if image:
            body["image"] = image
        s, j, dt = self.req(node, "POST", "/v1/vms", body, timeout=90)
        if s != 201:
            self.log(f"create on {self.hosts[node]} -> {s} {str(j)[:160]}")
            return None
        vm = j["id"]
        if not self.wait(lambda: self.exec_vm(node, vm)[0], 120):
            self.log(f"vm {vm[:8]} never answered exec")
            return None
        if marker and not self.exec_vm(node, vm, f"echo {vm} > /root/marker")[0]:
            self.log(f"vm {vm[:8]} marker write failed")
        if track:
            self.vms[vm] = node
        self.log(f"vm {vm[:8]} on {self.hosts[node]} created in {dt * 1000:.0f} ms, "
                 f"fleet owner {self.fleet_owner(vm)}")
        return vm

    def marker_ok(self, node, vm):
        ok, s, j, _ = self.exec_vm(node, vm, "cat /root/marker")
        return ok and vm in (j.get("stdout") or "")

    def first_ok(self, vm, nodes=None, timeout=RECOVER_LIMIT_S):
        begin = time.monotonic()
        end = begin + timeout
        while time.monotonic() < end:
            for i in (nodes if nodes is not None else self.live_nodes()):
                if self.alive(i) and self.exec_vm(i, vm, timeout=10)[0]:
                    return round(time.monotonic() - begin, 2)
            time.sleep(0.5)
        return None

    def verify_all(self, scenario):
        """Every tracked VM answers through every live node and kept its marker."""
        bad = []
        for vm in list(self.vms):
            for i in self.live_nodes():
                if not self.marker_ok(i, vm):
                    bad.append(f"{vm[:8]} via {self.hosts[i]}")
        self.check(scenario, "every VM answers through every node with its data",
                   self.vms and not bad, bad or ("no VMs" if not self.vms else ""))
        dup = {vm[:8]: len(self.vmm_pids(vm=vm)) for vm in self.vms if len(self.vmm_pids(vm=vm)) != 1}
        self.check(scenario, "exactly one VMM process per VM", not dup, dup or "")

    # ------------------------------------------------------------ load
    def load_loop(self):
        while not self.stop_load.is_set():
            vms = list(self.vms)
            if not vms:
                time.sleep(0.2)
                continue
            vm, node = random.choice(vms), random.randrange(self.n)
            ok, s, j, dt = self.exec_vm(node, vm, timeout=15)
            with self.lock:
                self.samples.append({"t": self.now(), "node": node, "vm": vm, "owner": self.vms.get(vm),
                                     "fault": self.fault, "ok": ok, "status": s, "ms": round(dt * 1000),
                                     "err": None if ok else str(j)[:160]})
            time.sleep(0.15)

    def traffic(self, start, end):
        with self.lock:
            window = [x for x in self.samples if start <= x["t"] < end]
        out = {}
        for x in window:
            if x["fault"] is None:
                k = "no_fault"
            elif x["owner"] == x["fault"]:
                k = "vm_on_faulted_node"
            elif x["node"] == x["fault"]:
                k = "sent_to_faulted_node"
            else:
                k = "unaffected"
            d = out.setdefault(k, {"n": 0, "ok": 0, "codes": {}})
            d["n"] += 1
            d["ok"] += x["ok"]
            if not x["ok"]:
                d["codes"][str(x["status"])] = d["codes"].get(str(x["status"]), 0) + 1
        return out

    # ------------------------------------------------------------ scenarios
    def sc_taritd_sigkill(self, sc):
        i = 1 % self.n
        other = (i + 1) % self.n
        victims = [v for v, o in self.vms.items() if o == i]
        before = len(self.vmm_pids(node=i))
        self.fault = i
        start = time.monotonic()
        self.kill_node(i, signal.SIGKILL)
        det = self.wait(lambda: self.healthy(other) == self.n - 1, DETECT_LIMIT_S + 10)
        self.check(sc, f"peers see the node down within {DETECT_LIMIT_S}s",
                   det and time.monotonic() - start <= DETECT_LIMIT_S, round(time.monotonic() - start, 2))
        self.check(sc, "VMMs keep running when taritd is killed",
                   len(self.vmm_pids(node=i)) == before, f"{before} -> {len(self.vmm_pids(node=i))}")
        codes = {v[:8]: self.exec_vm(other, v)[1] for v in victims}
        self.check(sc, "VMs on the dead node answer 503 through peers",
                   codes and all(c == 503 for c in codes.values()), codes)
        self.start_node(i)
        self.wait(self.all_healthy, 90)
        rec = {v[:8]: self.first_ok(v) for v in victims}
        self.check(sc, f"restarted node serves its VMs again within {RECOVER_LIMIT_S}s",
                   rec and all(r is not None for r in rec.values()), rec)
        self.fault = None

    def sc_node_freeze(self, sc, secs=45):
        i = 2 % self.n
        other = (i + 1) % self.n
        victims = [v for v, o in self.vms.items() if o == i]
        self.fault = i
        start = time.monotonic()
        os.kill(self.procs[i].pid, signal.SIGSTOP)
        det = self.wait(lambda: self.healthy(other) == self.n - 1, DETECT_LIMIT_S + 10)
        self.check(sc, f"frozen node seen down within {DETECT_LIMIT_S}s",
                   det and time.monotonic() - start <= DETECT_LIMIT_S, round(time.monotonic() - start, 2))
        vm = self.create_vm(other, marker=False, track=False)
        owner = self.fleet_owner(vm) if vm else None
        self.check(sc, "a create during the freeze lands on a live node",
                   vm is not None and owner not in (None, "", self.hosts[i]), owner)
        if vm:
            self.req(other, "DELETE", f"/v1/vms/{vm}")
        time.sleep(max(0, secs - (time.monotonic() - start)))
        os.kill(self.procs[i].pid, signal.SIGCONT)
        self.wait(self.all_healthy, 90)
        owners = {v[:8]: self.fleet_owner(v) for v in victims}
        self.check(sc, "the thawed node still owns its VMs",
                   owners and all(o == self.hosts[i] for o in owners.values()), owners)
        rec = {v[:8]: self.first_ok(v) for v in victims}
        self.check(sc, "the thawed node serves its VMs again",
                   rec and all(r is not None for r in rec.values()), rec)
        self.fault = None

    def pg_down(self, how):
        if how == "stop":
            self.sh(f"docker stop -t 1 {self.pg_container}")
        else:
            self.sh(f"docker pause {self.pg_container}")

    def pg_up(self, how):
        if how == "stop":
            self.sh(f"docker start {self.pg_container}")
        else:
            self.sh(f"docker unpause {self.pg_container}")
        self.wait(lambda: self.sh(f"docker exec {self.pg_container} pg_isready -U tarit").returncode == 0, 60, 1)

    def pg_outage(self, sc, how, secs=30):
        if not self.pg_container:
            self.log(f"skip {sc}: needs the Docker-managed PostgreSQL")
            return
        parked, serving = None, {}
        if self.a.oci_image:
            parked = self.create_vm(0, image=IMAGE_NAME, marker=False, track=False)
            if parked and self.hibernate(0, parked)[0] != 200:
                parked = None
            # The image is registered on the first node only.
            vm = self.create_vm(0, image=IMAGE_NAME, marker=False, track=False)
            if vm:
                status, _, _ = self.req(0, "PUT", f"/v1/vms/{vm}/env", {"env": {"FLEET_TEST": "kept"}})
                self.check(sc, "set the running VM's environment before the outage", status == 200, status)
                serving[vm] = 0
        else:
            self.log(f"{sc}: without --oci-image no VM has the guest agent /v1/vms/{{id}}/exec needs; "
                     "running VMs are not checked")
        start = time.monotonic()
        self.pg_down(how)
        time.sleep(3)
        sample = list(self.vms.items())[: self.n]
        local = {v[:8]: self.vm_exec(o, v, 'test "$FLEET_TEST" = kept', timeout=30)
                 for v, o in serving.items()}
        if self.a.oci_image:
            # A node that runs a VM's VMM owns it: running VMs never change owner.
            self.check(sc, "the owner still runs commands with the VM's environment",
                       serving and all(r[0] for r in local.values()),
                       {k: (r[1], round(r[3], 1)) for k, r in local.items()})
        # /v1/execute writes a fleet-wide record after running the command, so
        # it must refuse before running anything.
        legacy = {v[:8]: self.exec_vm(o, v, timeout=30) for v, o in sample}
        self.check(sc, "/v1/execute answers 503 without the fleet store",
                   legacy and all(r[1] == 503 for r in legacy.values()),
                   {k: (r[1], round(r[3], 1)) for k, r in legacy.items()})
        timed = {f"{k} vm_exec": r[3] for k, r in local.items()}
        timed.update({f"{k} execute": r[3] for k, r in legacy.items()})
        if parked:
            ok, status, _, dt = self.vm_exec(0, parked, timeout=30)
            timed["parked"] = dt
            self.check(sc, "a hibernated VM is not woken without the fleet store (503)",
                       status == 503 and not self.vmm_pids(vm=parked), f"{status} in {round(dt, 1)}s")
        slow = {k: round(t, 1) for k, t in timed.items() if t > 10}
        self.check(sc, "requests fail fast instead of hanging", not slow, slow or "")
        # Exercise concurrent reads while the pool still has connections to
        # the paused server. An unknown execution must also go to the store.
        paths = ["vms", "volumes", "cluster", "usage", "audit", "branches", "shares", "snapshots",
                 "executions/ade423cc-50ef-4871-929b-68211a02a235"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(paths)) as pool:
            reads = pool.map(lambda path: self.req(0, "GET", f"/v1/{path}", timeout=8), paths)
            failed = {path: (status, round(dt, 1)) for path, (status, _, dt) in zip(paths, reads)
                      if status != 503 or dt > 7}
        self.check(sc, "fleet reads return 503 within seven seconds", not failed, failed or "")
        time.sleep(max(0, secs - (time.monotonic() - start)))
        back = time.monotonic()
        self.pg_up(how)
        rec = self.wait(self.all_healthy, 120)
        self.check(sc, "every node healthy within 60s of PostgreSQL returning",
                   rec and time.monotonic() - back <= 60, round(time.monotonic() - back, 2))
        self.check(sc, "no taritd exited during the outage", len(self.live_nodes()) == self.n,
                   [self.hosts[i] for i in range(self.n) if not self.alive(i)])
        if parked:
            self.req(0, "DELETE", f"/v1/vms/{parked}")
        for vm, i in serving.items():
            self.req(i, "DELETE", f"/v1/vms/{vm}")

    def sc_pg_stop(self, sc):
        self.pg_outage(sc, "stop")

    def sc_pg_blackhole(self, sc):
        self.pg_outage(sc, "pause")

    def sc_pg_partition(self, sc):
        """Only node 1 loses PostgreSQL. It keeps serving its running VMs, but
        must not wake its hibernated VM, which another node claims meanwhile:
        the VM runs exactly once throughout."""
        if not self.proxy:
            self.log(f"skip {sc}: needs the Docker-managed PostgreSQL")
            return
        if not self.a.oci_image:
            self.log(f"skip {sc}: needs --oci-image (fleet hibernation needs an admitted image)")
            return
        a, b = 0, 1 % self.n
        vm = self.create_vm(a, image=IMAGE_NAME, track=False)
        if not vm:
            self.check(sc, "create a VM on the node to be cut off", False)
            return
        status, reply = self.hibernate(a, vm)
        self.check(sc, "hibernate a VM on the node to be cut off", status == 200,
                   f"{status} {str(reply)[:200]}")
        if status != 200:
            self.req(a, "DELETE", f"/v1/vms/{vm}")
            return
        running = [v for v in [self.create_vm(a, image=IMAGE_NAME, marker=False, track=False)] if v]
        self.fault = a
        self.proxy.cut()
        try:
            time.sleep(3)
            res = {v[:8]: self.vm_exec(a, v, timeout=30) for v in running}
            self.check(sc, "the cut-off node still runs commands in its running VMs",
                       running and all(r[0] for r in res.values()),
                       {k: (r[1], round(r[3], 1)) for k, r in res.items()})
            stale = self.wait(lambda: self.healthy(b) == self.n - 1, DETECT_LIMIT_S + 10)
            self.check(sc, "the other nodes see the cut-off node as stale", bool(stale))
            ok, status, _, _ = self.vm_exec(a, vm, timeout=30)
            self.check(sc, "the cut-off node does not wake its hibernated VM",
                       status == 503 and not self.vmm_pids(vm=vm), status)
            # Wake via the session API, which must allow stale-owner recovery
            # through the same route used for forwarded commands.
            woke = self.wait(lambda: self.vm_exec(b, vm, timeout=60)[0], 90)
            owner = self.fleet_owner(vm)
            self.check(sc, "another node claims and wakes the hibernated VM with its data",
                       bool(woke) and owner == self.hosts[b] and self.marker_ok(b, vm),
                       f"owner {owner}")
            status = self.vm_exec(a, vm, timeout=30)[1]
            self.check(sc, "the VM runs once while the partition lasts",
                       len(self.vmm_pids(vm=vm)) == 1 and status == 503,
                       f"{len(self.vmm_pids(vm=vm))} VMMs, cut-off node answered {status}")
        finally:
            self.proxy.restore()
        healed = self.wait(self.all_healthy, 120)
        self.check(sc, "every node healthy after the partition heals", bool(healed))
        self.check(sc, "the VM still runs once, on the node that claimed it",
                   len(self.vmm_pids(vm=vm)) == 1 and self.fleet_owner(vm) == self.hosts[b],
                   f"{len(self.vmm_pids(vm=vm))} VMMs, owner {self.fleet_owner(vm)}")
        self.check(sc, "the cut-off node reaches the moved VM through its new owner",
                   self.exec_vm(a, vm, timeout=30)[0])
        self.req(b, "DELETE", f"/v1/vms/{vm}")
        for v in running:
            self.req(a, "DELETE", f"/v1/vms/{v}")
        self.fault = None

    def sc_leader_kill(self, sc):
        leader = self.leader()
        if leader not in self.hosts:
            self.check(sc, "a leader holds the lease", False, leader)
            return
        i = self.hosts.index(leader)
        self.fault = i
        start = time.monotonic()
        self.kill_node(i, signal.SIGKILL)
        new = self.wait(lambda: (lambda l: l if l and l != leader else None)(self.leader()), LEADER_LIMIT_S + 20, 1)
        self.check(sc, f"the lease moves to a survivor within {LEADER_LIMIT_S}s",
                   new and time.monotonic() - start <= LEADER_LIMIT_S,
                   f"{leader} -> {new} after {round(time.monotonic() - start, 2)}s")
        self.fault = None

    def sc_vmm_kill(self, sc):
        i = 0
        vm = self.create_vm(i, marker=False, track=False)
        if not vm:
            self.check(sc, "create a VM to kill", False)
            return
        pids = self.vmm_pids(vm=vm)
        os.kill(pids[0], signal.SIGKILL)
        time.sleep(10)
        s, j, _ = self.req(i, "GET", f"/v1/vms/{vm}")
        status = j.get("status") if isinstance(j, dict) else None
        self.check(sc, "a VM whose VMM died is reported as failed, not as missing",
                   s == 200 and status in ("error", "stopped", "crashed", "failed"), f"{s} {status or j}")
        d = self.req(i, "DELETE", f"/v1/vms/{vm}")[0]
        self.check(sc, "the failed VM can be deleted", d in (204, 404), d)

    def replace_vmm(self, new):
        """Install `new` over the nodes' VMM binary by rename, as `make install`
        does: running VMMs keep the old file, later starts use the new one."""
        staged = f"{self.vmm_bin}.new"
        shutil.copy2(new, staged)
        os.replace(staged, self.vmm_bin)

    def vmm_exe(self, pid):
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return None

    def sc_restart_keeps_vms(self, sc):
        """The in-place upgrade path: stop taritd without reaping, start it again
        (optionally a different taritd and VMM binary), and keep every VM."""
        if self.a.upgrade_vmm:
            old = self.vmm_pids()
            self.replace_vmm(os.path.abspath(self.a.upgrade_vmm))
            exes = {pid: self.vmm_exe(pid) for pid in old}
            self.check(sc, "running VMMs keep the old binary after it is replaced",
                       old and all(e and e.endswith(" (deleted)") for e in exes.values()),
                       sorted(set(exes.values()), key=str))
        for i in range(self.n):
            victims = [v for v, o in self.vms.items() if o == i]
            pids = {v: sorted(self.vmm_pids(vm=v)) for v in victims}
            self.fault = i
            # TARIT_REAP_ON_SHUTDOWN is read at startup, so restart once with it off.
            self.kill_node(i, signal.SIGKILL)
            self.start_node(i, TARIT_REAP_ON_SHUTDOWN="false")
            self.wait(self.all_healthy, 90)
            before = len(self.vmm_pids(node=i))
            self.kill_node(i, signal.SIGTERM)
            self.check(sc, f"{self.hosts[i]}: SIGTERM without reaping leaves its VMMs running",
                       len(self.vmm_pids(node=i)) == before, f"{before} -> {len(self.vmm_pids(node=i))}")
            if self.a.upgrade_taritd:
                self.binary[i] = os.path.abspath(self.a.upgrade_taritd)
            self.start_node(i)
            self.wait(self.all_healthy, 90)
            rec = {v[:8]: self.first_ok(v) for v in victims}
            self.check(sc, f"{self.hosts[i]}: every VM answers after the restart",
                       rec and all(r is not None for r in rec.values()), rec)
            lost = [v[:8] for v in victims if not self.marker_ok(i, v)]
            self.check(sc, f"{self.hosts[i]}: VM data survived the restart", victims and not lost, lost or "")
            # Re-adoption keeps each VM in the process it ran in. A VM that was
            # restarted or restored would also answer, with a new PID.
            after = {v: sorted(self.vmm_pids(vm=v)) for v in victims}
            moved = {v[:8]: (pids[v], after[v]) for v in victims if len(pids[v]) != 1 or after[v] != pids[v]}
            self.check(sc, f"{self.hosts[i]}: every VM still runs in the VMM process it ran in before",
                       victims and not moved, moved or "")
            if self.a.upgrade_vmm:
                exes = {v[:8]: self.vmm_exe(after[v][0]) if after[v] else None for v in victims}
                self.check(sc, f"{self.hosts[i]}: those VMMs still run the replaced binary",
                           exes and all(e and e.endswith(" (deleted)") for e in exes.values()), exes)
            self.fault = None
        if self.a.upgrade_vmm:
            vm = self.create_vm(0, marker=False, track=False)
            exes = [self.vmm_exe(pid) for pid in self.vmm_pids(vm=vm)] if vm else []
            self.check(sc, "a VM created after the upgrade runs the new VMM binary",
                       exes and all(e == self.vmm_bin for e in exes), exes)
            if vm:
                self.req(0, "DELETE", f"/v1/vms/{vm}")

    def hibernate(self, node, vm):
        s, j, _ = self.req(node, "POST", f"/v1/vms/{vm}/hibernate", timeout=120)
        return s, j

    def failover_setup(self, sc):
        # In fleet mode a hibernation snapshot must be a replicable artifact,
        # which only a VM booted from an admitted image produces.
        if not self.a.oci_image:
            self.log(f"skip {sc}: needs --oci-image (fleet hibernation needs an admitted image)")
            return None
        a, b = 0, 1 % self.n
        vm = self.create_vm(a, image=IMAGE_NAME, track=False)
        if not vm:
            self.check(sc, "create a VM to hibernate", False)
            return None
        s, j = self.hibernate(a, vm)
        self.check(sc, "hibernate a running VM", s == 200, f"{s} {str(j)[:200]}")
        if s != 200:
            self.req(a, "DELETE", f"/v1/vms/{vm}")
            return None
        status = self.psql(f"select status from fleet_vms where id='{vm}'")
        self.check(sc, "the fleet records the VM as hibernated", status == "hibernated", status)
        self.fault = a
        self.kill_node(a, signal.SIGKILL)
        self.wait(lambda: self.healthy(b) == self.n - 1, DETECT_LIMIT_S + 10)
        time.sleep(2)
        ok = self.first_ok(vm, nodes=[b], timeout=90)
        owner = self.fleet_owner(vm)
        self.check(sc, "a hibernated VM wakes on a surviving node when its owner is down",
                   ok is not None and owner == self.hosts[b], f"after {ok}s, owner {owner}")
        self.check(sc, "the woken VM kept its data", ok is not None and self.marker_ok(b, vm))
        return a, b, vm

    def sc_hibernate_failover(self, sc):
        r = self.failover_setup(sc)
        if not r:
            self.ensure_healthy(sc)
            return
        a, b, vm = r
        self.vms[vm] = b
        self.start_node(a)
        up = self.wait(lambda: self.alive(a) and self.healthy(b) == self.n, 90)
        self.check(sc, "the old owner restarts after its VM moved", bool(up),
                   "" if up else f"exit code {self.procs[a].poll() if self.procs[a] else None}")
        owner = self.fleet_owner(vm)
        self.check(sc, "ownership stays with the node that woke the VM", owner == self.hosts[b], owner)
        self.check(sc, "the VM runs exactly once", len(self.vmm_pids(vm=vm)) == 1, len(self.vmm_pids(vm=vm)))
        self.fault = None

    def sc_deleted_vm_stays_deleted(self, sc):
        r = self.failover_setup(sc)
        if not r:
            self.ensure_healthy(sc)
            return
        a, b, vm = r
        d = self.req(b, "DELETE", f"/v1/vms/{vm}")[0]
        self.check(sc, "delete the woken VM", d == 204, d)
        self.start_node(a)
        self.wait(lambda: self.alive(a) and self.healthy(b) == self.n, 90)
        row = self.fleet_owner(vm)
        self.check(sc, "a deleted VM does not reappear when the old owner restarts",
                   row == "", "the fleet query failed" if row is None else row)
        codes = {self.hosts[i]: self.req(i, "GET", f"/v1/vms/{vm}")[0] for i in self.live_nodes()}
        self.check(sc, "every node answers 404 for the deleted VM", all(c == 404 for c in codes.values()), codes)
        self.fault = None

    def node_cli(self, *args, timeout=60):
        return subprocess.run([self.binary[0], "node", *args, "--database-url", self.db],
                              capture_output=True, text=True, timeout=timeout)

    def sc_cordon_drain(self, sc):
        if subprocess.run([self.binary[0], "node", "--help"], capture_output=True).returncode:
            self.log(f"skip {sc}: this taritd has no 'node' command")
            return
        i, host = 0, self.hosts[0]
        try:
            r = self.node_cli("cordon", host, "--reason", "chaos")
            self.check(sc, "cordon a node", r.returncode == 0, (r.stdout + r.stderr).strip()[-200:])
            time.sleep(7)  # one heartbeat for the node to notice
            vm = self.create_vm(i, marker=False, track=False)
            owner = self.fleet_owner(vm) if vm else None
            self.check(sc, "a create sent to the cordoned node lands on another node",
                       vm is not None and owner not in (None, host), owner)
            if vm:
                self.req(i, "DELETE", f"/v1/vms/{vm}")
            mine = [v for v, o in self.vms.items() if o == i]
            self.check(sc, "VMs on the cordoned node keep answering",
                       mine and all(self.marker_ok(i, v) for v in mine))
            r = self.node_cli("drain", host, "--timeout-secs", "6", "--poll-secs", "1")
            self.check(sc, "drain times out while the node still runs VMs",
                       r.returncode != 0 and "still has" in r.stderr, (r.stdout + r.stderr).strip()[-200:])
            ls = subprocess.run([self.binary[0], "--json", "node", "ls", "--database-url", self.db],
                                capture_output=True, text=True, timeout=60)
            rows = {n["host_id"]: n for n in json.loads(ls.stdout or "[]")}
            row = rows.get(host, {})
            self.check(sc, "node ls shows the node cordoned, its reason after drain, and its VM count",
                       row.get("schedulable") is False and row.get("cordon_reason") == "chaos"
                       and row.get("active_vms", 0) >= 1, row)
        finally:
            r = self.node_cli("uncordon", host)
        self.check(sc, "uncordon the node", r.returncode == 0, (r.stdout + r.stderr).strip()[-200:])
        time.sleep(7)
        vm = self.create_vm(i, marker=False, track=False)
        owner = self.fleet_owner(vm) if vm else None
        self.check(sc, "after uncordon a create on the node lands on it", owner == host, owner)
        if vm:
            self.req(i, "DELETE", f"/v1/vms/{vm}")

    # ------------------------------------------------------------ run
    def preflight(self):
        if os.geteuid() != 0:
            sys.exit("run as root (taritd needs KVM and per-VM cgroups)")
        self.lock_file = open(LOCK_PATH, "w")
        try:
            fcntl.flock(self.lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            sys.exit(f"another fleet chaos run holds {LOCK_PATH}")
        if os.path.lexists(self.run):
            sys.exit(f"{self.run} exists; give --work-dir a path that does not exist yet")
        taps = []
        for line in self.sh("ip -o link show").stdout.splitlines():
            fields = line.split(":")
            if len(fields) > 1 and fields[1].strip().startswith(TAP_PREFIX):
                taps.append(fields[1].strip().split("@")[0])
        if taps:
            sys.exit(f"Tarit TAP devices exist ({', '.join(taps[:5])}); taritd would contain them. "
                     "Run on a host without other Tarit VMs")
        if self.sh("nft list table ip taritd_nat").returncode == 0:
            sys.exit("nft table ip taritd_nat exists; another taritd with networking runs or ran here")
        others = []
        for line in self.sh("ps -eo pid=,args=").stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            prog = os.path.basename(parts[1])
            if prog == "taritd" or (prog == "vmm" and len(parts) > 2 and parts[2] == "serve"):
                others.append(f"{parts[0]} {prog}")
        if others:
            sys.exit(f"taritd or VMM processes already run here ({', '.join(others[:5])}); use an idle host")
        for p in (self.a.taritd, self.a.vmm, self.a.kernel, self.a.rootfs):
            if not os.path.exists(p):
                sys.exit(f"missing {p}")
        if not os.access("/dev/kvm", os.R_OK | os.W_OK):
            sys.exit("/dev/kvm is not usable")
        avail = int(next(l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemAvailable"))) // 1024
        need = self.n * (self.a.vms_per_node + 2) * (self.a.memory_mib + 64) + (512 if self.pg_container else 0)
        self.log(f"memory: need up to {need} MiB, available {avail} MiB")
        if need > avail // 2:
            sys.exit(f"needs {need} MiB, more than half of the {avail} MiB available; "
                     "lower --nodes, --vms-per-node or --memory-mib")

    def setup(self):
        os.makedirs(self.run)
        os.makedirs(self.out, exist_ok=True)
        shutil.copy2(self.a.vmm, self.vmm_bin)
        self.sh(f"cp --reflink=auto --sparse=always {self.a.rootfs} {self.run}/rootfs.ext4", check=True)
        if self.a.oci_image:
            self.build_image()
        if self.pg_container:
            self.sh(f"docker rm -f {self.pg_container}")
            self.sh(f"docker run -d --name {self.pg_container} -e POSTGRES_USER=tarit -e POSTGRES_PASSWORD=tarit "
                    f"-e POSTGRES_DB=tarit -p 127.0.0.1:{self.a.pg_port}:5432 --memory 512m "
                    f"{self.a.pg_image}", check=True)
            if not self.wait(lambda: self.sh(f"docker exec {self.pg_container} pg_isready -U tarit").returncode == 0,
                             60, 1):
                raise RuntimeError("PostgreSQL did not start")
            time.sleep(2)
        for i in range(self.n):
            self.start_node(i)
        if not self.wait(self.all_healthy, 90):
            exited = {self.hosts[i]: self.procs[i].poll() for i in range(self.n) if not self.alive(i)}
            raise RuntimeError(f"the cluster did not form; exited nodes: {exited or 'none'}")
        for i in range(self.n):
            for _ in range(self.a.vms_per_node):
                self.create_vm(i)
        want = self.n * self.a.vms_per_node
        if len(self.vms) != want:
            raise RuntimeError(f"created {len(self.vms)} of {want} VMs")
        self.verify_all("setup")

    def build_image(self):
        """Admit --oci-image on node 1. Other nodes fetch it through peer
        artifact replication when they wake a VM made from it."""
        nd = f"{self.run}/node1"
        os.makedirs(f"{nd}/sockets", exist_ok=True)
        env = dict(os.environ, TARIT_DB=f"{nd}/taritd.sqlite", TARIT_IMAGES_DIR=f"{nd}/images",
                   TARIT_SOCKET_DIR=f"{nd}/sockets", TARIT_VMM_BIN=self.vmm_bin,
                   TARIT_VMM_AGENT=os.path.abspath(self.a.vmm_agent), TARIT_KERNEL=os.path.abspath(self.a.kernel),
                   TARIT_ROOTFS=f"{self.run}/rootfs.ext4", TARIT_CONFIG=f"{nd}/none.toml")
        self.log(f"building image {self.a.oci_image} on {self.hosts[0]}")
        r = subprocess.run([os.path.abspath(self.a.taritd), "image", "build", "--oci", self.a.oci_image,
                            "--name", IMAGE_NAME], env=env, capture_output=True, text=True, timeout=1800)
        with open(f"{self.out}/image-build.txt", "w") as f:
            f.write(r.stdout + r.stderr)
        if r.returncode:
            raise RuntimeError(f"image build failed: {(r.stderr or r.stdout).strip()[-300:]}")

    def teardown(self):
        self.stop_load.set()
        for vm in list(self.vms):
            for i in self.live_nodes():
                if self.req(i, "DELETE", f"/v1/vms/{vm}")[0] in (204, 404):
                    break
        time.sleep(3)
        left = {self.hosts[i]: len(self.vmm_pids(node=i)) for i in range(self.n)}
        self.check("teardown", "no VMM process left after deleting every VM",
                   not any(left.values()), left)
        for i in range(self.n):
            self.kill_node(i, signal.SIGTERM)
        stray = self.sh(f"ps -eo pid=,args= | grep -F '{self.run}/' | grep -v grep").stdout.strip()
        self.check("teardown", "no process left after stopping every taritd", not stray, stray[:300])
        for i in range(self.n):
            src = f"{self.run}/node{i + 1}/taritd.log"
            if os.path.exists(src):
                shutil.copy(src, f"{self.out}/taritd-node{i + 1}.log")
        if self.pg_container:
            self.sh(f"docker rm -f {self.pg_container}")
        if not self.a.keep and os.path.isdir(self.run):
            for p in self.vmm_pids():
                os.kill(p, signal.SIGKILL)
            shutil.rmtree(self.run, ignore_errors=True)

    def main(self):
        self.preflight()
        code = 1
        try:
            self.setup()
            loader = threading.Thread(target=self.load_loop, daemon=True)
            loader.start()
            for name in self.a.scenarios:
                start = self.now()
                self.log(f"== {name}")
                try:
                    getattr(self, f"sc_{name}")(name)
                except Exception as e:
                    self.check(name, "scenario ran to completion", False, f"{type(e).__name__}: {e}")
                self.fault = None
                if self.ensure_healthy(name):
                    self.verify_all(name)
                end = self.now()
                traffic = self.traffic(start, end)
                rejected = sum(group["codes"].get("401", 0) for group in traffic.values())
                self.check(name, "worker faults never invalidate the client key", rejected == 0, rejected)
                self.scenarios.append({"scenario": name, "start": start, "end": end, "traffic": traffic})
            code = 0
        except Exception as e:
            self.check("run", "setup", False, f"{type(e).__name__}: {e}")
        finally:
            self.teardown()
            failed = [c for c in self.checks if not c["pass"]]
            with open(f"{self.out}/results.json", "w") as f:
                json.dump({"checks": self.checks, "scenarios": self.scenarios}, f, indent=1)
            with open(f"{self.out}/samples.json", "w") as f:
                json.dump(self.samples, f)
            with open(f"{self.out}/events.log", "w") as f:
                f.write("\n".join(self.events) + "\n")
            self.log(f"SUMMARY: {len(self.checks) - len(failed)} passed, {len(failed)} failed")
            for c in failed:
                self.log(f"  FAIL [{c['scenario']}] {c['check']}: {c['detail']}")
        return 0 if code == 0 and not failed else 1


def parse():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--taritd", required=True)
    p.add_argument("--vmm", required=True)
    p.add_argument("--kernel", required=True)
    p.add_argument("--rootfs", required=True, help="copied before use; never modified")
    p.add_argument("--vmm-agent", help="guest agent binary; required with --oci-image")
    p.add_argument("--oci-image", help="OCI reference (e.g. ubuntu:24.04) to admit for the hibernate scenarios; "
                   "needs skopeo and umoci")
    p.add_argument("--upgrade-taritd", help="taritd binary each node switches to in restart_keeps_vms")
    p.add_argument("--upgrade-vmm", help="VMM binary installed by rename before restart_keeps_vms restarts the nodes")
    p.add_argument("--nodes", type=int, default=3)
    p.add_argument("--artifact-replicas", type=int, default=2,
                   help="TARIT_ARTIFACT_MIN_REPLICAS, one failure domain each; 1 makes owner-loss recovery impossible")
    p.add_argument("--vms-per-node", type=int, default=2)
    p.add_argument("--memory-mib", type=int, default=256)
    p.add_argument("--database-url", help="existing empty database; default: a Docker PostgreSQL")
    p.add_argument("--pg-image", default="postgres:16-alpine")
    p.add_argument("--pg-port", type=int, default=55432)
    p.add_argument("--base-port", type=int, default=19180, help="API ports; peer ports are +100")
    p.add_argument("--scenarios", default=",".join(ALL_SCENARIOS),
                   help=f"comma-separated subset of: {', '.join(ALL_SCENARIOS)}")
    p.add_argument("--work-dir", help="must not exist; created and removed by the run "
                   "(default: a new directory under /var/tmp)")
    p.add_argument("--out-dir", default="./fleet-chaos-results")
    p.add_argument("--keep", action="store_true", help="keep the work directory")
    a = p.parse_args()
    a.scenarios = [s.strip() for s in a.scenarios.split(",") if s.strip()]
    unknown = set(a.scenarios) - set(ALL_SCENARIOS)
    if unknown:
        p.error(f"unknown scenarios: {', '.join(sorted(unknown))}")
    if a.oci_image and not a.vmm_agent:
        p.error("--oci-image needs --vmm-agent")
    if a.nodes < 3:
        p.error("--nodes must be at least 3")
    return a


if __name__ == "__main__":
    sys.exit(Fleet(parse()).main())
