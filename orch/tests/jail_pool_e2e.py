#!/usr/bin/env python3
"""Driver of e2e_jail_pool.sh: a warm pool with VM jails on, on real KVM."""

import concurrent.futures
import hashlib
import json
import os
import pathlib
import signal
import socket
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request

RUN = pathlib.Path(sys.argv[1])
SIZE = int(os.environ.get("JAIL_POOL_SIZE", "6"))
BURSTS = int(os.environ.get("JAIL_POOL_BURSTS", "1"))
NET = os.environ.get("TARIT_TEST_ENABLE_NET", "0")
JAILS = RUN / "jails"
KEY = os.urandom(12).hex()
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    PORT = listener.getsockname()[1]
URL = f"http://127.0.0.1:{PORT}"


def call(method, path, body=None):
    request = urllib.request.Request(
        URL + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"X-API-Key": KEY, "content-type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    try:
        return status, json.loads(raw or b"null")
    except ValueError:
        return status, raw.decode(errors="replace")


def ok(method, path, body=None):
    status, answer = call(method, path, body)
    assert 200 <= status < 300, f"{method} {path}: {status} {answer}"
    return answer


def run(vm, command):
    answer = ok("POST", f"/v1/vms/{vm}/exec", {"command": command})
    assert answer["exit_code"] == 0, f"{command!r} in {vm}: {answer}"
    return answer["stdout"].strip()


class Taritd:
    def __init__(self):
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(RUN),
            "TMPDIR": str(RUN / "runtime"),
            "RUST_LOG": "taritd=info",
            "NO_COLOR": "1",
            "TARIT_API_KEY": KEY,
            "TARIT_LISTEN": f"127.0.0.1:{PORT}",
            "TARIT_VMM_BIN": os.environ["TARIT_VMM_BIN"],
            "TARIT_KERNEL": os.environ["TARIT_KERNEL"],
            "TARIT_ROOTFS": str(RUN / "rootfs.ext4"),
            "TARIT_ROOTFS_READONLY": "0",
            "TARIT_CONFIG": str(RUN / "config.toml"),
            "TARIT_SOCKET_DIR": str(RUN / "sockets"),
            "TARIT_DB": str(RUN / "fleet.db"),
            "TARIT_NET_STATE": str(RUN / "net.json"),
            "TARIT_ENABLE_NET": NET,
            "TARIT_MAX_VMS": str(2 * SIZE + 12),
            "TARIT_MAX_VCPUS": str(2 * SIZE + 12),
            "TARIT_MAX_MEMORY_MIB": str((2 * SIZE + 12) * 256),
            "TARIT_ADMISSION_TIMEOUT_MS": "60000",
            "TARIT_VM_JAIL_BASE": str(JAILS),
            "TARIT_VM_JAIL_UID_BASE": "300000",
            "TARIT_VM_JAIL_GID_BASE": "310000",
            "TARIT_VM_JAIL_ID_COUNT": str(4 * SIZE + 24),
            "TARIT_VM_JAIL_SECCOMP": "1",
            "TARIT_VM_JAIL_PID_NAMESPACE": "1",
            "TARIT_VM_JAIL_NETWORK_NAMESPACE": "1",
        }
        for name in ("TARIT_UPLINK", "LD_PRELOAD"):
            if name in os.environ:
                self.env[name] = os.environ[name]
        self.process = None

    def start(self):
        with open(RUN / "taritd.log", "ab") as log:
            self.process = subprocess.Popen(
                [os.environ["TARITD_BIN"], "serve"],
                env=self.env,
                stdout=log,
                stderr=log,
                start_new_session=True,
            )
        for _ in range(300):
            assert self.process.poll() is None, "taritd exited; see its log"
            try:
                urllib.request.urlopen(URL + "/health", timeout=1).read()
                return
            except OSError:
                time.sleep(0.1)
        raise AssertionError("taritd did not start in 30 s")

    def stop(self, sig):
        if self.process and self.process.poll() is None:
            self.process.send_signal(sig)
            self.process.wait(timeout=60)


def errors_in_log():
    # The guests' consoles are in it too. Two that write at once can split a character.
    log = (RUN / "taritd.log").read_text(errors="replace")
    return [line for line in log.splitlines() if " ERROR " in line]


def depth():
    return sum(int(c["depth"]) for c in ok("GET", "/v1/warm-pool")["classes"])


def wait_for_full_pool(what):
    started = time.monotonic()
    while (now := depth()) < SIZE:
        assert time.monotonic() - started < 90, f"{what}: {now} of {SIZE} VMs after 90 s"
        time.sleep(0.05)
    print(f"  {what}: {SIZE} VMs in {time.monotonic() - started:.1f} s")


def create():
    vm = ok("POST", "/v1/vms", {})
    assert vm["startup_path"] == "warm", f"not served from the pool: {vm}"
    return vm["id"]


def jail(vm):
    return JAILS / f"tarit-{vm}"


def vmm_of(vm):
    """The process that runs the VMM of a jail, found by its private binary."""
    wanted = os.stat(jail(vm) / "vmm")
    found = []
    for proc in pathlib.Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            exe = os.stat(proc / "exe")
            status = dict(
                line.split(":\t", 1)
                for line in (proc / "status").read_text().splitlines()
                if ":\t" in line
            )
        except OSError:
            continue
        # The launcher that waits for the PID namespace keeps its own identity.
        if (exe.st_dev, exe.st_ino) == (wanted.st_dev, wanted.st_ino):
            found.append((int(status["Uid"].split()[1]), proc, status))
    assert found, f"no VMM runs in the jail of {vm}"
    return max(found, key=lambda one: one[0])


def check_jails(vms):
    """What jails share is read-only for them and is nobody's guest memory."""
    files = {name: set() for name in ("kernel", "rootfs", "restore.ram")}
    private, users = set(), set()
    for vm in vms:
        for name, inodes in files.items():
            found = os.lstat(jail(vm) / "assets" / name)
            assert found.st_uid == os.geteuid(), f"{name} of {vm} is not taritd's"
            assert found.st_mode & 0o7777 == 0o444, f"{name} of {vm}: {found.st_mode:o}"
            inodes.add(found.st_ino)
        private.add(os.lstat(jail(vm) / "vmm").st_ino)
        private.add(os.lstat(jail(vm) / "assets/rootfs.cow").st_ino)
        uid, proc, status = vmm_of(vm)
        assert uid >= 300000, f"the VMM of {vm} runs as {uid}"
        assert int(status["CapEff"], 16) == 0, f"the VMM of {vm} has capabilities"
        users.add(uid)
        # Pages of a file mapped by two VMMs are one page of memory.
        maps = (proc / "maps").read_text()
        for name in files:
            assert name not in maps, f"the VMM of {vm} maps {name}"
    for name, inodes in files.items():
        assert len(inodes) == 1, f"{len(vms)} jails have {len(inodes)} copies of {name}"
    assert len(private) == 2 * len(vms), "two jails share a file that is a VM's own"
    assert len(users) == len(vms), "two VMMs run as one user"


def burst(number):
    def one(index):
        started = time.monotonic()
        vm = create()
        made = time.monotonic()
        assert run(vm, f"echo {index} > /root/mine && cat /root/mine") == str(index)
        return vm, made - started, time.monotonic() - started

    with concurrent.futures.ThreadPoolExecutor(SIZE) as pool:
        served = list(pool.map(one, range(SIZE)))
        # Every VM has its own disk, whatever the others wrote at the same time.
        for index, (vm, _, _) in enumerate(served):
            assert run(vm, "cat /root/mine") == str(index)
        check_jails([vm for vm, _, _ in served])
        total = sorted(1e3 * seconds for _, _, seconds in served)
        print(
            f"  burst {number}: {SIZE} of {SIZE} served, create and command "
            f"median {statistics.median(total):.0f} ms, slowest {total[-1]:.0f} ms"
        )
        list(pool.map(lambda one: ok("DELETE", f"/v1/vms/{one[0]}"), served))


def life(vm):
    run(vm, "echo first > /root/life && sync")
    snapshot = ok("POST", f"/v1/vms/{vm}/snapshot", {})
    run(vm, "echo second > /root/life && sync")
    ok("POST", f"/v1/vms/{vm}/rollback", {"snapshot_id": snapshot["snapshot_id"]})
    assert run(vm, "cat /root/life") == "first"
    children = [child["id"] for child in ok("POST", f"/v1/vms/{vm}/fork", {"count": 2})["vms"]]
    for child in children:
        assert run(child, "cat /root/life") == "first"
        run(child, "echo child > /root/life && sync")
    assert run(vm, "cat /root/life") == "first"
    ok("POST", f"/v1/vms/{vm}/hibernate", {})
    assert run(vm, "cat /root/life") == "first"
    return children


def main():
    for name in ("sockets", "runtime"):
        (RUN / name).mkdir(mode=0o700)
    subprocess.run(
        ["cp", "--reflink=auto", "--sparse=always", os.environ["TARIT_ROOTFS"], RUN / "rootfs.ext4"],
        check=True,
    )
    (RUN / "config.toml").write_text(
        "[warm_pool]\nenabled = true\ncpu_overcommit = 64.0\nreplenish_concurrency = 12\n"
        f"[[warm_pool.class]]\nvcpus = 1\nmemory_mib = 256\ntarget = {SIZE}\n"
        f"hard_floor = {SIZE}\nlow_watermark = {SIZE}\nrootfs = \"{RUN / 'rootfs.ext4'}\"\n"
    )
    digest = lambda: hashlib.sha256((RUN / "rootfs.ext4").read_bytes()).hexdigest()
    base = digest()
    # A file changed a moment ago is copied into each jail, not shared.
    time.sleep(3)
    taritd = Taritd()
    try:
        print("== fill the pool")
        taritd.start()
        wait_for_full_pool("pool")
        print("== bursts")
        for number in range(1, BURSTS + 1):
            burst(number)
            wait_for_full_pool("refill")

        print("== the life of pooled VMs")
        vms = [create(), create()]
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            children = sum(pool.map(life, vms), [])

        print("== taritd is killed and starts again")
        fresh = create()
        run(fresh, "echo kept > /root/life && sync")
        taritd.stop(signal.SIGKILL)
        taritd.start()
        assert run(fresh, "cat /root/life") == "kept"
        # Needs the disk to be where the record says.
        ok("POST", f"/v1/vms/{fresh}/snapshot", {})
        fork = ok("POST", f"/v1/vms/{fresh}/fork", {"count": 1})["vms"][0]["id"]
        assert run(fork, "cat /root/life") == "kept"
        for vm, content in [(vms[0], "first"), (vms[1], "first"), (children[0], "child")]:
            assert run(vm, "cat /root/life") == content
        wait_for_full_pool("pool after the restart")

        print("== cleanup")
        for vm in [*vms, *children, fresh, fork]:
            ok("DELETE", f"/v1/vms/{vm}")
            assert not jail(vm).exists(), f"the jail of {vm} is left"
        taritd.stop(signal.SIGTERM)
        left = [path.name for path in JAILS.glob("tarit-*")]
        assert not left, f"jails left after shutdown: {left}"
        assert digest() == base, "the base image changed"
        errors = errors_in_log()
        assert not errors, "\n".join(errors[:10])
    finally:
        taritd.stop(signal.SIGTERM)


if __name__ == "__main__":
    main()
