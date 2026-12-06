#!/usr/bin/env python3
"""Live migration between separate `vmm serve` processes, with a network.

Run as root on an x86_64 KVM host:

    live-migration-e2e.py VMM_BINARY KERNEL ROOTFS WORKDIR

The guest holds a TCP connection to an echo server on the host and writes a
timestamped line every few milliseconds. The VM then moves twice, A -> B -> C,
each time between two VMM processes that share nothing but the migration
socket. Checked on every hop:

- the source reports Stopped and the destination Running;
- the TCP connection is never reset, and lines keep flowing afterwards;
- the longest gap between lines seen on the host, which is the blackout as
  the outside world sees it, next to the VMM's own downtime figure;
- a RAM-only payload and a disk file have the same digests;
- the guest answers ping on the same address.

Then the processes are killed mid-move (SIGKILL during pre-copy, which an
unreachable downtime target keeps going): a killed destination must leave
the VM running on the source with its connection and data; a killed source
must leave the destination with no VM and no socket.

Exit status 0 only if every check passes. Addresses are RFC 5737 test ranges.
"""

import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

TAP = "lmtap0"
HOST_IP = "192.0.2.1"
GUEST_IP = "192.0.2.2"
ECHO_PORT = 9047
CMDLINE = (
    "earlycon=uart8250,io,0x3f8,115200n8 console=ttyS0 quiet loglevel=4 reboot=k "
    "panic=1 pci=off i8042.noaux random.trust_cpu=on nowatchdog nokaslr "
    "root=/dev/vda rw init=/usr/sbin/vmm-agent"
)
DOWNTIME_GATE_MS = float(os.environ.get("VMM_MIGRATION_DOWNTIME_GATE_MS", "50"))

failures = []


def check(ok, what):
    print(("PASS " if ok else "FAIL ") + what, flush=True)
    if not ok:
        failures.append(what)


def api(sock_path, request, timeout=120):
    body = json.dumps(request).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(sock_path)
        conn.sendall(struct.pack(">I", len(body)) + body)
        header = b""
        while len(header) < 4:
            chunk = conn.recv(4 - len(header))
            if not chunk:
                raise RuntimeError("VMM closed the API connection")
            header += chunk
        (length,) = struct.unpack(">I", header)
        data = b""
        while len(data) < length:
            chunk = conn.recv(length - len(data))
            if not chunk:
                raise RuntimeError("short API response")
            data += chunk
    return json.loads(data)


def guest(sock_path, command, timeout_ms=30000, retry_for=0.0):
    deadline = time.monotonic() + retry_for
    while True:
        try:
            response = api(sock_path, {"op": "exec", "command": command, "timeout_ms": timeout_ms})
        except (OSError, RuntimeError) as error:
            response = {"status": "err", "msg": str(error)}
        if response.get("status") == "exec" and response.get("exit_code") == 0:
            return response["stdout"]
        if time.monotonic() >= deadline:
            raise RuntimeError(f"guest command failed: {command}: {response}")
        time.sleep(0.25)


def state(sock_path):
    response = api(sock_path, {"op": "status"})
    return response.get("state", response)


class EchoServer:
    """Echo lines back and record when each arrived."""

    def __init__(self):
        self.arrivals = []
        self.closed = threading.Event()
        self.error = None
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((HOST_IP, ECHO_PORT))
        self.listener.listen(1)
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        try:
            conn, _ = self.listener.accept()
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            pending = b""
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                now = time.monotonic()
                pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    self.arrivals.append(now)
                    conn.sendall(line + b"\n")
        except OSError as error:
            self.error = error
        finally:
            self.closed.set()

    def gap_between(self, start, end):
        times = [t for t in self.arrivals if start <= t <= end]
        if len(times) < 2:
            return None
        return max(b - a for a, b in zip(times, times[1:]))

    def count_after(self, instant):
        return sum(1 for t in self.arrivals if t > instant)


def vm_config(kernel, rootfs, overlay, vcpus=2):
    return {
        "kernel": {"path": kernel, "cmdline": CMDLINE, "initramfs": None},
        "memory": {"size_mib": 256, "boot_size_mib": None},
        "vcpus": {"count": vcpus},
        "volumes": [{"path": rootfs, "read_only": True, "overlay": overlay, "inherited_fd": None}],
        "net": [{"tap": TAP, "guest_ip": GUEST_IP}],
    }


def ping_ok(count=2):
    return subprocess.run(["ping", "-c", str(count), "-W", "2", GUEST_IP],
                          stdout=subprocess.DEVNULL).returncode == 0


def serve(vmm, workdir, name, env=None):
    sock = os.path.join(workdir, f"{name}.api")
    # A process killed in an earlier run leaves its socket behind; waiting
    # for the path alone would race the new process.
    if os.path.exists(sock):
        os.unlink(sock)
    log = open(os.path.join(workdir, f"{name}.log"), "w")
    proc = subprocess.Popen(
        [vmm, "--socket", sock, "serve"],
        stdout=log,
        stderr=subprocess.STDOUT,
        env={**os.environ, "RUST_LOG": os.environ.get("RUST_LOG", "info"), **(env or {})},
    )
    for _ in range(200):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.connect(sock)
            return proc, sock
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"vmm serve {name} did not start")


def safe_api(sock_path, request):
    try:
        return api(sock_path, request, timeout=120)
    except (OSError, RuntimeError) as error:
        return {"status": "err", "msg": str(error)}


# Into a bulk round of ~270 MB, which takes ~175 ms on the test host.
KILL_AFTER = 0.06


def await_accepted(path, timeout=10.0):
    """The destination's socket appears when it listens and goes when it
    accepts a source. Returns once both happened, or False."""
    started = time.monotonic()
    seen = False
    while time.monotonic() - started < timeout:
        exists = os.path.exists(path)
        seen = seen or exists
        if seen and not exists:
            print(f"  accepted {time.monotonic() - started:.3f} s after the requests", flush=True)
            return True
        time.sleep(0.001)
    print(f"  not accepted within {timeout} s (listened: {seen})", flush=True)
    return False


def kill_mid_move(src, dst, dst_proc, path):
    """SIGKILL the destination shortly after it took the source, while the
    bulk round of a large RAM payload is still being sent."""
    result = {}
    receiver = threading.Thread(target=lambda: result.update(
        incoming=safe_api(dst, {"op": "migrate_in", "socket": path, "accept_timeout_ms": 30000})))
    receiver.start()
    sender = threading.Thread(target=lambda: result.update(
        outgoing=api(src, {"op": "migrate_out", "socket": path})))
    sender.start()
    time.sleep(KILL_AFTER)
    check(sender.is_alive(), "the move was still running when the destination was killed")
    dst_proc.kill()
    sender.join(timeout=90)
    receiver.join(timeout=10)
    print(f"  migrate_in on the killed destination -> {result.get('incoming')}", flush=True)
    return result.get("outgoing", {"status": "missing"})


def digests(sock):
    out = guest(sock, "bash -c 'sha256sum /run/m/ram /root/disk | cut -d\" \" -f1'")
    return out.split()


def migrate(src, dst, workdir, label, echo):
    path = os.path.join(workdir, f"{label}.sock")
    result = {}

    def incoming():
        result["in"] = api(dst, {"op": "migrate_in", "socket": path, "accept_timeout_ms": 30000})

    receiver = threading.Thread(target=incoming)
    receiver.start()
    started = time.monotonic()
    out = api(src, {"op": "migrate_out", "socket": path})
    receiver.join(timeout=60)
    finished = time.monotonic()
    print(f"{label}: migrate_out -> {json.dumps(out)}", flush=True)
    print(f"{label}: migrate_in  -> {json.dumps(result.get('in'))}", flush=True)
    check(out.get("status") == "migrated_out", f"{label}: the source reports the move")
    check((result.get("in") or {}).get("status") == "migrated_in", f"{label}: the destination runs the VM")
    if out.get("status") != "migrated_out":
        return None
    downtime_ms = out["stats"]["downtime_us"] / 1000
    time.sleep(2.0)
    gap = echo.gap_between(started - 0.5, finished + 1.0)
    gap_ms = gap * 1000 if gap is not None else None
    print(f"{label}: VMM downtime {downtime_ms:.2f} ms, longest gap seen on the network "
          f"{gap_ms:.2f} ms" if gap_ms is not None else f"{label}: no lines around the move", flush=True)
    check(downtime_ms <= DOWNTIME_GATE_MS, f"{label}: downtime {downtime_ms:.2f} ms within {DOWNTIME_GATE_MS} ms")
    check(not echo.closed.is_set(), f"{label}: the TCP connection survived")
    check(echo.count_after(finished + 1.0) > 50, f"{label}: lines keep flowing after the move")
    check(state(src) == "stopped", f"{label}: the source is stopped")
    check(state(dst) == "running", f"{label}: the destination is running")
    check(not os.path.exists(path), f"{label}: the migration socket is gone")
    return downtime_ms, gap_ms


def main():
    vmm, kernel, rootfs, workdir = sys.argv[1:5]
    os.makedirs(workdir, mode=0o700, exist_ok=True)
    os.chmod(workdir, 0o700)
    procs = []
    subprocess.run(["ip", "link", "del", TAP], stderr=subprocess.DEVNULL)
    subprocess.run(["ip", "tuntap", "add", "dev", TAP, "mode", "tap", "vnet_hdr"], check=True)
    subprocess.run(["ip", "addr", "add", f"{HOST_IP}/30", "dev", TAP], check=True)
    subprocess.run(["ip", "link", "set", TAP, "up"], check=True)
    try:
        echo = EchoServer()
        a_proc, a = serve(vmm, workdir, "a")
        b_proc, b = serve(vmm, workdir, "b")
        c_proc, c = serve(vmm, workdir, "c")
        procs += [a_proc, b_proc, c_proc]
        overlay = os.path.join(workdir, "rootfs.cow")
        if os.path.exists(overlay):
            os.unlink(overlay)
        created = api(a, {"op": "create", "config": vm_config(kernel, rootfs, overlay)})
        check(created.get("status") == "ok", f"create: {created}")
        guest(a, "true", retry_for=90)
        guest(a, "bash -c 'mkdir -p /run/m && mount -t tmpfs -o size=64m tmpfs /run/m && "
                 "dd if=/dev/urandom of=/run/m/ram bs=1M count=24 status=none && "
                 "dd if=/dev/urandom of=/root/disk bs=1M count=8 status=none && sync'")
        before = digests(a)
        check(subprocess.run(["ping", "-c", "2", "-W", "2", GUEST_IP], stdout=subprocess.DEVNULL).returncode == 0,
              "ping before the move")
        # The guest writes a line every ~2 ms and reads each echo back.
        guest(a, "bash -c 'setsid bash -c \"exec 3<>/dev/tcp/%s/%d; while :; do "
                 "echo \\$EPOCHREALTIME >&3 || exit 1; read -t 5 reply <&3 || exit 2; sleep 0.002; "
                 "done\" >/dev/null 2>&1 < /dev/null & echo started'" % (HOST_IP, ECHO_PORT))
        time.sleep(2.0)
        check(len(echo.arrivals) > 100, f"the guest streams lines ({len(echo.arrivals)} so far)")

        results = []
        for label, src, dst in (("a-to-b", a, b), ("b-to-c", b, c)):
            moved = migrate(src, dst, workdir, label, echo)
            if moved is None:
                break
            results.append((label, moved))
            check(digests(dst) == before, f"{label}: RAM and disk digests unchanged")
            check(subprocess.run(["ping", "-c", "2", "-W", "2", GUEST_IP],
                                 stdout=subprocess.DEVNULL).returncode == 0, f"{label}: ping after the move")
        for label, (downtime, gap) in results:
            print(f"SUMMARY {label}: downtime_ms={downtime:.2f} network_gap_ms={gap}", flush=True)

        # The kill phases strike during the bulk round: a large RAM payload
        # makes it last long enough to be sure of that.
        guest(c, "bash -c 'mkdir -p /run/big && mount -t tmpfs -o size=200m tmpfs /run/big && "
                 "dd if=/dev/urandom of=/run/big/fill bs=1M count=180 status=none'")
        # Kill the destination during pre-copy: the VM stays on c.
        d_proc, d = serve(vmm, workdir, "d")
        procs.append(d_proc)
        outcome = kill_mid_move(c, d, d_proc, os.path.join(workdir, "kill-dst.sock"))
        print(f"kill destination: migrate_out -> {json.dumps(outcome)}", flush=True)
        check(outcome.get("status") == "err" and outcome.get("code") != "migration_outcome_unknown",
              "a killed destination fails the move without an unknown outcome")
        check("connect to the migration destination" not in outcome.get("msg", ""),
              "the destination died mid-stream, not before the source connected")
        check(state(c) == "running", "the source still runs after its destination died")
        mark = time.monotonic()
        time.sleep(1.5)
        check(not echo.closed.is_set() and echo.count_after(mark) > 50,
              "the TCP connection kept flowing on the source")
        check(digests(c) == before, "RAM and disk intact on the source")
        check(not os.path.exists(os.path.join(workdir, "kill-dst.sock")), "the dead destination's socket is gone")

        # Kill the source during pre-copy: the destination must not run it.
        e_proc, e = serve(vmm, workdir, "e")
        procs.append(e_proc)
        result = {}
        path = os.path.join(workdir, "kill-src.sock")
        receiver = threading.Thread(target=lambda: result.update(
            incoming=api(e, {"op": "migrate_in", "socket": path, "accept_timeout_ms": 30000})))
        receiver.start()
        sender = threading.Thread(target=lambda: result.update(
            outgoing=safe_api(c, {"op": "migrate_out", "socket": path})))
        sender.start()
        time.sleep(KILL_AFTER)
        check(sender.is_alive(), "the move was still running when the source was killed")
        c_proc.kill()
        receiver.join(timeout=60)
        print(f"kill source: migrate_in -> {json.dumps(result.get('incoming'))}", flush=True)
        check((result.get("incoming") or {}).get("status") == "err", "a killed source fails migrate_in")
        status = api(e, {"op": "status"})
        check(status.get("status") == "err", f"the destination holds no VM ({status})")
        check(not os.path.exists(path), "the destination removed its socket")
        check(subprocess.run(["ip", "link", "show", TAP], stdout=subprocess.DEVNULL).returncode == 0,
              "the TAP survives both processes")
    finally:
        for proc in procs:
            proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        subprocess.run(["ip", "link", "del", TAP], stderr=subprocess.DEVNULL)
    print("RESULT", "FAIL" if failures else "PASS", f"({len(failures)} failed)", flush=True)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
