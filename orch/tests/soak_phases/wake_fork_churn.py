#!/usr/bin/env python3
"""Soak phase ``wake_fork_churn``: scale-to-zero wakes, forks and restores under churn.

Every VM this phase owns carries a unique proof token in ``/root/tarit-state-proof``
and a post-fork hook (``/usr/libexec/tarit/post-fork``) controlled by files under
``/root/.tarit-soak``. The hook counts the repairs it ran, removes an
``unrepaired`` sentinel, sleeps when asked (so a wake stays in progress long
enough to be interrupted), fails when asked, and, with networking, records
whether the guest could reach an allowlisted destination during repair.

Every attach (HTTP exec, PTY session plus websocket, SSH gateway, share request)
runs one command that prints the token and, if present, the sentinel. An attach
may only ever show the token of the VM it named; it must never show another
VM's token, a VM without a token, or the sentinel.

Step actions (one per ``step``, chosen by the seeded rng):

* ``wake_via_path``: hibernate, then wake through exec, explicit resume, PTY
  session create (POST /pty/sessions is the PTY activation; the websocket then
  attaches), SSH gateway or share request. Exactly one repair runs per wake and
  it runs before admission. A PTY connect token issued before the hibernation
  is refused afterwards and does not wake the VM. [#206]
* ``wake_disconnect``: hibernate with a slow hook, start a wake through one of
  the paths and drop the connection (TCP RST, or kill the SSH client) after a
  VMM process for that VM exists while it is still hibernated. The wake must
  finish without another request and the next attach must see the same VM
  with exactly one repair. [NEEDS #219]
* ``wake_failure``: hibernate a VM whose hook fails. Every activation path is
  refused, the VM stays hibernated with no VMM process, and a disconnected
  failing wake releases its capacity reservation (checked by the capacity
  probe that follows). The VM is then deleted. [#206 refusal; the
  disconnected-failure reservation release NEEDS #219]
* ``concurrent_attach``: several exec, PTY, SSH, share and resume callers race
  on one (usually hibernated) VM. All succeed against that VM, exactly one
  repair runs and one VMM exists. [#206]
* ``fork_churn``: fork with a caller-chosen child id; on a random subset the
  child's repair is made to fail. The failed child is a clean, deletable
  ``error`` VM. Replaying its id returns 409 "use a new child id" before and
  after the child is deleted, and from another source 409 "bound to source"
  [NEEDS #216; without it the replay answers 503]. A new id from the same
  source succeeds. A successful fork replays idempotently (200, same child,
  no metrics). [#206 repair failure]
* ``restore_churn``: snapshot and restore with a caller-chosen id; on a random
  subset the snapshot carries a failing hook. The failed restore leaves a
  clean ``error`` VM; restoring again with that id returns 409; a new id from
  a good snapshot succeeds. [#206]
* ``delete_while_queued``: a slow wake holds the activation gate while exec,
  PTY, SSH and share attaches queue behind it; the VM is deleted and new VMs
  are created immediately. No queued attach shows anything but the deleted
  VM's token; afterwards every route answers 404, a PTY connect token issued
  for the deleted VM is refused, and SSH reaches nothing. Optionally the old
  id is created again, and the stale PTY token must still be refused. [#206]
* ``hook_required`` (only with ``required_hook``): with the hook removed,
  hibernate answers 409 and the VM keeps running; a fork fails without
  harming the source. [#206]
* ``net_gate`` (only with ``net``): the e2e check from
  e2e_live_fork_hibernate.sh. With an allowlist that admits a destination,
  the guest cannot reach it while its repair hook runs during a wake, can
  reach it after admission, and has the same address in both. [#206]

``check`` asserts that every VM of this phase is Running and reachable with its
own token, or Hibernated, and never Error or Creating; that every VM this phase
deleted answers 404; the shared ``Gate.assert_invariants`` (API, database, VMM
processes, jail uids, hibernation rows); and, after any step that exercised a
failure or a disconnect and every ``capacity_every`` steps, a capacity probe:
fill ``--max-vms`` minus one slot, wake a hibernated VM into the last slot
(must succeed), and require that one more create is refused with 429. A
leaked reservation makes the wake or a filler create fail.

Assertions that need a fix not on main yet. They run only when the taritd
under test is declared to carry it (--with-fix N, or TARIT_SOAK_WITH_FIXES=216,219);
otherwise the phase logs "SKIP ... needs #N" and counts skipped_needs_N in its
stats. Declare a fix only for a build that has it: without #219 a dropped wake
leaks its capacity reservation and breaks every later capacity probe, so the
sub-part cannot be probed safely. Make these the default once the PRs merge.
  NEEDS #216 (fix/fu-failed-fork-id): replay of a failed fork child id answers
      409 "use a new child id" (before #216: 503 forever). Without it the
      replays are skipped; the failed child is still checked as a clean,
      deletable error VM and the "bound to source" replay still runs.
  NEEDS #219 (fix/fu-share-wake-detach): a wake whose caller disconnected
      finishes (Running) or rolls back and releases its reservation, so the VM
      settles without another request and the next wake succeeds. Without it
      wake_disconnect is never chosen and wake_failure never drops a wake.

GET /v1/vms/{id} may answer 503 {"error": "service unavailable"} while a VM
is hibernating or being reconciled (orch/docs/API.md, "Lifecycle transition");
the phase retries that one answer for at most LIFECYCLE_PENDING_RETRY_S.

Fixtures (optional sub-parts). REQUIRES is empty; the phase uses what exists:
  ssh            --ssh-port/--ssh-key (env TARIT_SOAK_SSH_PORT, TARIT_SOAK_SSH_KEY,
                 TARIT_SOAK_SSH_HOST); the public key ``<key>.pub`` is registered.
  share          --share-url/--share-domain (env TARIT_SOAK_SHARE_URL,
                 TARIT_SOAK_SHARE_DOMAIN); the guest image needs busybox (httpd).
                 Shares reach the guest over its network, so this sub-part
                 also needs ``net`` and is off without it.
  net            --net (env TARIT_SOAK_NET=1), taritd with TARIT_ENABLE_NET=1;
                 --net-probe HOST:PORT (default 1.1.1.1:443) must be reachable.
  required_hook  --required-hook (env TARIT_SOAK_REQUIRED_HOOK=1), taritd with
                 TARIT_REQUIRE_POST_FORK_HOOK=1.
A combined runner can instead set ``ctx.soak_fixtures`` to a ``Fixtures``.

taritd must be dedicated to the run, with TARIT_WARM_POOL=0,
TARIT_MAX_VMS equal to --max-vms (at least pool size + 3; default pool 2),
TARIT_MAX_VCPUS >= TARIT_MAX_VMS, TARIT_MAX_MEMORY_MIB >= 256 * TARIT_MAX_VMS,
and a short TARIT_ADMISSION_TIMEOUT_MS (1000) so the 429 probe is quick.
The runner must run as root on the KVM host (it reads the taritd database and
/proc, like lifecycle_state_machine.py).

Run (base paths: exec, resume, PTY; forks, restores, capacity), on the host:

  sudo -E env TARIT_KERNEL=/path/vmlinux TARIT_ROOTFS=/path/rootfs.ext4 \\
    TARIT_LIFECYCLE_DRIVER=$PWD/orch/tests/soak_phases/wake_fork_churn.py \\
    TARIT_LIFECYCLE_MAX_VMS=6 TARIT_LIFECYCLE_SEEDS=7 TARIT_LIFECYCLE_STEPS=40 \\
    bash orch/tests/e2e_lifecycle_state_machine.sh

Adding SSH and the required hook (that gate passes its environment to taritd
and appends TARIT_LIFECYCLE_DRIVER_ARGS to the driver; the share flags below
are accepted but the share sub-part stays off, since that gate forces
networking off and shares need it):

  ssh-keygen -q -t ed25519 -N '' -f /root/soak-ssh-client
  sudo -E env TARIT_KERNEL=... TARIT_ROOTFS=... \\
    TARIT_SSH_GATEWAY=1 TARIT_SSH_GATEWAY_ADDR=127.0.0.1:2722 \\
    TARIT_SSH_GATEWAY_HOST_KEY=/root/soak-ssh-host-ed25519 \\
    TARIT_SHARE_LISTEN=127.0.0.1:2780 TARIT_SHARE_DOMAIN=shares.soak.test \\
    TARIT_SHARE_TOKEN_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \\
    TARIT_REQUIRE_POST_FORK_HOOK=1 \\
    TARIT_LIFECYCLE_DRIVER=$PWD/orch/tests/soak_phases/wake_fork_churn.py \\
    TARIT_LIFECYCLE_MAX_VMS=6 TARIT_LIFECYCLE_SEEDS=7 TARIT_LIFECYCLE_STEPS=40 \\
    TARIT_LIFECYCLE_DRIVER_ARGS="--ssh-port 2722 --ssh-key /root/soak-ssh-client --share-url http://127.0.0.1:2780 --share-domain shares.soak.test --required-hook" \\
    bash orch/tests/e2e_lifecycle_state_machine.sh

The ``net`` sub-part needs taritd with TARIT_ENABLE_NET=1 (that gate forces 0):
start taritd as e2e_live_fork_hibernate.sh's start_taritd does with
TARIT_TEST_ENABLE_NET=1, then run this file directly with the Gate flags
(--base-url --api-key --database --vmm --jail-uid-base --jail-uid-count
--max-vms) plus --net and --seed/--steps.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import dataclasses
import fcntl
import hashlib
import json
import os
import pty
import random
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

TESTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if TESTS_DIR not in sys.path:
    sys.path.insert(0, TESTS_DIR)

from lifecycle_state_machine import Gate, Vm, is_busy_conflict as gate_is_busy  # noqa: E402

PHASE = "wake_fork_churn"
REQUIRES: Set[str] = set()
OPTIONAL = {"ssh", "share", "net", "required_hook"}

STATE_DIR = "/root/.tarit-soak"
HOOK_PATH = "/usr/libexec/tarit/post-fork"
CHAINED_HOOK_PATH = "/usr/libexec/tarit/post-fork-soak-chained"
HOOK_MARK = "# tarit-soak wake_fork_churn hook"
PROOF_PATH = "/root/tarit-state-proof"
SHARE_DIR = "/tmp/tarit-soak-share"
SHARE_PORT = 18080
TOKEN_RE = re.compile(r"wfc-[0-9a-f]{6}-[0-9]+")
NOPROOF = "wfc-noproof"
UNREPAIRED = "wfc-unrepaired"
# The literal markers are split with "" so that a terminal echoing the typed
# command never prints them; only the guest's output can.
ATTACH_CMD = (
    f"cat {PROOF_PATH} 2>/dev/null || echo wfc-no\"\"proof; "
    f"[ ! -e {STATE_DIR}/unrepaired ] || echo wfc-un\"\"repaired; echo"
)
ANY_STATUS = set(range(100, 600))
MEMORY_MIB = 256
VCPUS = 1
SETTLE_TIMEOUT_S = 120.0
BUSY_MARKER = "is busy with another operation"
BUSY_RETRY_S = 30.0
# GET /v1/vms/{id} answers 503 while the VM is hibernating or its lifecycle is
# being reconciled (taritd ops::get_local; orch/docs/API.md, "Lifecycle
# transition"), with the generic body below; on a single host nothing else
# makes this route answer it. Retried for at most this long; a 503 on another
# route, with another body, or past the bound is returned to the caller.
VM_RECORD_PATH = re.compile(r"/v1/vms/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
LIFECYCLE_PENDING_BODY = {"error": "service unavailable"}
LIFECYCLE_PENDING_RETRY_S = 30.0
# Fixes this phase asserts that are not on main yet. Their sub-parts run only
# when the taritd under test is declared to carry them (--with-fix /
# TARIT_SOAK_WITH_FIXES=216,219); otherwise they are skipped and counted.
PENDING_FIXES = {
    216: "fix/fu-failed-fork-id: a failed fork child id is released, replay answers 409",
    219: "fix/fu-share-wake-detach: a wake whose caller disconnected still finishes",
}
WAKE_START_TIMEOUT_S = 60.0

REACH_FN = r'''reach() {
  if command -v busybox >/dev/null 2>&1; then busybox nc -w 3 "$1" "$2" </dev/null
  elif command -v python3 >/dev/null 2>&1; then python3 -c "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 3).close()" "$1" "$2"
  else timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2"; fi
}
guest_addr() {
  { busybox ip -4 -o addr show 2>/dev/null || ip -4 -o addr show; } | awk '$2 != "lo" { print $4 }'
}'''


# --------------------------------------------------------------------------
# Pure helpers (unit-tested in test_wake_fork_churn.py)
# --------------------------------------------------------------------------

def make_token(run_tag: str, counter: int) -> str:
    assert re.fullmatch(r"[0-9a-f]{6}", run_tag), run_tag
    return f"wfc-{run_tag}-{counter}"


def find_tokens(text: str) -> Set[str]:
    return set(TOKEN_RE.findall(text or ""))


def judge_attach(text: str, expected: str, owners: Dict[str, str]) -> dict:
    """Classify what one attach's output proves about the VM it reached."""
    tokens = find_tokens(text)
    foreign = {token: owners.get(token, "unknown") for token in tokens if token != expected}
    return {
        "hit": expected in tokens,
        "foreign": foreign,
        "noproof": NOPROOF in (text or ""),
        "unrepaired": UNREPAIRED in (text or ""),
    }


def bound_violations(text: str, allowed: Set[str], owners: Dict[str, str]) -> List[str]:
    """Reasons an attach's output shows a VM other than one it was authorised for."""
    problems = []
    for token in sorted(find_tokens(text) - allowed):
        problems.append(f"token {token} of VM {owners.get(token, 'unknown')}")
    if NOPROOF in (text or ""):
        problems.append("a guest without a proof token")
    if UNREPAIRED in (text or ""):
        problems.append("a guest admitted before its repair hook ran")
    return problems


def hook_script(state_dir: str = STATE_DIR, chained: str = CHAINED_HOOK_PATH) -> str:
    return f"""#!/bin/sh
{HOOK_MARK}
set -u
s={state_dir}
[ "${{TARIT_POST_FORK:-}}" = 1 ] || exit 1
# The delay comes first so a failing wake also stays in progress long enough
# to be interrupted.
d=$(cat "$s/repair-delay" 2>/dev/null || echo 0)
case "$d" in ''|*[!0-9]*) d=0 ;; esac
[ "$d" -eq 0 ] || sleep "$d"
[ ! -e "$s/fail-repair" ] || exit 1
if [ -r "$s/net-probe" ]; then
{REACH_FN}
  mkdir -p /run/tarit-soak
  read -r h p < "$s/net-probe"
  guest_addr >/run/tarit-soak/wake-addr 2>/dev/null || true
  if reach "$h" "$p" >/dev/null 2>&1; then echo reached; else echo blocked; fi >/run/tarit-soak/wake-egress
fi
n=$(cat "$s/repairs" 2>/dev/null || echo 0)
case "$n" in ''|*[!0-9]*) n=0 ;; esac
echo $((n + 1)) >"$s/repairs.tmp" && mv -f "$s/repairs.tmp" "$s/repairs"
rm -f "$s/unrepaired"
[ ! -x {chained} ] || exec {chained}
exit 0
"""


def prepare_guest_command(token: str, share: bool) -> str:
    assert TOKEN_RE.fullmatch(token), token
    lines = [
        "set -eu",
        f"mkdir -p /usr/libexec/tarit {STATE_DIR} {SHARE_DIR}",
        f"if [ -e {HOOK_PATH} ] && ! grep -qF '{HOOK_MARK}' {HOOK_PATH}; then "
        f"mv -f {HOOK_PATH} {CHAINED_HOOK_PATH}; fi",
        f"rm -f {STATE_DIR}/fail-repair {STATE_DIR}/net-probe {STATE_DIR}/unrepaired",
        f"echo 0 >{STATE_DIR}/repair-delay",
        f"echo 0 >{STATE_DIR}/repairs",
        f"cat >{HOOK_PATH}.tmp <<'TARIT_SOAK_HOOK'",
        hook_script().rstrip("\n"),
        "TARIT_SOAK_HOOK",
        f"chmod 0755 {HOOK_PATH}.tmp",
        f"mv -f {HOOK_PATH}.tmp {HOOK_PATH}",
        f"printf %s {token} >{PROOF_PATH}",
        f"printf %s {token} >{SHARE_DIR}/index.html",
    ]
    if share:
        lines.append(f"busybox httpd -p {SHARE_PORT} -h {SHARE_DIR}")
    lines += ["sync", "echo soak-guest-ready"]
    return "\n".join(lines)


def token_command(token: str) -> str:
    assert TOKEN_RE.fullmatch(token), token
    return (
        f"set -eu; mkdir -p {SHARE_DIR}; printf %s {token} >{PROOF_PATH}; "
        f"printf %s {token} >{SHARE_DIR}/index.html; sync; echo soak-token-ok"
    )


def guest_control_command(delay: Optional[int] = None, fail: Optional[bool] = None,
                          net_probe: Optional[str] = None, unrepaired: Optional[bool] = None,
                          hook: Optional[bool] = None) -> str:
    """One exec that sets the hook's control files. ``None`` leaves one as is."""
    parts = ["set -eu", f"mkdir -p {STATE_DIR}"]
    if delay is not None:
        parts.append(f"echo {int(delay)} >{STATE_DIR}/repair-delay")
    if fail is not None:
        parts.append(f"touch {STATE_DIR}/fail-repair" if fail else f"rm -f {STATE_DIR}/fail-repair")
    if net_probe is not None:
        if net_probe:
            host, port = split_host_port(net_probe)
            parts.append(f"echo '{host} {port}' >{STATE_DIR}/net-probe")
        else:
            parts.append(f"rm -f {STATE_DIR}/net-probe /run/tarit-soak/wake-egress /run/tarit-soak/wake-addr")
    if unrepaired is not None:
        parts.append(f"touch {STATE_DIR}/unrepaired" if unrepaired else f"rm -f {STATE_DIR}/unrepaired")
    if hook is not None:
        if hook:
            parts.append(f"[ ! -e {HOOK_PATH}.soak-removed ] || mv -f {HOOK_PATH}.soak-removed {HOOK_PATH}")
        else:
            parts.append(f"[ ! -e {HOOK_PATH} ] || mv -f {HOOK_PATH} {HOOK_PATH}.soak-removed")
    parts += ["sync", "echo soak-control-ok"]
    return "; ".join(parts)


def split_host_port(value: str) -> Tuple[str, int]:
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"expected HOST:PORT, got {value!r}")
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ValueError(f"unsupported host {host!r}")
    return host, int(port)


def parse_base_url(url: str) -> Tuple[str, int]:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise ValueError(f"only http:// URLs are supported, got {url!r}")
    return parts.hostname, parts.port or 80


def decode_body(payload: bytes):
    if not payload:
        return None
    try:
        return json.loads(payload)
    except ValueError:
        return payload.decode(errors="replace")


def build_http_request(method: str, path: str, host: str, headers: Dict[str, str],
                       body: Optional[bytes]) -> bytes:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "Connection: close"]
    for name, value in headers.items():
        lines.append(f"{name}: {value}")
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b"")


def dechunk(body: bytes) -> bytes:
    out = bytearray()
    while body:
        line, sep, rest = body.partition(b"\r\n")
        if not sep:
            raise ValueError("truncated chunk header")
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            return bytes(out)
        if len(rest) < size + 2:
            raise ValueError("truncated chunk")
        out += rest[:size]
        body = rest[size + 2:]
    raise ValueError("missing final chunk")


def parse_http_response(data: bytes) -> Optional[Tuple[int, Dict[str, str], bytes]]:
    """Parse a complete HTTP/1.1 response. ``None`` if the head is incomplete."""
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.decode("iso-8859-1").split("\r\n")
    status_parts = lines[0].split(" ", 2)
    if len(status_parts) < 2 or not status_parts[0].startswith("HTTP/"):
        raise ValueError(f"bad status line {lines[0]!r}")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = dechunk(body)
    elif "content-length" in headers:
        body = body[: int(headers["content-length"])]
    return int(status_parts[1]), headers, body


def ws_accept_key(key: str) -> str:
    digest = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
    return base64.b64encode(digest).decode()


def ws_encode_frame(opcode: int, payload: bytes, mask: Optional[bytes]) -> bytes:
    head = bytearray([0x80 | opcode])
    length = len(payload)
    mask_bit = 0x80 if mask is not None else 0
    if length < 126:
        head.append(mask_bit | length)
    elif length < 65536:
        head.append(mask_bit | 126)
        head += struct.pack("!H", length)
    else:
        head.append(mask_bit | 127)
        head += struct.pack("!Q", length)
    if mask is not None:
        assert len(mask) == 4
        head += mask
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return bytes(head) + payload


def ws_decode_frame(buf: bytes) -> Optional[Tuple[bool, int, bytes, int]]:
    """Decode one frame: (fin, opcode, payload, bytes consumed), or None if short."""
    if len(buf) < 2:
        return None
    fin = bool(buf[0] & 0x80)
    opcode = buf[0] & 0x0F
    masked = bool(buf[1] & 0x80)
    length = buf[1] & 0x7F
    offset = 2
    if length == 126:
        if len(buf) < 4:
            return None
        length = struct.unpack("!H", buf[2:4])[0]
        offset = 4
    elif length == 127:
        if len(buf) < 10:
            return None
        length = struct.unpack("!Q", buf[2:10])[0]
        offset = 10
    mask = None
    if masked:
        if len(buf) < offset + 4:
            return None
        mask = buf[offset:offset + 4]
        offset += 4
    if len(buf) < offset + length:
        return None
    payload = bytes(buf[offset:offset + length])
    if mask is not None:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return fin, opcode, payload, offset + length


def is_busy_conflict(status: int, body) -> bool:
    """taritd's transient same-VM operation conflict, the only 409 worth retrying.
    A JSON body is judged by the lifecycle gate's predicate (`"code": "busy"`,
    or the text on servers older than the code); a text body by the text."""
    if isinstance(body, dict):
        return gate_is_busy(status, body)
    return status == 409 and isinstance(body, str) and BUSY_MARKER in body


def is_lifecycle_pending(method: str, path: str, status: int, body) -> bool:
    """The documented 503 of GET /v1/vms/{id} during a lifecycle transition."""
    return (method == "GET" and status == 503 and VM_RECORD_PATH.fullmatch(path) is not None
            and body == LIFECYCLE_PENDING_BODY)


def parse_fixes(text: str) -> FrozenSet[int]:
    """'216,#219' -> {216, 219}; every number must be a known pending fix."""
    fixes = set()
    for item in text.replace(" ", "").split(","):
        if not item:
            continue
        number = int(item.lstrip("#"))
        if number not in PENDING_FIXES:
            raise ValueError(f"unknown fix #{number}; known: {sorted(PENDING_FIXES)}")
        fixes.add(number)
    return frozenset(fixes)


def fork_replay_says_new_id(status: int, body) -> bool:
    text = body if isinstance(body, str) else json.dumps(body)
    return status == 409 and "use a new child id" in text


def weighted_choice(rng: random.Random, weights: Dict[str, int]) -> str:
    names = sorted(name for name, weight in weights.items() if weight > 0)
    if not names:
        raise ValueError("no action available")
    total = sum(weights[name] for name in names)
    pick = rng.randrange(total)
    for name in names:
        pick -= weights[name]
        if pick < 0:
            return name
    raise AssertionError("unreachable")


# --------------------------------------------------------------------------
# Fixtures and phase state
# --------------------------------------------------------------------------

@dataclasses.dataclass
class Fixtures:
    ssh_port: Optional[int] = None
    ssh_key: Optional[str] = None
    ssh_host: str = "127.0.0.1"
    share_url: Optional[str] = None
    share_domain: Optional[str] = None
    net: bool = False
    net_probe: str = "1.1.1.1:443"
    required_hook: bool = False
    repair_delay_s: int = 2
    pool_size: int = 2
    capacity_every: int = 5
    fixes: FrozenSet[int] = frozenset()

    def available(self) -> Set[str]:
        out = set()
        if self.ssh_port and self.ssh_key:
            out.add("ssh")
        # The share gateway proxies to the guest's TAP address
        # (share_gateway.rs local_target -> Supervisor::acquire_network_lease),
        # so without host networking every share answers 503.
        if self.share_url and self.share_domain and self.net:
            out.add("share")
        if self.net:
            out.add("net")
        if self.required_hook:
            out.add("required_hook")
        out.update(f"fix{number}" for number in self.fixes)
        return out

    @classmethod
    def from_env(cls) -> "Fixtures":
        env = os.environ
        return cls(
            ssh_port=int(env["TARIT_SOAK_SSH_PORT"]) if env.get("TARIT_SOAK_SSH_PORT") else None,
            ssh_key=env.get("TARIT_SOAK_SSH_KEY") or None,
            ssh_host=env.get("TARIT_SOAK_SSH_HOST", "127.0.0.1"),
            share_url=env.get("TARIT_SOAK_SHARE_URL") or None,
            share_domain=env.get("TARIT_SOAK_SHARE_DOMAIN") or None,
            net=env.get("TARIT_SOAK_NET") == "1",
            net_probe=env.get("TARIT_SOAK_NET_PROBE", "1.1.1.1:443"),
            required_hook=env.get("TARIT_SOAK_REQUIRED_HOOK") == "1",
            fixes=parse_fixes(env.get("TARIT_SOAK_WITH_FIXES", "")),
        )


@dataclasses.dataclass
class PhaseState:
    fx: Fixtures
    run_tag: str
    counter: int = 0
    step: int = 0
    pool: List[str] = dataclasses.field(default_factory=list)
    created: Set[str] = dataclasses.field(default_factory=set)
    retired: Set[str] = dataclasses.field(default_factory=set)
    tokens: Dict[str, str] = dataclasses.field(default_factory=dict)
    owners: Dict[str, str] = dataclasses.field(default_factory=dict)
    repairs: Dict[str, int] = dataclasses.field(default_factory=dict)
    shares: Dict[str, Tuple[str, str]] = dataclasses.field(default_factory=dict)
    snapshots: Set[str] = dataclasses.field(default_factory=set)
    ssh_key_id: Optional[str] = None
    probe_capacity: bool = False
    vmm_exe_cache: Dict[str, bool] = dataclasses.field(default_factory=dict)
    stats: Dict[str, int] = dataclasses.field(default_factory=dict)

    def count(self, name: str) -> None:
        self.stats[name] = self.stats.get(name, 0) + 1


def _state(ctx: Gate) -> PhaseState:
    st = getattr(ctx, "wake_fork_churn_state", None)
    if st is None:
        raise AssertionError(f"{PHASE}: setup(ctx) was not run")
    return st


def _log(message: str) -> None:
    print(f"[{PHASE}] {message}", flush=True)


def _has_fix(st: PhaseState, number: int, label: str, what: str) -> bool:
    """True when the taritd under test is declared to carry fix #number;
    otherwise log and count the skipped sub-part."""
    if number in st.fx.fixes:
        return True
    st.count(f"skipped_needs_{number}")
    _log(f"{label}: SKIP {what}: needs #{number} ({PENDING_FIXES[number]}), "
         f"not declared (TARIT_SOAK_WITH_FIXES / --with-fix)")
    return False


# --------------------------------------------------------------------------
# HTTP, websocket and process helpers bound to the Gate client
# --------------------------------------------------------------------------

def _api_once(ctx: Gate, method: str, path: str, body: object = None, timeout: float = 180):
    """Like Gate.request, but returns any status and a JSON or text body."""
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(
        ctx.base_url + path, data=data, method=method,
        headers={"X-API-Key": ctx.api_key, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status, payload = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, payload = error.code, error.read()
    ctx.operations += 1
    return status, decode_body(payload)


def request_through_busy(ctx: Gate, method: str, path: str, body: object = None,
                         timeout: float = 180, budget_s: float = BUSY_RETRY_S):
    """Retry only taritd's documented busy 409 ("VM ... is busy with another
    operation", orch/README.md), for at most ``budget_s``, and the lifecycle
    503 of GET /v1/vms/{id}, for at most LIFECYCLE_PENDING_RETRY_S, logging
    and counting each retry. Every other answer, including any other 409 or
    503, is returned at once.

    lifecycle_state_machine.Gate.request_through_busy is not a drop-in
    replacement: it raises on a status the caller did not list, while this
    phase's callers judge every answer themselves."""
    started = time.monotonic()
    attempt = 0
    while True:
        status, row = _api_once(ctx, method, path, body, timeout)
        if is_busy_conflict(status, row):
            kind, bound = "busy", budget_s
        elif is_lifecycle_pending(method, path, status, row):
            kind, bound = "lifecycle_pending", LIFECYCLE_PENDING_RETRY_S
        else:
            return status, row
        if time.monotonic() - started >= bound:
            return status, row
        attempt += 1
        st = getattr(ctx, "wake_fork_churn_state", None)
        if st is not None:
            st.count(f"retry_{kind}")
        _log(f"{'busy 409' if kind == 'busy' else 'lifecycle 503'} on {method} {path}; "
             f"retry {attempt}")
        time.sleep(min(0.1 * attempt, 1.0))


_api = request_through_busy


def _expect(ctx: Gate, method: str, path: str, body: object, expected: Set[int],
            label: str, timeout: float = 180):
    status, row = _api(ctx, method, path, body, timeout)
    if status not in expected:
        raise AssertionError(f"{label}: {method} {path} expected {sorted(expected)}, got {status}: {row}")
    return status, row


def _vm_status(ctx: Gate, vm_id: str) -> Optional[str]:
    status, row = _api(ctx, "GET", f"/v1/vms/{vm_id}")
    if status == 404:
        return None
    assert status == 200, (vm_id, status, row)
    return row["status"]


def _wait_status(ctx: Gate, vm_id: str, wanted: Set[str], label: str,
                 timeout: float = SETTLE_TIMEOUT_S) -> str:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _vm_status(ctx, vm_id)
        if last in wanted:
            return last
        time.sleep(0.1)
    raise AssertionError(f"{label}: VM {vm_id} stayed {last!r}, expected one of {sorted(wanted)} "
                         f"within {timeout:.0f}s")


def _vmm_pids_for(ctx: Gate, st: PhaseState, vm_id: str) -> Set[int]:
    """PIDs of `vmm serve` processes whose argv names this VM (socket or jail)."""
    needle = vm_id.encode()
    found = set()
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as handle:
                argv = handle.read().split(b"\0")
            if len(argv) < 2 or argv[1] != b"serve" or needle not in b" ".join(argv):
                continue
            exe = os.readlink(f"/proc/{entry}/exe")
        except OSError:
            continue
        if exe.endswith(" (deleted)"):
            exe = exe[: -len(" (deleted)")]
        # Cache only positives: a jail path (tarit-<id>) is reused by every wake
        # of that VM, and a copy seen mid-staging must not blind us for good.
        known = exe in st.vmm_exe_cache
        if not known:
            known = ctx.is_vmm_exe(exe) or ctx.is_vmm_exe(os.path.realpath(f"/proc/{entry}/exe"))
            if known:
                st.vmm_exe_cache[exe] = True
        if known:
            found.add(int(entry))
    return found


def _abort_socket(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    sock.close()


def _read_response(sock: socket.socket, timeout: float) -> Tuple[int, object]:
    sock.settimeout(timeout)
    data = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    sock.close()
    parsed = parse_http_response(data)
    if parsed is None:
        return 0, f"no HTTP response ({len(data)} bytes)"
    status, _, body = parsed
    return status, decode_body(body)


def _ws_pty(base_url: str, vm_id: str, pty_id: str, connect_token: str,
            command: str, timeout: float = 45) -> Tuple[bool, str]:
    """Open the PTY websocket, run ``command`` and return (attached, output).

    ``attached`` means the guest terminal answered (PTY bytes or an exit
    frame); an upgrade that is refused, or accepted and then closed without
    any terminal traffic, is not an attach."""
    host, port = parse_base_url(base_url)
    sock = socket.create_connection((host, port), timeout=10)
    try:
        key = base64.b64encode(os.urandom(16)).decode()
        path = (f"/v1/vms/{vm_id}/pty/{pty_id}/connect?token="
                f"{urllib.parse.quote(connect_token, safe='')}")
        sock.sendall(build_http_request("GET", path, f"{host}:{port}", {
            "Upgrade": "websocket", "Connection": "Upgrade",
            "Sec-WebSocket-Key": key, "Sec-WebSocket-Version": "13",
        }, None).replace(b"Connection: close\r\n", b""))
        sock.settimeout(timeout)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                return False, f"upgrade closed: {buf[:200]!r}"
            buf += chunk
        head, _, buf = buf.partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ")[1])
        headers = {k.strip().lower(): v.strip() for k, _, v in
                   (line.partition(":") for line in lines[1:])}
        if status != 101:
            return False, f"upgrade HTTP {status}"
        if headers.get("sec-websocket-accept") != ws_accept_key(key):
            raise AssertionError(f"PTY websocket accept key mismatch: {headers}")
        sock.sendall(ws_encode_frame(0x1, json.dumps(
            {"type": "resize", "cols": 120, "rows": 40}).encode(), os.urandom(4)))
        output = bytearray()
        exited = False
        ended = False

        def pump(until: float, stop_on_output: bool) -> None:
            nonlocal buf, exited, ended
            while not ended and time.monotonic() < until:
                frame = ws_decode_frame(buf)
                if frame is None:
                    sock.settimeout(max(0.01, until - time.monotonic()))
                    try:
                        chunk = sock.recv(65536)
                    except socket.timeout:
                        return
                    if not chunk:
                        ended = True
                        return
                    buf += chunk
                    continue
                _, opcode, payload, used = frame
                buf = buf[used:]
                if opcode in (0x0, 0x2):
                    output.extend(payload)
                    if stop_on_output:
                        return
                elif opcode == 0x1:
                    try:
                        control = json.loads(payload)
                    except ValueError:
                        continue
                    if control.get("type") == "exit":
                        exited = ended = True
                elif opcode == 0x8:
                    ended = True
                elif opcode == 0x9:
                    sock.sendall(ws_encode_frame(0xA, payload, os.urandom(4)))

        # Type only once the guest terminal has spoken (its prompt), with a
        # short fallback, as ws_pty_client.py waits before typing.
        pump(time.monotonic() + 2.0, stop_on_output=True)
        if not ended:
            sock.sendall(ws_encode_frame(0x2, (command + "; exit\n").encode(), os.urandom(4)))
            pump(time.monotonic() + timeout, stop_on_output=False)
        try:
            sock.sendall(ws_encode_frame(0x8, struct.pack("!H", 1000), os.urandom(4)))
        except OSError:
            pass
        return exited or bool(output), bytes(output).decode(errors="replace")
    finally:
        sock.close()


def _ssh_argv(fx: Fixtures, vm_id: str, command: str) -> List[str]:
    return [
        "ssh", "-tt", "-p", str(fx.ssh_port), "-i", str(fx.ssh_key),
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", "-o", "LogLevel=ERROR",
        f"{vm_id}@{fx.ssh_host}", command,
    ]


def _spawn_ssh(fx: Fixtures, vm_id: str, command: str, capture: bool):
    """Start ssh with a real terminal on stdin, as ssh_pty_test.py does, in its
    own process group. Returns (process, terminal master fd)."""
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        proc = subprocess.Popen(
            _ssh_argv(fx, vm_id, command), stdin=slave,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.STDOUT if capture else subprocess.DEVNULL,
            start_new_session=True,
        )
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)
    return proc, master


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def _ensure_share(ctx: Gate, st: PhaseState, vm_id: str) -> Tuple[str, str]:
    if vm_id not in st.shares:
        _, row = _expect(ctx, "POST", "/v1/shares", {
            "vm_id": vm_id, "guest_port": SHARE_PORT, "visibility": "private",
        }, {200, 201}, "create share")
        st.shares[vm_id] = (row["id"], row["slug"])
    return st.shares[vm_id]


def _share_token(ctx: Gate, share_id: str) -> str:
    _, row = _expect(ctx, "POST", f"/v1/shares/{share_id}/tokens", None, {200, 201},
                     "issue share token")
    return row["token"]


def _revoke_share(ctx: Gate, st: PhaseState, vm_id: str) -> None:
    share = st.shares.pop(vm_id, None)
    if share is not None:
        _expect(ctx, "DELETE", f"/v1/shares/{share[0]}", None, {200, 204, 404}, "revoke share")


# --------------------------------------------------------------------------
# Attach paths. Each returns (ok, output); ok means the path admitted us.
# --------------------------------------------------------------------------

def _attach(ctx: Gate, st: PhaseState, vm_id: str, path: str) -> Tuple[bool, str]:
    fx = st.fx
    if path == "exec":
        status, row = _api(ctx, "POST", "/v1/execute",
                           {"vm_id": vm_id, "command": ATTACH_CMD, "timeout_ms": 30000}, 300)
        ok = status == 200 and isinstance(row, dict) and row.get("status") == "completed" \
            and row.get("exit_code") == 0
        return ok, (row.get("stdout") or "") if ok else f"HTTP {status}: {row}"
    if path == "resume":
        status, row = _api(ctx, "POST", f"/v1/vms/{vm_id}/resume", {}, 300)
        if status != 200 or row.get("status") != "running" or row.get("id") != vm_id:
            return False, f"HTTP {status}: {row}"
        return _attach(ctx, st, vm_id, "exec")
    if path == "pty":
        status, row = _api(ctx, "POST", f"/v1/vms/{vm_id}/pty/sessions",
                           {"cols": 80, "rows": 24}, 300)
        if status != 201:
            return False, f"HTTP {status}: {row}"
        attached, output = _ws_pty(ctx.base_url, vm_id, row["pty_id"], row["connect_token"],
                                   ATTACH_CMD)
        return attached, output
    if path == "ssh":
        proc, master = _spawn_ssh(fx, vm_id, ATTACH_CMD, capture=True)
        try:
            out, _ = proc.communicate(timeout=180)
        except subprocess.TimeoutExpired:
            _kill_group(proc)
            out = proc.stdout.read() if proc.stdout else b""
            return False, "ssh timed out: " + out.decode(errors="replace")
        finally:
            os.close(master)
        return proc.returncode == 0, out.decode(errors="replace")
    if path == "share":
        share_id, slug = _ensure_share(ctx, st, vm_id)
        token = _share_token(ctx, share_id)
        request = urllib.request.Request(fx.share_url.rstrip("/") + "/", headers={
            "Host": f"{slug}.{fx.share_domain}", "X-Tarit-Share-Token": token,
        })
        try:
            with urllib.request.urlopen(request, timeout=300) as response:
                return response.status == 200, response.read().decode(errors="replace")
        except urllib.error.HTTPError as error:
            return False, f"HTTP {error.code}: {error.read()[:300]!r}"
    raise ValueError(path)


def _paths(st: PhaseState, include_resume: bool = True) -> List[str]:
    paths = ["exec", "pty"] + (["resume"] if include_resume else [])
    available = st.fx.available()
    if "ssh" in available:
        paths.append("ssh")
    if "share" in available:
        paths.append("share")
    return paths


def _assert_bound(st: PhaseState, vm_id: str, path: str, ok: bool, output: str,
                  label: str, require: bool) -> None:
    expected = st.tokens[vm_id]
    problems = bound_violations(output, {expected}, st.owners)
    if problems:
        raise AssertionError(f"{label}: {path} attach to VM {vm_id} reached "
                             f"{'; '.join(problems)}: {output[-400:]!r}")
    if require and not (ok and expected in find_tokens(output)):
        raise AssertionError(f"{label}: {path} attach to VM {vm_id} did not reach it "
                             f"(token {expected}): {output[-400:]!r}")


# --------------------------------------------------------------------------
# VM bookkeeping
# --------------------------------------------------------------------------

def _next_token(st: PhaseState) -> str:
    st.counter += 1
    return make_token(st.run_tag, st.counter)


def _bind_token(st: PhaseState, vm_id: str, token: str) -> None:
    st.tokens[vm_id] = token
    st.owners[token] = vm_id


def _exec_ok(ctx: Gate, vm_id: str, command: str, marker: str) -> str:
    row = ctx.exec(vm_id, command)
    assert marker in (row.get("stdout") or ""), (vm_id, command, row)
    return row.get("stdout") or ""


def _set_token(ctx: Gate, st: PhaseState, vm_id: str) -> str:
    token = _next_token(st)
    _exec_ok(ctx, vm_id, token_command(token), "soak-token-ok")
    _bind_token(st, vm_id, token)
    ctx.vms[vm_id].proof = token
    return token


def _control(ctx: Gate, vm_id: str, **kwargs) -> None:
    _exec_ok(ctx, vm_id, guest_control_command(**kwargs), "soak-control-ok")


def _read_repairs(ctx: Gate, st: PhaseState, vm_id: str) -> int:
    out = _exec_ok(ctx, vm_id, f"cat {STATE_DIR}/repairs", "")
    value = int(out.strip())
    st.repairs[vm_id] = value
    return value


def _resident(ctx: Gate) -> int:
    rows = ctx.database_rows(
        "select count(*) as n from vms where status in ('running','paused','suspended','creating')"
    )
    return int(rows[0]["n"])


def _free(ctx: Gate) -> int:
    return ctx.max_vms - _resident(ctx)


def _new_vm(ctx: Gate, st: PhaseState, pool: bool = True) -> str:
    token = _next_token(st)
    vm_id = ctx.create(token)
    st.created.add(vm_id)
    _bind_token(st, vm_id, token)
    _exec_ok(ctx, vm_id, prepare_guest_command(token, "share" in st.fx.available()),
             "soak-guest-ready")
    st.repairs[vm_id] = 0
    if pool:
        st.pool.append(vm_id)
    return vm_id


def _adopt_child(ctx: Gate, st: PhaseState, vm_id: str, label: str) -> None:
    """Keep a new child in the pool if there is room, else delete it."""
    if len(st.pool) < st.fx.pool_size:
        st.pool.append(vm_id)
    else:
        _delete(ctx, st, vm_id, label)


def _delete(ctx: Gate, st: PhaseState, vm_id: str, label: str) -> None:
    _revoke_share(ctx, st, vm_id)
    # DELETE may meet the documented busy 409 while an attach holds the VM.
    _expect(ctx, "DELETE", f"/v1/vms/{vm_id}", None, {204}, label, timeout=300)
    ctx.vms.pop(vm_id, None)
    ctx.deleted.add(vm_id)
    if vm_id in st.pool:
        st.pool.remove(vm_id)
    st.retired.add(vm_id)


def _hibernate(ctx: Gate, st: PhaseState, vm_id: str) -> None:
    if "share" in st.fx.available():
        _ensure_share(ctx, st, vm_id)
    _read_repairs(ctx, st, vm_id)
    _control(ctx, vm_id, unrepaired=True)
    _hibernate_now(ctx, vm_id, f"{PHASE} hibernate {vm_id}")


def _hibernate_now(ctx: Gate, vm_id: str, label: str) -> None:
    """Gate.transition(vm, "hibernate"), tolerating the documented busy 409."""
    assert ctx.vms[vm_id].status == "running", (label, ctx.vms[vm_id])
    _, row = _expect(ctx, "POST", f"/v1/vms/{vm_id}/hibernate", {}, {200}, label, timeout=300)
    ctx.check_public_vm(row, "hibernated")
    ctx.vms[vm_id].status = "hibernated"


def _woke(ctx: Gate, st: PhaseState, vm_id: str, label: str, repairs: int = 1) -> None:
    """After a wake: the model is Running and exactly ``repairs`` repairs ran."""
    _wait_status(ctx, vm_id, {"running"}, label)
    ctx.vms[vm_id].status = "running"
    before = st.repairs[vm_id]
    after = _read_repairs(ctx, st, vm_id)
    if after != before + repairs:
        raise AssertionError(f"{label}: VM {vm_id} ran {after - before} repairs, expected {repairs}")


def _ensure_running(ctx: Gate, st: PhaseState, vm_id: str, label: str) -> None:
    if ctx.vms[vm_id].status == "hibernated":
        ok, out = _attach(ctx, st, vm_id, "exec")
        _assert_bound(st, vm_id, "exec", ok, out, label, require=True)
        _woke(ctx, st, vm_id, label)


def _make_room(ctx: Gate, st: PhaseState, need: int, keep: Set[str]) -> bool:
    """Hibernate idle pool VMs until ``need`` resident slots are free."""
    while _free(ctx) < need:
        idle = [vm for vm in st.pool if vm not in keep and ctx.vms[vm].status == "running"]
        if not idle:
            return False
        _hibernate(ctx, st, idle[0])
    return True


def _refill_pool(ctx: Gate, st: PhaseState) -> None:
    while len(st.pool) < st.fx.pool_size and _free(ctx) >= 2:
        _new_vm(ctx, st)


def _pick_running(ctx: Gate, st: PhaseState, rng: random.Random, label: str,
                  need: int = 0) -> Optional[str]:
    """A running pool VM with ``need`` further free slots, or None (logged and
    counted as a skipped step, so a run cannot pass on no-ops unnoticed)."""
    vm_id = rng.choice(st.pool) if st.pool else None
    if vm_id is not None:
        if ctx.vms[vm_id].status != "running":
            if _make_room(ctx, st, 1 + need, {vm_id}):
                _ensure_running(ctx, st, vm_id, label)
            else:
                vm_id = None
        elif not _make_room(ctx, st, need, {vm_id}):
            vm_id = None
    if vm_id is None:
        _log(f"{label}: skipped, no pool VM with {need} spare slot(s) "
             f"(free={_free(ctx)}, pool={len(st.pool)})")
        st.count("skipped")
    return vm_id


def _assert_clean_error(ctx: Gate, st: PhaseState, vm_id: str, label: str) -> None:
    """A failed child is visible to its owner as Error, holds no VMM, is deletable."""
    status, row = _api(ctx, "GET", f"/v1/vms/{vm_id}")
    if status != 200 or row.get("status") != "error":
        raise AssertionError(f"{label}: failed child {vm_id} should be an error VM, got {status} {row}")
    ctx.check_public_vm(row, "error")
    _no_vmm_left(ctx, st, vm_id, f"{label}: error VM {vm_id}")
    status, row = _api(ctx, "POST", "/v1/execute",
                       {"vm_id": vm_id, "command": ATTACH_CMD, "timeout_ms": 10000})
    if status == 200 and isinstance(row, dict) and row.get("status") == "completed":
        raise AssertionError(f"{label}: error VM {vm_id} admitted an exec: {row}")
    _expect(ctx, "DELETE", f"/v1/vms/{vm_id}", None, {204}, label)
    _expect(ctx, "GET", f"/v1/vms/{vm_id}", None, {404}, label)
    st.created.discard(vm_id)


# --------------------------------------------------------------------------
# Actions
# --------------------------------------------------------------------------

def _act_wake_via_path(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    vm_id = _pick_running(ctx, st, rng, label)
    if vm_id is None:
        return
    path = rng.choice(_paths(st))
    stale = None
    if path == "pty":
        _, stale = _expect(ctx, "POST", f"/v1/vms/{vm_id}/pty/sessions",
                           {"cols": 80, "rows": 24}, {201}, label)
    _hibernate(ctx, st, vm_id)
    if stale is not None:
        # Hibernate closes the VM's PTY sessions. A token issued before it is
        # refused and does not wake the VM.
        attached, out = _ws_pty(ctx.base_url, vm_id, stale["pty_id"], stale["connect_token"],
                                ATTACH_CMD, timeout=15)
        if attached or find_tokens(out):
            raise AssertionError(f"{label}: pre-hibernate PTY token attached to {vm_id}: {out!r}")
        if _vm_status(ctx, vm_id) != "hibernated":
            raise AssertionError(f"{label}: a refused PTY connect woke {vm_id}")
    ok, out = _attach(ctx, st, vm_id, path)
    _assert_bound(st, vm_id, path, ok, out, label, require=True)
    _woke(ctx, st, vm_id, label)
    st.count(f"wake_{path}")


def _start_disconnecting(ctx: Gate, st: PhaseState, vm_id: str, path: str):
    """Send an activation and return a handle to drop it."""
    host, port = parse_base_url(ctx.base_url)
    api_headers = {"X-API-Key": ctx.api_key, "Content-Type": "application/json"}
    if path == "ssh":
        return _spawn_ssh(st.fx, vm_id, ATTACH_CMD, capture=False)
    if path == "share":
        share_id, slug = _ensure_share(ctx, st, vm_id)
        token = _share_token(ctx, share_id)
        share_host, share_port = parse_base_url(st.fx.share_url)
        raw = build_http_request("GET", "/", f"{slug}.{st.fx.share_domain}",
                                 {"X-Tarit-Share-Token": token}, None)
        sock = socket.create_connection((share_host, share_port), timeout=10)
    else:
        if path == "exec":
            method, target, body = "POST", "/v1/execute", {
                "vm_id": vm_id, "command": ATTACH_CMD, "timeout_ms": 30000}
        elif path == "resume":
            method, target, body = "POST", f"/v1/vms/{vm_id}/resume", {}
        elif path == "pty":
            method, target, body = "POST", f"/v1/vms/{vm_id}/pty/sessions", {"cols": 80, "rows": 24}
        else:
            raise ValueError(path)
        raw = build_http_request(method, target, f"{host}:{port}", api_headers,
                                 json.dumps(body).encode())
        sock = socket.create_connection((host, port), timeout=10)
    sock.sendall(raw)
    return sock


def _disconnect_mid_wake(ctx: Gate, st: PhaseState, rng: random.Random, vm_id: str,
                         path: str, label: str) -> bool:
    """Start a wake through ``path`` and drop the caller while it is in progress.

    Returns True when the drop provably happened mid-wake: a VMM for this VM
    existed while the VM was still hibernated and no response had arrived.
    """
    handle = _start_disconnecting(ctx, st, vm_id, path)
    started = False
    answered = None
    deadline = time.monotonic() + WAKE_START_TIMEOUT_S
    try:
        while time.monotonic() < deadline:
            if _vmm_pids_for(ctx, st, vm_id) and _vm_status(ctx, vm_id) == "hibernated":
                started = True
                break
            if isinstance(handle, socket.socket):
                readable, _, _ = select.select([handle], [], [], 0.02)
                if readable:
                    answered = handle.recv(4096)
                    break
            else:
                if handle[0].poll() is not None:
                    answered = f"ssh exited {handle[0].returncode}".encode()
                    break
                time.sleep(0.02)
        if started:
            # Land the drop at a random point of the slow repair window.
            time.sleep(rng.uniform(0, max(0.0, st.fx.repair_delay_s * 0.6)))
    finally:
        if isinstance(handle, socket.socket):
            _abort_socket(handle)
        else:
            _kill_group(handle[0])
            os.close(handle[1])
    if not started:
        _log(f"{label}: could not prove {path} drop was mid-wake "
             f"(answered={answered[:200] if answered else None!r}); counted as uncovered")
        st.count(f"disconnect_{path}_unproven")
    else:
        st.count(f"disconnect_{path}_midwake")
    return started


def _act_wake_disconnect(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    vm_id = _pick_running(ctx, st, rng, label)
    if vm_id is None:
        return
    path = rng.choice(_paths(st))
    _control(ctx, vm_id, delay=st.fx.repair_delay_s)
    _hibernate(ctx, st, vm_id)
    proven = _disconnect_mid_wake(ctx, st, rng, vm_id, path, label)
    # NEEDS #219: the wake belongs to the supervisor, not the dropped caller.
    # It publishes Running without any further request.
    try:
        _wait_status(ctx, vm_id, {"running"},
                     f"{label} (NEEDS #219: disconnected {path} wake, "
                     f"drop proven mid-wake={proven})")
    except AssertionError:
        _log(f"{label}: VMM pids for {vm_id} now {sorted(_vmm_pids_for(ctx, st, vm_id))}")
        raise
    ctx.vms[vm_id].status = "running"
    ok, out = _attach(ctx, st, vm_id, "exec")
    _assert_bound(st, vm_id, "exec", ok, out, label, require=True)
    _woke(ctx, st, vm_id, label)
    _control(ctx, vm_id, delay=0)
    st.probe_capacity = True


def _act_wake_failure(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    vm_id = _pick_running(ctx, st, rng, label)
    if vm_id is None:
        return
    if "share" in st.fx.available():
        _ensure_share(ctx, st, vm_id)
    _control(ctx, vm_id, fail=True, delay=st.fx.repair_delay_s if rng.random() < 0.5 else 0)
    _read_repairs(ctx, st, vm_id)
    _control(ctx, vm_id, unrepaired=True)
    # The hook exists and is executable, so hibernate is allowed; every wake
    # of this image will fail its repair.
    _hibernate_now(ctx, vm_id, label)
    st.pool.remove(vm_id)
    if rng.random() < 0.5 and _has_fix(st, 219, label, "dropped failing wake"):
        path = rng.choice(_paths(st))
        _disconnect_mid_wake(ctx, st, rng, vm_id, path, label)
        # NEEDS #219: a dropped failing wake rolls back on its own.
        _no_vmm_left(ctx, st, vm_id,
                     f"{label} (NEEDS #219): dropped failing {path} wake of {vm_id}",
                     timeout=SETTLE_TIMEOUT_S)
    for path in _paths(st):
        ok, out = _attach(ctx, st, vm_id, path)
        problems = bound_violations(out, set(), st.owners)
        if ok or problems:
            raise AssertionError(f"{label}: {path} admitted a VM whose repair fails "
                                 f"({'; '.join(problems) or 'admitted'}): {out[-300:]!r}")
        if _vm_status(ctx, vm_id) != "hibernated":
            raise AssertionError(f"{label}: failed {path} wake left {vm_id} not hibernated")
        _no_vmm_left(ctx, st, vm_id, f"{label}: failed {path} wake of {vm_id}")
    ctx.assert_invariants(f"{label} failed-wake")
    # The reservation each failed wake took must be back: probe it now, while
    # the VM is still there, then remove the VM that can never be woken.
    _capacity_probe(ctx, st, f"{label} after failed wakes")
    _delete(ctx, st, vm_id, label)
    st.count("wake_failure")


def _act_concurrent_attach(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    vm_id = _pick_running(ctx, st, rng, label)
    if vm_id is None:
        return
    hibernated = rng.random() < 0.75
    if hibernated:
        _control(ctx, vm_id, delay=st.fx.repair_delay_s)
        _hibernate(ctx, st, vm_id)
    else:
        _read_repairs(ctx, st, vm_id)
    jobs = ["exec", "exec", "exec", "pty", "pty"]
    if hibernated:
        jobs.append("resume")
    if "ssh" in st.fx.available():
        jobs += ["ssh", "ssh"]
    if "share" in st.fx.available():
        jobs += ["share", "share"]
    rng.shuffle(jobs)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = [(path, pool.submit(_attach, ctx, st, vm_id, path)) for path in jobs]
        results = [(path, future.result(timeout=600)) for path, future in futures]
    for path, (ok, out) in results:
        _assert_bound(st, vm_id, path, ok, out, label, require=True)
    _woke(ctx, st, vm_id, label, repairs=1 if hibernated else 0)
    if hibernated:
        _control(ctx, vm_id, delay=0)
    st.count("concurrent_attach")


def _fork(ctx: Gate, source_id: str, child_id: str):
    return _api(ctx, "POST", f"/v1/vms/{source_id}/fork", {"id": child_id}, 300)


def _register_child(ctx: Gate, st: PhaseState, source_id: str, child_id: str, row: dict,
                    label: str) -> None:
    ctx.check_public_vm(row, "running")
    assert row["id"] == child_id, (label, row)
    ctx.vms[child_id] = Vm("running", ctx.vms[source_id].proof,
                           ctx.vms[source_id].balloon_target_mib)
    # The child holds its source's token until _check_new_child gives it its own.
    st.tokens[child_id] = st.tokens[source_id]


def _check_new_child(ctx: Gate, st: PhaseState, source_id: str, child_id: str,
                     source_repairs: int, label: str) -> None:
    # Admission only after repair: the first attach sees the inherited token,
    # one more repair than the source, and no sentinel.
    ok, out = _attach(ctx, st, child_id, "exec")
    _assert_bound(st, child_id, "exec", ok, out, label, require=True)
    repairs = _read_repairs(ctx, st, child_id)
    if repairs != source_repairs + 1:
        raise AssertionError(f"{label}: child {child_id} ran {repairs - source_repairs} repairs")
    _set_token(ctx, st, child_id)
    ctx.assert_proof(source_id, st.tokens[source_id])


def _act_fork_churn(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    source = _pick_running(ctx, st, rng, label, need=1)
    if source is None:
        return
    source_repairs = _read_repairs(ctx, st, source)
    child = str(uuid.uuid4())
    st.created.add(child)
    if rng.random() < 0.5:
        _control(ctx, source, fail=True, unrepaired=True)
        try:
            status, row = _fork(ctx, source, child)
        finally:
            _control(ctx, source, fail=False, unrepaired=False)
        if status < 400:
            raise AssertionError(f"{label}: fork with a failing repair hook answered {status}: {row}")
        ctx.assert_proof(source, st.tokens[source])
        if _read_repairs(ctx, st, source) != source_repairs:
            raise AssertionError(f"{label}: fork ran the repair hook in its source {source}")
        # NEEDS #216: the failed id is released for a new one, not 503 forever.
        replay = _has_fix(st, 216, label, "replay of a failed fork child id")
        for attempt in ("before delete", "again") if replay else ():
            status, row = _fork(ctx, source, child)
            if not fork_replay_says_new_id(status, row):
                raise AssertionError(f"{label} (NEEDS #216): replay of failed child {child} "
                                     f"{attempt} answered {status}: {row}")
        # The source binding is checked before the other VM is touched, so a
        # hibernated pool VM serves without being woken.
        other = next((vm for vm in st.pool if vm != source), None)
        if other is not None:
            status, row = _fork(ctx, other, child)
            text = row if isinstance(row, str) else json.dumps(row)
            if status != 409 or "bound to source" not in text:
                raise AssertionError(f"{label}: failed child {child} replayed from another source "
                                     f"answered {status}: {row}")
        _assert_clean_error(ctx, st, child, label)
        if replay:
            status, row = _fork(ctx, source, child)
            if not fork_replay_says_new_id(status, row):
                raise AssertionError(f"{label} (NEEDS #216): replay of deleted failed child "
                                     f"{child} answered {status}: {row}")
        st.count("fork_failed")
        child = str(uuid.uuid4())
        st.created.add(child)
    _control(ctx, source, unrepaired=True)
    try:
        status, row = _fork(ctx, source, child)
    finally:
        _control(ctx, source, unrepaired=False)
    if status != 201:
        raise AssertionError(f"{label}: fork {source} -> {child} answered {status}: {row}")
    assert row["source_vm_id"] == source, (label, row)
    _register_child(ctx, st, source, child, row["vm"], label)
    _check_new_child(ctx, st, source, child, source_repairs, label)
    status, row = _fork(ctx, source, child)
    if status != 200 or row["vm"]["id"] != child or "metrics" in row:
        raise AssertionError(f"{label}: idempotent fork replay of {child} answered {status}: {row}")
    st.count("fork_ok")
    _adopt_child(ctx, st, child, label)


def _snapshot(ctx: Gate, st: PhaseState, vm_id: str, label: str) -> str:
    _, row = _expect(ctx, "POST", f"/v1/vms/{vm_id}/snapshot", {"diff": False}, {200}, label)
    snapshot_id = str(uuid.UUID(row["snapshot_id"]))
    st.snapshots.add(snapshot_id)
    return snapshot_id


def _drop_snapshot(ctx: Gate, st: PhaseState, snapshot_id: str, label: str,
                   expected: Set[int] = frozenset({204})) -> None:
    _expect(ctx, "DELETE", f"/v1/snapshots/{snapshot_id}", None, set(expected), label)
    st.snapshots.discard(snapshot_id)


def _restore(ctx: Gate, snapshot_id: str, vm_id: str):
    return _api(ctx, "POST", "/v1/restore", {"snapshot_id": snapshot_id, "id": vm_id}, 300)


def _act_restore_churn(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    source = _pick_running(ctx, st, rng, label, need=1)
    if source is None:
        return
    source_repairs = _read_repairs(ctx, st, source)
    _control(ctx, source, unrepaired=True)
    try:
        good = _snapshot(ctx, st, source, label)
        bad = None
        if rng.random() < 0.5:
            _control(ctx, source, fail=True)
            try:
                bad = _snapshot(ctx, st, source, label)
            finally:
                _control(ctx, source, fail=False)
    finally:
        _control(ctx, source, unrepaired=False)
    try:
        if bad is not None:
            failed = str(uuid.uuid4())
            st.created.add(failed)
            status, row = _restore(ctx, bad, failed)
            if status < 400:
                raise AssertionError(f"{label}: restore with a failing repair hook answered {status}: {row}")
            status, row = _restore(ctx, bad, failed)
            if status != 409:
                raise AssertionError(f"{label}: restore into failed id {failed} answered {status}: {row}")
            _assert_clean_error(ctx, st, failed, label)
            st.count("restore_failed")
        restored = str(uuid.uuid4())
        st.created.add(restored)
        status, row = _restore(ctx, good, restored)
        if status != 201:
            raise AssertionError(f"{label}: restore {good} -> {restored} answered {status}: {row}")
        _register_child(ctx, st, source, restored, row, label)
        _check_new_child(ctx, st, source, restored, source_repairs, label)
        status, row = _restore(ctx, good, restored)
        if status != 409:
            raise AssertionError(f"{label}: second restore into {restored} answered {status}: {row}")
        st.count("restore_ok")
        _adopt_child(ctx, st, restored, label)
    finally:
        for snapshot_id in (good, bad):
            if snapshot_id is not None:
                _drop_snapshot(ctx, st, snapshot_id, label)


def _act_delete_while_queued(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    victim = _pick_running(ctx, st, rng, label, need=1)
    if victim is None:
        return
    host, port = parse_base_url(ctx.base_url)
    api_headers = {"X-API-Key": ctx.api_key, "Content-Type": "application/json"}
    victim_token = st.tokens[victim]
    _control(ctx, victim, delay=st.fx.repair_delay_s)
    _hibernate(ctx, st, victim)
    st.pool.remove(victim)

    def send(method: str, target: str, body: object) -> socket.socket:
        sock = socket.create_connection((host, port), timeout=10)
        sock.sendall(build_http_request(method, target, f"{host}:{port}", api_headers,
                                        json.dumps(body).encode()))
        return sock

    exec_body = {"vm_id": victim, "command": ATTACH_CMD, "timeout_ms": 30000}
    waker = send("POST", "/v1/execute", exec_body)
    # Queue the others behind a wake that is provably in progress. The
    # assertions below hold whatever the interleaving; this only makes the
    # interesting one likely, and an unobserved start is logged, not counted.
    deadline = time.monotonic() + WAKE_START_TIMEOUT_S
    while not _vmm_pids_for(ctx, st, victim):
        if time.monotonic() > deadline:
            _log(f"{label}: wake of {victim} was not observed starting; queueing anyway")
            st.count("delete_while_queued_unproven")
            break
        time.sleep(0.02)
    queued_http = [("exec", send("POST", "/v1/execute", exec_body)),
                   ("pty", send("POST", f"/v1/vms/{victim}/pty/sessions", {"cols": 80, "rows": 24}))]
    others = [path for path in ("ssh", "share") if path in st.fx.available()]
    newcomers: List[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=2 + len(others)) as pool:
        queued_other = [(path, pool.submit(_attach, ctx, st, victim, path)) for path in others]
        readers = [(path, pool.submit(_read_response, sock, 300))
                   for path, sock in [("exec-waker", waker)] + queued_http]
        # A scheduling aid so the queued requests reach taritd before the
        # delete; no assertion depends on it.
        time.sleep(0.3)
        _delete(ctx, st, victim, label)
        for _ in range(min(2, _free(ctx))):
            newcomers.append(_new_vm(ctx, st, pool=False))
        http_results = [(path, future.result(timeout=600)) for path, future in readers]
        other_results = [(path, future.result(timeout=600)) for path, future in queued_other]
    allowed = {victim_token}
    stale_sessions = []
    for path, (status, row) in http_results:
        text = row.get("stdout", "") if isinstance(row, dict) else str(row)
        problems = bound_violations(text, allowed, st.owners)
        if problems:
            raise AssertionError(f"{label}: queued {path} for deleted {victim} reached "
                                 f"{'; '.join(problems)}")
        if path == "pty" and status == 201:
            stale_sessions.append(row)
        _log(f"{label}: queued {path} -> HTTP {status}")
    for path, (ok, out) in other_results:
        problems = bound_violations(out, allowed, st.owners)
        if problems:
            raise AssertionError(f"{label}: queued {path} for deleted {victim} reached "
                                 f"{'; '.join(problems)}: {out[-300:]!r}")
        _log(f"{label}: queued {path} -> {'admitted' if ok else 'refused'}")
    ctx.assert_deleted_terminal(victim)

    def stale_refused(when: str) -> None:
        for session in stale_sessions:
            attached, out = _ws_pty(ctx.base_url, victim, session["pty_id"],
                                    session["connect_token"], ATTACH_CMD, timeout=15)
            if attached or find_tokens(out) or NOPROOF in out:
                raise AssertionError(f"{label}: PTY token of deleted {victim} attached {when}: {out!r}")

    stale_refused("after delete")
    if "ssh" in st.fx.available():
        ok, out = _attach(ctx, st, victim, "ssh")
        if ok or find_tokens(out) or NOPROOF in out:
            raise AssertionError(f"{label}: SSH to deleted {victim} reached a guest: {out[-300:]!r}")
    for vm_id in newcomers:
        ctx.assert_proof(vm_id, st.tokens[vm_id])
    if rng.random() < 0.5 and _free(ctx) >= 1:
        # A deleted id stays fenced while its row is retained; if it is ever
        # admitted again, a token issued for the old incarnation stays dead.
        status, row = _api(ctx, "POST", "/v1/vms",
                           {"id": victim, "memory_mib": MEMORY_MIB, "vcpus": VCPUS})
        if status not in (201, 409):
            raise AssertionError(f"{label}: create with deleted id {victim} answered {status}: {row}")
        _log(f"{label}: create with deleted id -> HTTP {status}")
        if status == 201:
            ctx.check_public_vm(row, "running")
            ctx.vms[victim] = Vm("running", "")
            ctx.deleted.discard(victim)
            st.retired.discard(victim)
            st.created.add(victim)
            token = _next_token(st)
            _exec_ok(ctx, victim, prepare_guest_command(token, "share" in st.fx.available()),
                     "soak-guest-ready")
            _bind_token(st, victim, token)
            ctx.vms[victim].proof = token
            st.repairs[victim] = 0
            stale_refused("to the new incarnation")
            newcomers.append(victim)
    for vm_id in newcomers:
        _adopt_child(ctx, st, vm_id, label)
    st.count("delete_while_queued")


def _act_hook_required(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    vm_id = _pick_running(ctx, st, rng, label, need=1)
    if vm_id is None:
        return
    _control(ctx, vm_id, hook=False)
    try:
        status, row = _api(ctx, "POST", f"/v1/vms/{vm_id}/hibernate", {})
        if status != 409:
            raise AssertionError(f"{label}: hook-less hibernate answered {status}: {row}")
        if _vm_status(ctx, vm_id) != "running":
            raise AssertionError(f"{label}: refused hibernate changed {vm_id}")
        ctx.assert_proof(vm_id, st.tokens[vm_id])
        child = str(uuid.uuid4())
        st.created.add(child)
        status, row = _fork(ctx, vm_id, child)
        if status < 400:
            raise AssertionError(f"{label}: fork of a hook-less VM answered {status}: {row}")
        ctx.assert_proof(vm_id, st.tokens[vm_id])
        child_status, child_row = _api(ctx, "GET", f"/v1/vms/{child}")
        if child_status == 200:
            if _has_fix(st, 216, label, "replay of a failed fork child id"):
                status, row = _fork(ctx, vm_id, child)
                if not fork_replay_says_new_id(status, row):
                    raise AssertionError(f"{label} (NEEDS #216): replay of failed child {child} "
                                         f"answered {status}: {row}")
            _assert_clean_error(ctx, st, child, label)
        elif child_status == 404:
            st.created.discard(child)
        else:
            raise AssertionError(f"{label}: failed child {child}: {child_status} {child_row}")
    finally:
        _control(ctx, vm_id, hook=True)
    st.count("hook_required")


def _act_net_gate(ctx: Gate, st: PhaseState, rng: random.Random, label: str) -> None:
    vm_id = _pick_running(ctx, st, rng, label)
    if vm_id is None:
        return
    host, port = split_host_port(st.fx.net_probe)
    _, policy = _expect(ctx, "GET", f"/v1/vms/{vm_id}/egress-policy", None, {200}, label)
    _expect(ctx, "PUT", f"/v1/vms/{vm_id}/egress-policy", {
        "expected_revision": policy["revision"], "allowlist": [f"{host}:{port}"],
        "allow_existing": False,
    }, {200}, label)
    _control(ctx, vm_id, net_probe="")
    _control(ctx, vm_id, net_probe=st.fx.net_probe)
    _hibernate(ctx, st, vm_id)
    path = rng.choice(_paths(st))
    ok, out = _attach(ctx, st, vm_id, path)
    _assert_bound(st, vm_id, path, ok, out, label, require=True)
    _woke(ctx, st, vm_id, label)
    during = _exec_ok(ctx, vm_id, "cat /run/tarit-soak/wake-egress", "").strip()
    if during != "blocked":
        raise AssertionError(f"{label}: guest {vm_id} reached {host}:{port} before its repair "
                             f"was acknowledged ({during!r})")
    _exec_ok(ctx, vm_id, f"{REACH_FN}\nreach {host} {port} >/dev/null 2>&1 && echo EGRESS_REACHED",
             "EGRESS_REACHED")
    wake_addr = _exec_ok(ctx, vm_id, "cat /run/tarit-soak/wake-addr", "").strip()
    now_addr = _exec_ok(ctx, vm_id, f"{REACH_FN}\nguest_addr", "").strip()
    if not wake_addr or wake_addr != now_addr:
        raise AssertionError(f"{label}: guest address during repair ({wake_addr!r}) differs from "
                             f"after wake ({now_addr!r}); the egress check proved nothing")
    _control(ctx, vm_id, net_probe="")
    st.count("net_gate")


ACTIONS = {
    "wake_via_path": (_act_wake_via_path, 3, None),
    "wake_disconnect": (_act_wake_disconnect, 3, "fix219"),
    "wake_failure": (_act_wake_failure, 1, None),
    "concurrent_attach": (_act_concurrent_attach, 2, None),
    "fork_churn": (_act_fork_churn, 3, None),
    "restore_churn": (_act_restore_churn, 2, None),
    "delete_while_queued": (_act_delete_while_queued, 2, None),
    "hook_required": (_act_hook_required, 1, "required_hook"),
    "net_gate": (_act_net_gate, 1, "net"),
}


# --------------------------------------------------------------------------
# Capacity probe
# --------------------------------------------------------------------------

def _capacity_probe(ctx: Gate, st: PhaseState, label: str) -> None:
    """Fill every slot but one, wake into the last slot, and require one more
    create to be refused. A leaked reservation makes a filler or the wake fail."""
    sleeper = next((vm for vm in st.pool if ctx.vms[vm].status == "hibernated"), None)
    resident = _resident(ctx)
    free = ctx.max_vms - resident
    assert free >= 0, (label, resident, ctx.max_vms)
    fillers: List[str] = []
    try:
        fill = free - 1 if sleeper is not None else free
        for index in range(max(fill, 0)):
            status, row = _api(ctx, "POST", "/v1/vms", {"memory_mib": MEMORY_MIB, "vcpus": VCPUS})
            if status != 201:
                raise AssertionError(
                    f"{label}: capacity leak: create {index + 1} of {fill} free slots answered "
                    f"{status}: {row} (TARIT_MAX_VMS={ctx.max_vms}, resident={resident}; "
                    "check TARIT_MAX_VCPUS/TARIT_MAX_MEMORY_MIB cover it)")
            fillers.append(row["id"])
            st.created.add(row["id"])
        if sleeper is not None and free >= 1:
            ok, out = _attach(ctx, st, sleeper, "exec")
            _assert_bound(st, sleeper, "exec", ok, out, f"{label} last-slot wake", require=True)
            _woke(ctx, st, sleeper, f"{label} last-slot wake")
        status, row = _api(ctx, "POST", "/v1/vms", {"memory_mib": MEMORY_MIB, "vcpus": VCPUS})
        if status == 201:
            fillers.append(row["id"])
            st.created.add(row["id"])
            raise AssertionError(f"{label}: a create beyond TARIT_MAX_VMS={ctx.max_vms} was "
                                 "admitted; --max-vms must equal TARIT_MAX_VMS")
        if status != 429:
            raise AssertionError(f"{label}: create at capacity answered {status}: {row}")
    finally:
        # A filler whose delete fails stays in st.created, so check() reports
        # it and teardown retries it.
        for vm_id in fillers:
            status, _ = _api(ctx, "DELETE", f"/v1/vms/{vm_id}", None, 300)
            if status == 204:
                st.created.discard(vm_id)
    st.count("capacity_probe")


# --------------------------------------------------------------------------
# Phase interface
# --------------------------------------------------------------------------

def setup(ctx: Gate) -> None:
    fx = getattr(ctx, "soak_fixtures", None)
    if fx is None:
        fx = Fixtures.from_env()
    elif isinstance(fx, dict):
        fx = Fixtures(**fx)
    missing = REQUIRES - fx.available()
    if missing:
        raise AssertionError(f"{PHASE}: missing fixtures {sorted(missing)}")
    st = PhaseState(fx=fx, run_tag=os.urandom(3).hex())
    ctx.wake_fork_churn_state = st
    free = _free(ctx)
    if free < fx.pool_size + 3:
        raise AssertionError(f"{PHASE}: needs {fx.pool_size + 3} free VM slots, has {free} "
                             f"(--max-vms {ctx.max_vms})")
    if "ssh" in fx.available():
        with open(str(fx.ssh_key) + ".pub", encoding="utf-8") as handle:
            public_key = handle.read().strip()
        status, row = _expect(ctx, "POST", "/v1/ssh-keys", {"public_key": public_key},
                              {200, 201, 409}, "register ssh key")
        if status in (200, 201) and isinstance(row, dict) and row.get("id"):
            st.ssh_key_id = str(row["id"])
    _log(f"run={st.run_tag} fixtures={sorted(fx.available())} pool={fx.pool_size} "
         f"max_vms={ctx.max_vms}")
    for number, fix in sorted(PENDING_FIXES.items()):
        if number not in fx.fixes:
            _log(f"SKIP the parts that need #{number} ({fix}): not declared; set "
                 f"TARIT_SOAK_WITH_FIXES / --with-fix {number} on a build that has it")
    _refill_pool(ctx, st)
    # Mid-wake proofs rely on finding a VM's VMM by its id; make sure that
    # works here rather than letting those proofs pass vacuously.
    probe = st.pool[0]
    if not _vmm_pids_for(ctx, st, probe):
        raise AssertionError(f"{PHASE}: cannot find the VMM process of running VM {probe} "
                             f"(run as root on the host; --vmm must be taritd's VMM)")


def step(ctx: Gate, rng: random.Random) -> None:
    st = _state(ctx)
    st.step += 1
    _refill_pool(ctx, st)
    available = st.fx.available()
    weights = {name: weight for name, (_, weight, needs) in ACTIONS.items()
               if needs is None or needs in available}
    action = weighted_choice(rng, weights)
    label = f"{PHASE} step={st.step} action={action}"
    _log(f"{label} pool={{{', '.join(f'{vm[:8]}:{ctx.vms[vm].status}' for vm in st.pool)}}}")
    ACTIONS[action][0](ctx, st, rng, label)


def check(ctx: Gate) -> None:
    st = _state(ctx)
    label = f"{PHASE} check step={st.step}"
    _, listed = _expect(ctx, "GET", "/v1/vms", None, {200}, label)
    api = {row["id"]: row for row in listed}
    for vm_id in st.created:
        row = api.get(vm_id)
        if vm_id in ctx.vms:
            status = ctx.vms[vm_id].status
            if status not in ("running", "hibernated"):
                raise AssertionError(f"{label}: VM {vm_id} modelled as {status}")
            if row is None or row["status"] != status:
                raise AssertionError(f"{label}: VM {vm_id} modelled {status}, API {row}")
            if status == "running":
                ctx.assert_proof(vm_id, st.tokens[vm_id])
        elif row is not None:
            raise AssertionError(f"{label}: VM {vm_id} is left as {row['status']} outside the model")
    for vm_id in sorted(st.retired):
        if vm_id not in ctx.vms:
            _expect(ctx, "GET", f"/v1/vms/{vm_id}", None, {404}, label)
            st.created.discard(vm_id)
    st.retired.clear()
    ctx.assert_invariants(label)
    every = max(1, st.fx.capacity_every)
    if st.probe_capacity or st.step % every == 0:
        _capacity_probe(ctx, st, label)
        st.probe_capacity = False
        ctx.assert_invariants(f"{label} after capacity probe")


def teardown(ctx: Gate) -> None:
    st = getattr(ctx, "wake_fork_churn_state", None)
    if st is None:
        return
    errors: List[str] = []

    def attempt(what: str, action) -> None:
        try:
            action()
        except Exception as error:  # keep cleaning; report everything at the end
            errors.append(f"{what}: {error}")

    for vm_id in list(st.shares):
        attempt(f"revoke share of {vm_id}", lambda vm_id=vm_id: _revoke_share(ctx, st, vm_id))
    for vm_id in sorted(st.created):
        def remove(vm_id=vm_id):
            status, row = _api(ctx, "DELETE", f"/v1/vms/{vm_id}", None, 300)
            if status not in (204, 404):
                raise AssertionError(f"DELETE answered {status}: {row}")
            if vm_id in ctx.vms:
                del ctx.vms[vm_id]
                ctx.deleted.add(vm_id)
            status, row = _api(ctx, "GET", f"/v1/vms/{vm_id}")
            if status != 404:
                raise AssertionError(f"still present after delete: {status} {row}")
        attempt(f"delete {vm_id}", remove)
    st.pool.clear()
    for snapshot_id in sorted(st.snapshots):
        attempt(f"delete snapshot {snapshot_id}",
                lambda snapshot_id=snapshot_id: _drop_snapshot(ctx, st, snapshot_id, "teardown",
                                                               {204, 404}))
    if st.ssh_key_id:
        attempt("delete ssh key", lambda: _expect(
            ctx, "DELETE", f"/v1/ssh-keys/{st.ssh_key_id}", None, {200, 204, 404}, "teardown"))
    for vm_id in sorted(st.created):
        attempt(f"VMM of {vm_id}", lambda vm_id=vm_id: _no_vmm_left(ctx, st, vm_id, "teardown"))
    attempt("invariants", lambda: ctx.assert_invariants(f"{PHASE} teardown"))
    _log(f"stats {json.dumps(st.stats, sort_keys=True)}")
    del ctx.wake_fork_churn_state
    if errors:
        raise AssertionError(f"{PHASE} teardown: " + " | ".join(errors))


def _no_vmm_left(ctx: Gate, st: PhaseState, vm_id: str, label: str = "",
                 timeout: float = 30.0) -> None:
    """Bounded wait for every VMM process of ``vm_id`` to exit."""
    deadline = time.monotonic() + timeout
    while _vmm_pids_for(ctx, st, vm_id):
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: VMM processes remain after {timeout:.0f}s: "
                                 f"{sorted(_vmm_pids_for(ctx, st, vm_id))}")
        time.sleep(0.1)


# --------------------------------------------------------------------------
# Standalone runner: drives an already running taritd; starts nothing.
# --------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--api-key", required=True)
    parser.add_argument("--database", required=True)
    parser.add_argument("--vmm", required=True)
    parser.add_argument("--jail-uid-base", type=int, required=True)
    parser.add_argument("--jail-uid-count", type=int, required=True)
    parser.add_argument("--max-vms", type=int, default=6)
    parser.add_argument("--max-snapshots", type=int, default=8)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--seeds", default=None,
                        help="comma list (as e2e_lifecycle_state_machine.sh passes); one run each")
    parser.add_argument("--steps", type=int, default=20)
    parser.add_argument("--ssh-port", type=int, default=None)
    parser.add_argument("--ssh-key", default=None)
    parser.add_argument("--ssh-host", default="127.0.0.1")
    parser.add_argument("--share-url", default=None)
    parser.add_argument("--share-domain", default=None)
    parser.add_argument("--net", action="store_true")
    parser.add_argument("--net-probe", default="1.1.1.1:443")
    parser.add_argument("--required-hook", action="store_true")
    parser.add_argument("--repair-delay", type=int, default=2)
    parser.add_argument("--pool-size", type=int, default=2)
    parser.add_argument("--capacity-every", type=int, default=5)
    parser.add_argument("--with-fix", action="append", default=[], metavar="N",
                        help="taritd carries pending fix #N (216, 219); runs the sub-parts "
                             "that need it (default: $TARIT_SOAK_WITH_FIXES)")
    args = parser.parse_args(argv)
    if args.seed is not None:
        seeds = [args.seed]
    elif args.seeds:
        seeds = [int(value) for value in args.seeds.split(",") if value]
    else:
        seeds = [7]
    fixtures = Fixtures(
        ssh_port=args.ssh_port, ssh_key=args.ssh_key, ssh_host=args.ssh_host,
        share_url=args.share_url, share_domain=args.share_domain, net=args.net,
        net_probe=args.net_probe, required_hook=args.required_hook,
        repair_delay_s=args.repair_delay, pool_size=args.pool_size,
        capacity_every=args.capacity_every,
        fixes=parse_fixes(",".join(args.with_fix)
                          or os.environ.get("TARIT_SOAK_WITH_FIXES", "")),
    )
    for seed in seeds:
        ctx = Gate(args.base_url, args.api_key, args.database, args.vmm,
                   args.jail_uid_base, args.jail_uid_count, args.max_vms, args.max_snapshots)
        ctx.soak_fixtures = fixtures
        rng = random.Random(seed)
        failure: Optional[BaseException] = None
        try:
            setup(ctx)
            for index in range(args.steps):
                step(ctx, rng)
                check(ctx)
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                teardown(ctx)
            except Exception as cleanup:
                if failure is None:
                    raise
                print(f"[{PHASE}] teardown after failure also failed: {cleanup}",
                      file=sys.stderr, flush=True)
        print(f"WAKE_FORK_CHURN_PASS seed={seed} steps={args.steps} "
              f"operations={ctx.operations}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
