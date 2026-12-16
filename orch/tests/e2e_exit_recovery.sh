#!/usr/bin/env bash
# Real-KVM check that a named egress exit fails closed across a taritd
# restart. A VM on an exit keeps calling a host while taritd is stopped and
# started again with VMs left running:
#
#   1. with an exit address that is not on the uplink, taritd refuses to
#      start, and the recovered VM sends nothing meanwhile;
#   2. with the exit removed from the configuration while the VM still uses
#      it, or renamed on the same address, taritd refuses to start, names
#      the VM, and the VM sends nothing;
#   3. with the exit configured again the VM runs on; moved to the default
#      exit, it leaves from the host's address, and taritd then starts
#      without the exit;
#   4. a hibernated VM on the exit does not hold taritd back, but cannot wake
#      while its exit is renamed or removed; with the name on another address
#      it wakes leaving from that address, and with the exit back, from it.
#
# What leaves the host is read on the uplink with tcpdump.
#
# Build first, as your own user (never under sudo):  make build
# Then, as root, from the repository root:
#
#   TARIT_KERNEL=guest-assets/vmlinux TARIT_ROOTFS=guest-assets/rootfs.ext4 \
#   TARIT_TEST_EXIT_ADDRESS=<a second IPv4 address already on the uplink> \
#     orch/tests/e2e_exit_recovery.sh
#
#   TARIT_TEST_UPLINK            the uplink, when the default route is not it
#   TARIT_TEST_UNSERVED_ADDRESS  an address not on the uplink (192.0.2.77)
#   E2E_EGRESS_HOST              a public HTTPS host the guest calls (example.com)
#   E2E_EGRESS_ADDRESS           optional fixed IPv4 address of a private test listener
#   TARIT_TEST_KEEP_DIR=1        keep the run directory, taritd log included
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TARITD="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
VMM="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
KERNEL="${TARIT_KERNEL:?set TARIT_KERNEL to a KVM guest kernel}"
ROOTFS="${TARIT_ROOTFS:?set TARIT_ROOTFS to an ext4 rootfs with the guest agent as init}"
AGENT="${TARIT_TEST_GUEST_AGENT_BIN-$ROOT/vmm/guest/agent/vmm-agent}"
EXIT="${TARIT_TEST_EXIT_ADDRESS:?set TARIT_TEST_EXIT_ADDRESS to a second address on the uplink}"
UNSERVED="${TARIT_TEST_UNSERVED_ADDRESS:-192.0.2.77}"
HOST="${E2E_EGRESS_HOST:-example.com}"
SOCKET_ROOT="${TARIT_TEST_SOCKET_ROOT:-/tmp}"
KEY="exit-recovery-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"

fail() { echo "FAIL: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "run as root: staging the rootfs, KVM, nftables and tcpdump need it"
for required in curl python3 setsid tcpdump ip nft timeout mount e2fsck; do
  command -v "$required" >/dev/null || fail "missing $required"
done
[ -x "$TARITD" ] && [ -x "$VMM" ] || fail "build first: make build"
UPLINK="${TARIT_TEST_UPLINK:-$(ip route show default | awk '{print $5; exit}')}"
[ -n "$UPLINK" ] || fail "no default route; set TARIT_TEST_UPLINK"
DEFAULT=$(ip -4 -o addr show dev "$UPLINK" | awk '{split($4, a, "/"); print a[1]; exit}')
ip -4 -o addr show dev "$UPLINK" | grep -qw "$EXIT" || fail "$EXIT is not an address of $UPLINK"
if ip -4 -o addr show dev "$UPLINK" | grep -qw "$UNSERVED"; then
  fail "$UNSERVED is an address of $UPLINK; pick one that is not"
fi

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
BASE="http://127.0.0.1:$PORT"
DIR=$(mktemp -d "$SOCKET_ROOT/tarit-exit-recovery.XXXXXX")
chmod 700 "$DIR"
mkdir -m 700 "$DIR/sockets"
TARITD_PID=""
VM=""
PASSED=0
FAILED=0

check() {
  if [ "$1" = ok ]; then
    PASSED=$((PASSED + 1)); echo "  ok   $2"
  else
    FAILED=$((FAILED + 1)); echo "  FAIL $2: ${3:-}"
  fi
}

stop_taritd() {
  [ -n "$TARITD_PID" ] || return 0
  kill -TERM -- "-$TARITD_PID" 2>/dev/null || true
  for _ in $(seq 1 150); do kill -0 "$TARITD_PID" 2>/dev/null || break; sleep 0.1; done
  kill -KILL -- "-$TARITD_PID" 2>/dev/null || true
  wait "$TARITD_PID" 2>/dev/null || true
  TARITD_PID=""
}

# start_taritd EXITS: 0 once healthy, 1 if it exits first.
start_taritd() {
  local env=(
    "TARIT_API_KEY=$KEY" "TARIT_LISTEN=127.0.0.1:$PORT" "TARIT_VMM_BIN=$VMM"
    "TARIT_KERNEL=$KERNEL" "TARIT_ROOTFS=$DIR/rootfs.ext4" "TARIT_ROOTFS_READONLY=0"
    "TARIT_ENABLE_NET=1" "TARIT_UPLINK=$UPLINK" "TARIT_SOCKET_DIR=$DIR/sockets"
    "TARIT_DB=$DIR/taritd.db" "TARIT_IMAGES_DIR=$DIR/images" "TARIT_CONFIG=$DIR/none.toml"
    "TARIT_WARM_POOL=0" "TARIT_MAX_VMS=4" "TARIT_PRODUCTION=0"
    # VMs outlive taritd, so the next start recovers them.
    "TARIT_REAP_ON_SHUTDOWN=false" "RUST_LOG=taritd=info"
  )
  [ -z "$1" ] || env+=("TARIT_EGRESS_EXITS=$1")
  echo "== start taritd (exits: ${1:-none})" >>"$DIR/taritd.log"
  setsid env "${env[@]}" "$TARITD" serve >>"$DIR/taritd.log" 2>&1 &
  TARITD_PID=$!
  for _ in $(seq 1 150); do
    if ! kill -0 "$TARITD_PID" 2>/dev/null; then
      wait "$TARITD_PID" 2>/dev/null || true
      TARITD_PID=""
      return 1
    fi
    curl -fsS --max-time 1 "$BASE/health" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  return 1
}

api() {
  local method=$1 path=$2 body=${3:-}
  curl -sS --max-time 190 -X "$method" -H "X-API-Key: $KEY" -H 'Content-Type: application/json' \
    ${body:+--data "$body"} -w '\n%{http_code}' "$BASE$path"
}
status_of() { tail -n1 <<<"$1"; }
body_of() { sed '$d' <<<"$1"; }
json() { python3 -c "import json, sys; print(eval(sys.argv[1], {}, {'d': json.load(sys.stdin)}))" "$1"; }

wait_status() {
  for _ in $(seq 1 150); do
    [ "$(body_of "$(api GET "/v1/vms/$VM")" | json "d.get('status')" 2>/dev/null)" = "$1" ] && return 0
    sleep 0.2
  done
  return 1
}

# Source addresses of SYNs to $1:443 leaving the uplink within $2 seconds.
syn_sources() {
  timeout "$2" tcpdump -n -l -i "$UPLINK" \
    "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and dst host $1 and dst port 443" 2>/dev/null |
    awk '{for (i = 1; i < NF; i++) if ($(i + 1) == ">") { split($i, a, "."); print a[1] "." a[2] "." a[3] "." a[4] }}' |
    sort -u | tr '\n' ' ' | sed 's/ $//' || true
}

cleanup() {
  local status=$?
  if [ -n "$VM" ]; then
    # Whatever state the run ended in, remove the VM with a taritd that reaps.
    [ -n "$TARITD_PID" ] || start_taritd "second=$EXIT" || start_taritd "" || true
    [ -z "$TARITD_PID" ] || api DELETE "/v1/vms/$VM" >/dev/null 2>&1 || true
  fi
  stop_taritd
  # A VMM this run left behind, if taritd could not remove it.
  pkill -KILL -f -- "$DIR/sockets" 2>/dev/null || true
  if [ "$status" -ne 0 ] || [ "$FAILED" -ne 0 ]; then
    echo "--- last lines of $DIR/taritd.log" >&2
    tail -60 "$DIR/taritd.log" >&2 || true
  fi
  if [ "${TARIT_TEST_KEEP_DIR:-0}" = 1 ]; then echo "kept $DIR" >&2; else rm -rf "$DIR"; fi
}
trap cleanup EXIT

echo "== stage rootfs"
cp --reflink=auto --sparse=always -- "$ROOTFS" "$DIR/rootfs.ext4"
if [ -n "$AGENT" ]; then
  mkdir -m 700 "$DIR/mnt"
  mount -o loop,rw "$DIR/rootfs.ext4" "$DIR/mnt"
  install -D -m 0755 "$AGENT" "$DIR/mnt/usr/sbin/vmm-agent"
  sync -f "$DIR/mnt/usr/sbin/vmm-agent"
  umount "$DIR/mnt"
  e2fsck -pf "$DIR/rootfs.ext4" >/dev/null || [ $? -le 1 ] || fail "staged rootfs did not pass e2fsck"
fi
chmod 0444 "$DIR/rootfs.ext4"

echo "== a VM on exit second ($EXIT) calls $HOST in a loop"
start_taritd "second=$EXIT" || fail "taritd did not start"
ADDRESS="${E2E_EGRESS_ADDRESS:-}"
DESTINATION="$HOST"
if [[ -n "$ADDRESS" ]]; then
  ADDRESS=$(python3 -c 'import ipaddress, sys; print(ipaddress.IPv4Address(sys.argv[1]))' "$ADDRESS")
  DESTINATION="$ADDRESS/32"
fi
created=$(api POST /v1/vms "{\"egress\":{\"allowlist\":[\"$DESTINATION:443\"]},\"egress_exit\":\"second\"}")
[ "$(status_of "$created")" = 201 ] || fail "create: $created"
VM=$(body_of "$created" | json "d['id']")
wait_status running || fail "the VM did not start"
[[ -n "$ADDRESS" ]] || ADDRESS=$(body_of "$(api GET "/v1/vms/$VM/egress-policy/resolved")" | json "d['rules'][0]['addresses'][0]")
start_probe_loop() {
  local loop started
  loop="rm -f /tmp/exit-drained /tmp/exit-stop; while [ ! -e /tmp/exit-stop ]; do curl -s -o /dev/null --max-time 3 --resolve $HOST:443:$ADDRESS https://$HOST/; sleep 1; done; touch /tmp/exit-drained"
  started=$(api POST "/v1/vms/$VM/exec" "$(python3 -c 'import json, sys; print(json.dumps({"command": sys.argv[1], "background": True}))' "$loop")")
  [ "$(status_of "$started")" = 200 ] || fail "start the loop: $started"
}
start_probe_loop
sources=$(syn_sources "$ADDRESS" 6)
[ "$sources" = "$EXIT" ] && check ok "its traffic leaves from the exit" || check fail "its traffic leaves from the exit" "$sources"

echo "== restart with exit second on an address the uplink does not have"
stop_taritd
if start_taritd "second=$UNSERVED"; then
  check fail "taritd refuses to start with an exit it cannot serve" "it started"
  stop_taritd
else
  check ok "taritd refuses to start with an exit it cannot serve"
fi
sources=$(syn_sources "$ADDRESS" 6)
[ -z "$sources" ] && check ok "and the recovered VM sends nothing meanwhile" ||
  check fail "and the recovered VM sends nothing meanwhile" "$sources"

echo "== restart with exit second removed from the configuration"
if start_taritd ""; then
  check fail "taritd refuses to start while a running VM uses a removed exit" "it started"
  stop_taritd
else
  check ok "taritd refuses to start while a running VM uses a removed exit"
fi
grep -q "VM $VM leaves from $EXIT, which no exit has" "$DIR/taritd.log" &&
  check ok "and names the VM" || check fail "and names the VM" "$(tail -3 "$DIR/taritd.log")"
sources=$(syn_sources "$ADDRESS" 6)
[ -z "$sources" ] && check ok "the VM sends nothing meanwhile" || check fail "the VM sends nothing meanwhile" "$sources"

echo "== restart with exit second renamed, on the same address"
# The address is still configured, but under a name the VM was never given.
if start_taritd "renamed=$EXIT"; then
  check fail "taritd refuses to start while a running VM names a renamed exit" "it started"
  stop_taritd
else
  check ok "taritd refuses to start while a running VM names a renamed exit"
fi
grep -q "VM $VM names exit \"second\", which is not configured" "$DIR/taritd.log" &&
  check ok "and names the VM and its exit" || check fail "and names the VM and its exit" "$(tail -3 "$DIR/taritd.log")"
sources=$(syn_sources "$ADDRESS" 6)
[ -z "$sources" ] && check ok "the VM sends nothing from the renamed address meanwhile" ||
  check fail "the VM sends nothing from the renamed address meanwhile" "$sources"

echo "== the exit configured again, the VM moved to the default, the exit removed"
start_taritd "second=$EXIT" || fail "taritd did not start with the exit back"
wait_status running && check ok "the VM is recovered, still running" || check fail "the VM is recovered, still running"
sources=$(syn_sources "$ADDRESS" 6)
[ "$sources" = "$EXIT" ] && check ok "it leaves from the exit again" || check fail "it leaves from the exit again" "$sources"
# A SYN retry belongs to the original NAT flow. Wait for the last curl
# to exit before changing the route, then check fresh connections.
drained=$(api POST "/v1/vms/$VM/exec" '{"command":"touch /tmp/exit-stop; for i in 1 2 3 4 5 6; do test -e /tmp/exit-drained && exit 0; sleep 1; done; exit 1","timeout_ms":8000}')
[[ "$(status_of "$drained")" == 200 && "$(body_of "$drained" | json "d.get('exit_code')")" == 0 ]] ||
  fail "the old probe loop did not drain: $drained"
put=$(api PUT "/v1/vms/$VM/egress-exit" '{"exit":null}')
[ "$(status_of "$put")" = 200 ] && check ok "it is moved to the default while running" ||
  check fail "it is moved to the default while running" "$put"
stop_taritd
start_taritd "" && check ok "taritd starts without the exit once no running VM uses it" ||
  check fail "taritd starts without the exit once no running VM uses it" "$(tail -3 "$DIR/taritd.log")"
[ -n "$TARITD_PID" ] || start_taritd "second=$EXIT" || fail "taritd did not start"
wait_status running && check ok "the VM keeps running" || check fail "the VM keeps running"
start_probe_loop
sources=$(syn_sources "$ADDRESS" 8)
[ "$sources" = "$DEFAULT" ] && check ok "and leaves from the host's default address" ||
  check fail "and leaves from the host's default address" "$sources"

deleted=$(api DELETE "/v1/vms/$VM")
[ "$(status_of "$deleted")" = 204 ] && VM=""

echo "== a hibernated VM on exit second across exit changes"
stop_taritd
start_taritd "second=$EXIT" || fail "taritd did not start with the exit"
created=$(api POST /v1/vms "{\"egress\":{\"allowlist\":[\"$DESTINATION:443\"]},\"egress_exit\":\"second\"}")
[ "$(status_of "$created")" = 201 ] || fail "create: $created"
VM=$(body_of "$created" | json "d['id']")
wait_status running || fail "the VM did not start"
hibernated=$(api POST "/v1/vms/$VM/hibernate" '{}')
[ "$(status_of "$hibernated")" = 200 ] && wait_status hibernated && check ok "it hibernates" ||
  check fail "it hibernates" "$hibernated"
probe="curl -s -o /dev/null --max-time 3 --resolve $HOST:443:$ADDRESS https://$HOST/; true"
wake() { api POST "/v1/vms/$VM/exec" "$(python3 -c 'import json, sys; print(json.dumps({"command": sys.argv[1]}))' "$probe")"; }
# wake_sources: the exec status, then the source addresses seen while it runs.
wake_sources() {
  local out
  out=$( { timeout 10 tcpdump -n -l -i "$UPLINK" \
      "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and dst host $ADDRESS and dst port 443" 2>/dev/null |
      awk '{for (i = 1; i < NF; i++) if ($(i + 1) == ">") { split($i, a, "."); print a[1] "." a[2] "." a[3] "." a[4] }}' |
      sort -u | tr '\n' ' ' > "$DIR/syns"; } & sleep 1.5; status_of "$(wake)"; wait)
  echo "$out $(sed 's/ $//' "$DIR/syns")"
}
for change in "renamed=$EXIT" ""; do
  stop_taritd
  start_taritd "$change" && check ok "taritd starts with exits '${change:-none}' while only a hibernated VM names second" ||
    check fail "taritd starts with exits '${change:-none}' while only a hibernated VM names second" "$(tail -3 "$DIR/taritd.log")"
  [ -n "$TARITD_PID" ] || start_taritd "second=$EXIT" || fail "taritd did not start"
  result=$(wake_sources)
  code=${result%% *}; sources=${result#* }; [ "$sources" = "$result" ] && sources=""
  [ "$code" != 200 ] && check ok "a wake is refused while its exit is not configured ($code)" ||
    check fail "a wake is refused while its exit is not configured" "$result"
  [ -z "${sources// /}" ] && check ok "and nothing leaves meanwhile" || check fail "and nothing leaves meanwhile" "$sources"
  st=$(body_of "$(api GET "/v1/vms/$VM")" | json "d.get('status')")
  [ "$st" = hibernated ] && check ok "the VM stays hibernated, not broken" || check fail "the VM stays hibernated, not broken" "$st"
done
stop_taritd
start_taritd "second=$DEFAULT" || fail "taritd did not start with second on the default address"
result=$(wake_sources)
[ "${result%% *}" = 200 ] && check ok "with the name on another address it wakes" || check fail "with the name on another address it wakes" "$result"
[ "${result#* }" = "$DEFAULT" ] && check ok "and leaves from the address the name has now" ||
  check fail "and leaves from the address the name has now" "$result"
hibernated=$(api POST "/v1/vms/$VM/hibernate" '{}')
wait_status hibernated || check fail "it hibernates again" "$hibernated"
stop_taritd
start_taritd "second=$EXIT" || fail "taritd did not start with the exit back"
result=$(wake_sources)
[ "${result%% *}" = 200 ] && [ "${result#* }" = "$EXIT" ] && check ok "with the exit back it wakes leaving from the exit" ||
  check fail "with the exit back it wakes leaving from the exit" "$result"
deleted=$(api DELETE "/v1/vms/$VM")
[ "$(status_of "$deleted")" = 204 ] && VM=""

if [ "$FAILED" -eq 0 ]; then
  echo "EXIT_RECOVERY_PASS checks=$PASSED"
else
  echo "EXIT_RECOVERY_FAIL $FAILED of $((PASSED + FAILED)) checks failed"
  exit 1
fi
