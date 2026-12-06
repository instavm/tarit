#!/usr/bin/env bash
# Real-KVM check that taritd killed at any step of a fork or of a secret
# binding change comes back to a state that is true: VMs keep running, a
# child either exists whole or not at all, no VMM process or NAT rule
# outlives its VM, and a binding is the old one or the new one, never served
# before it was stored.
#
# Only taritd is killed (SIGKILL), not its VMMs, as when the daemon crashes.
#
# Build first, as your own user (never under sudo):
#   (cd orch && cargo build --release -p taritd --features test-failpoints)
# Then, as root, from the repository root:
#
#   TARITD_BIN=<that taritd> TARIT_KERNEL=... TARIT_ROOTFS=... \
#   TARIT_TEST_EXIT_ADDRESS=<a second IPv4 address already on the uplink> \
#     orch/tests/e2e_crash_points.sh
#
#   E2E_ECHO_URL   an HTTPS URL answering with the request's headers (https://httpbin.org/headers)
#   TARIT_TEST_KEEP_DIR=1   keep the run directory, taritd log included
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TARITD="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
VMM="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
KERNEL="${TARIT_KERNEL:?set TARIT_KERNEL to a KVM guest kernel}"
ROOTFS="${TARIT_ROOTFS:?set TARIT_ROOTFS to an ext4 rootfs with the guest agent as init}"
AGENT="${TARIT_TEST_GUEST_AGENT_BIN-$ROOT/vmm/guest/agent/vmm-agent}"
EXIT="${TARIT_TEST_EXIT_ADDRESS:?set TARIT_TEST_EXIT_ADDRESS to a second address on the uplink}"
ECHO_URL="${E2E_ECHO_URL:-https://httpbin.org/headers}"
ECHO_HOST=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.urlsplit(sys.argv[1]).hostname)' "$ECHO_URL")
SOCKET_ROOT="${TARIT_TEST_SOCKET_ROOT:-/tmp}"
KEY="crash-points-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
# after_localize and after_bind are on the cross-node path only.
PHASES="${E2E_FORK_PHASES:-after_claim after_snapshot after_child after_inherit after_commit}"

fail() { echo "FAIL: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || fail "run as root"
[ -x "$TARITD" ] && [ -x "$VMM" ] || fail "build first"
UPLINK="${TARIT_TEST_UPLINK:-$(ip route show default | awk '{print $5; exit}')}"
ip -4 -o addr show dev "$UPLINK" | grep -qw "$EXIT" || fail "$EXIT is not an address of $UPLINK"

PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
BASE="http://127.0.0.1:$PORT"
DIR=$(mktemp -d "$SOCKET_ROOT/tarit-crash-points.XXXXXX")
chmod 700 "$DIR"
mkdir -m 700 "$DIR/sockets"
(umask 077 && head -c 32 /dev/urandom >"$DIR/secrets.key")
TARITD_PID=""
PASSED=0
FAILED=0

check() {
  if [ "$1" = ok ]; then PASSED=$((PASSED + 1)); echo "  ok   $2"; else FAILED=$((FAILED + 1)); echo "  FAIL $2: ${3:-}"; fi
}

stop_taritd() {
  [ -n "$TARITD_PID" ] || return 0
  kill -TERM "$TARITD_PID" 2>/dev/null || true
  for _ in $(seq 1 150); do kill -0 "$TARITD_PID" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$TARITD_PID" 2>/dev/null || true
  wait "$TARITD_PID" 2>/dev/null || true
  TARITD_PID=""
}

crash_taritd() {
  kill -KILL "$TARITD_PID" 2>/dev/null || true
  wait "$TARITD_PID" 2>/dev/null || true
  TARITD_PID=""
}

# start_taritd [extra env...]: 0 once healthy.
start_taritd() {
  local env=(
    "TARIT_API_KEY=$KEY" "TARIT_LISTEN=127.0.0.1:$PORT" "TARIT_VMM_BIN=$VMM"
    "TARIT_KERNEL=$KERNEL" "TARIT_ROOTFS=$DIR/rootfs.ext4" "TARIT_ROOTFS_READONLY=0"
    "TARIT_ENABLE_NET=1" "TARIT_UPLINK=$UPLINK" "TARIT_SOCKET_DIR=$DIR/sockets"
    "TARIT_DB=$DIR/taritd.db" "TARIT_IMAGES_DIR=$DIR/images" "TARIT_CONFIG=$DIR/none.toml"
    "TARIT_WARM_POOL=0" "TARIT_MAX_VMS=8" "TARIT_PRODUCTION=0" "TARIT_EGRESS_EXITS=second=$EXIT"
    "TARIT_SECRETS_KEY_FILE=$DIR/secrets.key" "TARIT_REAP_ON_SHUTDOWN=false" "RUST_LOG=taritd=info"
  )
  echo "== start taritd $*" >>"$DIR/taritd.log"
  setsid env "${env[@]}" "$@" "$TARITD" serve >>"$DIR/taritd.log" 2>&1 &
  TARITD_PID=$!
  for _ in $(seq 1 150); do
    kill -0 "$TARITD_PID" 2>/dev/null || { TARITD_PID=""; return 1; }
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
exec_in() { api POST "/v1/vms/$1/exec" "$(python3 -c 'import json, sys; print(json.dumps({"command": sys.argv[1], "timeout_ms": 20000}))' "$2")"; }
vm_status() {
  local out
  out=$(api GET "/v1/vms/$1")
  case "$(status_of "$out")" in
    200) body_of "$out" | json "d.get('status')" ;;
    404) echo gone ;;
    *) echo "http-$(status_of "$out"):$(body_of "$out" | head -c 200)" ;;
  esac
}
# What a VM inherits from its source, as one line to compare.
settings() {
  local vm=$1
  printf 'exit=%s policy=%s secrets=%s idle=%s' \
    "$(body_of "$(api GET "/v1/vms/$vm/egress-exit")" | json "d.get('exit')")" \
    "$(body_of "$(api GET "/v1/vms/$vm/egress-policy")" | json "sorted(d.get('allowlist', []))")" \
    "$(body_of "$(api GET "/v1/vms/$vm/secrets")" | json "sorted(d.get('secrets', []))")" \
    "$(body_of "$(api GET "/v1/vms/$vm/idle-policy")" | json "d.get('idle_timeout_secs')")"
}
guest_ip() { body_of "$(exec_in "$1" "ip -4 -o addr show dev eth0 | awk '{split(\$4, a, \"/\"); print a[1]}'")" | json "d.get('stdout', '').strip()"; }
nat_of() { nft list chain ip taritd_nat post 2>/dev/null | grep "saddr $1 " | sed 's/^[[:space:]]*//;s/ comment.*//'; }
wait_running() {
  for _ in $(seq 1 150); do [ "$(vm_status "$1")" = running ] && return 0; sleep 0.2; done
  return 1
}

# The whole node's state, as facts: the VMs taritd lists, the VMM processes
# alive, and the SNAT rules installed.
listed_vms() { body_of "$(api GET /v1/vms)" | json "' '.join(sorted(v['id'] + ':' + v['status'] for v in d))"; }
vmm_count() { pgrep -fc -- "$VMM .*$DIR/sockets" 2>/dev/null || pgrep -fc -- "$DIR/sockets" 2>/dev/null || echo 0; }
snat_lines() { nft list chain ip taritd_nat post 2>/dev/null | grep -c "saddr" || true; }

# Every listed VM is running, one VMM each, one NAT rule each.
consistent() {
  local what=$1 listed vmms rules
  listed=$(listed_vms)
  vmms=$(vmm_count)
  rules=$(snat_lines)
  local count running
  count=$(wc -w <<<"$listed")
  running=$(tr ' ' '\n' <<<"$listed" | grep -c ':running$' || true)
  [ "$count" = "$running" ] && check ok "$what: every listed VM is running" || check fail "$what: every listed VM is running" "$listed"
  [ "$vmms" = "$count" ] && check ok "$what: one VMM process per VM ($vmms)" || check fail "$what: one VMM process per VM" "vmms=$vmms vms=$count"
  [ "$rules" = "$count" ] && check ok "$what: one NAT rule per VM ($rules)" || check fail "$what: one NAT rule per VM" "rules=$rules vms=$count"
}

cleanup() {
  local status=$?
  [ -n "$TARITD_PID" ] || start_taritd >/dev/null 2>&1 || true
  if [ -n "$TARITD_PID" ]; then
    for vm in $(body_of "$(api GET /v1/vms)" | json "' '.join(v['id'] for v in d)" 2>/dev/null); do
      api DELETE "/v1/vms/$vm" >/dev/null 2>&1 || true
    done
  fi
  stop_taritd
  pkill -KILL -f -- "$DIR/sockets" 2>/dev/null || true
  if [ "$status" -ne 0 ] || [ "$FAILED" -ne 0 ]; then tail -60 "$DIR/taritd.log" >&2 || true; fi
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

start_taritd || fail "taritd did not start"
created=$(api POST /v1/vms "{\"egress\":{\"allowlist\":[\"$ECHO_HOST:443\"]},\"egress_exit\":\"second\"}")
[ "$(status_of "$created")" = 201 ] || fail "create: $created"
SOURCE=$(body_of "$created" | json "d['id']")
wait_running "$SOURCE" || fail "the source did not start"
exec_in "$SOURCE" "echo marker-\$(hostname) > /root/marker && sync" >/dev/null
api PUT "/v1/vms/$SOURCE/idle-policy" '{"idle_timeout_secs":3600}' >/dev/null
for name in crash-a crash-b; do
  put=$(api PUT "/v1/secrets/$name" "{\"value\":\"tarit-$name-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')\",\"hosts\":[\"$name.example.com\"]}")
  [ "$(status_of "$put")" = 200 ] || fail "store $name: $put"
done
bound=$(api PUT "/v1/vms/$SOURCE/secrets" '{"secrets":["crash-a"]}')
[ "$(status_of "$bound")" = 200 ] || fail "bind crash-a: $bound"
echo "   source settings: $(settings "$SOURCE")"
stop_taritd

for phase in $PHASES; do
  echo "== taritd killed during a fork, at $phase"
  start_taritd "TARIT_TEST_FORK_PAUSE_PHASE=$phase" "TARIT_TEST_FORK_PAUSE_MS=120000" || fail "taritd did not start"
  child=$(python3 -c 'import uuid; print(uuid.uuid4())')
  ( api POST "/v1/vms/$SOURCE/fork" "{\"id\":\"$child\"}" >"$DIR/fork-$phase.out" 2>&1 || true ) &
  forker=$!
  paused=no
  for _ in $(seq 1 300); do
    grep -q "test fork paused at phase.*phase=\"\\?$phase" "$DIR/taritd.log" 2>/dev/null && { paused=yes; break; }
    grep -q "$child.*$phase\|$phase.*$child" "$DIR/taritd.log" 2>/dev/null && { paused=yes; break; }
    sleep 0.2
  done
  [ "$paused" = yes ] && check ok "the fork reached $phase" || check fail "the fork reached $phase" "$(tail -3 "$DIR/taritd.log")"
  crash_taritd
  wait "$forker" 2>/dev/null || true
  start_taritd || { check fail "taritd starts again after a crash at $phase" "$(tail -5 "$DIR/taritd.log")"; continue; }
  check ok "taritd starts again after a crash at $phase"
  sleep 3
  [ "$(vm_status "$SOURCE")" = running ] && check ok "the source still runs" || check fail "the source still runs" "$(vm_status "$SOURCE")"
  out=$(exec_in "$SOURCE" "cat /root/marker")
  [ "$(status_of "$out")" = 200 ] && check ok "and takes commands" || check fail "and takes commands" "$out"
  state=$(vm_status "$child")
  case "$state" in
    running)
      check ok "the child exists whole (running)"
      got=$(exec_in "$child" "cat /root/marker")
      [ "$(status_of "$got")" = 200 ] && check ok "and takes commands" || check fail "and takes commands" "$got"
      want=$(settings "$SOURCE"); got=$(settings "$child")
      [ "$got" = "$want" ] && check ok "with everything its source has ($got)" ||
        check fail "with everything its source has" "child: $got; source: $want"
      nat=$(nat_of "$(guest_ip "$child")")
      grep -q "snat to $EXIT" <<<"$nat" && check ok "and its traffic SNATed to the exit" ||
        check fail "and its traffic SNATed to the exit" "${nat:-no rule}"
      api DELETE "/v1/vms/$child" >/dev/null ;;
    gone) check ok "the child does not exist" ;;
    *) check fail "the child exists whole or not at all" "$state" ;;
  esac
  sleep 2
  consistent "after a crash at $phase"
  stop_taritd
done

echo "== taritd killed while a secret binding is being set up"
start_taritd || fail "taritd did not start"
held=$(exec_in "$SOURCE" "mkfifo /etc/hosts.tarit-tmp")
[ "$(status_of "$held")" = 200 ] || fail "hold setup open: $held"
( api PUT "/v1/vms/$SOURCE/secrets" '{"secrets":["crash-a","crash-b"]}' >"$DIR/bind.out" 2>&1 || true ) &
binder=$!
sleep 3
crash_taritd
wait "$binder" 2>/dev/null || true
start_taritd || fail "taritd did not start after a crash during the binding"
check ok "taritd starts again after a crash during a binding change"
exec_in "$SOURCE" "rm -f /etc/hosts.tarit-tmp" >/dev/null
stored=$(body_of "$(api GET "/v1/vms/$SOURCE/secrets")" | json "','.join(d.get('secrets', []))")
[ "$stored" = crash-a ] && check ok "the stored binding is the old one" || check fail "the stored binding is the old one" "$stored"
hosts=$(body_of "$(exec_in "$SOURCE" "cat /etc/hosts")" | json "d.get('stdout', '')")
grep -q "crash-b.example.com" <<<"$hosts" && check fail "the guest has no entry for the unbound secret's host" "$hosts" ||
  check ok "the guest has no entry for the unbound secret's host"
proxy=$(grep "crash-a.example.com" <<<"$hosts" | awk '{print $1}' | head -1)
if [ -n "$proxy" ]; then
  served=$(exec_in "$SOURCE" "curl -sk --max-time 5 -o /dev/null -w '%{http_code}' --resolve crash-b.example.com:443:$proxy https://crash-b.example.com/ || true")
  code=$(body_of "$served" | json "d.get('stdout', '').strip()")
  case "$code" in 000|"") check ok "the proxy does not serve the unbound secret's host" ;;
    *) check fail "the proxy does not serve the unbound secret's host" "$code" ;; esac
else
  check fail "the guest still has its proxy entry for the bound secret" "$hosts"
fi
again=$(api PUT "/v1/vms/$SOURCE/secrets" '{"secrets":["crash-a","crash-b"]}')
[ "$(status_of "$again")" = 200 ] && check ok "the same change applies once setup can run" || check fail "the same change applies once setup can run" "$again"
consistent "after a crash during a binding change"

if [ "$FAILED" -eq 0 ]; then
  echo "CRASH_POINTS_PASS checks=$PASSED"
else
  echo "CRASH_POINTS_FAIL $FAILED of $((PASSED + FAILED)) checks failed"
  exit 1
fi
