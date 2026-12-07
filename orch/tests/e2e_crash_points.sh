#!/usr/bin/env bash
# Real-KVM check that taritd killed at any step of a fork, of a secret
# binding change or of a create's setup comes back to a state that is true:
# VMs keep running, a child or a new VM either exists whole or not at all, no
# VMM process or NAT rule outlives its VM, and a binding is the old one or the
# new one, never served before it was stored.
#
# Only taritd is killed (SIGKILL), not its VMMs, as when the daemon crashes.
#
# Then, without a crash: a fork whose children cannot take their source's
# secrets fails and leaves no child; a restore under the id of a VM that died
# on an exit starts on the default; a guest that does not answer holds up no
# other VM's binding and its own setup ends at a deadline; and a binding
# removed while its VM sleeps, across a restart, is removed from the guest
# when it wakes.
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
#   E2E_FORK_PHASES   fork phases to crash at ("" for none)
#   E2E_STAGES        later stages to run: inherit create batch-create restore proxy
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
PHASES="${E2E_FORK_PHASES-after_claim after_snapshot after_child after_inherit after_commit}"
# Later stages, by name: inherit create batch-create restore proxy (default: all).
STAGES="${E2E_STAGES:-inherit create batch-create restore proxy}"
wants() { [[ " $STAGES " == *" $1 "* ]]; }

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

stop_taritd

# The VMM process of a VM, found by the VM's id on its command line.
vmm_pid_of() {
  local pid exe
  exe=$(readlink -f "$VMM")
  for pid in $(pgrep -f -- "$1"); do
    [ "$(readlink -f "/proc/$pid/exe" 2>/dev/null)" = "$exe" ] && { echo "$pid"; return 0; }
  done
  return 1
}
new_vms() { comm -13 <(tr ' ' '\n' <<<"$1" | sed 's/:.*//' | sort) <(tr ' ' '\n' <<<"$(listed_vms)" | sed 's/:.*//' | sort) | grep . || true; }
delete_vms() { for vm in "$@"; do api DELETE "/v1/vms/$vm" >/dev/null; done; }

if wants inherit; then
echo "== a fork whose children cannot take their source's secrets fails whole"
start_taritd "TARIT_TEST_FORK_INHERIT_FAIL=1" || fail "taritd did not start"
before=$(listed_vms)
for body in '{}' '{"count":3}'; do
  out=$(api POST "/v1/vms/$SOURCE/fork" "$body")
  code=$(status_of "$out")
  case "$code" in
    200|201)
      check fail "a fork $body whose children cannot take the secrets fails" "$code"
      delete_vms $(body_of "$out" | json "' '.join(v['id'] for v in d.get('vms', []))") ;;
    *) check ok "a fork $body whose children cannot take the secrets fails ($code)" ;;
  esac
  sleep 2
  left=$(new_vms "$before")
  [ -z "$left" ] && check ok "and leaves no child" || { check fail "and leaves no child" "$left"; delete_vms $left; }
done
[ "$(vm_status "$SOURCE")" = running ] && check ok "the source still runs" || check fail "the source still runs" "$(vm_status "$SOURCE")"
consistent "after forks whose children could not inherit"
stop_taritd
fi

if wants create; then
echo "== taritd killed while a create sets its VM up: the VM is whole or gone"
start_taritd "TARIT_TEST_CREATE_PAUSE_AFTER_BOOT_MS=60000" || fail "taritd did not start"
before=$(listed_vms)
( api POST /v1/vms '{"secrets":["crash-a"],"egress_exit":"second","labels":{"stage":"create"},"idle_timeout_secs":3600}' >"$DIR/create.out" 2>&1 || true ) &
creator=$!
paused=no
for _ in $(seq 1 300); do
  grep -q "test create paused after its VM was published" "$DIR/taritd.log" && { paused=yes; break; }
  sleep 0.2
done
[ "$paused" = yes ] && check ok "the create reached its setup" || check fail "the create reached its setup" "$(tail -3 "$DIR/taritd.log")"
crash_taritd
wait "$creator" 2>/dev/null || true
start_taritd || fail "taritd did not start after a crash during a create"
check ok "taritd starts again after a crash during a create"
sleep 5
made=$(new_vms "$before")
[ -z "$made" ] && check ok "the interrupted create left no VM"
for vm in $made; do
  got=$(settings "$vm")
  labels=$(body_of "$(api GET "/v1/vms/$vm/labels")" | json "d.get('labels', {}).get('stage')")
  case "$got/$labels" in
    "exit=second "*"secrets=['crash-a'] idle=3600/create") check ok "the VM it left has everything asked for ($got)" ;;
    *) check fail "the VM it left has everything asked for" "$got labels=$labels" ;;
  esac
done
delete_vms $made
sleep 2
consistent "after a crash during a create"
stop_taritd
fi

if wants batch-create; then
wait_setup_pause() {
  local from=$1 marker=$2
  for _ in $(seq 1 300); do
    grep -qF "$marker" < <(tail -n "+$from" "$DIR/taritd.log") && return 0
    sleep 0.2
  done
  return 1
}

echo "== a batch fork interrupted before inheritance removes its entire batch"
for body in '{"count":2}' '{"keep_snapshot":true}'; do
  start_taritd "TARIT_TEST_BATCH_FORK_PAUSE_MS=90000" || fail "taritd did not start"
  before=$(listed_vms)
  snapshots_before=$(body_of "$(api GET /v1/snapshots)" | json "sorted(v['snapshot_id'] for v in d)")
  log_from=$(($(wc -l <"$DIR/taritd.log") + 1))
  ( api POST "/v1/vms/$SOURCE/fork" "$body" >"$DIR/batch.out" 2>&1 || true ) &
  batch=$!
  wait_setup_pause "$log_from" "test batch fork paused before inheritance" ||
    fail "batch did not reach its setup pause"
  left=$(new_vms "$before")
  expected=1
  [ "$body" = '{"count":2}' ] && expected=2
  [ "$(wc -w <<<"$left")" -eq "$expected" ] ||
    fail "batch did not publish all of its children before restart"
  crash_taritd
  wait "$batch" 2>/dev/null || true
  start_taritd || fail "taritd did not recover interrupted batch"
  left=$(new_vms "$before")
  [ -z "$left" ] && check ok "no child from $body survived interrupted setup" ||
    check fail "no child from $body survived interrupted setup" "$left"
  [ "$(vm_status "$SOURCE")" = running ] &&
    check ok "the source still runs" || check fail "the source still runs"
  snapshots_after=$(body_of "$(api GET /v1/snapshots)" | json "sorted(v['snapshot_id'] for v in d)")
  [ "$snapshots_before" = "$snapshots_after" ] &&
    check ok "no capture from $body survived interrupted setup" ||
    check fail "no capture from $body survived interrupted setup" "before=$snapshots_before after=$snapshots_after"
  consistent "after interrupted batch $body"
  stop_taritd
done

echo "== a warm create with only an egress policy is rolled back on restart"
start_taritd "TARIT_WARM_POOL=1" "TARIT_WARM_POOL_TARGET=1" "TARIT_ROOTFS_READONLY=1" \
  "TARIT_TEST_CREATE_PAUSE_AFTER_BOOT_MS=90000" || fail "taritd did not start"
# /health does not wait for the warm pool's first restore. The only
# configured class in this fixture is the default API size (1 vCPU/256 MiB).
warm_ready=no
for _ in $(seq 1 300); do
  if curl -fsS --max-time 2 -H "X-API-Key: $KEY" "$BASE/metrics" |
    awk '/^taritd_warm_pool_depth\{class="1vcpu_256mib_/ && $2 >= 1 {ready=1} END {exit !ready}'; then
    warm_ready=yes
    break
  fi
  sleep 0.2
done
[ "$warm_ready" = yes ] || fail "the default warm class did not fill"
before=$(listed_vms)
log_from=$(($(wc -l <"$DIR/taritd.log") + 1))
( api POST /v1/vms '{"egress":{"allowlist":["192.0.2.10:443"]}}' >"$DIR/warm-create.out" 2>&1 || true ) &
creator=$!
wait_setup_pause "$log_from" "test create paused after its VM was published" ||
  fail "warm create did not reach its setup pause"
left=$(new_vms "$before")
[ "$(wc -w <<<"$left")" -eq 1 ] || fail "warm create did not publish precisely one VM"
path=$(body_of "$(api GET "/v1/vms/$left")" | json "d.get('startup_path')")
[ "$path" = warm ] || fail "expected the actual warm path, got $path"
crash_taritd
wait "$creator" 2>/dev/null || true
start_taritd || fail "taritd did not recover interrupted warm create"
[ "$(vm_status "$left")" = gone ] && check ok "interrupted warm VM was removed" ||
  check fail "interrupted warm VM was removed" "$(vm_status "$left")"
consistent "after interrupted warm create"

# The same requested policy must be durable on a completed create.
created=$(api POST /v1/vms '{"egress":{"allowlist":["192.0.2.10:443"]}}')
[ "$(status_of "$created")" = 201 ] || fail "egress-only create failed: $created"
made=$(body_of "$created" | json "d['id']")
allowlist=$(body_of "$(api GET "/v1/vms/$made/egress-policy")" | json "d.get('allowlist')")
[ "$allowlist" = "['192.0.2.10:443/tcp']" ] &&
  check ok "completed create has its egress policy" ||
  check fail "completed create has its egress policy" "$allowlist"
delete_vms "$made"
stop_taritd
fi

if wants restore; then
echo "== a restore under a dead VM's id starts on the default exit"
start_taritd || fail "taritd did not start"
plain=$(api POST /v1/vms '{}')
PLAIN=$(body_of "$plain" | json "d['id']")
wait_running "$PLAIN" || fail "a VM without an exit did not start"
snap=$(api POST "/v1/vms/$PLAIN/snapshot" '{}')
SNAP=$(body_of "$snap" | json "d.get('snapshot_id')")
case "$(status_of "$snap")" in 200|201) ;; *) fail "snapshot: $snap" ;; esac
dying=$(api POST /v1/vms '{"egress_exit":"second"}')
DYING=$(body_of "$dying" | json "d['id']")
wait_running "$DYING" || fail "a VM on the exit did not start"
# Its VMM dies while taritd runs, so the exit reconciler is the path that
# ends it. An id is reusable only once the stopped VM's row is pruned, so the
# row is aged while taritd is down and the first prune after a start removes it.
pid=$(vmm_pid_of "$DYING") || fail "no VMM process for $DYING"
kill -KILL "$pid"
for _ in $(seq 1 150); do case "$(vm_status "$DYING")" in error|stopped|gone) break ;; esac; sleep 0.2; done
echo "   the VM on the exit is $(vm_status "$DYING") after its VMM died"
api DELETE "/v1/vms/$DYING" >/dev/null
stop_taritd
python3 -I -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute("UPDATE vms SET updated_at=? WHERE id=?", ("2000-01-01T00:00:00Z", sys.argv[2])); c.commit()' "$DIR/taritd.db" "$DYING"
start_taritd "TARIT_STOPPED_VM_RETENTION_HOURS=1" || fail "taritd did not start"
again=""
for _ in $(seq 1 50); do
  again=$(api POST /v1/restore "{\"snapshot_id\":\"$SNAP\",\"id\":\"$DYING\"}")
  [ "$(status_of "$again")" = 409 ] || break
  sleep 0.2
done
case "$(status_of "$again")" in
  200|201)
    wait_running "$DYING" || true
    got=$(body_of "$(api GET "/v1/vms/$DYING/egress-exit")" | json "d.get('exit')")
    nat=$(nat_of "$(guest_ip "$DYING")")
    [ "$got" = None ] && grep -q "masquerade" <<<"$nat" && ! grep -q "snat to" <<<"$nat" &&
      check ok "a restore under the dead VM's id starts on the default ($nat)" ||
      check fail "a restore under the dead VM's id starts on the default" "exit=$got nat=${nat:-no rule}" ;;
  *) check fail "a restore under the dead VM's id is accepted" "$again" ;;
esac
delete_vms "$DYING" "$PLAIN"
api DELETE "/v1/snapshots/$SNAP" >/dev/null
sleep 2
consistent "after a restore under a dead VM's id"
stop_taritd
fi

if wants proxy; then
echo "== a guest that does not answer holds up no other VM's binding"
start_taritd || fail "taritd did not start"
other=$(api POST /v1/vms '{}')
OTHER=$(body_of "$other" | json "d['id']")
wait_running "$OTHER" || fail "a second VM did not start"
pid=$(vmm_pid_of "$SOURCE") || fail "no VMM process for $SOURCE"
kill -STOP "$pid"
moved=$(api PUT /v1/secrets/crash-a "{\"value\":\"tarit-crash-a-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')\",\"hosts\":[\"crash-a.example.com\",\"crash-a2.example.com\"]}")
[ "$(status_of "$moved")" = 200 ] || check fail "a bound secret's hosts change" "$moved"
sleep 2
started=$(date +%s%N)
bound=$(api PUT "/v1/vms/$OTHER/secrets" '{"secrets":["crash-b"]}')
took=$(( ($(date +%s%N) - started) / 1000000 ))
[ "$(status_of "$bound")" = 200 ] && [ "$took" -lt 5000 ] &&
  check ok "another VM's binding applies while that guest is stuck (${took} ms)" ||
  check fail "another VM's binding applies while that guest is stuck" "$(status_of "$bound") after ${took} ms"
# The stuck guest's setup ends at its deadline instead of waiting forever.
gave_up=no
for _ in $(seq 1 30); do
  grep -q "vm=$SOURCE.*egress proxy is not serving this VM\|egress proxy is not serving this VM.*$SOURCE" "$DIR/taritd.log" && { gave_up=yes; break; }
  sleep 1
done
kill -CONT "$pid"
[ "$gave_up" = yes ] && check ok "the stuck guest's setup gave up at its deadline" || check fail "the stuck guest's setup gave up at its deadline" "$(grep -c "not serving" "$DIR/taritd.log")"
hosts=$(body_of "$(exec_in "$OTHER" "cat /etc/hosts")" | json "d.get('stdout', '')")
grep -q "crash-b.example.com" <<<"$hosts" && check ok "and the other guest has its host entry" || check fail "and the other guest has its host entry" "$hosts"
out=$(exec_in "$SOURCE" "true")
[ "$(status_of "$out")" = 200 ] && check ok "the stuck guest takes commands once it runs again" || check fail "the stuck guest takes commands once it runs again" "$out"
fixed=no
for _ in $(seq 1 40); do
  hosts=$(body_of "$(exec_in "$SOURCE" "cat /etc/hosts")" | json "d.get('stdout', '')")
  grep -q "crash-a2.example.com" <<<"$hosts" && { fixed=yes; break; }
  sleep 1
done
[ "$fixed" = yes ] && check ok "and is set up for the secret's new host once it answers" || check fail "and is set up for the secret's new host once it answers" "$hosts"

echo "== a binding removed while its VM sleeps is removed from the guest when it wakes"
hib=$(api POST "/v1/vms/$OTHER/hibernate" '{}')
case "$(status_of "$hib")" in 200|201|202) ;; *) fail "hibernate: $hib" ;; esac
for _ in $(seq 1 150); do [ "$(vm_status "$OTHER")" = hibernated ] && break; sleep 0.2; done
[ "$(vm_status "$OTHER")" = hibernated ] || fail "the VM did not hibernate: $(vm_status "$OTHER")"
cleared=$(api PUT "/v1/vms/$OTHER/secrets" '{"secrets":[]}')
[ "$(status_of "$cleared")" = 200 ] && check ok "its binding is removed while it sleeps" || check fail "its binding is removed while it sleeps" "$cleared"
# A restart in between: nothing in memory remembers the guest's old setup.
stop_taritd
start_taritd || fail "taritd did not start"
exec_in "$OTHER" "true" >/dev/null
gone=no
for _ in $(seq 1 30); do
  hosts=$(body_of "$(exec_in "$OTHER" "cat /etc/hosts; ls /etc/tarit 2>/dev/null")" | json "d.get('stdout', '')")
  grep -q "crash-b.example.com\|egress-ca.pem" <<<"$hosts" || { gone=yes; break; }
  sleep 1
done
[ "$gone" = yes ] && check ok "the woken guest no longer has the host entry or the CA" || check fail "the woken guest no longer has the host entry or the CA" "$hosts"
delete_vms "$OTHER"
sleep 2
consistent "after the proxy checks"
stop_taritd
fi

if [ "$FAILED" -eq 0 ]; then
  echo "CRASH_POINTS_PASS checks=$PASSED"
else
  echo "CRASH_POINTS_FAIL $FAILED of $((PASSED + FAILED)) checks failed"
  exit 1
fi
