#!/usr/bin/env bash
# tests/e2e_multitenant.sh — validate multi-tenant auth, RBAC, tenant isolation,
# and per-tenant VM quota over the HTTP API. Run as root on c8i.
set -uo pipefail

ORCH_ROOT="${ORCH_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
VMM_ROOT="${VMM_ROOT:-$ORCH_ROOT/../vmm}"
TEST_DIR=$(mktemp -d "${TARIT_TEST_SOCKET_ROOT:-${TMPDIR:-/tmp}}/tarit-mt.XXXXXX") || exit 1
TARIT="${TARIT:-$ORCH_ROOT/target/debug/taritd}"
BASE_ROOTFS="${BASE_ROOTFS:-${TARIT_ROOTFS:-/tmp/vsock-rootfs.ext4}}"
ROOTFS="$TEST_DIR/rootfs.ext4"
BASE=http://127.0.0.1:8080

export TARIT_API_KEY="admin-key"                      # legacy => default/admin/unlimited
export TARIT_API_KEYS="key-a:tenantA:user:1,key-b:tenantB:user:5,key-service:svc:service:1"
export TARIT_LISTEN="127.0.0.1:8080"
export TARIT_VMM_BIN="$VMM_ROOT/target/debug/vmm"
export TARIT_KERNEL="${TARIT_KERNEL:-/tmp/vmlinux.microvm}"
export TARIT_ROOTFS="$ROOTFS"
export TARIT_ROOTFS_READONLY="0"
export TARIT_ENABLE_NET="0"
# Leave room for all five guests even on a two-core test runner.
export TARIT_MAX_VMS=8 TARIT_MAX_VCPUS=8 TARIT_MAX_MEMORY_MIB=4096
# No warm pool: its spares would fill the 8-VM cap and turn the cross-tenant
# refusals this suite checks into capacity answers (429).
export TARIT_WARM_POOL="0"
export TARIT_SOCKET_DIR="$TEST_DIR/sockets" TARIT_DB="$TEST_DIR/fleet.db"
export TARIT_REAP_ON_SHUTDOWN=1 RUST_LOG=info
LOG="$TEST_DIR/taritd.log"
B2_BODY="$TEST_DIR/b2.json"
PASS=1
SP=
cleanup() {
  local status=$?
  if [[ -n "$SP" ]]; then
    kill "$SP" 2>/dev/null || true
    wait "$SP" 2>/dev/null || true
  fi
  if [[ "$status" = 0 ]]; then
    rm -rf -- "$TEST_DIR"
  else
    echo "Multitenant logs in $TEST_DIR" >&2
  fi
}
trap cleanup EXIT

mkdir -p "$TARIT_SOCKET_DIR" || exit 1
cp --reflink=auto "$BASE_ROOTFS" "$ROOTFS" || exit 1
e2fsck -fy "$ROOTFS" >/dev/null 2>&1 || [[ $? = 1 ]] || exit 1
sh "$VMM_ROOT/guest/agent/bake-agent.sh" "$ROOTFS" "$VMM_ROOT/guest/agent/vmm-agent" >/dev/null || exit 1

"$TARIT" serve >"$LOG" 2>&1 & SP=$!
for _ in {1..100}; do
  kill -0 "$SP" 2>/dev/null || exit 1
  curl -fsS --max-time 1 "$BASE/readyz" >/dev/null 2>&1 && break
  sleep 0.1
done
kill -0 "$SP" 2>/dev/null && curl -fsS --max-time 2 "$BASE/readyz" >/dev/null || exit 1

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
create() { curl -s -H "X-API-Key: $1" -H 'Content-Type: application/json' -d '{"memory_mib":256,"vcpus":1}' "$BASE/v1/vms"; }
exec_ok() {
  local key=$1 vm_id=$2 marker=$3 payload reply
  payload=$(python3 -c 'import json,sys; print(json.dumps({"vm_id":sys.argv[1],"command":"bash -c \"echo "+sys.argv[2]+"\"","timeout_ms":30000}))' "$vm_id" "$marker")
  reply=$(curl -fsS -H "X-API-Key: $key" -H 'Content-Type: application/json' -d "$payload" "$BASE/v1/execute") || return 1
  printf '%s' "$reply" | python3 -c '
import json, sys
marker = sys.argv[1]
result = json.load(sys.stdin)
assert result["exit_code"] == 0 and marker in result.get("stdout", ""), result
' "$marker"
}
ids() { python3 -c 'import sys,json
d=json.load(sys.stdin)
d=d if isinstance(d,list) else d.get("vms",[])
print(" ".join(x.get("id","") for x in d))'; }

echo "=== 1) bad key -> 401 ==="
C=$(code -H 'X-API-Key: nope' "$BASE/v1/vms"); echo "  GET /v1/vms bad key: $C"; [ "$C" = 401 ] || { echo FAIL; PASS=0; }

echo "=== 2) RBAC: user cannot GET /v1/cluster (admin only) ==="
C=$(code -H 'X-API-Key: key-a' "$BASE/v1/cluster"); echo "  user -> /v1/cluster: $C"; [ "$C" = 403 ] || { echo FAIL; PASS=0; }
C=$(code -H 'X-API-Key: admin-key' "$BASE/v1/cluster"); echo "  admin -> /v1/cluster: $C"; [ "$C" = 200 ] || { echo FAIL; PASS=0; }

echo "=== 3) create one VM per tenant ==="
A_VM=$(create key-a | python3 -c 'import sys,json;print(json.load(sys.stdin).get("id",""))')
B_VM=$(create key-b | python3 -c 'import sys,json;print(json.load(sys.stdin).get("id",""))')
echo "  tenantA VM=$A_VM  tenantB VM=$B_VM"
[ -n "$A_VM" ] && [ -n "$B_VM" ] || { echo "FAIL: create"; PASS=0; }
exec_ok key-a "$A_VM" tenant-a-runtime-ok || { echo "FAIL: tenant A guest exec"; PASS=0; }
exec_ok key-b "$B_VM" tenant-b-runtime-ok || { echo "FAIL: tenant B guest exec"; PASS=0; }

echo "=== 4) tenant isolation: each key sees only its own VMs ==="
LA=$(curl -s -H 'X-API-Key: key-a' "$BASE/v1/vms" | ids)
LB=$(curl -s -H 'X-API-Key: key-b' "$BASE/v1/vms" | ids)
echo "  key-a sees: $LA"; echo "  key-b sees: $LB"
echo "$LA" | grep -q "$A_VM" || { echo "FAIL: A can't see its VM"; PASS=0; }
echo "$LA" | grep -q "$B_VM" && { echo "FAIL: A sees B's VM"; PASS=0; }
echo "$LB" | grep -q "$B_VM" || { echo "FAIL: B can't see its VM"; PASS=0; }
echo "$LB" | grep -q "$A_VM" && { echo "FAIL: B sees A's VM"; PASS=0; }

echo "=== 5) per-tenant quota: tenantA max_vms=1, 2nd create -> 403 ==="
C=$(code -H 'X-API-Key: key-a' -H 'Content-Type: application/json' -d '{"memory_mib":256,"vcpus":1}' "$BASE/v1/vms")
echo "  tenantA 2nd create: $C"; [ "$C" = 403 ] || { echo "FAIL: quota not enforced (got $C)"; PASS=0; }
echo "  tenantB 2nd create (quota 5):"
C=$(curl -s -o "$B2_BODY" -w '%{http_code}' -H 'X-API-Key: key-b' -H 'Content-Type: application/json' -d '{"memory_mib":256,"vcpus":1}' "$BASE/v1/vms")
echo "    $C"; [ "$C" = 200 ] || [ "$C" = 201 ] || { echo "FAIL: tenantB within quota rejected ($C)"; PASS=0; }
if [ "$C" = 200 ] || [ "$C" = 201 ]; then
  B2_VM=$(python3 -c 'import sys,json; print(json.load(sys.stdin).get("id",""))' <"$B2_BODY")
  exec_ok key-b "$B2_VM" tenant-b-second-runtime-ok || { echo "FAIL: tenant B second guest exec"; PASS=0; }
fi

echo "=== 6) one service credential, two independently owned VMs ==="
service() {
  local tenant=$1
  shift
  curl -sS -H 'X-API-Key: key-service' -H "X-Tarit-On-Behalf-Of: $tenant" -H 'Content-Type: application/json' "$@"
}
for tenant in svc.a svc.b; do
  vm=$(service "$tenant" -f -d '{"memory_mib":256,"vcpus":1}' "$BASE/v1/vms" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])') || exit 1
  C=$(service "$tenant" -o /dev/null -w '%{http_code}' -d '{}' "$BASE/v1/vms")
  [ "$C" = 403 ] || { echo "FAIL: service tenant quota ($C)"; PASS=0; }
  C=$(service "$tenant" -o /dev/null -w '%{http_code}' -d "{\"vm_id\":\"$vm\",\"command\":\"true\"}" "$BASE/v1/execute")
  [ "$C" = 403 ] || { echo "FAIL: service native exec ($C)"; PASS=0; }
  listed=$(service "$tenant" -f "$BASE/v1/vms" | ids)
  [ "$listed" = "$vm" ] || { echo "FAIL: service tenant VM list"; PASS=0; }
done
C=$(service svc.a -o /dev/null -w '%{http_code}' "$BASE/v1/vms/$vm")
[ "$C" = 403 ] || { echo "FAIL: service cross-tenant VM access ($C)"; PASS=0; }

volume=$(service svc.b -f -d '{"name":"service-b-data","size_bytes":4194304}' "$BASE/v1/volumes" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])') || exit 1
payload="{\"volumes\":[{\"volume_id\":\"$volume\",\"mode\":\"read_write\"}]}"
C=$(service svc.unused -o /dev/null -w '%{http_code}' -d "$payload" "$BASE/v1/vms")
[ "$C" = 404 ] || { echo "FAIL: service cross-tenant volume attach ($C)"; PASS=0; }

snapshot=$(service svc.b -f -d '{"diff":false}' "$BASE/v1/vms/$vm/snapshot" | python3 -c 'import sys,json;print(json.load(sys.stdin)["snapshot_id"])') || exit 1
payload="{\"snapshot_id\":\"$snapshot\"}"
C=$(service svc.unused -o /dev/null -w '%{http_code}' -d "$payload" "$BASE/v1/restore")
[ "$C" = 404 ] || { echo "FAIL: service cross-tenant snapshot restore ($C)"; PASS=0; }
# Customer snapshots restore only into their own tenant, admin included.
C=$(code -H "X-API-Key: $TARIT_API_KEY" -H 'Content-Type: application/json' -d "$payload" "$BASE/v1/restore")
[ "$C" = 404 ] || { echo "FAIL: admin cross-tenant snapshot restore ($C)"; PASS=0; }
# The owner can restore it, so the refusals above are isolation, not a bad
# snapshot. Free svc.b's one-VM quota first; the snapshot outlives its VM.
C=$(service svc.b -o /dev/null -w '%{http_code}' -X DELETE "$BASE/v1/vms/$vm")
[ "$C" = 204 ] || { echo "FAIL: service tenant VM delete ($C)"; PASS=0; }
restored=$(service svc.b -f -d "$payload" "$BASE/v1/restore" | python3 -c 'import sys,json;print(json.load(sys.stdin)["id"])') || { echo "FAIL: owner snapshot restore"; PASS=0; }
if [ -n "${restored:-}" ]; then
  service svc.b -f "$BASE/v1/vms" | ids | grep -qw "$restored" || { echo "FAIL: restored VM not listed for its owner"; PASS=0; }
  service svc.a -f "$BASE/v1/vms" | ids | grep -qw "$restored" && { echo "FAIL: restored VM visible to another service tenant"; PASS=0; }
  C=$(service svc.a -o /dev/null -w '%{http_code}' "$BASE/v1/vms/$restored")
  [ "$C" = 403 ] || { echo "FAIL: service cross-tenant access to restored VM ($C)"; PASS=0; }
fi

echo ""
if [ "$PASS" = 1 ]; then echo "RESULT: MULTITENANT_PASS"; exit 0; else echo "RESULT: MULTITENANT_FAIL"; exit 1; fi
