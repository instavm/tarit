#!/usr/bin/env bash
# Real-KVM check of the sandbox API: starts a throwaway single-node taritd and
# runs tests/sandbox_e2e.py against it through the Python SDK.
#
# Stages: exec, processes (background commands), files, checkpoints (snapshot tree and rollback), fork (one and
# several), hibernate, idle (hibernate when unused), events, env, labels, usage, recordings,
# volumes, churn (lifecycle operations racing each other and a delete), surface (every documented
# operation), and with networking, egress by host name, secrets added by the egress proxy, and a named egress exit.
#
# Build first, as your own user (never under sudo):
#   make build && sudo make guest
#
# Then, as root:
#   TARIT_KERNEL=guest-assets/vmlinux TARIT_ROOTFS=guest-assets/rootfs.ext4 \
#     orch/tests/e2e_sandbox.sh
#
# Arguments are passed to sandbox_e2e.py, for example `--only exec,files`.
#
# Settings:
#   TARITD_BIN, TARIT_VMM_BIN    binaries; the release builds in this checkout
#   TARIT_TEST_GUEST_AGENT_BIN   agent installed into the staged rootfs; the one
#                                built in this checkout. Set it empty to use the
#                                rootfs as it is.
#   TARIT_TEST_ENABLE_NET=1      per-VM networking and the egress stage. Needs
#                                ip, nft, outbound access and TARIT_TEST_UPLINK
#                                (default: the interface of the default route).
#   TARIT_TEST_EXIT_ADDRESS      a second IPv4 address already on the uplink; the
#                                exits stage then checks on the wire that direct
#                                and credentialed calls leave from it.
#   TARIT_TEST_WARM_POOL=1       serve creates from a warm pool, as a production
#                                node does. The default boots every VM. With
#                                networking on, the waiting VMs may reach
#                                1.1.1.1:443, for the pool-egress stage.
#   TARIT_TEST_OCI_IMAGE=REF     build this OCI image (alpine:3.20, say) before
#                                serving; the surface stage then also checks
#                                sandboxes and branches made from an image. Needs
#                                skopeo, umoci and registry access.
#   TARIT_TEST_SOCKET_ROOT       where the run directory is made (default /tmp).
#                                Snapshots are written there: allow a few GiB.
#   TARIT_TEST_KEEP_DIR=1        keep the run directory, taritd log included.
#   SANDBOX_E2E_PORT             API port; a free one when unset.
#   SANDBOX_E2E_PYTHON           interpreter that can import httpx, attrs and
#                                websockets. Otherwise python3 if it can, else uv.
set -Eeuo pipefail

ROOT="${ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"
TARITD="${TARITD_BIN:-$ROOT/orch/target/release/taritd}"
VMM="${TARIT_VMM_BIN:-$ROOT/vmm/target/release/vmm}"
KERNEL="${TARIT_KERNEL:?set TARIT_KERNEL to a KVM guest kernel}"
ROOTFS="${TARIT_ROOTFS:?set TARIT_ROOTFS to an ext4 rootfs with the guest agent as init}"
GUEST_AGENT_BIN="${TARIT_TEST_GUEST_AGENT_BIN-$ROOT/vmm/guest/agent/vmm-agent}"
SOCKET_ROOT="${TARIT_TEST_SOCKET_ROOT:-/tmp}"
ENABLE_NET="${TARIT_TEST_ENABLE_NET:-0}"
WARM_POOL="${TARIT_TEST_WARM_POOL:-0}"
PORT="${SANDBOX_E2E_PORT:-}"
KEY="sandbox-e2e-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
# Two ordinary tenants besides the admin key, for the cross-tenant stage.
TENANT_A_KEY="sandbox-e2e-a-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
TENANT_B_KEY="sandbox-e2e-b-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"

fail() { echo "FAIL: $*" >&2; exit 1; }

for required in cp curl python3 setsid od; do
  command -v "$required" >/dev/null || fail "missing $required"
done
[ "$(id -u)" -eq 0 ] || fail "run as root: staging the rootfs and KVM need it"
[ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] || fail "/dev/kvm is unavailable"
[ -x "$TARITD" ] || fail "taritd not found at $TARITD; run 'make build' as your own user"
[ -x "$VMM" ] || fail "vmm not found at $VMM; run 'make build' as your own user"
[ -r "$KERNEL" ] || fail "kernel not readable: $KERNEL"
[ -r "$ROOTFS" ] || fail "rootfs not readable: $ROOTFS"
[ -z "$GUEST_AGENT_BIN" ] || [ -x "$GUEST_AGENT_BIN" ] ||
  fail "guest agent not found at $GUEST_AGENT_BIN; run 'make build', or set TARIT_TEST_GUEST_AGENT_BIN= to use the rootfs as it is"

UPLINK="${TARIT_TEST_UPLINK:-}"
if [ "$ENABLE_NET" = 1 ]; then
  for required in ip nft; do
    command -v "$required" >/dev/null || fail "TARIT_TEST_ENABLE_NET=1 needs $required"
  done
  if [ -z "$UPLINK" ]; then
    UPLINK=$(ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
  fi
  [ -n "$UPLINK" ] || fail "no default route; set TARIT_TEST_UPLINK"
fi

read -r FREE_PORT SHARE_PORT < <(python3 - <<'PY'
import socket
with socket.socket() as first, socket.socket() as second:
    first.bind(("127.0.0.1", 0))
    second.bind(("127.0.0.1", 0))
    print(first.getsockname()[1], second.getsockname()[1])
PY
)
PORT="${PORT:-$FREE_PORT}"
BASE_URL="http://127.0.0.1:$PORT"

DIR=$(mktemp -d "$SOCKET_ROOT/tarit-sandbox-e2e.XXXXXX")
chmod 700 "$DIR"
mkdir -m 700 "$DIR/sockets" "$DIR/runtime"
ROOTFS_MOUNT=""
TARITD_PID=""
STATUS=1

cleanup() {
  if [ -n "$ROOTFS_MOUNT" ] && mountpoint -q "$ROOTFS_MOUNT"; then
    umount "$ROOTFS_MOUNT" || true
  fi
  if [ -n "$TARITD_PID" ] && kill -0 -- "-$TARITD_PID" 2>/dev/null; then
    kill -TERM -- "-$TARITD_PID" 2>/dev/null || true
    for _ in $(seq 1 100); do
      kill -0 -- "-$TARITD_PID" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL -- "-$TARITD_PID" 2>/dev/null || true
  fi
  [ -z "$TARITD_PID" ] || wait "$TARITD_PID" 2>/dev/null || true
  if [ "$STATUS" -ne 0 ] && [ -f "$DIR/taritd.log" ]; then
    echo "--- last lines of $DIR/taritd.log" >&2
    tail -80 "$DIR/taritd.log" >&2
  fi
  if [ "${TARIT_TEST_KEEP_DIR:-0}" = 1 ]; then
    echo "kept run directory $DIR" >&2
  else
    find "$DIR" -depth -delete 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "== stage rootfs"
STAGED_ROOTFS="$DIR/rootfs.ext4"
cp --reflink=auto --sparse=always -- "$ROOTFS" "$STAGED_ROOTFS"
if [ -n "$GUEST_AGENT_BIN" ]; then
  # The exec and file endpoints need the agent from the same build as the VMM.
  for required in e2fsck install mount mountpoint umount; do
    command -v "$required" >/dev/null || fail "missing $required"
  done
  ROOTFS_MOUNT="$DIR/rootfs-mount"
  mkdir -m 700 "$ROOTFS_MOUNT"
  mount -o loop,rw "$STAGED_ROOTFS" "$ROOTFS_MOUNT"
  install -D -m 0755 "$GUEST_AGENT_BIN" "$ROOTFS_MOUNT/usr/sbin/vmm-agent"
  sync -f "$ROOTFS_MOUNT/usr/sbin/vmm-agent"
  umount "$ROOTFS_MOUNT"
  ROOTFS_MOUNT=""
  e2fsck -pf "$STAGED_ROOTFS" >/dev/null || [ $? -le 1 ] || fail "staged rootfs did not pass e2fsck"
  echo "   installed $GUEST_AGENT_BIN as /usr/sbin/vmm-agent"
else
  echo "   using the rootfs as it is"
fi
chmod 0444 "$STAGED_ROOTFS"

echo "== start taritd on $BASE_URL (net=$ENABLE_NET pool=$WARM_POOL${UPLINK:+ uplink=$UPLINK})"
SERVER_ENV=(
  "TARIT_API_KEY=$KEY"
  "TARIT_API_KEYS=$TENANT_A_KEY:e2e-tenant-a:user,$TENANT_B_KEY:e2e-tenant-b:user"
  "TARIT_LISTEN=127.0.0.1:$PORT"
  "TARIT_VMM_BIN=$VMM"
  "TARIT_KERNEL=$KERNEL"
  "TARIT_ROOTFS=$STAGED_ROOTFS"
  "TARIT_ROOTFS_READONLY=0"
  "TARIT_ENABLE_NET=$ENABLE_NET"
  "TARIT_SOCKET_DIR=$DIR/sockets"
  "TARIT_DB=$DIR/fleet.db"
  "TARIT_IMAGES_DIR=$DIR/images"
  "TARIT_CONFIG=$DIR/none.toml"
  "TARIT_WARM_POOL=$WARM_POOL"
  # A fork of sixteen and its source.
  "TARIT_MAX_VMS=20"
  "TARIT_REAP_ON_SHUTDOWN=true"
  "TARIT_PRODUCTION=0"
  "TARIT_USAGE_METER_INTERVAL_SECS=2"
  "RUST_LOG=${RUST_LOG:-taritd=info,vmm_core=info}"
  "TMPDIR=$DIR/runtime"
)
# A share gateway, so that share tokens can be issued.
SERVER_ENV+=(
  "TARIT_SHARE_LISTEN=127.0.0.1:$SHARE_PORT"
  "TARIT_SHARE_DOMAIN=share.test"
  "TARIT_SHARE_TOKEN_KEY=$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')"
)
[ -z "$UPLINK" ] || SERVER_ENV+=("TARIT_UPLINK=$UPLINK")
if [ "$ENABLE_NET" = 1 ]; then
  [ "$WARM_POOL" = 0 ] || SERVER_ENV+=("TARIT_WARM_POOL_EGRESS=1.1.1.1:443")
  # A throwaway vault key for the secrets stage, readable by root only.
  (umask 077 && head -c 32 /dev/urandom >"$DIR/secrets.key")
  SERVER_ENV+=("TARIT_SECRETS_KEY_FILE=$DIR/secrets.key")
  # The uplink's own address as a named exit: SNAT to it behaves like the
  # default masquerade, so the exits stage needs no address of its own.
  EXIT_ADDRESS=$(ip -4 -o addr show dev "$UPLINK" | awk '{split($4, a, "/"); print a[1]; exit}')
  EXITS="uplink=$EXIT_ADDRESS"
  # A second address on the uplink (TARIT_TEST_EXIT_ADDRESS, already
  # assigned) lets the exits stage see on the wire that traffic leaves from
  # an exit and not from the host's default address.
  [ -z "${TARIT_TEST_EXIT_ADDRESS:-}" ] || EXITS="$EXITS,second=$TARIT_TEST_EXIT_ADDRESS"
  [ -z "$EXIT_ADDRESS" ] || SERVER_ENV+=("TARIT_EGRESS_EXITS=$EXITS")
  export SANDBOX_E2E_UPLINK="$UPLINK" SANDBOX_E2E_DEFAULT_ADDRESS="$EXIT_ADDRESS"
fi
if [ -n "${TARIT_TEST_OCI_IMAGE:-}" ]; then
  echo "== build an image from $TARIT_TEST_OCI_IMAGE"
  AGENT="${GUEST_AGENT_BIN:-$ROOT/vmm/guest/agent/vmm-agent}"
  [ -x "$AGENT" ] || fail "guest agent not found at $AGENT; an image needs one"
  env "${SERVER_ENV[@]}" "TARIT_VMM_AGENT=$AGENT" "$TARITD" image build \
    --oci "$TARIT_TEST_OCI_IMAGE" --name e2e:latest >"$DIR/image-build.log" 2>&1 ||
    { tail -20 "$DIR/image-build.log" >&2; fail "image build"; }
  export SANDBOX_E2E_IMAGE=e2e:latest
fi
setsid env "${SERVER_ENV[@]}" "$TARITD" serve >>"$DIR/taritd.log" 2>&1 &
TARITD_PID=$!

for _ in $(seq 1 120); do
  curl -fsS --max-time 1 "$BASE_URL/health" >/dev/null 2>&1 && break
  kill -0 "$TARITD_PID" 2>/dev/null || fail "taritd exited during startup"
  sleep 0.25
done
curl -fsS --max-time 2 "$BASE_URL/health" >/dev/null || fail "taritd did not become healthy"

if [ "$WARM_POOL" != 0 ]; then
  # Otherwise the first stages would run on booted VMs and prove nothing about the pool.
  POOL_FILLED=0
  for _ in $(seq 1 240); do
    if curl -fsS --max-time 2 -H "X-API-Key: $KEY" "$BASE_URL/metrics" 2>/dev/null |
      awk '/^taritd_warm_pool_depth/ {depth += $2} END {exit !(depth > 0)}'; then
      POOL_FILLED=1
      break
    fi
    sleep 0.25
  done
  [ "$POOL_FILLED" = 1 ] || fail "the warm pool stayed empty"
fi

if command -v ssh-keygen >/dev/null; then
  ssh-keygen -q -t ed25519 -N '' -C sandbox-e2e -f "$DIR/ssh-key"
  SANDBOX_E2E_SSH_PUBLIC_KEY=$(cat "$DIR/ssh-key.pub")
  export SANDBOX_E2E_SSH_PUBLIC_KEY
fi

echo "== run sandbox_e2e.py"
ARGS=()
[ "$ENABLE_NET" != 1 ] || ARGS+=(--net)
ARGS+=("$@")
export TARIT_URL="$BASE_URL" TARIT_API_KEY="$KEY" SANDBOX_E2E_TENANT_KEYS="$TENANT_A_KEY,$TENANT_B_KEY"
# Root-owned bytecode in the checkout would get in the way of later builds.
export PYTHONDONTWRITEBYTECODE=1
SCRIPT="$ROOT/orch/tests/sandbox_e2e.py"
PYTHON="${SANDBOX_E2E_PYTHON:-python3}"
set +e
if PYTHONPATH="$ROOT/sdk/python" "$PYTHON" -c 'import httpx, attrs, websockets, tarit_sdk.sandbox' 2>/dev/null; then
  PYTHONPATH="$ROOT/sdk/python" "$PYTHON" "$SCRIPT" ${ARGS[@]+"${ARGS[@]}"}
  STATUS=$?
elif command -v uv >/dev/null; then
  # --no-project: this runs as root and must not leave a lock file or an environment in the checkout.
  PYTHONPATH="$ROOT/sdk/python" uv run --no-project --python '>=3.11' \
    --with 'httpx>=0.23.1,<0.29.0' --with 'attrs>=22.2.0' --with 'websockets>=15,<16' python "$SCRIPT" ${ARGS[@]+"${ARGS[@]}"}
  STATUS=$?
else
  echo "FAIL: $PYTHON cannot import httpx, attrs and websockets, and uv is not installed" >&2
  echo "      install them (pip install httpx attrs websockets) or set SANDBOX_E2E_PYTHON" >&2
  STATUS=1
fi
set -e
exit "$STATUS"
