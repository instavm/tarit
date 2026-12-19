#!/usr/bin/env bash
# Register this host as a persistent self-hosted KVM runner for instavm/tarit
# (labels self-hosted, linux, x64, kvm). guest-kernel.yml's promotion job asks
# for these labels. kvm.yml also asks for `tarit-kvm-ephemeral`, which only the
# one-job runner gets, so this runner does not take kvm.yml jobs.
#
#   sudo RUNNER_TOKEN=<token> scripts/setup-kvm-runner.sh
#
# RUNNER_TOKEN is the registration token from the repository's Settings ->
# Actions -> Runners -> New self-hosted runner. It expires an hour after it is
# shown. Running the script again keeps the existing registration and only
# reinstalls the runner, its job guard and its service (no token needed). To
# register again, pass RUNNER_REMOVE_TOKEN (the runner's Remove button shows
# it) together with a new RUNNER_TOKEN.
#
# What this does to the host:
#   - creates the system user `tarit-ci` (home /var/lib/tarit-ci), in the kvm
#     group;
#   - lets `tarit-ci` run any command as root without a password. The KVM
#     steps run under `sudo -n` (TAP networking, the jailer, OCI unpack), so
#     any job this runner runs can act as root here;
#   - installs the job guard, scripts/kvm-runner-job-guard.sh, root-owned at
#     /usr/local/lib/tarit-ci/kvm-runner-job-guard.sh, as the runner's
#     job-started hook. Before any step of a job runs, it lets the job go on
#     only for kvm.yml or guest-kernel.yml from main of instavm/tarit, started
#     by a push or a manual dispatch, and stops every other job (pull requests,
#     other branches and tags, other workflow files). So only code already on
#     main runs here: keep main protected;
#   - installs the Actions runner (pinned version, checksum checked) in
#     /var/lib/tarit-ci/runner as a systemd service;
#   - copies the guest kernel and rootfs to the paths the workflow reads,
#     /tmp/vmlinux.microvm and /tmp/vsock-rootfs.ext4, each time the service
#     starts, because /tmp does not survive a reboot.
#
# Undo: sudo /var/lib/tarit-ci/runner/svc.sh uninstall, remove the runner in
# the repository settings, then `sudo userdel -r tarit-ci`,
# `sudo rm /etc/sudoers.d/tarit-ci` and `sudo rm -r /usr/local/lib/tarit-ci`.
set -euo pipefail

RUNNER_VERSION=2.338.2
RUNNER_SHA256=baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40
REPO_URL=${REPO_URL:-https://github.com/instavm/tarit}
REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
KERNEL=${KERNEL:-$REPO_ROOT/guest-assets/vmlinux}
ROOTFS=${ROOTFS:-$REPO_ROOT/guest-assets/rootfs.ext4}
RUNNER_NAME=${RUNNER_NAME:-$(hostname -s)-kvm}
CI_USER=tarit-ci
CI_HOME=/var/lib/$CI_USER
GUARD_DIR=/usr/local/lib/tarit-ci
GUARD=$GUARD_DIR/kvm-runner-job-guard.sh

die() { echo "setup-kvm-runner: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run as root (sudo)"
[ "$(uname -m)" = x86_64 ] || die "the KVM job runs on x86_64 only"
[ -c /dev/kvm ] || die "/dev/kvm is missing"
[ -r "$KERNEL" ] || die "guest kernel not found at $KERNEL (set KERNEL=)"
[ -r "$ROOTFS" ] || die "guest rootfs not found at $ROOTFS (set ROOTFS=)"
[ -r "$REPO_ROOT/scripts/kvm-runner-job-guard.sh" ] || die "scripts/kvm-runner-job-guard.sh is missing"
for tool in curl sha256sum tar systemctl visudo; do
  command -v "$tool" >/dev/null || die "$tool is required"
done

echo "== user $CI_USER"
if ! id "$CI_USER" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir "$CI_HOME" --shell /bin/bash "$CI_USER"
fi
getent group kvm >/dev/null && usermod -aG kvm "$CI_USER"
sudoers=/etc/sudoers.d/$CI_USER
printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$CI_USER" > "$sudoers.tmp"
chmod 0440 "$sudoers.tmp"
visudo -cf "$sudoers.tmp" >/dev/null || die "generated sudoers entry does not parse"
mv "$sudoers.tmp" "$sudoers"

echo "== guest assets"
install -d -o "$CI_USER" -g "$CI_USER" -m 0755 "$CI_HOME/assets"
install -o "$CI_USER" -g "$CI_USER" -m 0644 "$KERNEL" "$CI_HOME/assets/vmlinux.microvm"
install -o "$CI_USER" -g "$CI_USER" -m 0644 "$ROOTFS" "$CI_HOME/assets/vsock-rootfs.ext4"

echo "== job guard"
# Root-owned, and so is every directory above it, so the runner user cannot
# change it without sudo. It runs before every step; see the script's header.
install -d -o root -g root -m 0755 "$GUARD_DIR"
install -o root -g root -m 0755 "$REPO_ROOT/scripts/kvm-runner-job-guard.sh" "$GUARD"
dir=$GUARD
while [ "$dir" != / ]; do
  [ "$(stat -c %u "$dir")" = 0 ] || die "$dir is not owned by root"
  case "$(stat -c %A "$dir")" in
    ?????w???? | ????????w?) die "$dir is writable by users other than root" ;;
  esac
  dir=$(dirname "$dir")
done

echo "== Actions runner $RUNNER_VERSION"
runner_dir=$CI_HOME/runner
tarball=$CI_HOME/actions-runner-linux-x64-$RUNNER_VERSION.tar.gz
if [ ! -f "$tarball" ]; then
  curl -fsSL -o "$tarball.part" \
    "https://github.com/actions/runner/releases/download/v$RUNNER_VERSION/actions-runner-linux-x64-$RUNNER_VERSION.tar.gz"
  mv "$tarball.part" "$tarball"
fi
echo "$RUNNER_SHA256  $tarball" | sha256sum -c - >/dev/null || {
  rm -f "$tarball"
  die "runner tarball checksum mismatch; removed it, run again"
}
if [ -x "$runner_dir/svc.sh" ] && [ -f "$runner_dir/.service" ]; then
  (cd "$runner_dir" && ./svc.sh stop || true; ./svc.sh uninstall || true)
fi
install -d -o "$CI_USER" -g "$CI_USER" "$runner_dir"
tar -xzf "$tarball" -C "$runner_dir"
chown -R "$CI_USER:$CI_USER" "$runner_dir"
"$runner_dir/bin/installdependencies.sh" >/dev/null

# The runner refuses to configure itself twice, so an existing registration
# is kept unless it is removed first with its removal token.
if [ -f "$runner_dir/.runner" ] && [ -n "${RUNNER_REMOVE_TOKEN:-}" ]; then
  sudo -u "$CI_USER" -H bash -c "cd '$runner_dir' && ./config.sh remove --token '$RUNNER_REMOVE_TOKEN'"
fi
if [ -f "$runner_dir/.runner" ]; then
  echo "== keeping the existing runner registration"
else
  [ -n "${RUNNER_TOKEN:-}" ] || die "set RUNNER_TOKEN (Settings -> Actions -> Runners -> New self-hosted runner)"
  sudo -u "$CI_USER" -H bash -c "cd '$runner_dir' && ./config.sh --unattended --replace \
    --url '$REPO_URL' --token '$RUNNER_TOKEN' --name '$RUNNER_NAME' \
    --labels self-hosted,linux,x64,kvm --work _work"
fi

echo "== job guard hook"
# The runner reads ACTIONS_RUNNER_HOOK_JOB_STARTED from .env when it starts.
# config.sh writes .env, so the hook line is (re)written after registration.
env_file=$runner_dir/.env
touch "$env_file"
grep -v '^ACTIONS_RUNNER_HOOK_JOB_STARTED=' "$env_file" > "$env_file.tmp" || true
echo "ACTIONS_RUNNER_HOOK_JOB_STARTED=$GUARD" >> "$env_file.tmp"
chown "$CI_USER:$CI_USER" "$env_file.tmp"
chmod 0644 "$env_file.tmp"
mv "$env_file.tmp" "$env_file"
# The guard must refuse a job that has no GitHub values at all. Run outside a
# runner, it stops nothing and only exits non-zero.
if sudo -u "$CI_USER" env -i PATH=/usr/bin:/bin bash --noprofile --norc -e "$GUARD" >/dev/null 2>&1; then
  die "the job guard allowed a job with no GitHub values; not starting the runner"
fi

echo "== service"
(cd "$runner_dir" && ./svc.sh install "$CI_USER")
unit=$(cat "$runner_dir/.service")
install -d "/etc/systemd/system/$unit.d"
cat > "/etc/systemd/system/$unit.d/tarit-assets.conf" <<EOF
[Service]
Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=$GUARD
ExecStartPre=+/usr/bin/install -o $CI_USER -g $CI_USER -m 0644 $CI_HOME/assets/vmlinux.microvm /tmp/vmlinux.microvm
ExecStartPre=+/usr/bin/install -o $CI_USER -g $CI_USER -m 0644 $CI_HOME/assets/vsock-rootfs.ext4 /tmp/vsock-rootfs.ext4
EOF
systemctl daemon-reload
(cd "$runner_dir" && ./svc.sh start)
systemctl --no-pager --lines=0 status "$unit" || true
echo
echo "Runner '$RUNNER_NAME' registered for $REPO_URL. Its job guard ($GUARD)"
echo "runs only kvm.yml and guest-kernel.yml from main (push or manual dispatch)"
echo "and stops every other job before its first step."
