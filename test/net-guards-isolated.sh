#!/usr/bin/env bash
# Usage: sudo test/net-guards-isolated.sh /absolute/path/to/taritd-test-binary
# Build the Linux test binary first with: cargo test --manifest-path orch/Cargo.toml -p taritd --no-run
set -euo pipefail
[[ $(uname -s) == Linux ]] || { echo 'Linux is required.' >&2; exit 1; }
[[ ${EUID} == 0 ]] || { echo 'Run with root privileges for an isolated network namespace.' >&2; exit 1; }
[[ $# == 1 && -x $1 ]] || { echo "Usage: $0 /path/to/taritd-test-binary" >&2; exit 2; }
for tool in unshare nft ip sysctl tc conntrack readlink; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done
test_binary=$(readlink -f -- "$1")
export TARIT_TEST_NET_OUTER_NS
TARIT_TEST_NET_OUTER_NS=$(readlink /proc/self/ns/net)
# No setup or cleanup touches the host firewall. The TAP, nft tables and
# sysctls exist only in this private namespace and go when it exits, including
# on test failure.
exec unshare --net /bin/bash -s -- "$test_binary" <<'ISOLATED'
set -euo pipefail
export TARIT_TEST_NET_ISOLATED_NS
TARIT_TEST_NET_ISOLATED_NS=$(readlink /proc/self/ns/net)
[[ $TARIT_TEST_NET_ISOLATED_NS != "$TARIT_TEST_NET_OUTER_NS" ]] || {
  echo 'Refusing to run in the caller network namespace.' >&2; exit 1;
}
tests=$("$1" --list --ignored)
for test_name in networks_change_together_through_nft \
  an_upgrade_leaves_current_policies_in_their_own_tables_through_nft \
  an_upgrade_moves_running_vms_to_the_shared_ingress_table_through_nft; do
  test_name=net::fake_host::isolated::$test_name
  [[ $tests == *"$test_name: test"* ]] || {
    echo "Test binary does not contain required test: $test_name" >&2; exit 1;
  }
  "$1" --ignored --exact "$test_name" --nocapture --test-threads=1
done
ISOLATED
