#!/usr/bin/env bash
# Check that a static (musl) taritd uses jemalloc with the settings compiled
# into it (MALLOC_CONF in orch/crates/taritd/src/main.rs), and that the
# environment can override them.
#
#   check-taritd-allocator.sh TARITD
#
# jemalloc prints the options in effect when the program ends. A taritd without
# jemalloc prints none, one without the settings prints jemalloc's defaults.
set -euo pipefail

taritd="${1:?usage: check-taritd-allocator.sh TARITD}"

expect() { # extra environment options, then name=value...
  local conf="stats_print:true$1" out option got
  shift
  out=$(_RJEM_MALLOC_CONF="$conf" "$taritd" --version 2>&1)
  for option in "$@"; do
    got=$(awk -v name="opt.${option%%=*}:" '$1 == name { print $2; exit }' <<< "$out")
    if [ "$got" != "${option#*=}" ]; then
      echo "error: $taritd with $conf: ${option%%=*} is '${got:-not reported}', want '${option#*=}'" >&2
      exit 1
    fi
    echo "$conf: opt.${option%%=*} = $got"
  done
}

expect "" narenas=4 dirty_decay_ms=1000 muzzy_decay_ms=0
expect ",narenas:2" narenas=2 dirty_decay_ms=1000 muzzy_decay_ms=0
