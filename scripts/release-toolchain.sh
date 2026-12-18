#!/usr/bin/env bash
# Frozen C toolchain for release builds, so the same commit always gives the
# same bytes: a release candidate and the stable release built from its
# commit carry identical binaries.
#
#   release-toolchain.sh agent OUTPUT_PATH   build and strip vmm-agent
#   release-toolchain.sh strip FILE...       strip binaries in place
#
# Both run in an ubuntu:26.04 image pinned by digest, with apt pinned to one
# Ubuntu archive snapshot, so gcc, glibc and binutils never change between
# runs. Needs Docker. Moving to a newer toolchain means changing IMAGE and
# SNAPSHOT together, in their own commit.
set -euo pipefail

IMAGE="ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd"
SNAPSHOT="20261214T000000Z"

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT

# Runs $2 in the pinned image with /build = $1, after installing the toolchain.
in_toolchain() {
  docker run --rm --platform linux/amd64 --network host \
    -e SNAPSHOT="$SNAPSHOT" -e SOURCE_DATE_EPOCH=0 \
    -v "$1:/build" -w /build "$IMAGE" bash -euo pipefail -c '
      export DEBIAN_FRONTEND=noninteractive
      # The snapshot archive is HTTPS-only and the base image has no CA
      # certificates; they come from the live archive and only serve TLS.
      apt-get update -qq -o APT::Update::Error-Mode=any
      apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null
      apt-get update -qq -o APT::Update::Error-Mode=any --snapshot "$SNAPSHOT"
      apt-get install -y -qq --no-install-recommends --snapshot "$SNAPSHOT" \
        gcc libc6-dev make binutils >/dev/null
      '"$2"'
      chown -R "$(stat -c %u:%g /build)" /build
    '
}

case "${1:-}" in
  agent)
    out="${2:?usage: release-toolchain.sh agent OUTPUT_PATH}"
    cp -- "$repo/vmm/guest/agent/vmm-agent.c" "$repo/vmm/guest/agent/worker-supervisor.h" \
      "$repo/vmm/guest/agent/Makefile" "$work/"
    in_toolchain "$work" 'make vmm-agent && strip vmm-agent'
    install -m 0755 "$work/vmm-agent" "$out"
    ;;
  strip)
    shift
    [ "$#" -gt 0 ] || { echo "usage: release-toolchain.sh strip FILE..." >&2; exit 2; }
    names=()
    for f in "$@"; do
      b="$(basename -- "$f")"
      [ ! -e "$work/$b" ] || { echo "duplicate file name: $b" >&2; exit 2; }
      cp -- "$f" "$work/$b"
      names+=("$b")
    done
    in_toolchain "$work" "strip ${names[*]}"
    for f in "$@"; do cp -- "$work/$(basename -- "$f")" "$f"; done
    ;;
  *)
    echo "usage: release-toolchain.sh agent OUTPUT_PATH | strip FILE..." >&2
    exit 2
    ;;
esac
