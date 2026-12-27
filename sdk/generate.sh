#!/usr/bin/env bash
# Rebuild the checked-in low-level clients from the public OpenAPI contract.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON_CLIENT_VERSION=0.29.1
RUFF_VERSION=0.16.5
TYPESCRIPT_CLIENT_VERSION=7.10.1

command -v uvx >/dev/null || { echo "missing uvx" >&2; exit 1; }
command -v npx >/dev/null || { echo "missing npx" >&2; exit 1; }
export RUFF_NO_CACHE=true

find "$ROOT/sdk/python" -mindepth 1 -delete 2>/dev/null || true
uvx --from "openapi-python-client==$PYTHON_CLIENT_VERSION" openapi-python-client generate \
  --path "$ROOT/orch/openapi.yaml" \
  --config "$ROOT/sdk/python-generator.yaml" \
  --custom-template-path "$ROOT/sdk/python-templates" \
  --output-path "$ROOT/sdk/python" \
  --meta uv \
  --overwrite \
  --fail-on-warning
install -m 0644 "$ROOT/sdk/python-high-level/high_level.py" \
  "$ROOT/sdk/python/tarit_sdk/high_level.py"
install -m 0644 "$ROOT/sdk/python-high-level/sandbox.py" \
  "$ROOT/sdk/python/tarit_sdk/sandbox.py"
install -m 0644 "$ROOT/LICENSE" "$ROOT/sdk/python/LICENSE"
install -m 0644 "$ROOT/LICENSE" "$ROOT/sdk/typescript/LICENSE"
uvx --from "ruff==$RUFF_VERSION" ruff check --fix-only "$ROOT/sdk/python"
uvx --from "ruff==$RUFF_VERSION" ruff format "$ROOT/sdk/python"

# Strict Python callers have historically received UnexpectedStatus on a fleet outage.
git -C "$ROOT" apply "$ROOT/sdk/python-snapshot-compat.patch"
# The generator reads every 200 as JSON. A streamed exec answers with
# text/event-stream, which the spec types as a string.
git -C "$ROOT" apply "$ROOT/sdk/python-exec-stream.patch"
# A request or an answer carrying a secret must not print it in its repr.
git -C "$ROOT" apply "$ROOT/sdk/python-secret-repr.patch"
# A recording is several JSON documents for a command or a PTY session, and
# the generator reads any body with a JSON media type as one.
git -C "$ROOT" apply "$ROOT/sdk/python-recording-download.patch"

find "$ROOT/sdk/typescript/src/generated" -mindepth 1 -delete 2>/dev/null || true
npx --yes \
  "openapi-typescript@$TYPESCRIPT_CLIENT_VERSION" \
  "$ROOT/orch/openapi.yaml" \
  --output "$ROOT/sdk/typescript/src/generated/schema.ts"
