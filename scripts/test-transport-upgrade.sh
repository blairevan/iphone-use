#!/usr/bin/env bash
# Compile and exercise the real relay in isolated, offline fixtures.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/iphone-transport-upgrade.XXXXXX")"
trap 'rm -rf -- "$CHECK_DIR"' EXIT
"$ROOT/relay/node_modules/.bin/tsc" -p "$ROOT/relay/tsconfig.json" --noEmit false --outDir "$CHECK_DIR"
printf '%s\n' '{"type":"module"}' > "$CHECK_DIR/package.json"
RELAY_TEST_MODULE="$CHECK_DIR/index.js" node "$ROOT/scripts/test-transport-upgrade.mjs"
