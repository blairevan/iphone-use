#!/usr/bin/env bash
# Compile production account transport policy with in-memory HTTP fixtures.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHECK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/iphone-account-transport.XXXXXX")"
trap 'rm -rf -- "$CHECK_DIR"' EXIT
python3 - "$ROOT" "$CHECK_DIR" <<'PY'
from pathlib import Path
import sys
root, out = map(Path, sys.argv[1:])
source = (root / 'apps/ios/IPhoneUseRemote/Sources/Pairing.swift').read_text()
model = source[source.index('struct PairLink:'):source.index('/// Full-screen camera')]
(out / 'PairLink.swift').write_text('import Foundation\n' + model)
(out / 'BrowserError.swift').write_text('enum BrowserToolError: Error { case actionFailed(String), invalidResult }\n')
PY
SOURCES="$ROOT/apps/ios/IPhoneUseRemote/Sources"
xcrun swiftc -parse-as-library -swift-version 6 -target "$(uname -m)-apple-macosx13.0" \
  "$SOURCES/ConcurrencyCompatibility.swift" "$SOURCES/Devices.swift" \
  "$SOURCES/LockReadiness.swift" "$SOURCES/Connection.swift" "$SOURCES/AppLanguage.swift" \
  "$SOURCES/DaemonClient.swift" "$CHECK_DIR/PairLink.swift" "$CHECK_DIR/BrowserError.swift" \
  "$ROOT/scripts/account-transport-check.swift" -o "$CHECK_DIR/check"
"$CHECK_DIR/check"
