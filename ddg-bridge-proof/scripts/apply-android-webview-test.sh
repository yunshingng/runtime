#!/usr/bin/env bash
set -euo pipefail

ANDROID_ROOT="${1:?usage: apply-android-webview-test.sh <android-checkout>}"
HARNESS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TEST_SOURCE="$HARNESS_ROOT/ddg-bridge-proof/android-webview/DuckDuckGoBridgeWebViewIntegrationTest.kt"
TEST_DEST="$ANDROID_ROOT/subscriptions/subscriptions-impl/src/androidTest/java/com/duckduckgo/subscriptions/impl/messaging/DuckDuckGoBridgeWebViewIntegrationTest.kt"
MODULE_BUILD="$ANDROID_ROOT/subscriptions/subscriptions-impl/build.gradle"

[[ -f "$TEST_SOURCE" ]] || { echo "Missing integration test source: $TEST_SOURCE" >&2; exit 2; }
[[ -f "$MODULE_BUILD" ]] || { echo "Missing Android module build file: $MODULE_BUILD" >&2; exit 2; }

mkdir -p "$(dirname "$TEST_DEST")"
cp "$TEST_SOURCE" "$TEST_DEST"

python3 - "$MODULE_BUILD" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
marker = "    // DDG controlled WebView bridge integration-test dependencies.\n"
if marker not in text:
    needle = "    ksp project(':codegen-ksp')"
    if needle not in text:
        raise SystemExit("Cannot find stable dependency insertion point in subscriptions-impl/build.gradle")
    deps = """    // DDG controlled WebView bridge integration-test dependencies.
    androidTestImplementation project(':content-scope-scripts-impl')
    androidTestImplementation project(':js-messaging-impl')
    androidTestImplementation project(':feature-toggles-test')
    androidTestImplementation AndroidX.test.ext.junit
    androidTestImplementation AndroidX.test.runner
    androidTestImplementation Testing.junit4

"""
    text = text.replace(needle, deps + needle, 1)
    path.write_text(text, encoding="utf-8")
print("Installed controlled WebView bridge instrumentation test and its test-only dependencies.")
PY
