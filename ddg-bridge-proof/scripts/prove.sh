#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ANDROID="${1:-$ROOT/ddg-android}"
CSS="${2:-$ROOT/ddg-content-scope-scripts}"
CONFIG="${3:-$ROOT/ddg-privacy-configuration}"
OUT="${4:-$ROOT/evidence}"
python3 "$ROOT/ddg-bridge-proof/scripts/prove.py" \
  --android "$ANDROID" --css "$CSS" --config "$CONFIG" --out "$OUT"
