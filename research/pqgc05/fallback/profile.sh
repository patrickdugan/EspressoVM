#!/usr/bin/env bash
set -euo pipefail
test "$(git -C "$1" rev-parse HEAD)" = c206024010dd04d505f89e2802d5b4b87a0e8574
export CASES="$(realpath "$2")"
PYTHONPATH=src python3 research/pqgc05/vectors.py "$CASES" > "$CASES.json"
d="$1/integrations/bitvm3-nova/whir-bitvm"
cat "$d/tests/spartan_whir_verifier.rs" research/pqgc05/fallback/{settlement,session}.rs > "$d/tests/pqgc05.rs"
cd "$d"
rustc --version
cargo test --locked --test pqgc05 pqgc05_release -- --nocapture
