#!/usr/bin/env bash
set -euo pipefail
test "$(git -C "$1" rev-parse HEAD)" = c206024010dd04d505f89e2802d5b4b87a0e8574
export CASES="$(realpath "$2")"
PYTHONPATH=src python3 research/pqgc05/vectors.py "$CASES" > "$CASES.json"
d="$1/integrations/bitvm3-nova/whir-bitvm"
cat "$d/tests/spartan_whir_verifier.rs" research/pqgc05/fallback/{settlement,session}.rs > "$d/tests/pqgc05.rs"
export CASE="${3:-valid0}"
pushd "$d"
rustc --version
exe=$(cargo test --locked --test pqgc05 --no-run --message-format=json-render-diagnostics |
  python3 -c 'import sys,json; [exe]=[j["executable"] for j in map(json.loads,sys.stdin) if j.get("executable") and j["target"]["name"]=="pqgc05"]; print(exe)')
popd
"$exe" --exact pqgc05_release --nocapture
if [ "$#" -ge 4 ]; then
    df -h /tmp
    PYTHONPATH=src python3 research/pqgc05/sessions.py "$exe" "$4" "$CASE"
fi
