#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
test "$(git -C "$1" rev-parse HEAD)" = d5050a6baaccec3270c0609dd74c9f8d75dd5f24
export TMPDIR="$(realpath "$2")" CARGO_TARGET_DIR="$(realpath "$2")/native"
d=research/pqgc06
ex="$1/crates/flock-prover/examples/pg06"
mkdir -p "$ex"
cp research/pqgc05/relation.rs "$d"/{decode,trace}.rs "$ex/"
sed '/^fn main() {/,$d' research/pqgc05/main.rs > "$ex/main.rs"
cat "$d/boundary.rs" >> "$ex/main.rs"
python3 "$d/resource_preflight.py" "$TMPDIR"
/usr/bin/time -f 'native_build wall=%e peak_kib=%M' cargo build --release --locked --manifest-path "$1/Cargo.toml" -p flock-prover --example pg06
if [[ ${3:-test} == test ]]; then
  /usr/bin/time -f 'native_test wall=%e peak_kib=%M' python3 -u "$d/boundary.py" "$CARGO_TARGET_DIR/release/examples/pg06"
fi
