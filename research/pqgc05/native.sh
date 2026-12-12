#!/usr/bin/env bash
# Run at the EspressoVM root against a disposable Flock checkout.
set -euo pipefail
test "$(git -C "$1" rev-parse HEAD)" = d5050a6baaccec3270c0609dd74c9f8d75dd5f24
export PYTHONPATH=src
python3 -m unittest discover -s tests -p test_pqgc_statement_reference.py
python3 research/pqgc05/vectors.py "$2" > "$2.json"
sha256sum "$2.json"
ex="$1/crates/flock-prover/examples/pqgc05"
mkdir -p "$ex"
cp research/pqgc05/*.rs "$ex/"
rustc --version
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/$1/target}"
cargo build --manifest-path "$1/Cargo.toml" --locked --release -p flock-prover --example pqgc05 --features mul-count,hash-count
/usr/bin/time -v "$CARGO_TARGET_DIR/release/examples/pqgc05" "$2"
