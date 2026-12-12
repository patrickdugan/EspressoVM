#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
test "$(git -C "$1" rev-parse HEAD)" = d5050a6baaccec3270c0609dd74c9f8d75dd5f24
export TMPDIR="$(realpath "$2")" CARGO_TARGET_DIR="$(realpath "$2")/native"
umask 077
export MATH_INPUTS="$(mktemp -d "$TMPDIR/math.XXXXXXXX")"
trap 'rm -f "$MATH_INPUTS"/valid{0,1,2,3}.math "$MATH_INPUTS/valid0.paths"; rmdir "$MATH_INPUTS"' EXIT
export PYTHONPATH=src
python3 research/pqgc05/bundle.py
python3 research/pqgc06/verify_prep.py
python3 research/pqgc05/vectors.py "$TMPDIR/cases" > "$TMPDIR/oracle.json"
cmp "$TMPDIR/oracle.json" research/pqgc05/receipts/oracle.json
d=research/pqgc06/math
ex="$1/crates/flock-prover/examples/pg06"
mkdir -p "$ex"
test "$(git -C _side rev-parse HEAD)" = 76c5cb1fca2c0d05863472b39fd0850a74887345
cp research/pqgc05/relation.rs "$d"/{decode,trace,binding,replay,wiring,matrix,twisted,fast}.rs _side/integrations/flock-gym/pqgc06-math/{boolean,assist,split}.rs "$ex/"
cp research/pqgc05/receipts/native.txt "$ex/baseline.txt"
cp research/pqgc05/main.rs "$ex/"
sed -e 's/crate::challenger/flock_transcript::challenger/g' \
    -e "/^impl<Ch: Challenger> Challenger for RecordingChallenger<Ch> {/r $d/record_target.rs" \
    "$1/crates/flock-transcript/src/transcript_record.rs" > "$ex/local_record.rs"
python3 "$d/instrument.py" "$1" "$ex"
cat "$d/frame.rs" >> "$ex/main.rs"
rustc --version
python3 "$d/../resource_preflight.py" "$TMPDIR"
/usr/bin/time -f 'native_build wall=%e peak_kib=%M' cargo build --release --locked --manifest-path "$1/Cargo.toml" -p flock-prover --example pg06

/usr/bin/time -f 'math_test wall=%e user=%U peak_kib=%M' "$CARGO_TARGET_DIR/release/examples/pg06" "$TMPDIR/cases"

side=_side/integrations/flock-gym/pqgc06-math
bash "$side/build.sh" _whir "$d/../resource_preflight.py" "$TMPDIR"
python3 "$d/../resource_preflight.py" "$TMPDIR"
/usr/bin/time -f 'gsv_test wall=%e user=%U peak_kib=%M' python3 "$side/test_wiring.py" "$TMPDIR/target/release/examples/pqgc06" "$MATH_INPUTS"

python3 "$d/../resource_preflight.py" "$TMPDIR"
/usr/bin/time -f 'path_test wall=%e user=%U peak_kib=%M' python3 "$side/test_paths.py" "$TMPDIR/target/release/examples/pqgc06" "$MATH_INPUTS/valid0.paths"
