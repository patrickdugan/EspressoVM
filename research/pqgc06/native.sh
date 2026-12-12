#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
test "$(git -C "$1" rev-parse HEAD)" = d5050a6baaccec3270c0609dd74c9f8d75dd5f24
export TMPDIR="$(realpath "$2")" CARGO_TARGET_DIR="$(realpath "$2")/native"
d=research/pqgc06
ex="$1/crates/flock-prover/examples/pg06"
mkdir -p "$ex"
test "$(git -C _side rev-parse HEAD)" = 9707639539e010e7a6dc6680129cbe683b5763e0
cp research/pqgc05/relation.rs "$d"/{decode,trace,replay,wiring,matrix}.rs _side/integrations/flock-gym/pqgc06/boolean.rs "$ex/"
sed '/^fn size</,$d;s/, fs, path::Path, time::Instant//' research/pqgc05/main.rs > "$ex/main.rs"
sed -e 's/crate::challenger/flock_transcript::challenger/g' \
    -e "/^impl<Ch: Challenger> Challenger for RecordingChallenger<Ch> {/r $d/record_target.rs" \
    "$1/crates/flock-transcript/src/transcript_record.rs" > "$ex/local_record.rs"
cat "$d/boundary.rs" >> "$ex/main.rs"
python3 "$d/resource_preflight.py" "$TMPDIR"
/usr/bin/time -f 'native_build wall=%e peak_kib=%M' cargo build --release --locked --manifest-path "$1/Cargo.toml" -p flock-prover --example pg06
if [[ ${3:-test} == capture ]]; then
  /usr/bin/time -f 'capture wall=%e peak_kib=%M' python3 -u "$d/boundary.py" "$CARGO_TARGET_DIR/release/examples/pg06" capture
elif [[ ${3:-test} == test ]]; then
  /usr/bin/time -f 'native_test wall=%e peak_kib=%M' python3 -u "$d/boundary.py" "$CARGO_TARGET_DIR/release/examples/pg06"
fi
