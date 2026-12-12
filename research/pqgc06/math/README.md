# Flock mathematical compiler handoff

**PARTIAL | STAGING_ONLY | UNVERIFIED**. Settlement authorization and release
qualification remain false. Complete garbled verifier bytes, peak memory and
time remain null. The roughly 1 GB design target is open.

[Executed EspressoVM source](https://github.com/patrickdugan/EspressoVM/tree/2c2aac874de49fc3556d35245994c36297439a90/research/pqgc06/math)
starts at `582468b399af8a601521f95ebd0e2d5071442bb4`.
[Executed sidecar source](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/473a63d4f69320e7b4009b876659f00438e72fb7/integrations/flock-gym/pqgc06-math)
starts at `5bde9ade668c740185b62fe8c384abe22fd68e31`.
The [sidecar handoff](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/64170f23834b0d538e8f3ed1c4f648a9c5c5abbf/integrations/flock-gym/pqgc06-results)
records the field tests and exact wire layout. The recorder, reader, clear
arithmetic and decoder adapt math code from EspressoVM
`e481f4c66c5da27c4f54010965bf22c74586d837` and sidecar
`9707639539e010e7a6dc6680129cbe683b5763e0`. The original PQGC-05 files and
PQGC-06 preparation are unchanged.

## Scope and observations

The [hosted run](https://github.com/patrickdugan/EspressoVM/actions/runs/48954361062/job/150568754797)
used the default capacity check before each build and before GSV evaluation.
The [receipt](hosted.txt) includes each free-space reading, wall seconds and
maximum resident KiB from GNU time. Each case line records proving and
verification microseconds, proof and commitment bytes, original tuple SHA-256
and native verdict. Times include instrumentation. The Rust verifier runs
on its dedicated worker. Checkpoints are process-global for serial fixtures.

| Stage | Result |
|---|---|
| Baselines | 24 public bundle files, 10 prep members, both probe modes and byte-identical regenerated oracle |
| Native | 4 accepted, 19 freshly proved ProductMismatch rejections, 12 rejected substitutions, 12 public changes, 5 proof/domain/circuit controls and 6 record parser controls |
| Codec | All 23 original proof tuple digests match. All 23 canonical frames round-trip. 13 malformed frames rejected |
| Accepted tapes | Each has 346 parent operations, 373 wiring and 454 assist child operations. All 772 challenge words and 201 nonce checks replayed |
| Rejected tapes | Each has 48 challenge words and 31 nonce checks through the first unequal top products. No merge after rejection |
| Arithmetic | Per accepted fixture, 241 native values captured including one native assist output. Both sparse evaluations, all three sigma values, all 19 gathered terms in recombination and both opening points checked |
| GSV | 4 accepted and 6 rejected in separate processes with fresh garbling per case |
| Assurance | [3.11 and 3.12 each passed 56/56, Lean passed](https://github.com/patrickdugan/EspressoVM/actions/runs/48954361074). This branch skips the out-of-scope Core job on push and PR |

The garbled circuit issued 14,504,016 logical gates. The physical writer
emitted 2,068,747 tables or 33,099,952 bytes for each session. The producer
packet was 34,167,080 bytes including 1,067,008 selected label bytes and
120 setup bytes. The evaluator also receives 8,192 public topology bytes
and 66,688 clear input bytes. Packets stay in memory. The temporary native
handoff uses 16,528 bytes per valid fixture. The GSV test peaked at 119,232
KiB and the native test at 982,068 KiB. Per-process timings include pipe I/O.
The [preceding wiring run](https://github.com/patrickdugan/EspressoVM/actions/runs/48953752447/job/150566805403)
emitted 26,096,304 bytes. Adding the public digest cost 7,003,648 bytes.
Mutations change one top product, an auxiliary zero, a gather, a public
word, or either digest half. Each is a separate negative control.

## Reproduction on a disposable hosted Linux CPU

Run from this checkout with LF line endings, Cargo, rustc, Python 3.11+,
GNU time and Git. Keep all build and temporary directories on one volume.
The harness patches only the disposable Flock checkout and constructs an
example in the disposable WHIR checkout. Use fresh directories for each run.

```bash
set -euo pipefail
sha256sum -c research/pqgc06/math/SHA256SUMS
git clone --no-checkout https://github.com/succinctlabs/flock.git _flock
git -C _flock checkout --detach d5050a6baaccec3270c0609dd74c9f8d75dd5f24
for repo in _side _whir; do
  git clone --no-checkout https://github.com/patrickdugan/zk-rusto-no-bitcoino.git "$repo"
done
git -C _side checkout --detach 473a63d4f69320e7b4009b876659f00438e72fb7
git -C _whir checkout --detach c206024010dd04d505f89e2802d5b4b87a0e8574
export RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=4
bash research/pqgc06/math/run.sh _flock "$(mktemp -d "$PWD/run.XXXXXXXX")"
```

The workflow pins both source trees and builds against the WHIR lockfile.
The native proof stays in process. FM06 frames use a four-byte magic, u32 LE
body length, then the commitment and proof in fixed-int LE order. The outer
cap is 336 KiB. Sequence counts are capped at 16,384 each, charged against
a shared element budget and decoded without allocation hints. All GF(2^128)
bit patterns are field elements. Canonical decoding, selected shape checks
and cryptographic verification are distinct. This is a fixture codec with
no general peer-facing verifier. The application still owns the public record.

The complete tape stays in memory. Each tape digest covers shape digest hex,
observed fields, squeezed fields, native checkpoints (each low then high u64
LE), then u64 LE length-prefixed payloads in recorder order. A child is
spliced at its fork, with its closing digest observed at merge. ProductMismatch
uses an explicit unmerged snapshot. Rejection prefixes cannot define the
accepting circuit. The exported receipts contain no openings or labels.

## Differential boundary and continuation

The replay independently implements BLAKE3 XOF, PoW targets and v2 public
hashing over native absorption data. Absolute flattened offsets in matrix.rs
are specific to this profile. Zerocheck interpolates C on the high 64 nodes
and AB+C on 128 nodes with the low half zero. The 16 multilinear rounds feed
the nine lincheck rounds. The matrix check folds 28,843,706 A and 18,529,807 B
entries by row and checks both evaluations separately. The product check
compares 180 native checkpoints across 12 layers. Each valid fixture also
tests 21 clear public/GKR/gather mutations and two matrix consistency controls.

The first [collector attempt](https://github.com/patrickdugan/EspressoVM/actions/runs/48953450890)
replayed all 772 challenge words but saw zero of 189 checkpoints because
thread-local state stayed on the verifier worker. Shared collection fixed it
in [the rerun](https://github.com/patrickdugan/EspressoVM/actions/runs/48953752447).
All 23 frame hashes and all 23 tape hashes also matched the
[previous execution](https://github.com/patrickdugan/EspressoVM/actions/runs/48954125080).
No numeric mismatch was observed at the checked boundaries.

The clear replay transposes the two 128 by 128 bit ring-switch tensors, folds
their claims with 19 direct evaluations and checks all 15 merged rounds.
The first missing independent arithmetic is the Frobenius assist in
`verify_batch_merged_core`. Derive the scaled linearized coefficients and
grouped claim weights, lower the twisted multipoint and jagged checks and
replace native v in `running == q_eval * v`. Then lower the Fast split
Ligerito opening and its 13-lane BLAKE3 Merkle checks. The ordinary native
nondeferred verifier remains the acceptance oracle.

The garbled subset consumes replayed challenges and a caller-supplied digest
and geometry. It does not derive Fiat-Shamir challenges or verify the matrix,
merged opening or Merkle paths in gates. Bind all of those to the same proof
and statement before measuring an end-to-end ciphertext. The synthetic
sessions use local pipes without an adversarial transport model. No W5
rerun, authority integration, wallet, transaction or deployment is involved.
