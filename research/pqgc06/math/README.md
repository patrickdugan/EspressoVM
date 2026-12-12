# Flock mathematical compiler handoff

**PARTIAL | STAGING_ONLY | UNVERIFIED**. Settlement authorization and release
qualification remain false. Complete garbled verifier bytes, peak memory and
time remain null. The roughly 1 GB design target is open.

[Executed EspressoVM source](https://github.com/patrickdugan/EspressoVM/tree/1ef0ebf9166a826911b4e12827d2d6884e645c85/research/pqgc06/math)
starts at `582468b399af8a601521f95ebd0e2d5071442bb4`.
[Executed sidecar source](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/76c5cb1fca2c0d05863472b39fd0850a74887345/integrations/flock-gym/pqgc06-math)
starts at `5bde9ade668c740185b62fe8c384abe22fd68e31`.
The [sidecar handoff](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/5b8a6b72c4492faf1329d65e7b1b09eca25ae9ac/integrations/flock-gym/pqgc06-results)
records the field tests and exact wire layout. The recorder, reader, clear
arithmetic and decoder adapt math code from EspressoVM
`e481f4c66c5da27c4f54010965bf22c74586d837` and sidecar
`9707639539e010e7a6dc6680129cbe683b5763e0`. The original PQGC-05 files and
PQGC-06 preparation are unchanged.

## Scope and observations

The [hosted run](https://github.com/patrickdugan/EspressoVM/actions/runs/48958189404/job/150581003542)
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
| Codec | All 23 original proof tuple digests match. All 23 canonical frames round-trip at 167,360 bytes each. 15 malformed frames rejected |
| Accepted tapes | Each has 346 parent operations, 373 wiring and 454 assist child operations. All 772 challenge words and 201 nonce checks replayed |
| Rejected tapes | Each has 48 challenge words and 31 nonce checks through the first unequal top products. No merge after rejection |
| Arithmetic | Per accepted fixture, 241 original and 312 assist base-field checkpoints, 35 split extension checkpoints and 423 paths matched. Both sparse evaluations, all three sigma values, all 19 gathered terms in recombination and both opening points checked |
| GSV | 4 wiring accepts and 6 rejects. On valid0, 423 separate path accepts and 48 rejects |
| Assurance | [3.11 and 3.12 each passed 56/56, Lean passed](https://github.com/patrickdugan/EspressoVM/actions/runs/48958188597). This branch skips the out-of-scope Core job on push and PR |

The garbled wiring circuit issued 14,504,016 logical gates. The physical writer
emitted 2,068,747 tables or 33,099,952 bytes for each session. The producer
packet was 34,167,080 bytes including 1,067,008 selected label bytes and
120 setup bytes. The evaluator also receives 8,192 public topology bytes
and 66,688 clear input bytes. Packets stay in memory. The temporary native
handoff uses 16,528 bytes per valid fixture. The GSV test peaked at 119,192
KiB and the native test at 981,380 KiB. Per-process timings include pipe I/O.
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
git -C _side checkout --detach 76c5cb1fca2c0d05863472b39fd0850a74887345
git -C _whir checkout --detach c206024010dd04d505f89e2802d5b4b87a0e8574
export RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=4
bash research/pqgc06/math/run.sh _flock "$(mktemp -d "$PWD/run.XXXXXXXX")"
```

To compare a fresh run, append `2>&1 | tee rerun.log` to the final bash
command above. From the repository root, compare deterministic records
separately from timings and resource counters.

```bash
python3 - <<'PY'
from pathlib import Path
def records(path):
    result = {}
    for line in Path(path).read_text().splitlines():
        if line.startswith(('frame ', 'tape ', 'assist valid', 'split valid')):
            stage, name, fields = line.split(' ', 2)
            key = (stage, name)
            assert key not in result, key
            result[key] = fields.split(' elapsed_us=')[0]
    assert len(result) == 23 + 23 + 4 + 4
    return result
assert records('rerun.log') == records('research/pqgc06/math/hosted.txt')
PY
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
hashing. The two recorded operation schedules are pinned by digest.
binding.rs reconstructs all 1,201 scalar and 209 payload slots per valid
proof and the 248 scalar and 36 payload slots per early rejection. The
first PoW target is derived from the live entry count. Seeds, joins and
the scaled opening target read only already computed challenges. The
reader checks each reconstructed input and squeeze against the native
tape. Arithmetic consumes the replay's challenge vector. Two controls
compare changed scalar and nonce slots while holding squeezes fixed.
Absolute flattened offsets in matrix.rs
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
[previous execution](https://github.com/patrickdugan/EspressoVM/actions/runs/48954361062).
No numeric mismatch was observed at the checked boundaries.

The first [path export](https://github.com/patrickdugan/EspressoVM/actions/runs/48957487479)
stopped at a count assertion. The 426 leaf and 1,092 parent operations
include the public digest's three chunks and two parents. The opening
alone has 423 paths and 1,090 siblings. The corrected
[path run](https://github.com/patrickdugan/EspressoVM/actions/runs/48957593984)
checked all three query levels and exercised GSV on valid0. Its four
assist and four split digests also match the proof-bound replay.

### Opening arithmetic

The clear replay transposes both 128 by 128 bit ring-switch tensors, folds
their claims with 19 direct evaluations and checks all 15 merged rounds.
For each ring claim, the image of basis bit k is its equality weight
scaled by the batching coefficient. The trace-dual basis converts those
images into coefficients of a linearized polynomial. Applying the 128
Frobenius powers to the reported duals and adding the direct group gives
the assist value v in `running == q_eval * v`.

As a second check, rank all 6,409 occupied cells by column and evaluate
each twisted dense equality tensor directly. All 256 duals and one direct
group match. Check 15 twisted rounds and 32 anchor rounds using a forward
carry and borrow recurrence at the three endpoints. The assist digest
covers 256 coefficients, one batch target, 15 folds, two equality factors,
32 anchor folds and three pairs of endpoint values. Four fixed-challenge
mutations change a dual, a round, an anchor message and a column height.

The Fast opening starts at challenge 242. Rebuild the split extension
sumcheck and batch five out-of-domain claims. Derive the low address bits
in each stratum and verify every row against its non-root BLAKE3 cap.
Fold the lanes and check the enforced values. Project the remaining
coordinates through the code switches and reconstruct the final eight
weights from equality and subspace polynomials. Their inner product with
the 16 base words must close the final claim. Each split digest covers
35 extension checkpoints in coordinate order. The separate assist and
split digests use the tape's field encoding. The first row, cap and sibling
at each level and the final polynomial are also perturbed in clear tests.

| Level | Lanes | Queries | Siblings per path | Cap entries |
|---|---:|---:|---:|---:|
| Initial | 13 | 244 | 3 | 128 |
| Recursive | 16 | 119 | 2 | 64 |
| Final | 16 | 60 | 2 | 32 |

### What the measurements cover

The valid0 path input occupies 170,435 ephemeral bytes. For each of
12 shapes the harness changes one leaf bit, one selected cap bit, one
sibling bit and one query bit in separate negative sessions. Byte totals
count only the 423 successful sessions. Timings and peak RSS include
controls. The path harness peaked at 24,500 KiB. Low address bits are wires. Public stratum bits select a fixed
cap slice. These circuits have separate outputs and independent labels.

| GSV component | Logical gates | Physical blocks | Ciphertext bytes | Producer bytes |
|---|---:|---:|---:|---:|
| Wiring with public digest | 14,504,016 | 2,068,747 | 33,099,952 | 34,167,080 |
| All valid0 paths | 169,303,086 | 29,551,264 | 472,820,224 | 494,438,760 |
| Sum of separate sessions | 183,807,102 | 31,620,011 | 505,920,176 | 528,605,840 |

The sum gives a component budget for this decomposition. It cannot predict
the size or memory of a single connected circuit. Next, share statement,
cap and proof wires, derive Fiat-Shamir and query indices in gates and
include the matrix, merged opening, assist and split arithmetic in one
acceptance bit. Count the physical writer again after those connections.
The arithmetic differential still uses native geometry, checked claim
structures and the recorded operation schedule. The ordinary nondeferred
native verifier remains the acceptance oracle. The synthetic sessions
use local pipes without an adversarial transport model. No W5 rerun,
authority integration, wallet, transaction or deployment is involved.
