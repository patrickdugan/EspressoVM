# PQGC-05 terminal release | STAGING_ONLY

All release flags remain false. Settlement authorization is false. Security is UNVERIFIED.
The pinned [goal](../../docs/PQGC05_GOAL.md) defines the fixture and historical F6 scope.

**Result.** The native Flock proof and the separate W5 garbled fallback both
passed their staging controls. The W5 proof uses verifier-side hash
preprocessing. A complete garbled Flock verifier remains open.
Run `python3 research/pqgc05/bundle.py` on the evidence branch to verify
the public file hashes, control counts and measured sizes. The external
sidecar pin is checked separately in CI. The two-session job runs on
workflow dispatch or a research push whose head message contains `[W5]`.

## Native Flock | COMPLETE for the public fixture

[Hosted evidence](receipts/native.txt) at `7dfe7b49ec86da49ca4d88652937998d251cbb2a`
records four accepted nonzero payouts, four distinct roots and all twelve directed
cross-statement rejections under one circuit digest. All 19 semantic negatives
made it through proving with fresh Fiat–Shamir bindings. Verification rejected
each at product GKR. No semantic case is credited to a prover refusal.
Separate controls cover 12 word changes, a changed circuit with the same public
values, a wrong challenge domain, cap, gather and merged opening corruption,
and six malformed inputs. The Python reference independently checks 1,536 bit
changes. The Rust controls sample one bit per word.

The golden case funds 100,000 sats and pays 97,500 after six blocks. The
circuit digest is `8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1`.
The proof takes 163,207 bytes with bincode 1.3, plus 4,145 bytes for the
commitment including parameters. Boolean and wiring sections take 4,257
and 4,113 bytes respectively, with 154,836 bytes for the merged PCS and
one option tag for the absent element proof. First setup took 560,313 µs.
The four proving times span 0.583–1.257 s and verification 188–192 ms.
Peak RSS for the 16.68 s suite was 981,308 KiB. These are one-run Linux
observations. The setup rebuilds sparse public matrices and the registry.
There is no separate stored proving or verification key in this harness.

### Exact boundary

* The caller owns the network, policy, statement ID, expected metadata root,
  decoded transaction and the statement under review. `Records.encode` in
  [vectors.py](vectors.py) is trusted deterministic verifier preprocessing.
  It enforces types, routes' encoding, single input/output shape, satoshi
  bounds, canonical JSON, digest and script encoding. This bounded profile
  uses 22-byte beneficiary scripts, at most 16-byte route names, a record of
  at most 8,192 bytes and at most 128 padded SHA-256 blocks. An authenticated
  upstream transaction decoder and state store are required in deployment.
  Never accept the raw record from a prover. The circuit does not parse JSON
  or establish consistency of duplicated fields in arbitrary byte strings.
* The 192-byte prefix is exactly the reference's twelve little-endian words.
  The record continues with caller root, transaction policy digest, seven
  numeric words, two five-word outpoint/beneficiary records and three padded
  route names. Four u32-LE length-prefixed messages follow. These are the
  canonical context including its final LF, domain-separated trusted ID,
  canonical policy and domain-separated terminal metadata. The metadata
  includes network, trusted ID, policy digest and transaction fields.
* [main.rs](main.rs) derives 158 public words for the golden layout. These
  include all 12 original words, structured public fields, fixed checks, routes,
  IV and 116 SHA message words. [relation.rs](relation.rs) adds identity-C
  rows in the SHA table's unused tail, retaining its pinned one. The full
  SHA chains start at the IV. Converted output bits use index XOR 24 within
  each 32-bit word. Wiring checks context, ID, policy and both roots against
  the hash outputs. It also checks the anchor, transaction policy, outpoint,
  beneficiary, terminal/release route and payout against policy and output.
  Ripple borrow constraints enforce positive values, strict conservation,
  both fee caps, positive window and sufficient transaction delay. The fixed
  check word requires every computed bit. The host supplies no verdict.
* All inputs and witness values are public or derivable in this fixture.
  `Engine.verify` rebuilds its own circuit and PCS settings. Both Flock entry
  points call `bind_statement_circuit` internally, including the circuit digest
  and the left-folded BLAKE3 digest of the full public vector. The nondeferred
  verifier closes the sigma assertion, Boolean matrix and merged opening.
  Proof objects remain in process. No wire decoder for hostile Flock proofs
  or zero-knowledge property is claimed.

### Flock garbling | BLOCKED

The [instrumented verifier](receipts/operations.txt) uses 29 active rows,
192 wire classes, 12 product layers, 66 sumcheck rounds, 91 grinding nonces
and 19 gathered values. The full verify recorded 366,125 native F128
multiplications including inversion internals and 491 inversions. Merkle
counters report 426 leaf calls, 1,732 leaf compressions and 1,092 pair
calls. Transcript counters report 432 squeezes, 18,784 squeezed bytes and
201 PoW checks. These counters cannot determine physical Boolean gates.

The F6 plan at sidecar `81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a`
fixes mixed-class Slim, 256 rows, 46 lanes, a specific BLAKE3 matrix and a
170,216-byte layout. This circuit uses Fast, m=22, log inverse rate 1,
log batch 6 and 13 lanes. A compiler must lower the v2 statement digest,
wiring transcript fork/join, live-mask/sigma and GKR checks, new sparse
matrix and 19 direct gather openings together with the new transport and
Merkle geometry. No matching F6 composition program was found. Flock GC
gates, ciphertext, setup, label traffic, memory and elapsed time are null.
Do not repackage the native serializations into the old F6 offsets.

### Regtest lifecycle | PARTIAL

[Core 31.1 evidence](receipts/regtest.txt) at
`ed63553a1dc1f0da0c48fcec6ff3d3352a8a3345` exercised a disposable
wallet-owned P2WPKH output with a BIP68 six-block relative lock. Core decoded
a signed release, and the harness checked its funded input, beneficiary,
amount, fee, exact sequence, live script and SHA-256 against confirmed bytes.
The verifier accepted the new record and rejected a reanchored diversion and
a proof substitution. Premature relay failed, mature inclusion succeeded,
duplicate relay failed and chain state survived restart and invalidate/reconsider.
This is a maturity control. A funded disprove hash-lock, timeout recovery,
PQSB custody and a garbled proof controlling an on-chain branch remain untested.
The wallet signed independently. No signed bytes or keys are exported.

## Reproduce

Use Linux with Python 3.11+, Rust 1.100.1 and GNU time. Start in the EspressoVM
checkout with three disposable sibling directories. Use LF checkouts. The
scripts stage source in these disposable trees. Keep build targets and
temporary files on a volume with adequate physical backing space. A W5 run
needs two simultaneous ciphertext copies plus toolchains and build outputs.

```sh
git clone https://github.com/succinctlabs/flock.git _flock
git -C _flock switch --detach d5050a6baaccec3270c0609dd74c9f8d75dd5f24
export RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=4 PYTHONPATH=src
tmp=$(mktemp -d)
bash research/pqgc05/native.sh _flock "$tmp/cases"
# With BITCOIN_BIN pointing at the pinned Core 31.1 bin directory
python3 research/pqgc05/lifecycle.py _flock/target/release/examples/pqgc05
git clone --filter=blob:none https://github.com/patrickdugan/zk-rusto-no-bitcoino.git _whir
git -C _whir switch --detach c206024010dd04d505f89e2802d5b4b87a0e8574
git clone --filter=blob:none https://github.com/patrickdugan/zk-rusto-no-bitcoino.git _transport
git -C _transport switch --detach 5bde9ade668c740185b62fe8c384abe22fd68e31
python3 _transport/integrations/flock-gym/pqgc05/prepare_transport.py "$tmp/w5.py"
for case in valid0 valid1; do
    bash research/pqgc05/fallback/profile.sh _whir "$tmp/cases" "$case" "$tmp/w5.py"
done
```

The [workflow](../../.github/workflows/pqgc05.yml) pins Core archive and source
checkouts. The original timing run omitted the later mul-count and hash-count
features. The normalized oracle JSON must hash to
`13f5a0cb9125e127a208d9cf84eefd219140238b8d3498d952c7764ef3d064a2`.
The prepared source at `548ad7e7f91ceb37733d66604b8a7482f4b3237f`
has SHA-256 `9d4b62ec7ba854f283af6664596239e71402de9c412042e3d090527f326f54ea`
for the reference and `0bb97ed4b6cf2d6f47264bcaadb5e25713e032a4880bb6e920f59ed43b55b883`
for its tests. Local redirected Windows audit output had SHA-256
`d1a3b03e81f735e534927b069eeb288a60beb4d967bb87dad17c7deebd7e555f`.

## W5 dynamic DirectSparse fallback

The implementation at `288743932f1eb556168532334b47d39c371f0486` appends
two test modules to the disposable whir-bitvm integration's
`tests/spartan_whir_verifier.rs`. It uses that test's spec compiler, proof
codec, KoalaBear field, quintic extension and control profile number. The
actual verifier specification SHA-256 is
`a7ded230f71d21671acd425da3018fd1f295950671cccbe11f30919a2332d181`.
Pin the complete specification and source. Neither the profile number nor
the specification digest alone commits to expanded gate order. The sidecar
receipt's source field identifies the original verifier profile commit
7dfe7b49, while the session runner and measured transport have separate pins.

The R1CS uses 512 rows, 512 witness entries and 274 public elements.
It accepts the same four fixtures. The host computes SHA-256 from the same
four public messages as the Flock path. The verifier forms two 400-byte
buffers and uses 134 injective 24-bit little-endian limbs per buffer. Two
equations per witness limb enforce equality with both the submitted fields
and independently computed commitments, anchor, payout, input, beneficiary
and route. Six more public numbers feed eight 20-bit slack decompositions.
The verifier rejects operands outside the 20-bit amount or 16-bit delay
profile before field conversion. Differences stay below the modulus and a
negative result cannot fit 20 bits. All 19 semantic negatives are direct
R1CS satisfaction tests in this backend. The separate rejecting session
uses the valid0 proof with valid1 public inputs and the valid1 digest.

This is an 80-bit **parameter setting** with DirectSparse, capacity-bound
assumption, folding factor 2, starting log inverse rate 6, initial reduction
factor 2 and zero PoW bits. No security level is inferred. The upstream
two-row control is a different relation. The earlier F6, stronger S1 and
Flock figures are not estimates of W5.

The [logical profile](receipts/dynamic.txt) records 334,211,684 nonfree
and 869,209,281 free gates. Its bytes field was a projection. The [first
instrumented writer](https://github.com/patrickdugan/EspressoVM/actions/runs/48931621880)
stopped when that projection exceeded the actual file by 3,968 bytes.
At GSV `af374b4a5bb5a805ecaea749c61ff446986e8f10`,
`src/circuit/streaming_mode.rs::add_gate` increments counts before
`src/circuit/modes/garble_mode.rs::evaluate_gate` skips unreachable outputs.
Both writers emitted 334,211,436 16-byte blocks. The W5 transport pins
5,347,382,976 bytes. No padding is used to reach the former projection.

### Fresh W5 execution | COMPLETE for this fallback

Both jobs in [run 48932089278](https://github.com/patrickdugan/EspressoVM/actions/runs/48932089278)
passed with fresh independent garbling and a separate Rust evaluator. The
controller removed the original ciphertext after the real EspressoVM client
received it. The evaluator reconstructed its public choices from the
transported proof and its own expected record, consumed the admitted stream
to EOF and decoded the single output using the precommitted label hashes.
The producer's expected verdict in the transport receipt is a fixture
prediction. It is never an input to the circuit.

| Measurement | [Honest](receipts/valid0.txt) | [Substitution](receipts/valid1.txt) |
|---|---:|---:|
| Verdict | accept | reject |
| Setup and fixture checks, µs | 688 | 951 |
| Plain circuit including native setup, s | 21.983 | 37.429 |
| Garbling through setup write, s | 45.500 | 68.948 |
| Selected-label write, µs | 1,224 | 1,521 |
| Producer peak RSS, KiB | 212,536 | 212,576 |
| Admission and handoff controls, s | 43.111 | 29.462 |
| Input verification in evaluator, µs | 18,153 | 25,222 |
| Separate evaluator process, s | 33.63 | 56.49 |
| Evaluator peak RSS, KiB | 216,004 | 215,872 |
| Session elapsed, s | 131.091 | 166.890 |
| Public manifest, bytes | 35,488 | 35,489 |
| Accounted payload, bytes | 5,356,419,044 | 5,356,419,045 |

Payload adds emitted ciphertext, manifest, 11,764 proof bytes, 7,191,024
setup bytes, 1,797,728 selected-label bytes and 64 tag bytes. Each process
derives the 45,567-byte public verifier specification locally. These figures
exclude build time, a separate plain execution and distribution of external
trust anchors. The 112,358 input bits include independently supplied public
values and statement digest. The five controls per session reject wrong
application context, a changed session ID under the original tag, a changed
packet digest, a second claim ID and a second local consumption. The
session-ID check is a mutation under a fresh local key. No distributed
cross-host replay test was performed.

## Trust, privacy and unresolved costs

* **Public inputs.** This staging workload discloses the policy, statement,
  transaction metadata, public proof and all verifier choices. The evaluator
  needs the actual Boolean inputs. There is no private witness requirement
  here and no OT cost in this experiment. A private deployment would need
  separate leakage analysis and a reviewed input protocol. In particular,
  revealing both labels or logging the garbling seed compromises the session.
* **Authenticated delivery | PARTIAL.** The local controller samples a
  32-byte HMAC key per session. The producer uses a fresh 32-byte seed and
  exports a public salt, constant labels, and two SHA-256 commitments per
  input and output, indexed by salt, position and choice. The controller
  binds session, context, setup, ciphertext and proof with HMAC-SHA256 before
  acknowledging selection. A second tag covers the manifest, public input
  hash and selected packet. The receiver rehashes files, claims through the
  admission client and creates an exclusive one-use marker. The Rust process
  checks each selected label against the bit derived from its own fixture
  and the transported proof, then matches exactly one committed output.
  This is one trusted local controller, not a network key exchange or an
  independent attestation service. A fresh temporary spool per experiment
  demonstrates within-session replay checks only. Global history, durable
  rollback protection, crash recovery and pre-funding commitments are open.
* **Malicious garbler | BLOCKED.** A dishonest producer can garble a
  different function or commit to a swapped output mapping. Authenticating
  its bytes cannot resolve either problem. No reviewed consistency proof,
  cut-and-choose with input and output consistency, or distributed setup
  is wired into this backend. Each additional full W5 stream would add
  5,347,382,976 ciphertext bytes before checks. The number of executions
  for a target error, challenge protocol, setup traffic and actual malicious
  security cost are unknown. AES-CCR, Free-XOR correlation assumptions,
  Fiat–Shamir, Merkle and hash binding, and lifetime composition including
  quantum queries remain unqualified. A 256-bit seed does not widen the
  128-bit labels or close these bounds.
* **Reject authority | BLOCKED.** The local output commitment includes salt,
  index and bit. It is not the funded Bitcoin SHA-256 hash of a raw reject
  preimage. The garbler knows both possible outputs. Even prefunding the
  hash of its reject label would let it trigger rejection unilaterally.
  Independent setup must bind the funded script to the intended reject
  preimage and enforce control over who can learn it. A verifier result
  never substitutes for policy, signatures, dispute windows, disclosure
  controls or recovery authorization. No custody API consumes these results.
* **Resource boundary.** The proof is sent once as public bytes. Its
  framing also determines label choices. Setup is 48 + 64 × 112,359 bytes,
  selection is 16 × 112,358 bytes and the two local tags add 64 bytes.
  Network framing, authenticated state distribution, retries, external
  key management, production setup and live deployment total remain null.
  Disk copies, transmitted bytes and transaction vbytes are distinct.

## Continuation

Start at EspressoVM `288743932f1eb556168532334b47d39c371f0486` and
sidecar `5bde9ade668c740185b62fe8c384abe22fd68e31` for the executed
sessions. Use the final evidence commit for the bundle checker. Run
`native.sh` first. Capture the v2 binding and forked wiring transcript
on valid0, then compare a new Boolean lowering round by round against the
12 layers, 66 rounds, 91 nonces and 19 packed claims in the operation
receipt. Require the same public-vector digest and all substitution controls
before measuring a new Flock wire plan. Independently review label authority
and the pre-funding dispute design before any funded integration.
