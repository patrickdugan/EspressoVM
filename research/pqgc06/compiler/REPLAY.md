# PQGC-06-C3: native accepted-tape wire replay

**PARTIAL | STAGING_ONLY | UNVERIFIED**. The new clear gate replay connects the C1 cached BLAKE3 compiler and C2 subfield multiplier at the scaled transcript slot. It does not close Flock's arithmetic, wiring, sumcheck, sparse-matrix, Merkle or PCS claims. The transcript acceptance bit denotes only the conjunction of the grinding predicates. No Bitcoin node, custody authority, production garbling or public broadcast is used.

## Provenance and execution

Base: EspressoVM `a61903eee0f4c332f6480374a9e3fedbcd9956ba`, native Flock `d5050a6baaccec3270c0609dd74c9f8d75dd5f24`. The original 29-row replay source is `research/pqgc06/math/{binding,replay,trace,record_target}.rs`. The 30-row canonical SHZ relation is separately identified by its circuit digest. C3 uses the strict FM06 boundary code and the actual native verifier. The instrumented recorder runs only after an independent ordinary verifier accepts the same decoded proof and record.

The native exporter separates independently lowered proof literals, Back/Scaled references, and payloads from the native observed words and squeezed challenges. These expected words never drive the JS wire graph. The public vector is rehashed with the Flock non-root digest; the v2 prefix's registry, rows and circuit digest are public constants. The scaled slot reuses the immediately preceding q_eval input wire, and the replay derives the exact PoW target from the authoritative live count. Seeds and merge digests must reference the identical derived wire identities. All accepted operations are traversed; a changed grinding input is processed on the same complete graph, even after a failed condition.

Raw public fixture records, FM06 proofs and transcript tapes are confined to disposable storage with private permissions and removed by the runner. Only aggregate receipts and public graph metadata are emitted. The historical accepted profile pins the circuit and shape digests and expects 1201 observed words, 209 payloads, 772 challenge words and 201 nonce checks. The 30-row profile must independently capture its own schedule; if its geometry or binding differs, the legacy lowering fails closed and reports the native shape and counts. No assumption of equality of the two circuits is used.

## Executed selftest

```sh
node research/pqgc06/compiler/wire_replay.js --selftest | diff - research/pqgc06/compiler/replay_selftest.json
sha256sum -c research/pqgc06/compiler/REPLAY_SHA256SUMS
```

The synthetic test exercises delayed fork merge, a scaled slot and six derived challenges. It independently changes an expected oracle word without altering the graph or its transcript predicate; a zero-bit nonce mutation rejects without changing topology. This is a regression test of the new replay plumbing, not a native Flock receipt.

## Hosted native gate

The workflow builds a disposable example against the original locked Flock workspace. Its two jobs handle four historical valid records and the independent canonical SHZ record. The historical job also checks twelve directed native proof substitutions. Native challenge/observation equality, all nonce conditions and stable topology across mutations are mandatory. The 19 historical native semantic negatives are prior evidence; they are not rerun by this C3 accepted-tape experiment. No rejected native prefix may be used to derive an accepting graph.

```sh
# from repo root with a disposable Flock checkout at the pinned commit
python3 research/pqgc06/compiler/prepare_capture.py _flock
cargo build --release --locked --manifest-path _flock/Cargo.toml -p flock-prover --example pqgc06c3
RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=4 python3 research/pqgc06/compiler/run_native_replay.py _flock/target/release/examples/pqgc06c3 historical
RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=4 python3 research/pqgc06/compiler/run_native_replay.py _flock/target/release/examples/pqgc06c3 shz
```

Use the existing resource preflight before building and executing, including physical backing-volume checks if using WSL. The GitHub workflow uses disposable hosted Linux. Never upload the tape directory or labels.

## Next

Record the actual hosted aggregate receipts with exact source pin. If the 30-row shape diverges, derive a fresh profile-specific symbolic binding from its native verifier and do not force the 29-row offsets. Connect the native replay to the existing clear wiring, matrix, assist and opening oracles, sharing proof, public and cap wires. Lower dynamic field arithmetic with C2, then run the combined verifier graph against every native positive and negative control. A graph digest must bind the full expanded topology; the current 32-bit fingerprint is only a diagnostic. Until the complete circuit executes, its physical ciphertext size and release qualification stay unknown/false.
