# PQGC-06-C1 / SHZ-ESPRESSO-02: compiler kickoff

**PARTIAL | STAGING_ONLY | UNVERIFIED.** All custody, settlement, release and public broadcast flags remain false. Full connected Flock ciphertext size, timing, memory and qualification remain null.

## Source and profile boundary

- EspressoVM base: `6826c8fe2120cdc7bc982f125aa11345604c37ca`.
- Native Flock: `d5050a6baaccec3270c0609dd74c9f8d75dd5f24`.
- GSV: `af374b4a5bb5a805ecaea749c61ff446986e8f10`.
- Clear arithmetic sidecar: `76c5cb1fca2c0d05863472b39fd0850a74887345`.
- Read `research/pqgc06/GOAL.md`, `math/README.md`, `math/replay.rs`, `math/binding.rs`, `math/trace.rs`. The existing hosted 29-row transcript replay checks 772 challenge words and 201 nonce conditions; the separate GSV wiring and path components emitted 505,920,176 bytes in aggregate. Their sum is not a connected-circuit measurement. The canonical 30-row SHZ boundary (`f42aa1d2...`) is a distinct circuit from the historical 29-row PQGC-05 circuit (`8201823c...`).

## Implemented and executed

`wire_fs.js` builds and evaluates a streaming XOR/AND wire graph with an optional gate-emission callback. It implements BLAKE3 compression, an append-only XOF with immutable prefix chaining-value reuse, Flock's non-root public-vector left fold, transcript framing, two-scalar fork seeds and merge digests, and nonce checks as wire predicates. Addition uses the identity maj(a,b,c)=a XOR ((a XOR b) AND (a XOR c)), with a single nonlinear majority gate per carry bit before constant folding. Graph choices depend on public lengths, flags and wire identity. Secret bit values are used only for clear gate evaluation. The 32-bit topology fingerprint is a diagnostic checksum, not an authentication mechanism. A future production backend must not retain clear wire values.

The 14 official BLAKE3 known-answer cases use input byte i mod 251 and include root XOF output beyond 64 bytes. Source: https://github.com/BLAKE3-team/BLAKE3/blob/master/test_vectors/test_vectors.json, Git blob `f6da91792c6cdf5c6a0f6dad01803045bb204a68`. The synthetic framing check independently assembles bytes but shares the compression primitive. The synthetic fork and PoW fixtures exercise the code; they do not establish native Flock equivalence. Flock public-digest differentiation is tested only against ordinary root XOF. Native digest parity is outstanding.

| Synthetic nine-squeeze profile | Compressions | Logical ANDs | Logical XORs |
|---|---:|---:|---:|
| Append-only cached graph | 93 | 965679 | 4545424 |
| Fresh graph for each squeeze | 647 | 6725079 | 31669162 |

Same output, 85.64% fewer ANDs on this synthetic schedule. Mutating dynamic inputs changes the challenges while preserving gate counts and the diagnostic topology fingerprint. These are clear logical gates, not physically emitted GSV ciphertext. No whole-verifier cost estimate is warranted.

`receipt.json` records the tests executed in the connector JavaScript engine, and an independent rerun of the remotely fetched source reproduced it exactly. No Flock prover, Bitcoin node, garbler or evaluator was run in this environment.

## Reproduce and continue

From the repository root:

```sh
node research/pqgc06/compiler/wire_fs.js | diff - research/pqgc06/compiler/receipt.json
sha256sum -c research/pqgc06/compiler/SHA256SUMS
```

1. Capture the complete machine-readable *accepted* native schedule for the 29-row historical profile, and independently the canonical 30-row SHZ fixture. Use the existing recorder and strict FM06 decoder. Derive the expected record from the verifier's policy; make scalar backreferences and scaled terms explicit. Export raw fixture proof/record data, challenge words and shape to disposable storage only. Export only aggregate hashes/counts to Git. Abort prefixes are rejection evidence and cannot define the accepting graph.
2. Replay each operation using real proof wires and previously derived challenge wires, including the scaled F128 input at index 242. Check every native squeeze, nonce condition and fork/join; derive public digest from the raw authoritative public vector. Port the graph builder to the pinned GSV CircuitContext in the sidecar, respecting the sidecar AGENTS.md. Add leading-zero and strict-target boundary controls. Freeze the actual public schedule and verify its complete expanded identity.
3. Lower F128 arithmetic and the extension field; specialize fixed multiplication and squaring to XOR-linear maps and compare Karatsuba against schoolbook for dynamic products. Reuse the clear wiring, matrix, assist and Fast opening differential routines as oracles. Share all record, proof and cap wires. Derive indices from challenges, close every gathered/PCS claim and combine all checks into a single acceptance bit. Run exact differential controls before emitting ciphertext.
4. Apply disk/resource preflight; use separate GSV producer/evaluator and the real admission client. Count physical tables, labels, setup and transfer bytes, both spool copies, RSS, timings and rejection behavior. Test all four historical valid fixtures, nineteen freshly proved semantic negatives and twelve substitutions; separately repeat SHZ's canonical and boundary cases. The roughly 1 GB connected verifier design target remains open.
5. Only after the complete native/garbled differential passes, hand the resulting output label to the disposable stock-Core isolated Signet dispute harness. Retain the honest-garbling and challenger liveness limits. Malicious-garbler soundness is a separate obligation. No public broadcast, no live custody, no W5 rerun.

Keep `security_qualification=UNVERIFIED` and distinguish a vacuous QROM upper success bound from a constructive attack complexity result. Read AGENTS.md before extending this branch. Commit useful partial or negative results and preserve all historical pins.
