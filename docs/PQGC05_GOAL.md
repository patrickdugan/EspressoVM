# PQGC-05: statement-bound staging release

## Starting point and source audit (December 12, 2026)

Read both repositories' AGENTS.md. The current F6 engineering baseline is
[zk-rusto-no-bitcoino@81ea5a90](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a/integrations/flock-gym/pqgc04/HANDOFF.md).
The [fresh-session receipt](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a/integrations/flock-gym/pqgc04/receipts/hosted/fresh-f6-sessions.json)
is from executed source a3a29f0c660ea6d6b97d14729555e77e233e76cf, hosted run
48905922086 (2/2 fresh sessions, 13/13 negative evaluator controls,
12/12 native fixture pairs, 49+26 Python tests, 15 native Rust tests).
The final 32-member bundle was remotely verified. F6 uses 63,356,851 ANDs,
1,013,709,616 ciphertext bytes, 117,658,680 private-packet bytes and about
1.697 GiB producer peak RSS. Two separate evaluator processes took about 54 s
each. Leave this exact benchmark intact.

**Decisive audit finding:** the honest PQGC-04 receipt reports true with
claimed_state_root_hex = d3a3c52a3044a20072bc3d55e77663d1027241ee109d456774370282c1a7f10e
and expected_state_root_hex = 532530721e03022b8df989449cb796ed1cfb1a4c69a84b6edfc441ce7a45484f.
They differ. Payout is zero. This was deliberately a placeholder context:
it establishes the limited scope of the completed integration, with
settlement_authorized=false. It is an actual observed acceptance of the
Flock proof under an unrelated application context, not a transport replay
attack or a forged application settlement.

Pinned source evidence at the sidecar commit above:

| Source | Exact observation |
| --- | --- |
| [native_profile.rs](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a/integrations/flock-gym/native_profile.rs#L109-L123) | 256 independently generated BLAKE3 compression inputs |
| [public_config_v41.json](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a/integrations/flock-gym/public_config_v41.json) | Registry digest, count 256, Slim, chain, mixed-boolean-256 |
| [native_full_v47.rs](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a/integrations/flock-gym/native_full_v47.rs#L85-L127) | Fixed header layout; native mixed-class proof |
| [full_composition_plan_v47.mjs](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a/integrations/flock-gym/full_composition_plan_v47.mjs#L34-L54) | Hard-coded registry/count/PCS tuple and shape header |
| [frozen garbler](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a/integrations/flock-gym/pqgc02/entrants/garblers/pqgc02_garble.rs#L1051-L1090) | Equality with fixed policy, two initial-cap copies, fixed parser shape; final accept at bit 133339 |

The 170,216-byte F6 packed proof layout is exactly:

| Byte interval (half-open) | Meaning |
| --- | --- |
| [14840,16888) | External commitment cap0 (within existing prefix input) |
| [168072,168136) | Registry digest [32 B], count [8 B LE], PCS params [six u32 LE] |
| [168136,170184) | Proof's initial-cap copy [2048 B], compared to cap0 |
| [170184,170216) | Fixed shape [16 u16 LE] |

PCS tuple: (22,2,6,2,46,1); shape tuple:
(1,0,0,1,2,0,6,8,15,32,119,46,60,16,41,16).
The word "policy" in that header denotes verifier configuration. It is
unrelated to SettlementPolicy.digest(). Appending an application hash or
changing a JSON manifest does not add a witness-to-public-statement relation.

## The supported native route

Flock pin d5050a6baaccec3270c0609dd74c9f8d75dd5f24 has explicit support for
wiring and public words. Inspect these APIs before designing any new compiler:

- [UnionInstance::bind_statement](https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/union.rs#L768-L777)
  absorbs registry, counts and commitment cap only.
- [bind_statement_circuit](https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/union.rs#L779-L808)
  adds domain flock-circuit-stmt-v2, circuit digest and publics_digest.
  publics_digest uses the specified 16-byte LE word serialization and a
  BLAKE3 chunk/hash-pair left fold (see union.rs:1180 onward).
- [Circuit::new_with_fixed_public and check_public](https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/circuit.rs#L409-L427)
  bind public layout and constants. The circuit must connect the semantic
  public words to constrained cells; absorbing words into FS is insufficient.
- [prove_fast_ligerito_union_circuit](https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-prover/src/prover.rs#L546-L579)
  is the native circuit prover. Use its matching
  [verify_ligerito_union_circuit](https://github.com/succinctlabs/flock/blob/d5050a6baaccec3270c0609dd74c9f8d75dd5f24/crates/flock-core/src/verifier.rs#L282-L331)
  with full matrix and wiring discharge and merged PCS opening.
  The deferred API returns outstanding assertions; accepting it alone is not
  complete verification.

This is a new protocol cohort and requires fresh geometry and cost measurement.
Reuse F6 arithmetic, transcript and Merkle compiler work where equations and
input schedules still match. The old ciphertext size is a baseline, not an
estimate for the new relation.

## Executable application reference and fixed public segment

The new module src/espressovm/pqgc_statement_reference.py defines the first
owned nonzero-payout staging fixture. It uses the existing SettlementPolicy,
TransactionCommitment and ProofStatement types. The contract fixes a single
terminal release, exact funded outpoint and output script/amount, valid fee
and CSV window. Its new expected state root is the domain-separated SHA-256
commitment to checked terminal metadata (including transaction digest, network,
statement ID and policy digest). The expected root and statement ID must come
from independent caller-owned state. Both claimed and expected roots must match
that anchor; the payout must equal policy. This is intentionally a small
public-only integration relation, not a general ledger transition or a proof
of Bitcoin consensus. The real regtest transaction bytes and the origin of
the expected root need to be authenticated separately. The metadata-root
scheme is a proposed fixture decision, not an established production protocol.

Public bytes are exactly 192 bytes, or twelve 128-bit little-endian words:

| Word(s) | Meaning |
| --- | --- |
| 0 | ESPQGCSTMTv1, zero padded |
| 1..2 | Existing canonical statement_context_sha256 (includes network) |
| 3..4 | SHA-256(domain || statement_id ASCII) |
| 5..6 | SettlementPolicy.digest() |
| 7..8 | Claimed state root |
| 9..10 | Expected state root |
| 11 | Payout u64 LE, high 64 bits zero |

The verifier derives the entire public segment from authoritative inputs. The
native prover may not choose the expected root, policy, payout or external
statement identity. The circuit must implement the relation as constrained
wires; reject if the proof merely certifies the existence of unrelated
compression witnesses. A circuit-specific digest of the public words can be
computed by the verifier and used as a native input; any packed representation
must preserve the exact mapping and bounded canonical encoding.

Golden fixture: funded 100,000 sats; release 97,500; fee 2,500; 6-block window.
Policy SHA-256: 4bd5674ff5ee056a765bd31074ad612e7e3c9fcbfbbd2ae5bbd5ebf9a3226afe.
Metadata root: 4dfa9eaa7a7d2f7e0c5f647ddb4d1a491f766d39c09ea8dacb946716c031c1de.
Context SHA-256: 75428e90922a9a04c46a477a5efdb016e5dcb04f177c104d8c4dc41dc001c54d.
Public segment SHA-256: 1e2ad122350d182f9bd426baff7c82dc190ddcb26602c31bc8f79919c1749c3f.
Independently generated with Python hashlib before writing the unit tests.
The tests exercise all 1,536 single-bit changes to the 192-byte public
segment and re-encoded semantic negatives, including two equal wrong roots.
Run PYTHONPATH=src python -m unittest discover -s tests -p test_pqgc_statement_reference.py -v.
No new production/security qualification is claimed by these tests.

## Goal for the remaining high-effort model budget

**GOAL: deliver the first real, nonzero-payout, statement-bound garbled verifier
for EspressoVM staging using the frozen F6 engineering as the starting point.
Prioritize executable evidence over broad architectural work.**

1. Verify the two base commits and local instructions; preserve PR #87
   and EspressoVM PR #2. Start new research branches from the pinned
   PQGC-04 evidence and this prep branch respectively. Run the golden
   reference and audit; freeze their hashes. Record the exact semantic relation,
   public/witness partition, trust anchors and unsupported production claims.
   Do not redesign the existing F6 transport or optimize its gate count.

2. Highest priority: implement a small complete native Flock circuit-mode
   proof of the actual fixture relation. Tie public words to semantic
   constraints and actual witness cells. Native verified honest acceptance
   and semantic rejection are the first hard gate. Run an independent
   reference check plus the full circuit verifier and preserve bounded
   receipts. Use multiple independently valid statements with distinct
   metadata roots, and challenge one proof against the other statement.
   Add a separately proved valid-but-wrong statement and an unsatisfied
   semantic relation; distinguish native prover rejection, verifier rejection
   and parser rejection. Include at least four valid, eight rejecting cases
   across the semantic/parser/proof tracks. Change each of the five statement
   fields, network, funded outpoint, beneficiary, payout, CSV and both roots
   together; include public-word padding, wrong VK/circuit digest, commitment,
   wiring and transcript mutations. No reliance on a trusted host-only
   accept bit or prover-selected expected output.

3. Once native closure passes, profile a real circuit-mode verifier, including
   the new wiring GKR, public-word constraints, full matrix closures and PCS.
   Assign a new profile and relation digest. Reuse frozen F6 components only
   after proving matching contracts. Measure exact gates, ANDs, proof bytes,
   keys, garbling, evaluation, peak memory and final artifacts. Target around
   1 GB conventional ciphertext; a measured larger candidate remains valuable.
   Compile and execute at least one valid and one well-formed rejecting case
   through the actual separate evaluator, with independent public inputs and
   fresh randomness. Keep old F6 receipts and their scope intact.
   If the full Flock circuit-mode compiler is the limiting factor, prioritize
   a native circuit-mode proof and an honest cost/closure ledger, then test the
   same relation against the existing Spartan-WHIR dynamic-input path:
   sidecar c206024010dd04d505f89e2802d5b4b87a0e8574,
   integrations/bitvm3-nova/whir-bitvm/tests/spartan_whir_verifier.rs.
   That historical 80-bit DirectSparse control measured 832,104,816 bytes,
   with a synthetic 2-constraint relation and 18/18 mutations rejected.
   It is not an equivalent security or workload comparison. Do not label
   it as F6 or inherit its qualification. Do not repeat both full research
   programs if the remaining budget is small.

4. For the resulting profile, retain explicit security and custody gates.
   Separate packet transport integrity, input selection correctness,
   malicious-garbler soundness, post-quantum proof security and Bitcoin
   custody. First determine whether all verifier proof bits can be public
   in this application; document privacy requirements. If public, benchmark
   direct selected-label delivery under a precommitted, authenticated,
   one-use setup with replay and cross-session checks. If private input is
   required, choose a reviewed OT/committed-input protocol and quantify its
   cost; do not invent a cryptographic primitive. Authentication of a manifest
   alone cannot establish correct garbling. Evaluate an explicit adversary
   model, output-label semantics, and a pre-funding commitment to any
   on-chain reject hash-lock. A garbler that knows the reject preimage is
   a separate authority/trust problem. Preserve existing funded authorization
   requirements and do not expose active or inactive labels, seeds, raw
   reject preimages or signed spends in Git/logs. Evaluate the cost of a
   reviewed malicious-secure strategy or document its precise blocker.
   The stronger S1 backend already measured 2,027,419,232 core bytes on
   the same F6 relation. Its 256-bit SHA-256-CCR QROM security remains open;
   the conventional 128-bit backend is a staging benchmark. Require concrete
   lifetime/composed security bounds before any PQ claim.

5. Only after actual application relation binding is demonstrated, exercise
   the authorized lifecycle on disposable Bitcoin Core 31.1 regtest using
   owned synthetic outputs and existing policy/authorization code. Run valid,
   invalid, timeout, replay, restart and reorg controls. Preserve the
   distinction between proof verdict and transaction/custody authorization.
   Independently check actual serialized transaction digest, funded outpoint,
   outputs, scripts, fees and CSV against trusted inputs. No public-chain
   access, real funds, private keys or irreversible actions. No mainnet release.

6. Publish useful partial or negative results. Commit and push source, tests,
   scope ledger, exact measurements and public-only reproducibility bundle;
   verify remote hashes and CI and update/open draft PRs. Include commands,
   full source pins, exact native/garbled control counts and unresolved
   security assumptions. Release flags stay false and status STAGING_ONLY
   unless separate review establishes every applicable requirement.
   Mark each milestone COMPLETE, PARTIAL, BLOCKED or NOT_RUN. If the
   model/tool budget is tight, stop after native statement binding and
   reproducible handoff; never spend the last budget on cosmetic docs or
   size optimization.

## Security and resource accounting for the handoff

For a chosen profile with N AND gates and label size L bytes, report actual
backend ciphertext cost, not merely 16N by convention. F6's private packet
currently uses 80 + ceil(I/8) + 80 I + 64 O bytes (I=1,361,728,
O=133,596). The fixed label packets are a trusted local encoding; the costs
and trust requirements of a delivery protocol and malicious security are
separate. A complete live deployment budget must include all mandatory
traffic, authenticated public statement, proofs, commitments, label delivery,
setup/verification time, retry and one-use state. If this is not measured,
record null and identify the missing term. Network cost, compute cost, and
Bitcoin vbytes are separate units.

The actual F6 integration is already complete for its historical relation.
The main research problem now is changing that relation without confusing
transcript identity, proof-of-computation, and authority to spend.
