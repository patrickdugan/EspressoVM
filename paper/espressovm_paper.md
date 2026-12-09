# EspressoVM: The Cost of Post-Quantum BitVM Settlement Under Unmodified Bitcoin Consensus

**Status:** Research Technical Report (EspressoVM-09)  
**Target Consensus:** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Cryptographic Qualification Verdict:** All six reduced dual-pool wrapper candidates remain **`UNVERIFIED`**.

---

## Abstract

Optimistic verifiable computation protocols on Bitcoin (BitVM2 and BitVM3) separate off-chain proof verification from on-chain transaction-graph custody. Replacing pairing-based Groth16 verifiers with hash-based proximity proofs such as WHIR evaluated inside symmetric-key garbled circuits protects the *proof layer* against quantum elliptic-curve discrete logarithm (ECDLP) attacks, yet leaves the *settlement custody layer* exposed whenever presigned Taproot/ECDSA transactions govern claims, disproves, payouts, and recovery.

We investigate **EspressoVM**, a research architecture that attempts to preserve post-quantum settlement custody under **unmodified Bitcoin consensus** using Espresso Systems' grouped-tag P2WSH Practical Quantum Safe Bitcoin (PQSB) authorization primitive. Combining static Script resource metering across all 20 published PQSB profiles and 1,388 reduced wrapper configurations, 10,000–20,000-draw Monte Carlo arrangement-cap simulations, a 38-theorem Lean 4.19.0 compositional assurance framework (zero `sorry`, zero custom axioms), isolated Bitcoin Core 31.1 regtest executions, and independent qualification checks in BitVMArena's PQ-RACE framework, we quantify the exact engineering cost and unresolved mathematical obstacles of operating without a soft fork:

1. **The 201-Opcode Cliff:** Every published Espresso grouped-tag P2WSH profile consumes exactly `201/201` consensus-counted opcodes (`0` op headroom). Direct substitution into a two-branch BitVM reserve or assertion wrapper fails both consensus (`> 201` ops) and standard P2WSH policy (`> 3,600` bytes) across `40/40` published profiles.
2. **Compounding Reduced-Pool Signer Penalty:** Shrinking commitment pools to fit dual-pool wrappers (`616/1,388` resource-feasible triples, `338` grouped-tag; six boundary candidates at $n \in \{74, 56, 48\}$) triggers a compounding blowup in expected signing trials: falling-factorial shrinkage $(n)_h$ combines with severe arrangement-cap survival collapse (`kept` falls from `32.21%` to `16.14%` for `422 n=74`, and from `18.36%` to `1.43%` for `424 n=48`), multiplying expected signer work by **52.6× to 2,292.6×** (`+5.72` to `+11.16` bits).
3. **Separate Classical vs. Quantum Bounds and Unresolved Qualification:** Classical per-query exponents ($79\text{–}85$ bits at target $T_0=56$; $55\text{–}61$ bits at test $T=59$) yield idealized single-thread Grover query bounds of only $39.15\text{–}42.15$ bits, while Bitcoin's P2WSH `OP_HASH160` (`RIPEMD160(SHA256)`) imposes a hard 80-bit Grover preimage ceiling (and 53.3-bit BHT collision ceiling). Multi-block BitVM dispute windows ($6\text{–}144+$ blocks) break the short mempool-exposure assumption. All six modified wrappers remain **`UNVERIFIED`**.
4. **The Permissionless-Disprove vs. Covenant-Binding Dilemma (BitVM3 + WHIR):** Under stock consensus without keyless covenants (`CTV`/`TXHASH`), an unauthenticated `SHA256(reject_label)` BitVM3 disprove leaf is vulnerable to mempool front-running and recovery theft, whereas gating disprove with PQSB restores destination binding only by making slashing permissioned to the secret opening holder and introducing one-time disclosure hazards. Compared to a hypothetical soft-fork comparator (`P2MR + SHRINCS + CTV/TXHASH + WHIR`), stock-consensus EspressoVM incurs a **6.4×–7.1×** on-chain virtual-byte/fee penalty (`3,927–4,507 vB` vs. `634–674 vB`) while retaining open cryptographic and operational proof obligations.

---

## 1. Threat Model and Architectural Scope

### 1.1 Post-Quantum Settlement Safety After ECC Collapse

Consider a Bitcoin-settled BitVM protocol whose funded policy $P$ specifies an immutable funding outpoint, funded principal $V$, honest payout $(V_{\text{hon}}, \text{spk}_{\text{hon}})$ subject to a dispute delay $\Delta_{\text{CSV}}$, and recovery payout $(V_{\text{rec}}, \text{spk}_{\text{rec}})$ upon valid disprove of a false claim. Following BitVMArena's `PQ-RACE-01..03` adversarial model, we evaluate the **all-ECC-loss gate**: ordinary secp256k1 ECDSA and BIP-340 Schnorr signatures cease to provide unforgeability.

Crucially, **proof-system post-quantum soundness does not imply settlement custody safety**:
- If a BitVM3 protocol verifies a hash-based WHIR proof inside a symmetric-key garbled circuit, a quantum adversary cannot forge a valid WHIR proof of a false state transition.
- Nevertheless, if the claim, payout, disprove, or reclaim transactions rely on Taproot NUMS + presigned Schnorr/ECDSA signatures, an ECDLP-breaking adversary bypasses the proof system entirely and redirects the vault principal.

EspressoVM therefore isolates **seven clean interfaces** (`src/espressovm/`):

1. `policy.py` — Immutable funded settlement policy and transaction-graph commitments; separates **custody safety** (policy conformance, unauthorized release, diverted principal) from **legitimate completion** (liveness / censorship).
2. `authorization.py` — Exact secp256k1 classical per-query bounds $\alpha(A, D)$, distinct concrete quantum QROM/Grover/HASH160 analytical envelopes, and reduced-pool signer work estimation.
3. `disclosure.py` — One-time PQSB disclosure lifecycle, durable local SQLite reservation stickiness, quarantine monotonicity, domain isolation, and split-brain negative controls.
4. `accounting.py` — Static Bitcoin Script byte/opcode/witness/vsize metering and soft-fork research comparators.
5. `semantics.py` — Signed-magnitude `CScriptNum` semantics (all 65,793 length-0/1/2 raw encodings), selection-to-stack refinement, and fail-closed scope-bound refinement certificates.
6. `regtest.py` — Network-isolated disposable Bitcoin Core 31.1 regtest harness (`-regtest -connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`).
7. `proof_system.py` — Pluggable proof-system verifier abstraction (`Groth16BitVM2Comparator`, `WHIRGarbledBitVM3Verifier`) and BitVM3 + WHIR integration cost model.

### 1.2 Settlement Lifecycle Architecture

```mermaid
flowchart LR
    F["Funded Vault UTXO\n(Immutable Policy P)"] --> R["Reserve / Claim Choice\n(Dual-Pool Wrapper or Stage 1)"]
    R --> A["Assertion Output\n(WHIR Commit + CSV Delay)"]
    A -->|"False WHIR Proof\nGarbled Circuit -> reject_label\n(Before CSV)"| D["Disprove Branch\nSHA256(reject_label) EQUALVERIFY"]
    A -->|"Honest WHIR Proof\nWait >= Delta_CSV blocks"| H1["Honest Holding Vault\n(Standalone Grouped-Tag P2WSH)"]
    D --> H2["Recovery Holding Vault\n(Standalone Grouped-Tag P2WSH)"]
    H1 -->|"Durable Reservation\n+ PQSB Spend"| T1["Terminal Honest Payout\n(V_hon -> spk_hon)"]
    H2 -->|"Durable Reservation\n+ PQSB Spend"| T2["Terminal Recovery Payout\n(V_rec -> spk_rec)"]
    A -.->|"Miner Censorship /\nSigning Timeout"| C["Censored Pending\n(Custody Safe, Completion = False)"]
```

```mermaid
stateDiagram-v2
    [*] --> Funded
    Funded --> Reserved : fundToReserve (Policy P fixed)
    Reserved --> AssertedHonest : reserveToAssert(true)
    Reserved --> AssertedFalse : reserveToAssert(false)
    AssertedFalse --> Disproved : assertFalseToDisprove (reject_label)
    Disproved --> HoldingRecovery : disproveToHoldingRecovery
    AssertedHonest --> HoldingHonest : assertHonestToHoldingHonest (blocks >= Delta_CSV)
    HoldingHonest --> CompletedHonest : holdingHonestComplete (conformsToPolicy)
    HoldingRecovery --> CompletedRecovery : holdingRecoveryComplete (conformsToPolicy)
    Funded --> CensoredPending : censorAnyNonTerminal
    AssertedHonest --> CensoredPending : censorAnyNonTerminal
    HoldingHonest --> CensoredPending : censorAnyNonTerminal
```

---

## 2. Stock Bitcoin Consensus Constraints and the Measured Resource Frontier

Unmodified Bitcoin Core v31.1 enforces three simultaneous ceilings on standard SegWit v0 P2WSH scripts:
- **Consensus counted opcodes:** $\le 201$ non-push opcodes (`op > 0x60`), counted across **all** branches including unexecuted `OP_IF`/`OP_ELSE` arms.
- **Standard P2WSH witnessScript size:** $\le 3,600$ bytes (`MAX_STANDARD_P2WSH_SCRIPT_SIZE`).
- **Standard P2WSH witness limits:** $\le 100$ witness stack items (excluding `witnessScript`), each $\le 80$ bytes.

### 2.1 Published PQSB Profiles vs. Direct Dual-Pool Wrapper Substitution

Replaying `EspressoVM-01` and `EspressoVM-03` against pinned upstream `EspressoSystems/PQSB@3580b122`:
- All `20/20` published SegWit v0 profiles (10 pins, 10 grouped tags, levels 64–95) match our independent `ScriptMeter` byte-for-byte and consume **exactly `201/201` counted opcodes** (`0` op headroom).
- Embedding a standalone layout $(B, O)$ with commitment pool size $n$ into the existing two-branch dual-pool wrapper requires an additional pool ($21n$ bytes), second compressed key push ($34$ bytes), altstack park/restore (`OP_TOALTSTACK`/`OP_FROMALTSTACK`: $+2$ bytes, $+2$ ops), and branch prefix (`reserve`: $+143$ B / $+11$ ops; `assertion`: $+148$ B / $+15$ ops):
  $$B_{\text{reserve}} = B + 21n + 179,\quad O_{\text{reserve}} = O + 13$$
  $$B_{\text{assertion}} = B + 21n + 184,\quad O_{\text{assertion}} = O + 17$$
- Consequently, **`0/40` direct substitutions** of published profiles fit: the smallest exceeds both caps at `3,823` bytes and `214` counted opcodes.

### 2.2 Reduced-Pool Resource Frontier (616 Feasible / 338 Grouped-Tag)

Scanning all `1,388` `(wrapper, geometry, n)` triples for $n \in [h+g, 127]$ across the six geometry families yields **`616` arithmetically feasible configurations**, of which **`338`** use grouped tags. Selecting the maximum-pool boundary candidates across the three grouped-tag schedules yields the six **EspressoVM-08 / EspressoVM-09** reduced wrapper configurations:

| Candidate ID | Wrapper | Schedule / Joins | Pool $n$ ($h,g$) | Cap $A$ | Script B (Headroom) | Ops (Headroom) | Witness Items (by branch) | Est. Spend vB (by branch) | Qualification Verdict |
|---|---|---|---:|---:|---:|---:|---|---|---|
| `reserve_reduced_422_n74` | `reserve` | `AllBlCllllf` / `422` | 74 (8, 3) | 1 | 3,573 (27) | 195 (6) | A: 47, B: 47 | A: 1,457, B: 1,457 | **`UNVERIFIED`** |
| `reserve_reduced_224_n74` | `reserve` | `AlBllCllllf` / `224` | 74 (8, 3) | 2 | 3,573 (27) | 195 (6) | A: 47, B: 47 | A: 1,457, B: 1,457 | **`UNVERIFIED`** |
| `reserve_reduced_424_n56` | `reserve` | `AllBlClllllf` / `424` | 56 (9, 3) | 4 | 2,831 (769) | 201 (0) | A: 52, B: 52 | A: 1,322, B: 1,322 | **`UNVERIFIED`** |
| `assertion_reduced_422_n74` | `assertion` | `AllBlCllllf` / `422` | 74 (8, 3) | 1 | 3,578 (22) | 199 (2) | rec: 48, rel: 45 | rec: 1,458, rel: 1,441 | **`UNVERIFIED`** |
| `assertion_reduced_224_n74` | `assertion` | `AlBllCllllf` / `224` | 74 (8, 3) | 2 | 3,578 (22) | 199 (2) | rec: 48, rel: 45 | rec: 1,458, rel: 1,441 | **`UNVERIFIED`** |
| `assertion_reduced_424_n48` | `assertion` | `AllBlClllllf` / `424` | 48 (9, 3) | 4 | 2,496 (1,104) | 201 (0) | rec: 53, rel: 50 | rec: 1,239, rel: 1,222 | **`UNVERIFIED`** |

All six wrappers passed EspressoVM-08's static interface certificate (`12` branch projections, `15` branch paths, `15` positive and `39` negative symbolic prefix controls).

---

## 3. EspressoVM-09 Security Bounds, Reduced-Pool Penalty, and Assurance Cases

### 3.1 Classical Per-Query Bounds vs. Concrete Quantum Security Envelopes

For a single spend disclosing $h$ openings and $g$ tags whose surviving arrangements are capped at $A$, the conditional classical per-query forgery bound is:

$$\alpha(A, D) = A \prod_{i=0}^{h-1} p_{\le}(D_i) + \sum_{\ell=1}^{h} (h)_{\ell}\left(\prod_{j=0}^{\ell-2} p_{\le}(D_j)\right)\Delta(D_{\ell-1})$$

where $p_{\le}(D_i)$ is the probability of a DER signature $T=(r,u)$ of at most $D_i$ bytes on secp256k1 and $\Delta(D)$ is the exceptional-signature correction (other first coordinates $x$, $x=-r$, and non-`ALL` sighash types).

We strictly separate **classical per-query bounds** from **quantum security envelopes**:
- **Idealized single-thread QROM Grover iterations:** $\frac{\pi}{4}\alpha^{-1/2}$, yielding $\approx \frac{1}{2}(-\log_2 \alpha) - 0.35$ query bits.
- **Depth-limited parallel QROM bound:** $P$ parallel quantum processors executing depth $D_q$ sequential oracle evaluations satisfy success $\le O(P \cdot D_q^2 \cdot \alpha)$.
- **P2WSH `OP_HASH160` commitment ceiling:** `RIPEMD160(SHA256(x))` outputs 160 bits, imposing a hard $\le 80$-bit Grover preimage ceiling (and $\le 53.33$-bit BHT quantum collision ceiling under QRAQM), irrespective of $T$-length tuning.

### 3.2 Empirical Discovery: The Double-Compounding Reduced-Pool Signer Penalty

Expected signer trials scale as $1 / \bigl((n)_h \cdot \prod_i p_{\text{exact}}(D_i) \cdot \text{kept}(n, \text{sched}, \text{joins}, A)\bigr)$. To quantify `kept` for the reduced dual-pool sizes ($n \in \{74, 56, 48\}$), we implemented an independent deterministic SplitMix64 simulator (`tools/sim_kept.rs`, cross-checked 100% against pinned upstream `p2wsh_tags.solve_tags` and `arrangements`) and executed **20,000 draws** per 8-position layout and **10,000 draws** per 9-position layout:

| Layout & Pool $n$ | Cap $A$ | Runs | Sim. `kept` (Wilson 95% CI) | Pub. `kept` | $T_0=56$ Class. Bits | $T=59$ Test Class. Bits | Ideal. Grover Bits ($T_0=56$) | Expected Trials ($T_0=56$) | Penalty vs. Published | Extrap. RTX 5090 / 4-Core x86 |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---|
| `422` $n=113$ (pub.) | 1 | 20,000 | `32.21%` `[31.57, 32.86]` | `32.74%` | 80.00 | 56.00 | 39.65 | $2^{27.46}$ | 1.0× | 0.03 s / 4.4 s |
| **`422` $n=74$ (red.)** | 1 | 20,000 | **`16.14%`** `[15.64, 16.66]` | — | 80.00 | 56.00 | 39.65 | **$2^{33.57}$** | **+6.11 b (68.9×)** | **2.36 s / 5.0 min** |
| `224` $n=113$ (pub.) | 2 | 20,000 | `46.00%` `[45.31, 46.69]` | `45.30%` | 79.00 | 55.00 | 39.15 | $2^{26.99}$ | 1.0× | 0.02 s / 3.2 s |
| **`224` $n=74$ (red.)** | 2 | 20,000 | **`29.24%`** `[28.61, 29.87]` | — | 79.00 | 55.00 | 39.15 | **$2^{32.71}$** | **+5.72 b (52.6×)** | **1.30 s / 2.8 min** |
| `424` $n=82$ (pub.) | 4 | 10,000 | `18.36%` `[17.61, 19.13]` | `18.76%` | 85.00 | 61.00 | 42.15 | $2^{32.90}$ | 1.0× | 1.48 s / 3.2 min |
| **`424` $n=56$ (red.)** | 4 | 10,000 | **`3.95%`** `[3.59, 4.35]` | — | 85.00 | 61.00 | 42.15 | **$2^{40.42}$** | **+7.52 b (183.7×)** | **4.56 min / 9.7 hr** |
| **`424` $n=48$ (red.)** | 4 | 10,000 | **`1.43%`** `[1.22, 1.68]` | — | 85.00 | 61.00 | 42.15 | **$2^{44.07}$** | **+11.16 b (2,292.6×)** | **56.8 min / 5.06 days** |

**Why does `kept` collapse so sharply?** Packing $h$ openings and $g$ tags into a smaller pool simultaneously increases tag-infeasibility (`a = 0` rises from `67.76%` to `75.11%` on `424 n=48`) and causes accidental join-arithmetic collisions (`a > cap` surges from `13.88%` to `23.46%` on `424 n=48` and from `18.54%` to `27.76%` on `422 n=74`). For `assertion_reduced_424_n48`, expected signing work explodes by **2,292.6×**, threatening legitimate signing completion inside a BitVM dispute deadline on non-GPU hardware.

### 3.3 Why All Six Modified Wrappers Retain `UNVERIFIED` Status

In both `EspressoVM` (`receipts/espressovm09_qualification.json`) and BitVMArena's independent `PQ-RACE` evaluator, all six wrappers retain **`UNVERIFIED`** (`0/6` cryptographically qualified) due to five explicit, undischarged mathematical obstacles:

1. **Unproved modified-layout arrangement bound:** Upstream `pqsb-lean/PQSB/MultiPins113.lean` proves `relaxed_alpha_tagged` solely for `(AllBlCllllf, 422, n=113)`; no machine-checked proof covers `n=74 (422/224)`, `n=56 (424)`, or `n=48 (424)`.
2. **Incomplete Bitcoin Core Script & BIP-143 refinement:** Independent differential testing (Section 4.2) proves `qsb2/model.py` diverges from Bitcoin Core 31.1 on four 5-byte numeric operand consensus cases. Neither `model.py` nor symbolic prefix simulation is formally refined against Core 31.1 `EvalScript` + `SignatureHash`.
3. **Shared recovery pool & missing global linearizable disclosure authority:** `assertion` wrappers share one recovery pool across recovery cases 0 and 1 (multi-disclosure safety unproved), and local SQLite reservation cannot prove cross-host linearizability, rollback resistance, or complete egress mediation.
4. **Unproved QROM security across multi-block BitVM exposure windows:** Classical per-query exponents do not prove concrete quantum resistance across 6–144+ block dispute windows or BIP-143 `CODESEPARATOR` correlations, and `OP_HASH160` caps preimage resistance at 80 quantum bits (failing NIST Level 1 128-bit PQ targets).
5. **Zero native candidate executions:** No reduced dual-pool wrapper has completed a funded, confirmed, reorg-tested regtest execution at real target $T$-lengths; legitimate completion remains **`UNMEASURED`**.

---

## 4. Compositional Lean 4.19.0 Formal Verification and Native Refinement Boundary

### 4.1 Lean 4.19.0 Assurance Framework (`lean/EspressoVM/`)

We extend EspressoVM-04..08 into an eight-module Lake package (`leanprover/lean4:v4.19.0`, zero Mathlib dependency, **38 audited theorems**, **0 `sorry`**, **0 custom axioms**):

| Lean Module | Checked Specification & Key Theorems | Axiom Usage | External Boundary |
|---|---|---|---|
| `Assumptions.lean` | Typed `CoreSemanticAssumptions` & `CryptoAssumptions` records (passed as explicit hypotheses, never global `axiom`s) | — | Core 31.1 `EvalScript`/`SignatureHash`, HASH160, QROM, global egress |
| `Policy.lean` | `conforms_implies_zero_diversion`, `conforms_implies_conservation`, `honest_conformance_enforces_dispute_window` | `[propext]` | On-chain script enforces tx structure |
| `Disclosure.lean` | `reservation_sticky`, `quarantine_sticky`, `replay_*_sticky`, `permits_agree_across_extension`, `domain_isolation` | `[propext]` | Single authoritative append-only log |
| `Provenance.lean` | `stack_pool_selection`, `matched_removal_preserves_partition`, `fixed_roll_preserves_original_region`, `short_number_ne_digest`, `key_gate_excludes_original_surplus`, `accepted_gate_forces_all_event_flags`, `clean_stack_forces_witness_count`, `reduced_candidate_witness_counts` | `[]` / `[propext, Quot.sound]` | Emitted-byte schedule & 4-byte `CScriptNum` |
| `WrapperInterface.lean` | `branch_park`, `branch_key_survives`, `restore_selected_key`, `branch_key_isolation`, `sighash_non_invariance`, `conditional_wrapper_conformance` | `[]` / `[propext]` | Altstack-free middle & injective BIP-143 digest |
| `StateMachine.lean` | `step_preserves_policy`, `reach_preserves_policy`, `reach_from_funded_custody_safe`, `custody_safety_does_not_imply_completion` | `[]` / `[propext]` | Real mempool & miner liveness |
| `Certificate.lean` | `reject_script_mismatch`, `reject_policy_mismatch`, `reject_dependency_mismatch`, `reject_scope_mismatch`, `reject_unfinished_proof`, `reject_crypto_with_open_obligations`, `verifyCert_sound` | `[propext, Quot.sound]` | Soundness of underlying evidence producers |
| `AxiomAudit.lean` | Automated `#print axioms` audit over all 38 theorems; CI fails on any `sorryAx` or custom `axiom` | Verified clean | — |

Notably, `StateMachine.custody_safety_does_not_imply_completion` constructively exhibits a reachable state (`censoredPending`) that maintains `custodySafe` (zero unauthorized release, zero diverted principal) while failing `legitimateCompletion`, formally justifying why EspressoVM and BitVMArena track custody safety and legitimate completion as orthogonal axes.

### 4.2 Empirical Refinement Boundary on Isolated Bitcoin Core 31.1

Executing all 12 semantic boundary probes (`espressovm regtest boundaries`) on an isolated Bitcoin Core 31.1 node (`-regtest -connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`) reproduces:
- **`12/12`** expected outcomes, **`0`** unexpected outcomes.
- **`4`** model-vs-Core consensus disagreements (`pick_five_byte_zero`, `roll_five_byte_zero`, `add_five_byte_zero`, `add_minimal_minus_2pow31`): accepted by `qsb2/model.py`, rejected by Core 31.1 block validation (`Script number overflowed or is non-minimally encoded`).
- **`1`** policy-vs-consensus disagreement (`pick_negative_zero`): rejected by standard mempool (`MINIMALDATA`), accepted in a mined block.
- Exact confirmation of the 20-byte key rejection (`twenty_byte_public_key`) vs. 33-byte key acceptance (`valid_compressed_public_key`) and P2WSH exact-1-item `CLEANSTACK` enforcement.

---

## 5. BitVM3 and Hash-Based WHIR Integration Study

### 5.1 Off-Chain Garbled WHIR Verifier Costs (Grounded in BitVMArena Verifier Zoo)

To avoid speculative proof-cost assumptions, we ground our BitVM3 + WHIR cost model in pinned empirical single-primitive measurements from BitVMArena's `ZOO-GARBLING-01` benchmark (`BitVMArena@17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c`, hosted run `48227378334`):
- `whir_folding`: `1,229,907` non-free gates (`19.68 MB`, `0.255 s` garble / `0.390 s` eval)
- `merkle_opening`: `2,212,211` non-free gates (`35.40 MB`, `0.456 s` / `0.733 s`)
- `poseidon2_w16` / `poseidon2_w24`: `1,582,469`–`3,153,192` non-free gates (`25.32–50.45 MB`)
- `rom_pinned_vm_step`: `492,849` non-free gates (`7.89 MB`, `0.112 s` / `0.167 s`)

An illustrative composite WHIR verifier projection (16 folding rounds, 32 Merkle openings, 24 W16 + 16 W24 Poseidon2 calls, 8 quintic ops, 40 ROM steps) totals **~210.4M non-free gates (~3.21 GiB ciphertext, ~44.1 s garble / ~69.7 s evaluate)**—comfortably fitting inside a 6-to-24-block challenge window off-chain while reducing the on-chain BitVM3 disprove artifact to a single **32-byte `SHA256(reject_label)` hash-lock**.

### 5.2 The Permissionless-Disprove vs. Covenant-Binding Dilemma

When integrating BitVM3 + WHIR with EspressoVM under **stock Bitcoin consensus**, a sharp architectural limitation emerges:
- **Unauthenticated disprove leaf (`SHA256(reject_label) EQUALVERIFY`):** Any watcher holding `reject_label` can disprove a false claim, **but** without a covenant opcode (`CTV`/`TXHASH`), nothing in Bitcoin Script restricts the disprove transaction's outputs—a mempool observer, miner, or the malicious claimant can front-run `reject_label` and divert the slashed vault principal to their own address.
- **PQSB-gated disprove leaf:** Adding a grouped-tag PQSB lock binds exact outputs via BIP-143 without ECC, **but** (i) restricts slashing to the secret commitment opening holder (re-introducing watcher liveness failure), (ii) forces the assertion script into the `UNVERIFIED` reduced dual-pool frontier ($n \le 74$ or $n \le 48$), and (iii) exposes the shared recovery commitment pool to multi-disclosure hazards.

### 5.3 Isolated Core 31.1 Regtest Integration Controls

Running `espressovm regtest bitvm3-whir` on isolated Core 31.1 validates the full positive and negative synthetic settlement lifecycle using real-length standalone L64 grouped-tag holding vaults (low-cost positive control, NOT deployment security):
- **Arm 1 (Honest WHIR → 6-block CSV → L64 Holding → Competing-Fork Reorg → Terminal):** Premature CSV spend rejected at mempool & block consensus (`bad-txns-nonfinal`); mature CSV confirmed after 6 blocks; L64 grouped-tag holding (`2,686 B`, `201 ops`, `1` arrangement left) solved in `0.47 s`, accepted by standard mempool and mined; conflicting SQLite reservation rejected; competing-fork reorg (`invalidateblock` + empty fork block) preserved reservation stickiness and exact-byte re-confirmation; `policy_conformed = true`, `diverted_principal = 0`, `legitimate_completion = true`.
- **Arm 2 (False WHIR → Garbled `reject_label` → Pre-CSV Disprove → L64 Recovery Holding → Terminal):** Wrong preimage rejected at mempool & block consensus (`OP_EQUALVERIFY`); valid `reject_label` confirmed before CSV expiry; L64 recovery spend solved in `0.72 s`, accepted by standard mempool and mined; `policy_conformed = true`, `diverted_principal = 0`, `legitimate_completion = true`.

---

## 6. Stock Consensus vs. Hypothetical Soft-Fork Comparator

Treating a native keyless covenant + post-quantum signature soft fork (`P2MR + SHRINCS + CTV/TXHASH + WHIR`) strictly as a **research comparator** (not an implementation target), the full-graph cost differential is stark:

| Architecture | Consensus | PQ Proof | Custody Verdict | Permissionless Disprove Safe? | Assertion Script (B / ops) | Honest / Dispute Graph (vB) | Est. Fee @ 10 / 50 sat/vB (sats) | Min / Rec. Dispute Window | Signing Latency Characteristic |
|---|---|---:|---|---:|---:|---:|---:|---:|---|
| Vanilla BitVM3 + WHIR (ECC) | Stock | Yes | `BLOCKED` (ECC loss) | No (ECC bound) | 78 / 5 | 494 / 519 | 4,940–5,190 / 24,700–25,950 | 6 / 24 blk | Deterministic Schnorr (~ms) |
| **EspressoVM Monolithic ($n=74$)** | **Stock** | **Yes** | **`UNVERIFIED`** | **No (dilemma)** | **3,578 / 199** | **4,287 / 4,507** | **42,870–45,070 / 214,350–225,350** | **24 / 144 blk** | **Grinding $2^{33.57}$ (~68.9× penalty)** |
| **EspressoVM Monolithic ($n=48$)** | **Stock** | **Yes** | **`UNVERIFIED`** | **No (dilemma)** | **2,496 / 201** | **3,927 / 4,147** | **39,270–41,470 / 196,350–207,350** | **24 / 144 blk** | **Grinding $2^{44.07}$ (~2,293× penalty)** |
| Soft-Fork Comparator (`P2MR+SHRINCS+CTV+WHIR`) | **Soft Fork** | Yes | Comparator only | **Yes (CTV/TXHASH)** | 96 / 6 | 674 / 634 | 6,740–6,340 / 33,700–31,700 | 6 / 24 blk | Deterministic hash-sig (~ms) |

**Empirical takeaway:** Under unmodified Bitcoin consensus, EspressoVM demonstrates that **partial post-quantum BitVM custody is syntactically expressible** within standard P2WSH limits, **but** at an **~8.0×–8.7× on-chain fee/weight overhead** vs. vanilla BitVM3 (**6.4×–7.1×** vs. a soft-fork covenant comparator), a **52.6×–2,292.6× signing-work penalty** on reduced dual-pool wrappers, an unresolved **permissionless-disprove vs. covenant-binding trade-off**, an **80-bit `OP_HASH160` quantum ceiling**, and five open proof obligations that keep all reduced dual-pool candidates **`UNVERIFIED`**.

---

## 7. Reproducibility Guide

All results in this report can be reproduced offline and on isolated Core 31.1 regtest from the repository root (`Python >= 3.11`, `Lean 4.19.0`, optional `Bitcoin Core 31.1` + pinned `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`):

```sh
# 1. Unit tests and deterministic offline receipts
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm account
PYTHONPATH=src python3 -m espressovm qualify --out receipts/espressovm09_qualification.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json

# 2. Lean 4.19.0 compositional formal verification & zero-sorry axiom audit
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json

# 3. High-precision 10k-20k draw reduced-pool kept-rate simulation (optional Rust)
rustc -O tools/sim_kept.rs -o /tmp/sim_kept && /tmp/sim_kept

# 4. Isolated Bitcoin Core 31.1 regtest controls (requires BITCOIN_BIN and pinned PQSB checkout)
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src \
  python3 -m espressovm regtest boundaries --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src \
  python3 -m espressovm regtest bitvm3-whir --pqsb /path/to/PQSB

# 5. Canonical evidence bundle (consumed independently by BitVMArena)
PYTHONPATH=src python3 -m espressovm bundle --out receipts/evidence_bundle.json
```

---

## 8. Scoped Claims and Non-Claims

- **Claimed:** Exact static resource accounting for all 20 published profiles and 1,388 reduced wrapper triples; empirical discovery and measurement of the 52.6×–2,292.6× reduced-pool signing penalty; 38 Lean 4.19.0 checked compositional theorems with explicit external assumption boundaries and zero `sorryAx`; 12 reproduced Core 31.1 semantic boundary probes (including 4 model/Core consensus disagreements); positive and negative isolated Core 31.1 regtest controls for synthetic BitVM3 + WHIR + L64 grouped-tag settlement with competing-fork reorg; and formal identification of the stock-consensus permissionless-disprove dilemma.
- **Not Claimed:** Cryptographic or quantum qualification of any of the six reduced dual-pool wrappers (all remain `UNVERIFIED`); full Bitcoin Core `EvalScript` formalization; global rollback-resistant cross-host disclosure mediation; deployment readiness on mainnet or testnet; or concrete whole-verifier BitVM3 garbled setup execution.
