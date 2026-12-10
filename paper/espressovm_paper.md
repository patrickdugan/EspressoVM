# EspressoVM: The Cost of Post-Quantum BitVM Settlement Under Unmodified Bitcoin Consensus

**Status:** Research Technical Report (EspressoVM-10 — Practical Settlement Frontier)  
**Target Consensus:** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Pinned Spartan-WHIR Verifier:** `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`integrations/bitvm3-nova/whir-bitvm`, GPL-3.0-only, invoked externally)  
**Settlement-Feasibility Verdict:** **`CONDITIONALLY_FEASIBLE_AT_L80_EQ_GPU_ONLY_CRYPTOGRAPHICALLY_UNVERIFIED`** — all six reduced dual-pool wrapper candidates remain **`UNVERIFIED`**.

---

## Abstract

Optimistic verifiable computation protocols on Bitcoin (BitVM2 and BitVM3) separate off-chain proof verification from on-chain transaction-graph custody. Replacing pairing-based Groth16 verifiers with hash-based proximity proofs such as WHIR evaluated inside symmetric-key garbled circuits protects the *proof layer* against quantum elliptic-curve discrete logarithm (ECDLP) attacks, yet leaves the *settlement custody layer* exposed whenever presigned Taproot/ECDSA transactions govern claims, disproves, payouts, and recovery.

We investigate **EspressoVM**, a research architecture evaluating whether Espresso Systems' grouped-tag P2WSH Practical Quantum Safe Bitcoin (PQSB) authorization primitive can provide sufficiently reliable BitVM settlement completion within realistic dispute deadlines while preserving a defensible authorization and disclosure policy under **unmodified Bitcoin consensus**. Combining static Script resource metering across all 20 published PQSB profiles and 1,388 reduced wrapper configurations, a 3-seed pooled upstream `count.cc` simulation audit (`180,000` draws for 8-position layouts, `60,000` draws for 9-position layouts), locally measured SHA-NI CPU and CUDA GPU solver throughput benchmarks strictly separated from upstream hardware extrapolations, a **57-theorem Lean 4.19.0** compositional formal verification framework (zero `sorry`, zero custom axioms), **31 isolated Bitcoin Core 31.1 semantic and full-size wrapper refinement controls**, a **20-trial measured Core 31.1 liveness, deadline-failure, and censorship campaign**, **actual generated Spartan-WHIR proof verification** against pinned `whir-bitvm@c2060240`, and independent qualification checks in BitVMArena's PQ-RACE framework, we establish the practical stock-consensus settlement frontier:

1. **The 201-Opcode Cliff and Compounding Reduced-Pool Penalty:** Every published Espresso grouped-tag P2WSH profile consumes `201/201` consensus-counted opcodes (`0/40` direct dual-pool wrapper substitutions fit). Shrinking commitment pools into the 616 resource-feasible reduced wrappers (`338` grouped-tag; six boundary candidates at $n \in \{74, 56, 48\}$) multiplies expected signing trials by **52.6× to 2,292.6×** (`+5.72` to `+11.16` bits). Reconciling against 3-seed pooled upstream `count.cc` confirms zero algorithmic discrepancy (`0/104` draw-by-draw mismatches, all sampling variances within $|z| \le 1.63$) and proves exhaustive `BEST=1` tag search recovers **0.0%** additional `kept` survival over `BEST=0` first-fit.
2. **Measured Liveness Frontier vs. Deadline Failures and Censorship Loss:** On isolated Bitcoin Core 31.1, published standalone `L64`, `L72`, and `L80` (`n=113`) controls confirm in `0.64–4.45 s` (`9/9`), and full-size reduced dual-pool `assertion_422_n74` (`3,578 B / 199 ops`) confirms at `L64-eq` and `L72-eq` in `0.66–1.58 s` (`4/4`). Although unloaded local RTX 5080 Laptop GPU throughput (`594–668M` tries/s) implies `11.8–18.9 s` expected solve time at `L79/L80-eq` ($T_0=56$) vs. `2.4–5.5 min` on 20-thread Ryzen AI 9 365 SHA-NI CPU (`38.0–49.2M` tries/s), live end-to-end trials under shared-GPU power contention (~18 W) hit `DEADLINE_FAILURE` at 120 s budgets (alongside tight 20 s CPU, 25 s `L88-eq` GPU, and `424 n=48` CPU `L85-eq` budgets, where expected CPU work reaches `5.62 days`). Live 6-block miner censorship of honest release preserves custody (`diverted=0`, `completion=false`), whereas 6-block censorship of disprove recovery enables a competing CSV sweep and **direct 260,000-sat principal diversion**.
3. **Formal Verification Progress vs. Open Cryptographic Obstacles:** Extending Lean 4.19.0 to 10 modules (`57` audited theorems, `0 sorry`, `0 custom axioms`) formalizes 8-position (`422/224 n=74`) pool-removal bijections, forward-tag-hash invariance, and conditional arrangement union bounds (`ArrangementBounds.lean`), plus 4-byte `CScriptNum` bounds and small-step altstack preservation (`ScriptRefinement.lean`). Core 31.1 confirms `19/19` full-size dual-pool wrapper refinement controls (observing a SegWit v0 `MINIMALIF` policy-vs-consensus divergence and `qsb2/model.py`'s missing `OP_IF`). Nevertheless, **all six wrappers remain `UNVERIFIED`**: arrangement bounds remain conditional on unproved cryptographic assumptions, idealized Grover query complexity ($39.15\text{–}42.15$ bits at $T_0=56$; `OP_HASH160` 80-bit preimage ceiling) is strictly distinct from concrete quantum security, and global rollback-resistant one-time disclosure authority remains unproved.
4. **Real Spartan-WHIR Verification & Architectural Limits:** Actual generated Spartan-WHIR proofs verified against pinned `whir-bitvm@c2060240` require **52.01M non-free gates (`793.56 MiB`, `85.14 s` streaming garble+eval, `18/18` mutations rejected)** for the DirectSparse control and **224.66M non-free gates (implied `3.35 GiB`, `224.52 s` execute, `7/7` mutations rejected)** for Multi-Round + PoW grinding (`1.17 GiB` peak RSS)—purely off-chain verification distinct from on-chain settlement enforcement. Architectural comparison confirms no stock-consensus design achieves permissionless post-quantum slashing: decoupled recovery re-opens mempool front-running theft, in-script multi-watcher P2WSH overflows consensus (`8,066 B / 609 ops` for $M=3$), Taproot/Tapscript NUMS key paths remain vulnerable to quantum ECDLP, and segregated watcher vaults incur linear $M\times$ capital lockup.

---

## 1. Threat Model, Research Question, and Architectural Scope

### 1.1 EspressoVM-10 Research Question and All-ECC-Loss Threat Model

> **Research Question:** *Can EspressoVM provide sufficiently reliable settlement completion within realistic dispute deadlines while preserving a defensible authorization and disclosure policy under stock Bitcoin consensus?*

Following BitVMArena's `PQ-RACE-01..03` adversarial framework, we evaluate settlement safety under the **all-ECC-loss gate**: ordinary secp256k1 ECDSA and BIP-340 Schnorr signatures lose unforgeability. Proof-system post-quantum soundness (hash-based WHIR inside symmetric-key garbled circuits) does **not** establish settlement custody safety whenever presigned Taproot/ECDSA transaction graphs or Taproot NUMS key paths govern claims, disproves, payouts, and recovery.

EspressoVM separates **eight modular interfaces** (`src/espressovm/`):
1. `policy.py` — Immutable funded settlement policy and transaction-graph commitments; tracks **custody safety** (policy conformance, unauthorized release, diverted principal) independently of **legitimate completion** (liveness and censorship).
2. `authorization.py` — Exact secp256k1 classical per-query bounds $\alpha(A, D)$, strictly distinct idealized QROM query-complexity envelopes, and reduced-pool signer work strictly separating locally measured workstation solver rates from upstream extrapolations.
3. `disclosure.py` — One-time PQSB disclosure lifecycle, durable local SQLite reservation stickiness, quarantine monotonicity, domain isolation, and split-brain negative controls.
4. `accounting.py` — Static Bitcoin Script byte/opcode/witness/vsize metering across all 20 published profiles, 1,388 frontier triples, and soft-fork research comparators.
5. `semantics.py` — Signed-magnitude `CScriptNum` semantics (65,793 raw encodings) and fail-closed scope-bound refinement certificates.
6. `regtest.py` — Network-isolated disposable Bitcoin Core 31.1 regtest harness (`-regtest -connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`) covering 12 semantic boundary controls, 19 full-size dual-pool wrapper refinement controls, BitVM3+WHIR+L64 lifecycle controls, and the 20-trial measured liveness/deadline/censorship campaign.
7. `proof_system.py` — Pluggable verifier abstraction including `PinnedSpartanWhirVerifier` (auditing actual generated proofs executed against `whir-bitvm@c2060240`) and off-chain vs. on-chain scope separation.
8. `architectures.py` — Systematic comparison of monolithic dual-pool wrappers, decoupled two-stage recovery, in-script multi-watcher P2WSH, segregated watcher vaults, and the soft-fork comparator.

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
    A -.->|"Miner Censorship /\nSigning Deadline Miss"| C["Censored or Deadline Failed\n(Honest: Safe, Completion=False;\nDisprove Censored: Custody Loss!)"]
```

---

## 2. Stock Bitcoin Consensus Constraints and the Measured Resource Frontier

Unmodified Bitcoin Core v31.1 enforces three simultaneous ceilings on standard SegWit v0 P2WSH scripts:
- **Consensus counted opcodes:** $\le 201$ non-push opcodes (`op > 0x60`), counted across **all** branches including unexecuted `OP_IF`/`OP_ELSE` arms.
- **Standard P2WSH witnessScript size:** $\le 3,600$ bytes (`MAX_STANDARD_P2WSH_SCRIPT_SIZE`).
- **Standard P2WSH witness limits:** $\le 100$ witness stack items (excluding `witnessScript`), each $\le 80$ bytes.

### 2.1 Published PQSB Profiles vs. Direct Dual-Pool Substitution

Replaying `EspressoVM-01` and `EspressoVM-03` against pinned `EspressoSystems/PQSB@3580b122`:
- All `20/20` published SegWit v0 profiles (10 pins, 10 grouped tags, levels 64–95) consume **exactly `201/201` counted opcodes** (`0` op headroom).
- Wrapping a standalone layout $(B, O)$ of pool size $n$ into the two-branch `reserve` or `assertion` wrapper adds a second pool ($21n$ B), second compressed key push ($34$ B), altstack park/restore (`+2 B`, `+2 ops`), and branch prefix (`reserve`: `+143 B / +11 ops`; `assertion`: `+148 B / +15 ops`):
  $$B_{\text{reserve}} = B + 21n + 179,\quad O_{\text{reserve}} = O + 13;\qquad B_{\text{assertion}} = B + 21n + 184,\quad O_{\text{assertion}} = O + 17$$
- Consequently, **`0/40` direct substitutions** fit (smallest: `3,823 B` / `214 ops`). Scanning all `1,388` reduced `(wrapper, geometry, n)` triples yields **`616` resource-feasible triples (`338` grouped-tag)** and six maximum-pool boundary candidates:

| Candidate ID | Wrapper | Schedule / Joins | Pool $n$ ($h,g$) | Cap $A$ | Script B (Headroom) | Ops (Headroom) | Witness Items (by branch) | Est. Spend vB (by branch) | Qualification Verdict |
|---|---|---|---:|---:|---:|---:|---|---|---|
| `reserve_reduced_422_n74` | `reserve` | `AllBlCllllf` / `422` | 74 (8, 3) | 1 | 3,573 (27) | 195 (6) | A: 47, B: 47 | A: 1,457, B: 1,457 | **`UNVERIFIED`** |
| `reserve_reduced_224_n74` | `reserve` | `AlBllCllllf` / `224` | 74 (8, 3) | 2 | 3,573 (27) | 195 (6) | A: 47, B: 47 | A: 1,457, B: 1,457 | **`UNVERIFIED`** |
| `reserve_reduced_424_n56` | `reserve` | `AllBlClllllf` / `424` | 56 (9, 3) | 4 | 2,831 (769) | 201 (0) | A: 52, B: 52 | A: 1,322, B: 1,322 | **`UNVERIFIED`** |
| `assertion_reduced_422_n74` | `assertion` | `AllBlCllllf` / `422` | 74 (8, 3) | 1 | 3,578 (22) | 199 (2) | rec: 48, rel: 45 | rec: 1,458, rel: 1,441 | **`UNVERIFIED`** |
| `assertion_reduced_224_n74` | `assertion` | `AlBllCllllf` / `224` | 74 (8, 3) | 2 | 3,578 (22) | 199 (2) | rec: 48, rel: 45 | rec: 1,458, rel: 1,441 | **`UNVERIFIED`** |
| `assertion_reduced_424_n48` | `assertion` | `AllBlClllllf` / `424` | 48 (9, 3) | 4 | 2,496 (1,104) | 201 (0) | rec: 53, rel: 50 | rec: 1,239, rel: 1,222 | **`UNVERIFIED`** |

---

## 3. Simulation Audit, Signing-Work Reproduction, and Security Bounds

### 3.1 Reconciling Reduced-Pool Simulations Against Upstream `count.cc`

To eliminate any doubt over our EspressoVM-09 `sim_kept.rs` estimates, EspressoVM-10 audited reduced-pool arrangement-cap survival directly against pinned upstream `EspressoSystems/PQSB@3580b122` (`receipts/simulation_audit_receipt.json`):
1. **Draw-by-draw parity:** Cross-checked `espressovm.authorization` directly against `qsb2/p2wsh_tags.py` across all 7 layouts (**`0/104` mismatches**).
2. **Exact upstream seed reproduction:** Compiled and executed upstream `count.cc` across 3 independent seeds (`180,000` pooled draws per 8-position layout; `60,000` pooled draws per 9-position layout). Upstream's published `p2wsh_tags.DRAWS` histograms for `422 n=113` `(29290, 19644, 7504, 2277, 797, 282, 101, 105)` and `224 n=113` `(28816, 19032, 8149, 2410, 975, 323, 172, 123)` were reproduced **bit-for-bit**.
3. **Statistical reconciliation:** Every difference between EspressoVM-09's `sim_kept.rs` and the 3-seed pooled upstream `count.cc` lies strictly within binomial sampling variance ($|z| \le 1.63$, two-sided $p \ge 0.103$ across all 7 layouts).
4. **Exhaustive `BEST=1` vs. First-Fit `BEST=0` tag search:** Running upstream `count.cc` with exhaustive tag search (`BEST=1`) produced **100% identical histograms** to `BEST=0` across all 7 layouts (`180k`/`60k` draws). Thus **zero `kept` survival can be recovered** by replacing greedy tag selection with exhaustive tag optimization.

### 3.2 Locally Measured Workstation Rates vs. Upstream Hardware Extrapolations

We compiled and benchmarked upstream `search_shani_cpu` (`-O2`, **AMD Ryzen AI 9 365**, 10 cores / 20 threads, x86-64 SHA-NI) across all 7 profiles and `search_cuda` (`-O2 -arch=sm_120`, **NVIDIA GeForce RTX 5080 Laptop GPU**, 16,303 MiB VRAM) across all 5 eight-position profiles (`h=9` CUDA timed out on `sm_120` at 16M batch). Table 2 keeps **locally measured workstation rates** strictly separate from **upstream-reported hardware extrapolations** (`qsb2/estimates.py`, unmeasured locally):

| Layout & Pool $n$ | Cap $A$ | 3-Seed `count.cc` `kept` (Wilson 95% CI) | $T_0=56$ Expected Trials | Penalty vs. Pub. | **Locally Measured** RTX 5080 Laptop (`sm_120`) | **Locally Measured** Ryzen AI 9 365 (SHA-NI) | *Upstream Extrap.* RTX 5090 / 4-Core Xeon *(unmeasured)* |
|---|---:|---|---:|---:|---|---|---|
| `422` $n=113$ (pub.) | 1 | `32.51%` `[32.30, 32.73]` | $2^{27.47}$ (`186.0M`) | 1.0× | **0.29 s** (`652.0M/s`) | **2.39 s** (`77.7M/s`) | *0.03 s / 4.42 s* |
| **`422` $n=74$ (red.)** | 1 | **`16.30%`** `[16.13, 16.47]` | **$2^{33.55}$ (`12.59B`)** | **68.2× (+6.09 b)** | **18.85 s** (`668.2M/s`) | **331.6 s / 5.5 m** (`38.0M/s`) | *2.33 s / 4.98 m* |
| `224` $n=113$ (pub.) | 2 | `45.39%` `[45.16, 45.62]` | $2^{26.99}$ (`133.2M`) | 1.0× | **0.20 s** (`652.0M/s`) | **1.72 s** (`77.7M/s`) | *0.02 s / 3.16 s* |
| **`224` $n=74$ (red.)** | 2 | **`29.29%`** `[29.08, 29.50]` | **$2^{32.71}$ (`7.01B`)** | **52.6× (+5.72 b)** | **11.81 s** (`593.6M/s`) | **142.4 s / 2.4 m** (`49.2M/s`) | *1.30 s / 2.77 m* |
| `424` $n=82$ (pub.) | 4 | `18.62%` `[18.31, 18.94]` | $2^{32.91}$ (`8.09B`) | 1.0× | *CUDA h=9 timed out* | **254.4 s / 4.2 m** (`31.8M/s`) | *1.50 s / 3.20 m* |
| **`424` $n=56$ (red.)** | 4 | **`3.86%`** `[3.71, 4.02]` | **$2^{40.46}$ (`1.51T`)** | **187.9× (+7.55 b)** | *CUDA h=9 timed out* | **13.18 hr** (`31.8M/s`) | *4.66 m / 9.96 hr* |
| **`424` $n=48$ (red.)** | 4 | **`1.43%`** `[1.34, 1.53]` | **$2^{44.07}$ (`18.42T`)** | **2,292.6× (+11.16 b)** | *CUDA h=9 timed out* | **5.62 days** (`37.9M/s`) | *56.8 m / 5.06 days* |

### 3.3 Classical Per-Query Bounds vs. Idealized Quantum Query Complexity vs. Concrete Quantum Security

For a single spend disclosing $h$ openings and $g$ tags leaving at most $A$ surviving arrangements, the conditional classical per-query forgery bound is:

$$\alpha(A, D) = A \prod_{i=0}^{h-1} p_{\le}(D_i) + \sum_{\ell=1}^{h} (h)_{\ell}\left(\prod_{j=0}^{\ell-2} p_{\le}(D_j)\right)\Delta(D_{\ell-1})$$

We maintain a strict mathematical distinction between three concepts that must never be conflated:
1. **Classical per-query exponent ($-\log_2 \alpha$):** `80.00` bits (`422`), `79.00` bits (`224`), and `85.00` bits (`424`) at target $T_0=56$ (`56.00`, `55.00`, `61.00` bits at test length $T=59$).
2. **Idealized QROM query complexity:** Unstructured single-thread Grover search uses $\approx \frac{\pi}{4}\alpha^{-1/2}$ oracle queries (`39.65`, `39.15`, and `42.15` idealized query bits at $T_0=56$), while `OP_HASH160` (`RIPEMD160(SHA256)`) imposes a structural 80-bit idealized Grover preimage ceiling (53.33-bit BHT collision ceiling under QRAQM).
3. **Concrete quantum security (`concrete_quantum_security_proved = false`):** Establishing concrete quantum security requires fault-tolerant surface-code gate depth, logical qubit counts, reversible BIP-143 SHA-256d + secp256k1 oracle circuit synthesis, and adaptive multi-spend QROM reductions across multi-block BitVM dispute windows. **Illustrative QROM exposure-window ratios recorded in receipts (`illustrative_qrom_exposure_sensitivity`) are sensitivity stress envelopes, NOT demonstrated attacks or realized quantum hardware rates.**

---

## 4. Formal Verification (Lean 4.19.0) and Isolated Core 31.1 Refinement

### 4.1 Extended 57-Theorem Lean 4.19.0 Framework (`lean/EspressoVM/`)

EspressoVM-10 extends the zero-Mathlib Lean 4.19.0 assurance framework to **10 modules, 57 audited theorems, 0 `sorry`, and 0 custom axioms** (standard `[propext, Quot.sound, Classical.choice]` only; `receipts/lean_audit_receipt.json`):

| Lean Module | Checked Specification & Key Theorems | External Assumption Boundary |
|---|---|---|
| `Assumptions.lean` | Typed `CoreSemanticAssumptions` & `CryptoAssumptions` records (passed explicitly as theorem hypotheses, never global `axiom`s) | Core 31.1 `EvalScript`/`SignatureHash`, HASH160, QROM, global egress |
| `Policy.lean` | `conforms_implies_zero_diversion`, `conforms_implies_conservation`, `honest_conformance_enforces_dispute_window` | On-chain script enforces tx structure |
| `Disclosure.lean` | `reservation_sticky`, `quarantine_sticky`, `replay_*_sticky`, `permits_agree_across_extension`, `domain_isolation` | Single authoritative append-only log |
| `Provenance.lean` | `stack_pool_selection`, `matched_removal_preserves_partition`, `fixed_roll_preserves_original_region`, `short_number_ne_digest`, `key_gate_excludes_original_surplus`, `accepted_gate_forces_all_event_flags`, `clean_stack_forces_witness_count`, `reduced_candidate_witness_counts` | Emitted-byte schedule & 4-byte `CScriptNum` |
| `WrapperInterface.lean` | `branch_park`, `branch_key_survives`, `restore_selected_key`, `branch_key_isolation`, `sighash_non_invariance`, `conditional_wrapper_conformance` | Altstack-free middle & injective BIP-143 digest |
| `StateMachine.lean` | `step_preserves_policy`, `reach_preserves_policy`, `reach_from_funded_custody_safe`, `custody_safety_does_not_imply_completion` | Real mempool & miner liveness |
| `Certificate.lean` | `reject_script_mismatch`, `reject_policy_mismatch`, `reject_dependency_mismatch`, `reject_scope_mismatch`, `reject_unfinished_proof`, `reject_crypto_with_open_obligations`, `verifyCert_sound` | Soundness of evidence producers |
| **`ArrangementBounds.lean`** *(new)* | Exact 8-position pool-removal bijections (`tagPoolRun422_of_depth`, `tagPoolRun224_of_depth`), distinctness/disjointness/length/`w_l <= N` properties (`tagPoolRun{422,224}_properties`), `forward_tag_hash_no_extra_{422,224}`, `distinct_orders_le_arrangements`, `conditional_arrangement_union_bound` (explicitly conditional on `CryptoAssumptions`), plus kernel-checked $n=74$ concrete witnesses (`witness_{422,224}_n74_accepted`, `witness_n74_one_byte_bound`) | Conditional on `CryptoAssumptions` (BIP-143 RO independence & HASH160 preimage resistance); 9-pos `424` remains unproved |
| **`ScriptRefinement.lean`** *(new)* | `cscriptnum_rejects_five_bytes`, `neg_zero_consensus_vs_policy`, `canonical_zero_and_one_accepted`, small-step `stepOp`/`execProg`, `stepOp_altfree_preserves_alt`, `altfree_program_preserves_altstack`, `smallstep_dual_pool_refinement` | Abstracts Bitcoin Core `EvalScript` opcodes outside modeled subset |
| `AxiomAudit.lean` | Automated `#print axioms` verification over all 57 theorems; CI fails on any `sorryAx` or custom `axiom` | Verified clean |

### 4.2 Native Bitcoin Core 31.1 Boundary and Full-Size Wrapper Refinement Controls

On isolated disposable Bitcoin Core v31.1 (`-regtest -connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`, binary SHA-256 `f79eeb94...`):
- **12/12 numeric/key/cleanstack boundary controls** (`receipts/core31_boundary_receipt.json`): `4` consensus disagreements where `qsb2/model.py` accepts 5-byte numeric operands that Core 31.1 consensus rejects, plus `1` policy-vs-consensus divergence (`pick_negative_zero` rejected at mempool `MINIMALDATA`, accepted in mined block).
- **19/19 full-size dual-pool wrapper refinement controls** (`receipts/core31_wrapper_refinement.json`, `0` unexpected outcomes): Executed exact full-size `reserve_reduced_{422,224}_n74` (**`3,573 B / 195 ops`**) and `assertion_reduced_{422,224}_n74` (**`3,578 B / 199 ops`**) scripts at test length $T=59$:
  - **10/10 positive spends confirmed** under standard mempool and block consensus (Reserve Branch A & B; Assertion Recovery Case 0, Case 1, and Mature 6-block CSV Release for both `422` and `224`).
  - **8/8 negative controls rejected at both mempool & block consensus** (wrong altstack branch key on Reserve & Assertion Release, wrong preimage, cross-branch replay, cross-case preimage, premature CSV `non-BIP68-final`, cleanstack extra item).
  - **1/1 SegWit v0 `MINIMALIF` policy-vs-consensus divergence empirically observed:** submitting non-minimal `OP_IF` selector `0x02` is rejected by Core 31.1 standard mempool (`OP_IF/NOTIF argument must be minimal`) yet accepted into a mined block.
  - **Model gap documented:** Upstream `qsb2/model.py` returns `opcode 63 not modelled` across all 19 wrapped scripts because it does not model `OP_IF`/`OP_ELSE`/`OP_TOALTSTACK`/`OP_CSV`.

---

## 5. Measured Core 31.1 Liveness, Deadline-Failure, and Censorship Campaign

Executing `espressovm regtest liveness` (`receipts/core31_liveness_campaign.json`) runs **20 live isolated Bitcoin Core 31.1 trials** combining local `search_cuda` (RTX 5080 Laptop GPU) and `search_shani_cpu` (Ryzen AI 9 365 SHA-NI CPU):

| Campaign Group | Profile & Script Size | Trials | Measured Outcome on Isolated Core 31.1 | Solve Time / Tries / Peak RSS | Policy & Custody Outcome |
|---|---|---:|---|---|---|
| Published Standalone Controls | `L64`, `L72`, `L80` (`422 n=113`, `2,686 B / 201 ops`) | 9 | **9/9 `CONFIRMED`** (CPU & GPU) | `0.64–4.45 s` (`1.0M–153.1M` tries; CPU RSS `4.1 MiB`, GPU RSS `120 MiB`) | Custody safe (`diverted=0`), `completion=true` |
| Reduced Wrapper Liveness (`L64-eq`, `L72-eq`) | `assertion_422_n74` (`3,578 B / 199 ops`) | 4 | **4/4 `CONFIRMED`** (CPU & GPU) | `0.66–1.58 s` (`1.0M–56.6M` tries; CPU RSS `3.96 MiB`) | Custody safe (`diverted=0`), `completion=true` |
| Reduced Wrapper `L80-eq`/`L79-eq` (120 s GPU) | `assertion_{422,224}_n74` (`3,578 B / 199 ops`, $T_0=56$) | 2 | **2/2 `DEADLINE_FAILURE`** (under shared-GPU ~18 W contention) | `142.9 s` (`3.76B` tries) / `161.5 s` (`2.15B` tries), RSS `120–121 MiB` | Custody safe (`diverted=0`), `completion=false` |
| Reduced Wrapper Tight-Budget Stress | `422 n=74` CPU `L80-eq` (20 s), GPU `L88-eq` (25 s); `424 n=48` CPU `L85-eq` (20 s) | 3 | **3/3 `DEADLINE_FAILURE`** | `22.9–40.4 s` (`268M–537M` tries; CPU RSS `4.3 MiB`) | Custody safe (`diverted=0`), `completion=false` |
| Live Miner Censorship — Honest Release | `assertion_422_n74` (`L64-eq`, 6 empty blocks) | 1 | **`CENSORED`** (mempool valid, unconfirmed) | Solved in `9.67 s`; UTXO remains unspent after 6 blocks | **Custody safe (`diverted=0`), `completion=false`** |
| Live Miner Censorship — Disprove Recovery | `assertion_422_n74` (`L64-eq`, 6 empty blocks → CSV sweep) | 1 | **`CENSORED_SLASH_BYPASSED`** | Watcher disprove mempool-valid before CSV; censored 6 blocks → adversary sweeps CSV | **CUSTODY LOSS (`diverted=260,000 sat`), `completion=false`** |

**Operational findings:**
1. **Unloaded throughput vs. real-world contention:** Even though unloaded RTX 5080 Laptop GPU rates (`594–668M` tries/s) imply `11.8–18.9 s` expected solve time for `n=74` at `L79/L80-eq`, real laptop power/workload contention (~18 W shared GPU) pushed end-to-end `L79/L80-eq` runs past 120 s deadlines while published standalone `L80` (`n=113`) still confirmed in `1.66–2.03 s` on the exact same machine.
2. **Asymmetric impact of miner censorship:** Censoring an honest release spend preserves custody (mirroring Lean `StateMachine.custody_safety_does_not_imply_completion`), whereas censoring a valid disprove recovery across the $\Delta$-block CSV window turns a liveness failure into **direct custody loss (`260,000 sat` diverted)**.

---

## 6. Architectural Comparison Under Stock Consensus

Comparing five settlement architectures (`receipts/architecture_comparison.json`, $M=3$ watchers):

| Architecture | Stock Consensus? | Quantum Keypath-Free? | Permissionless Disprove Safe? | Max Script (B / ops) | Honest / Dispute Graph (vB) | Capital Lockup | Qualification / Blocking Verdict |
|---|---:|---:|---:|---:|---:|---:|---|
| **Monolithic Dual-Pool (`n=74` + L80)** | Yes | Yes (P2WSH) | No (permissioned) | 3,578 / 199 | 4,287 / 4,507 | 1.0× | **`UNVERIFIED`** (52–68× signing penalty, shared recovery pool) |
| **Decoupled Two-Stage Recovery (`n=113`)** | Yes | Yes (P2WSH) | No (front-runnable) | 2,686 / 201 | 1,567 / 1,787 | 1.0× | **`BLOCKED_COVENANT_FRONT_RUNNING_GAP`** |
| **In-Script 1-of-3 Watchers (P2WSH)** | **No** | Yes (P2WSH) | No | **8,066 / 609** | Infeasible | 1.0× | **`INFEASIBLE_STOCK_P2WSH_LIMITS`** (Taproot NUMS breaks under ECDLP) |
| **3 Segregated Watcher Vaults (`n=113`)** | Yes | Yes (P2WSH) | No (bounty/bond only) | 2,686 / 201 | 4,116 / 4,776 | **3.0×** | **`UNVERIFIED`** (linear $M\times$ capital; no shared-principal slashing) |
| Soft-Fork Comparator (`P2MR+SHRINCS+CTV`) | **No (SF)** | Yes (P2MR) | **Yes (`CTV`/`TXHASH`)** | 96 / 6 | 674 / 634 | 1.0× | Comparator only (~6.4–7.1× smaller than monolithic `n=74`) |

**Crucial Taproot finding:** Moving multi-watcher PQSB leaves into Tapscript (BIP 342) lifts P2WSH byte and opcode ceilings **only by re-introducing a Taproot (BIP 341) key path** whose NUMS internal key remains spendable by a quantum ECDLP adversary—bypassing all Tapscript leaves. Stock-consensus quantum-keypath-free scripts are therefore confined to SegWit v0 P2WSH (`3,600 B / 201 ops`).

---

## 7. Real Pinned Spartan-WHIR Proof Verification (BitVM3 Integration)

Replacing EspressoVM-09's synthetic/linear primitive projection, EspressoVM-10 verified **actual generated Spartan-WHIR proofs** against pinned `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`integrations/bitvm3-nova/whir-bitvm`, GPL-3.0-only, executed externally via `cargo test --locked --test spartan_whir_verifier -- --nocapture --test-threads=1`; `receipts/whir_real_verifier_receipt.json`):

| Real Pinned Verifier Target | Proof Payload | Non-Free Gates | Free Gates | Garbled Ciphertext | Measured Wall Time | Adversarial Mutations Rejected |
|---|---|---:|---:|---:|---:|---:|
| **DirectSparse Control** (DynamicInput Statement Digest) | `474` raw / `634` framed words (`1,896` / `2,536 B`) | **52,006,551** | 136,166,042 | **793.56 MiB** (`52,006,551` exact half-gate ciphertexts) | `44.70 s` ExecuteMode; **`85.14 s` streaming Garble+Evaluate** | **18/18** (both native & circuit) + mutated garbled proof rejected |
| **DirectSparse Control** (Pinned Statement) | `474` raw / `634` framed words | **49,679,709** | 130,076,350 | 758.05 MiB (implied) | Included in suite | Covered by 18-mutation differential harness |
| **Multi-Round + PoW Grinding** (`num_vars=9, rounds=1, pow=5, dom=32768, q=13`) | `2,338` raw / `2,554` framed words (`9,352` / `10,216 B`) | **224,662,387** | 585,464,607 | **3.35 GiB** (implied 16 B/nonfree gate) | **`224.52 s` ExecuteMode** | **7/7** (both native & circuit) |
| **Component Differential Controls** | 4 Merkle multiproof + 4 query sampler configs | — | — | — | Total suite `1,399.96 s`, **peak RSS `1.17 GiB` (`1,224,636 KiB`)** | **4/4** test binaries passed (`0` failed) |

**Strict Off-Chain vs. On-Chain Enforcement Boundary:**
- **Off-chain execution:** Actual Spartan-WHIR proof generation, Poseidon2 Fiat-Shamir transcript verification, Merkle multiproof openings, PoW grinding, and streaming half-gate garbling/evaluation execute strictly off-chain inside the external Rust verifier (`whir-bitvm`), emitting a single 32-byte disprove `reject_label` only on proof rejection.
- **On-chain settlement enforcement:** Bitcoin Core 31.1 verifies **only** the 32-byte `SHA256(reject_label)` hash-lock, `OP_CHECKSEQUENCEVERIFY` timelock, and PQSB/custody authorization script. Passing real off-chain Spartan-WHIR proof verification does **not** establish on-chain custody qualification or resolve the stock-consensus permissionless-disprove covenant gap.

---

## 8. Practical Settlement-Feasibility Verdict & Open Proof Obligations

Answering the EspressoVM-10 research question directly:

> **Verdict (`CONDITIONALLY_FEASIBLE_AT_L80_EQ_GPU_ONLY_CRYPTOGRAPHICALLY_UNVERIFIED`):** Under unmodified Bitcoin consensus, EspressoVM **cannot** provide both reliably fast general-purpose settlement completion and a cryptographically qualified post-quantum authorization/disclosure policy.
> - **Where liveness holds:** Standalone published `n=113` vaults (`L64`–`L80`) confirm reliably in seconds (`0.64–4.45 s`), and reduced `n=74` dual-pool wrappers confirm reliably at reduced security margins (`L64-eq`, `L72-eq` in `0.66–1.58 s`) and are expected to solve within `12–19 s` at `L79/L80-eq` on dedicated unloaded RTX 5080-class GPUs (`2.4–5.5 min` on 20-thread SHA-NI CPUs).
> - **Where liveness breaks:** Shared-GPU power contention pushed `n=74 L79/L80-eq` past 120 s deadlines; `n=74 L88-eq` (`~79 min` GPU / `23.6 hr` CPU) and `n=56`/`n=48` 9-position wrappers (`13.2 hr` / `5.62 days` CPU) fail realistic dispute deadlines; and 6-block censorship of disprove recovery causes direct principal diversion.
> - **Why all six wrappers retain `UNVERIFIED`:**
>   1. **Concrete quantum security & HASH160 ceiling:** Idealized QROM query counts (`39.15–42.15` bits at $T_0=56$; `OP_HASH160` 80-bit preimage ceiling) do not establish concrete fault-tolerant quantum security or NIST Level 1 (128-bit) resistance; 8-position Lean arrangement bounds remain conditional on unproved `CryptoAssumptions`, and 9-position `424` lacks a Lean arrangement proof.
>   2. **Global disclosure authority & shared recovery pool:** Local SQLite reservation does not prove cross-host linearizability or rollback resistance, and `assertion` wrappers share one recovery commitment pool across recovery cases 0 and 1.
>   3. **Stock-consensus permissionless-disprove covenant gap:** Without `CTV`/`TXHASH` + `P2MR`, slashing is either front-runnable (decoupled hash-lock) or permissioned to secret-holding watchers (monolithic wrapper).
>   4. **Incomplete full Core `EvalScript` + BIP-143 refinement:** Lean `ScriptRefinement.lean` covers 4-byte `CScriptNum` and small-step altstack preservation, not full Bitcoin Core 31.1 `EvalScript` + BIP-143 sighash verification.

---

## 9. Reproducibility Guide

```sh
# 1. Unit tests & deterministic EspressoVM-10 receipts
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm qualify --out receipts/espressovm09_qualification.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json

# 2. Lean 4.19.0 57-theorem zero-sorry verification & axiom audit
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json

# 3. Isolated Bitcoin Core 31.1 regtest suites (requires BITCOIN_BIN and pinned PQSB@3580b122)
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest boundaries --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest wrapper-refinement --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest liveness --pqsb /path/to/PQSB

# 4. External real Spartan-WHIR proof verification (requires pinned zk-rusto-no-bitcoino@c2060240)
cd /path/to/zk-rusto-no-bitcoino/integrations/bitvm3-nova/whir-bitvm && \
  cargo test --locked --test spartan_whir_verifier -- --nocapture --test-threads=1

# 5. Canonical evidence bundle (consumed independently by BitVMArena)
PYTHONPATH=src python3 -m espressovm bundle --out receipts/evidence_bundle.json
```
