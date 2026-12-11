# EspressoVM: End-to-End Post-Quantum BitVM Settlement vs. Native PQ Consensus Architecture

**Status:** Research Technical Report (EspressoVM-14 — End-to-End Settlement and Native PQ Architecture)  
**Target Consensus:** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Pinned Spartan-WHIR Verifier:** `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`integrations/bitvm3-nova/whir-bitvm`, GPL-3.0-only, invoked externally)  
**Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v6`):**
- **Axis 1 (Structural Compatibility):** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` (`6/6` exact-identity reduced wrappers fit `<= 3,600 B / <= 201 ops`; `19/19` Core 31.1 controls; `0/40` published profiles fit directly).
- **Axis 2 (Measured Liveness):** `PUBLISHED_CPU_N72_CLEARS_95PCT_LB_REDUCED_GPU_BLOCKED_BY_HARDWARE_GATE_V14` (EspressoVM-14 GPU hardware gate re-confirmed `180 MHz P8 / 19.0–19.5 W / 13.38 M/s` host clamping vs. `500 M/s` gate and halted reduced GPU cohorts [`throttled_gpu_campaign_repeated = false`], redirecting compute to formal verification, native PQ BFT, Core 31.1 comparator, WHIR `K=1..32` throughput scaling, and end-to-end settlement sweeps).
- **Axis 3 (Conditional Settlement Safety):** `COMMON_PREFIX_CUMULATIVE_FINALITY_AND_PQ_BFT_DISCLOSURE_CONDITIONAL_ON_CAPACITY_REORGS_AND_HW_COUNTER` (**110 audited Lean 4.19.0 theorems** across 16 modules, `0 sorry`, `0 custom axioms`, including `CumulativeFinality.lean` premise audit + common-prefix cumulative reorg bounds + `W`-block multi-claim capacity pigeonhole starvation, plus live bit-exact NIST FIPS 204 `ML-DSA-44` and FIPS 205 `SLH-DSA-SHA2-128f/128s` BFT clusters).
- **Axis 4 (Cryptographic Assurance):** **`UNVERIFIED`** (`6/6` reduced dual-pool wrappers `UNVERIFIED`, `0/6` native PQ certificates granted).

---

## Abstract

We establish the measured performance and conditional safety frontier of **stock-consensus EspressoVM** (Bitcoin Core v31.1, standard P2WSH) versus an executable isolated-regtest **native PQ consensus comparator (`P2MR + CTV/TXHASH + SHRINCS`)**, integrating multi-claim Spartan-WHIR throughput scaling (`K = 1..32`), NIST post-quantum BFT disclosure authentication (`ML-DSA-44`, `SLH-DSA-SHA2-128f/128s`), refined common-prefix finality proofs, and multi-axis end-to-end settlement sweeps:

1. **Global Finality Refinement & Premise Audit (`CumulativeFinality.lean`, 110 Lean 4.19.0 theorems across 16 modules, `0 sorry`, `0 custom axioms`):** Auditing all seven premises of EspressoVM-13's `global_bounded_reorg_finality_preserves_principal` yields two concrete formal findings: (a) per-step bounded reorgs (`GlobalReachBounded k`, `depth < k`) are insufficient alone because two cumulative depth-1 reorgs evict a `2`-confirmed recovery and allow a `260,000`-sat diversion (`cumulative_shallow_reorgs_break_per_step_bound`), and (b) EspressoVM-13's `hnoCompoundBelow` premise was strictly over-strengthened (`common_prefix_strictly_weaker_than_hnoCompoundBelow`). Replacing both with a Bitcoin Backbone common-prefix floor discharged by a cumulative reorg budget `spent < k` (`cumulative_reorg_budget_preserves_principal`) strictly generalizes safety while `correlated_multi_claim_capacity_pigeonhole_starvation` proves `M > W * B` concurrent claims guarantee `>= M - W * B` unconfirmed claims even with zero miner censorship.
2. **Native Post-Quantum BFT Disclosure Authority (`pq_sigs.py`, `pq_bft_disclosure.py`, `pq_bft_disclosure_audit.json`):** Replacing Ed25519 in our isolated loopback TCP clusters with pure-Python stdlib NIST **FIPS 204 `ML-DSA-44`** and **FIPS 205 `SLH-DSA-SHA2-128f/128s`** — verified **100% bit-for-bit identical** against official Rust crates `fips204 0.5.0` & `fips205 0.5.0` — across **`N=4, Q=3, f=1`** and **`N=7, Q=5, f=2`** quantifies the exact PQ authentication envelope: `ML-DSA-44` delivers compact `16.1 / 26.6 KiB` quorum certificates (`8.1× / 8.7×` Ed25519) with **`0.388 ms`** native sign and **`0.343 / 0.572 ms`** quorum verify, while hash-only `SLH-DSA-SHA2-128s` eliminates lattice assumptions at `48.8 / 81.1 KiB` (`1.05 / 1.74 ms` verify, `322.6 ms` sign) and `128f` cuts signing to `16.8 ms` at `104.2 / 173.4 KiB`. Physical TPM/HSM probing confirms hardware unavailability in this sandbox and enforces explicitly labeled `SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED` (`provides_physical_hardware_assurance = false`).
3. **Executable Isolated-Regtest Native PQ Consensus Comparator (`native_pq_comparator.py`, `native_pq_comparator_regtest.json`):** On isolated Bitcoin Core 31.1 (`-acceptnonstdtxn=0`), a live non-activation probe confirms Core 31.1 rejects spending a real SegWit v2 P2MR output (`bad-txns-nonstandard-inputs`). Explicitly labeled `SIMULATED_PROPOSED_SOFTFORK_CONSENSUS_NOT_ACTIVE_IN_CORE_31_1`, exact-weight Core 31.1 carrier transactions plus real `324 B` stateful SHRINCS (`WOTS+C/XMSS`), real `7,856 B` stateless `SLH-DSA-SHA2-128s`, and exact BIP-119 CTV template verification quantify **`199 vB`** (`-73.1%` vs. `740 vB` stock monolithic) for stateful payout, **`2,082 vB`** (`2.81×`) for stateless fallback, and **`117 vB`** (`-84.2%`, zero disclosure authority, zero PQ signing) for permissionless CTV disprove recovery, while rejecting front-running destination tamper (`diverted_sats = 0`).
4. **Multi-Claim WHIR Streaming Throughput (`K = 1, 2, 4, 8, 16, 32`, `whir_throughput_scaling_v4.json`):** Executing **16 live 64 MiB streaming runs (`53.67 GiB` real half-gate ciphertexts)** against `whir-bitvm@c2060240` across `W = 1, 2, 4, 8` parallel workers measures throughput saturation from `0.77 claims/min` (`W=1`, `373 MiB` RSS) to `1.99 claims/min` (`W=8`, `113.7 MiB/s`, `2.58×` speedup, `2.96×` per-claim contention, `3.19 GiB` peak RSS). At `K = 32` (`25%` disputes = 8 invalid), combining native pre-filtering (`61.89 ms` total, `-75%` ciphertext traffic: `107.35 -> 26.84 GiB`) with `W = 8` parallel workers reduces end-to-end makespan from **`2,493.7 s` (`41.6 min`)** to **`241.7 s` (`4.03 min`, `10.32×` speedup, direct live wave)**; `O(1)` shared setup saves `16.58 ms`, while half-gate ciphertext sharing remains cryptographically forbidden.
5. **End-to-End Settlement Parameter Sweeps & Independent BitVMArena v6 (`settlement_sim.py`, `end_to_end_settlement_sim.json`):** Combining measured WHIR, PQ BFT, CPU/GPU/SHRINCS signing, and modeled shared-chain L1 inclusion/reorgs across `B ∈ {1,2,4,8}`, fee pressure `{10,50,100,250} sat/vB`, confirmation depth `k ∈ {1,2,6}`, and `Δ_CSV ∈ {6,12,24,72,144}` strictly separates **conditional custody safety** from **legitimate completion**, exposing identical L1 capacity starvation under `B=1` (`~0.60–0.63`), sharp `250 sat/vB` economic fee bifurcation (`0.00` for stock `n=113` & stateless `SLH-DSA-128s` vs. `1.00` for stateful SHRINCS & CTV disprove), and `safe` vs. `comp` divergence (`0.610` vs. `0.368` at `Δ_CSV=12, k=6`). `BitVMArena` v6 independently verifies all ML-DSA-44 and SLH-DSA signatures in pure Python, enforces `24/24` negative controls (`NEG-01`..`NEG-24`), and retains **`6/6 UNVERIFIED`** (`0/6` native PQ certificates).

---

## 1. Dedicated Hardware Gate Verdict (`v14_gpu_hardware_gate.json`)

Re-probing the host RTX 5080M before launching reduced `n=74` cohorts recorded active power-state clamping (**`P8, 180 MHz / 3,090 MHz max, 19.02–19.45 W, 53 C`**) and published standalone `L80` GPU control throughput of **`13.38 M/s`** (`< 500 M/s` gate), while CPU load remained low (`load1 = 1.08`). We therefore preserved **`BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU`** (`throttled_gpu_campaign_repeated = false`) and redirected all compute to Lean verification, native PQ BFT, isolated regtest, and multi-claim WHIR CPU scaling.

---

## 2. Global Finality Refinement & Seven-Premise Audit (`CumulativeFinality.lean`)

Expanding our zero-Mathlib Lean 4.19.0 suite to **16 modules and 110 audited theorems (`0 sorry`, `0 custom axioms`)**, `CumulativeFinality.lean` audits every premise of EspressoVM-13's `global_bounded_reorg_finality_preserves_principal`:

| Premise / New Theorem (`CumulativeFinality.lean`) | Audit Finding / Machine-Checked Result |
|---|---|
| `cumulative_shallow_reorgs_break_per_step_bound` | **Insufficient alone:** Two consecutive depth-1 reorgs satisfy `GlobalReachBounded 2` (`1 < 2`) yet evict a `2`-confirmed recovery (`confH=201`, height `202 -> 201 -> 200`) and enable a `260,000`-sat CSV diversion. |
| `common_prefix_strictly_weaker_than_hnoCompoundBelow` | **Over-strengthened premise:** Exhibits a harmless depth-1 reorg (`202 -> 201`) preserving `GlobalReachCommonPrefix 201` and recovery safety while violating EspressoVM-13's `hnoCompoundBelow` (`201 + 2 <= 201 + 1`). |
| `cumulative_reorg_height_lower_bound` & `cumulative_reorg_budget_implies_common_prefix` | Proves `g_mid.chainHeight - spent <= g_end.chainHeight` and discharges `GlobalReachCommonPrefix confH` automatically from `RecoveryKFinal k` + cumulative reorg budget `spent < k`. |
| `common_prefix_finality_preserves_principal` & `cumulative_reorg_budget_preserves_principal` | Derives immutable policy, `csvConfirmed = none`, `conformsToPolicy`, and `divertedPrincipal = 0` without ad-hoc floor assumptions. |
| `correlated_multi_claim_capacity_ceiling` & `..._pigeonhole_starvation` | Across `W` blocks of shared capacity `B`, `totalIncludedClaims <= W * B`; whenever `M > W * B`, at least `M - W * B >= 1` ready claims cannot confirm before CSV maturity even under zero censorship. |
| `correlated_reorg_plus_capacity_amplifies_exposure` & `audit_global_bounded_reorg_premises_complete` | Proves reorg eviction of `E` recoveries amplifies queue demand to `M + E > W * B`, and certifies completeness of the 7-premise audit classification. |

---

## 3. Native Post-Quantum BFT Disclosure Authority (`pq_bft_disclosure_audit.json`)

Every PQ arm (`ML-DSA-44`, `SLH-DSA-SHA2-128f`, `SLH-DSA-SHA2-128s`) is implemented in zero-dependency pure Python stdlib, **100% bit-exact cross-validated** against official Rust crates `fips204 0.5.0` & `fips205 0.5.0`, and executed over live loopback TCP multi-process clusters (`N=4, Q=3, f=1` and `N=7, Q=5, f=2`) with `SIGKILL` exact-byte recovery, `f`-equivocation fraud proofs, simulated monotonic-counter disk rollback detection (`SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED`, `provides_physical_hardware_assurance = false`), and Epoch 1 → Epoch 2 PQ handover certificates:

| Signature Arm | Standard (Assumption) | `pk / sig` (B) | `N=4/Q=3` Cert (Ratio) | `N=7/Q=5` Cert (Ratio) | Native Rust Sign | Native Rust `Q=3 / Q=5` Verify | Live Py Cluster `N=4 / N=7` |
|---|---|---:|---:|---:|---:|---:|---:|
| **`Ed25519`** (Control) | RFC 8032 (Classical ECDLP) | `32 / 64` | `1,989 B` (`1.00×`) | `3,063 B` (`1.00×`) | — | — | `33.9 / 45.0 ms` |
| **`ML-DSA-44`** | NIST FIPS 204 (MLWE/MSIS, Cat 2) | `1,312 / 2,420` | **`16,137 B`** (`8.11×`) | **`26,644 B`** (`8.70×`) | **`0.388 ms`** | **`0.343 / 0.572 ms`** | `162.2 / 165.5 ms` |
| **`SLH-DSA-SHA2-128f`** | NIST FIPS 205 (SHA-256 only, Cat 1) | `32 / 17,088` | `104,188 B` (`52.38×`) | `173,383 B` (`56.61×`) | `16.786 ms` | `3.035 / 5.058 ms` | `339.3 / 619.9 ms` |
| **`SLH-DSA-SHA2-128s`** | NIST FIPS 205 (SHA-256 only, Cat 1) | `32 / 7,856` | **`48,800 B`** (`24.53×`) | **`81,074 B`** (`26.47×`) | `322.618 ms` | **`1.046 / 1.743 ms`** | `11,194 / 9,551 ms` |

---

## 4. Executable Isolated-Regtest Native PQ Comparator (`native_pq_comparator_regtest.json`)

**Explicit Consensus Boundary:** All proposed `P2MR + CTV/TXHASH + SHRINCS` rules are tagged **`SIMULATED_PROPOSED_SOFTFORK_CONSENSUS_NOT_ACTIVE_IN_CORE_31_1`** (`active_in_stock_bitcoin_core_31_1 = false`). Live Core 31.1 non-activation probe confirms spending a funded SegWit v2 `OP_2 <32B>` P2MR output is rejected under `-acceptnonstdtxn=0` (`bad-txns-nonstandard-inputs`).

| Architecture / Path | Consensus Status | Witness Payload | Tx `vB` | Fee (`10 / 50 / 100 sat/vB`) | Signing / Verify Cost | Capital Lockup | Disclosure Authority |
|---|---|---:|---:|---:|---|---:|---|
| Stock Monolithic `n=74` | Active Core 31.1 (`UNVERIFIED`) | `2,190 B` | `740 vB` | `7.4k / 37.0k / 74.0k` | Contended GPU blocked | `1.0×` | Required (PQ BFT) |
| Stock Standalone `n=113` | Active Core 31.1 (Control) | `2,360 B` | `820 vB` | `8.2k / 41.0k / 82.0k` | `1.904 s` CPU (`72/72 <60s`) | `2.0×` (seg.) | Required (PQ BFT) |
| **Proposed SHRINCS Stateful + CTV** | **Simulated Soft Fork** | **`458 B`** (`324 B` sig) | **`199 vB`** (`-73.1%`) | `2.0k / 10.0k / 19.9k` | `4.39 ms` / `4.01 ms` py | **`1.0×`** | **None (CTV)** |
| **Proposed SHRINCS Stateless + CTV** | **Simulated Soft Fork** | `7,990 B` (`7,856 B` sig) | `2,082 vB` (`2.81×`) | `20.8k / 104.1k / 208.2k` | `322.6 ms` / `0.35 ms` Rust | **`1.0×`** | **None (CTV)** |
| **Proposed Permissionless CTV Disprove** | **Simulated Soft Fork** | **`134 B`** | **`117 vB`** (`-84.2%`) | `1.2k / 5.9k / 11.7k` | **`0.0 ms`** (preimage only) | **`1.0×`** | **None (CTV)** |

Negative controls confirm simulated BIP-119 CTV rejects front-running destination tamper (`260,000 sat` attempt -> `diverted_sats = 0`) and rejects corrupted `324 B` stateful and `7,856 B` stateless signatures.

---

## 5. Multi-Claim WHIR Streaming Throughput (`K = 1, 2, 4, 8, 16, 32`, `whir_throughput_scaling_v4.json`)

Executed against pinned `whir-bitvm@c2060240` (`225,124,527` ciphertexts = `3.3546 GiB/claim`, 64 MiB streaming channel per worker, **16 live garbled runs = `53.67 GiB` real ciphertexts** across `W = 1, 2, 4, 8` parallel workers, strictly off-chain [`grants_onchain_custody_certificate = false`]):

- **Live Parallel Worker Saturation (`W = 1 → 8`):** `W=1` (`77.93 s` mean, `0.77 claims/min`, `44.4 MiB/s`, `373 MiB` RSS) → `W=2` (`92.35 s`, `1.30 claims/min`, `74.4 MiB/s`, `1.69×`, `766 MiB`) → `W=4` (`142.15 s`, `1.69 claims/min`, `96.7 MiB/s`, `2.19×`, `1,424 MiB`) → `W=8` (`241.64 s`, `1.99 claims/min`, `113.7 MiB/s`, `2.58×` speedup, `2.96×` per-claim contention, `3,265 MiB` RSS).

| Batch `K` (`25%` Disputed) | Native Prefilter | FIFO All-Garbled (`W=1`) | Prefilter-Gated FIFO (`W=1`) | Parallel Ungated (`≤ W=8`) | **Parallel + Prefilter Gated (All Live)** | `O(1)` Setup Saved |
|---:|---:|---:|---:|---:|---:|---:|
| `K = 1` (`1` inv) | `0.029 ms` | `77.93 s` (`3.35 GiB`) | `77.93 s` (`3.35 GiB`) | `83.98 s` (`W=1`, `373 MiB`) | `83.98 s` (`W=1`, `3.35 GiB`) | `0.00 ms` |
| `K = 2` (`1` inv) | `1.506 ms` | `155.86 s` (`6.71 GiB`) | `77.93 s` (`3.35 GiB`) | `92.35 s` (`W=2`, `766 MiB`) | `83.98 s` (`W=1`, `1.86×`) | `0.54 ms` |
| `K = 4` (`1` inv) | `7.272 ms` | `311.72 s` (`13.42 GiB`) | `77.94 s` (`3.35 GiB`) | `142.16 s` (`W=4`, `1.39 GiB`) | `83.98 s` (`W=1`, `3.71×`) | `1.60 ms` |
| `K = 8` (`2` inv) | `13.027 ms` | `623.43 s` (`26.84 GiB`) | `155.87 s` (`6.71 GiB`) | `241.64 s` (`W=8`, `3.19 GiB`) | `92.36 s` (`W=2`, `6.75×`) | `3.74 ms` |
| `K = 16` (`4` inv) | `31.175 ms` | `1,246.86 s` (`53.67 GiB`) | `311.75 s` (`13.42 GiB`) | `483.28 s` (`2×W8`, `3.19 GiB`) | **`142.19 s`** (`W=4`, **`8.77×`**) | `8.02 ms` |
| **`K = 32` (`8` inv)** | **`61.892 ms`** | **`2,493.73 s` (`107.35 GiB`)** | **`623.49 s` (`26.84 GiB`, `-75%`)** | `966.57 s` (`4×W8`, `2.58×`) | **`241.70 s` (`W=8`, `10.32×`, `26.84 GiB`)** | `16.58 ms` |

Half-gate ciphertext sharing across distinct proofs is cryptographically forbidden (`garbled_ciphertext_sharing_permitted = false`), making `26.84 GiB` (`8 × 3.3546 GiB`) an irreducible off-chain bandwidth floor for 8 distinct disputed claims.

---

## 6. End-to-End Settlement Simulation (`end_to_end_settlement_sim.json`)

Deterministic 400-trial/cell sweeps combine empirical WHIR `W=1..8` latencies, PQ BFT latency, empirical `n=113` CPU (`72` trials) / blocked GPU / SHRINCS signing, and modeled shared-chain L1 inclusion (`mean = 600 s`), strictly separating **conditional custody safety** (`P_safe`) from **legitimate completion** (`P_comp`):

| Regime Sweep (Selected Frontier Points) | Stock Standalone `n=113` + `ML-DSA-44` (`P_safe / P_comp`) | Proposed `P2MR+CTV` Permissionless Disprove (`P_safe / P_comp`) | Key Frontier Mechanism |
|---|---|---|---|
| **Nominal (`B=4, 50 sat/vB, k=2, Δ=24, M=8`)** | `1.0000 / 1.0000` (`fee=15.8%`) | `1.0000 / 1.0000` (`fee=2.2%`) | Contended GPU monolithic `n=74`: **`0.0000 / 0.0000`** |
| **Shared Capacity `B=1` (`M=16, Δ=12`)** | **`0.6325 / 0.6325`** (`147` starved) | **`0.5975 / 0.5975`** (`161` starved) | Shared L1 pigeonhole starvation hits **both** architectures equally |
| **Fee Pressure `100 sat/vB` (`M=8, Δ=24`)** | `0.9975 / 0.9975` (`31.5%` cap) | `1.0000 / 1.0000` (`4.5%`) | Stateless `SLH-DSA-128s` (`80.1%` principal) drops to **`0.0000`** |
| **Fee Pressure `250 sat/vB` (`M=8, Δ=24`)** | **`0.0000 / 0.0000`** (`78.8%` > 50% cap) | **`1.0000 / 1.0000`** (`11.3%`) | Stateful SHRINCS (`19.1%`) & CTV (`11.3%`) survive `250 sat/vB` |
| **Reorg Stress (`p=0.08, Δ=12, k=1→2→6`)** | `reorg_ev: 90 → 10 → 0` | `reorg_ev: 90 → 17 → 0` | `k=6` eliminates cumulative shallow-reorg eviction |
| **Burst `M=32, B=2, k=6, Δ=12`** | **`0.6100 / 0.3675`** (safety ≠ completion!) | **`0.5675 / 0.3200`** | Confirmations spill past `Δ=12`; at `Δ=72`: `0.9950` vs. `1.0000` |

---

## 7. Reproducibility Guide

```sh
# 1. Offline deterministic assurance, pure-Python FIPS 204/205 PQ sigs, live ML-DSA-44 cluster & simulation parity
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm pq-bft-disclosure --out receipts/pq_bft_disclosure_audit.json
PYTHONPATH=src python3 -m espressovm settlement-sim --trials 400 --out receipts/end_to_end_settlement_sim.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json

# 2. Machine-checked Lean 4.19.0 assurance audit (16 modules, 110 theorems, 0 sorry, 0 custom axioms)
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json

# 3. Isolated Bitcoin Core 31.1 native PQ consensus comparator (P2MR + CTV/TXHASH + SHRINCS)
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest pq-comparator \
  --pqsb /path/to/PQSB@3580b122 --out receipts/native_pq_comparator_regtest.json

# 4. Independent BitVMArena 4-axis v6 qualification (verifies ML-DSA-44/SLH-DSA certs, 110 Lean theorems, 24 neg controls)
python3 research/espressovm_track/evaluator.py --check research/espressovm_track/receipt.json
```
