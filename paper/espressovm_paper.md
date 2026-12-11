# EspressoVM: Thermal Reliability, Executed Recursive WHIR Batching, and Native PQ Settlement Frontier

**Status:** Research Technical Report (EspressoVM-16 — Thermal Reliability and Batched PQ Settlement)  
**Target Consensus (Stock Baseline):** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Experimental Comparator (Strictly Separate):** Isolated `P2MR + OP_CTV/OP_TXHASH + SHRINCS` consensus prototype (`active_in_stock_bitcoin_core_31_1 = false`, 86 experimental blocks mined)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Pinned Spartan-WHIR Verifier:** `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`spartan-whir@14d6da4211eda59e65cfd0af5e2dcd89d523edc3`, GPL-3.0-only, invoked externally)  
**Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v7`):**
- **Axis 1 (Structural Compatibility):** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` (`6/6` exact-identity reduced wrappers fit `<= 3,600 B / <= 201 ops`; `19/19` Core 31.1 controls; `0/40` published profiles fit directly).
- **Axis 2 (Measured Liveness & Correlated Thermal Reliability):** `PUBLISHED_CPU_N72_PASSES_95PCT_LB_AND_80W_GPU_CORRELATED_THERMAL_HYSTERESIS_QUALIFIED` — `v16_gpu_thermal_gate.json` caught competing host workloads (`2` apps, `99%` util, `15 W P8 180 MHz`) and unprivileged `nvidia-smi -pl` refusal (`Insufficient Permissions`, exit 4), preserving firmware thermal protections and skipping throttled hardware repeats; full correlated-failure qualification over all 154 `liveness-v5` hardware trials quantifies `422 n=74` serial autocorrelation (`r_1 = +0.7019`, `N_eff = 18.4`, permutation `p = 0.003`, block-bootstrap CI `[0.3889, 0.7778]`) and `224 n=74` cold-start (`56/56` non-`P8`) vs. sustained `M=16` campaign reliability (`0.8374`).
- **Axis 3 (Conditional Settlement Safety):** `CORRELATED_THERMAL_BATCHED_RECURSIVE_AND_PERSISTENT_PQ_FRONTIER_ESTABLISHED_CONDITIONAL_ON_HW_COUNTER_AND_FINALITY` — **140 audited Lean 4.19.0 theorems** across 18 modules (`0 sorry`, `0 custom axioms`, adding `CorrelatedThermalBatch.lean`), executed recursive WHIR `K = 32..8,192` (`80/100/120`-bit measured vs. `128`-bit `MAX_SECURITY_BITS=123` boundary), batched experimental P2MR stateful vs. stateless crossover, and SatsHedgeZero / Lightninger concurrent recovery modeling.
- **Axis 4 (Cryptographic Assurance):** **`UNVERIFIED`** (`6/6` stock-consensus reduced dual-pool wrappers remain **`UNVERIFIED`**, `0/6` native PQ certificates granted, `33/33` negative controls in `BitVMArena` v7).

---

## Abstract

We determine the sustainable settlement throughput of stock-consensus EspressoVM under realistic thermal hardware constraints and measure how **executed recursive WHIR batching** and **native PQ consensus (`P2MR + CTV/TXHASH + SHRINCS`)** transform its scaling economics across `K ∈ {32, 128, 512, 2,048, 8,192}` synthetic settlements:

1. **Thermal-Aware GPU Scheduling & Correlated-Failure Qualification (`v16_gpu_thermal_gate.json`, `thermal_reliability_audit.json`):** Re-probing the host RTX 5080 Laptop GPU recorded competing workloads (`python.exe` + `llama-server.exe`, `9,017 MiB` VRAM, `99%` util, `15 W P8 180 MHz`) and OS permission refusal on `nvidia-smi -pl 50/60/70/80` (`Insufficient Permissions`, exit 4); firmware thermal protections were strictly preserved and throttled hardware repeats were skipped. Replaying all `154` real measured 80 W trials (`core31_liveness_v5_80w_gpu.json`, retaining all `30` censored trials) proves why IID confidence bounds fail under laptop thermal hysteresis: on `422 n=74` (`43/72 = 59.72%`), lag-1 right-censoring autocorrelation is **`+0.7019`** (`5` blackout runs `[6, 9, 10, 3, 1]`, randomized-order permutation **`p = 0.003`**), collapsing autocorrelation-adjusted effective sample size **`N_eff = 18.4`** (`3.91×` below `72`), widening 95% CI from naive `[0.4750, 0.7112]` to circular block-bootstrap **`[0.3889, 0.7778]`**, and driving sustained throughput to `33.18 claims/hr` (`M=8` campaign reliability `0.1762`). Prioritized `224 n=74` (`71/72 = 98.61%`, `184.0 claims/hr`, `56/56` non-`P8` cold-start) still degrades to **`0.8374`** steady-state campaign reliability at `M=16`. Our empirically calibrated `50/60/70/80 W` thermal schedule (explicitly labeled modeled for `50/60/70 W` due to `nvidia-smi -pl` permissions) shows that capping to **`60–70 W` (`76.9–82.1 °C < 86 °C` latch)** yields **`292.6–305.0 claims/hr`** (`1.66×` over unpaced 80 W on `224 n=74`, `4.19×` on `422 n=74`) by avoiding `12–20 min` `P8` blackout runs.
2. **Executed Recursive WHIR Batching (`recursive_whir_batch_v6.json`, `K = 32..8,192`, `whir-bitvm@c2060240`):** Executing real `R1csShape` trade-conservation + binary-tree 2-to-1 folding proofs on 16 Zen 5 cores (`260.4 MiB` peak RSS) exposes a hard upstream parameter ceiling: pinned `spartan-whir@14d6da4` enforces **`MAX_SECURITY_BITS = 123`** (8-element KoalaBear Poseidon2 digest `~247.9`-bit width), rejecting `128`-bit (`SecurityAboveMaximum`) and rejecting `123`-bit composed setup (`ComposedSecurityUnavailable { attainable_bits: 121 }`). We therefore measure **`80`-bit (`69.07M` gates, `1.029 GiB`, `9.92 s`), `100`-bit (`76.17M` gates, `1.135 GiB`, `6.93 s`), and `120`-bit (`85.30M` gates, `1.271 GiB`, `7.77 s`, `1.235×` vs. `80`-bit, honest accept + `+1 sat` garbled tamper reject)** alongside `100`-bit `JohnsonBound` (`106.63M` gates), while explicitly classifying `128`-bit widened digests (`~113.7M` classical 10-elem / `~168.3M` PQ 16-elem gates) and full SNARK-in-SNARK in-circuit IVC folding arithmetization as **projected**. Executing all **`511` real tree proofs** at `K = 8,192` (`120`-bit) takes `0.039 s`, yielding a **`2,244 B` (`0.274 B/trade`) `O(1)` root proof** (`0.159 MiB/trade` outer garbled traffic), whereas monolithic `DirectSparse` already blows up to `353.1M` gates at `K = 128`.
3. **Batched Native PQ Consensus & SatsHedgeZero / Lightninger Concurrent Recovery (`experimental_pq_consensus_audit.json`, `batch_dlc_settlement.json`):** Extending our isolated zero-ECC SegWit v2 P2MR engine (`86` blocks mined; strictly separated from stock Bitcoin Core 31.1's `bad-txns-nonstandard-inputs` rejection) reveals a sharp **stateful vs. stateless crossover**: on `O(1)` pool-root rollover txs (`246 vB` stateful `SHRINCS` vs. `2,129 vB` stateless `SLH-DSA-128s`), stateless adds **`8.65×`** (`+765%`); yet on `K = 8,192` direct net counterparty payouts (`44,237 vB` SatsHedgeZero / `22,221 vB` Lightninger), stateless `SLH-DSA-128s` adds only **`+4.26% / +8.47%`** while eliminating ALL persistent counter rollback risk. Moreover, physical TPM 2.0 NV wear (`100,000` write cycles) makes batching mandatory for stateful `SHRINCS` (`2.03 days` to wear-out unbatched on Lightninger vs. **`45.6–273.8 years`** batched). Under `C = 8` concurrent disputed `K = 8,192` batches (`65,536` trades), recursive `O(1)` `120`-bit WHIR + native PQ clears both workloads in **`62.16 s`** and **`1,064 vB`** permissionless disprove (vs. `295.37` Bitcoin blocks stock or `13.0 h` unfolded).
4. **Formal Verification & Independent Arena Qualification (`CorrelatedThermalBatch.lean`, `BitVMArena` v7):** Expanding our zero-Mathlib Lean 4.19.0 suite to **18 modules and 140 audited theorems (`0 sorry`, `0 custom axioms`)**, we prove thermal-budget latch prevention, hysteretic multi-trial blackout runs, correlated vs. IID failure-run divergence, campaign reliability degradation, bilateral netting & binary-tree conservation/tamper invalidation, domain-separated `(claimId, batchRoot)` anti-replay, concurrent outage isolation, and persistent non-volatile crash recovery vs. volatile rollback leaf reuse vs. rollback-immune stateless PQ authorization. `BitVMArena` v7 independently replays all 140 theorems, 154 `liveness-v5` trials, `v16` thermal/recursive/batched consensus receipts, and `33/33` negative controls while retaining **`6/6` stock-consensus reduced wrappers `UNVERIFIED`** (`0/6` native PQ certificates).

---

## 1. Thermal-Aware GPU Scheduling & `224 n=74` Correlated-Failure Qualification

Our EspressoVM-16 prerequisite probe (`receipts/v16_gpu_thermal_gate.json`) recorded `BLOCKED_HARDWARE_PREREQUISITES_FAILED_COMPETING_WORKLOAD_AND_TDP_PERMISSIONS` (`2` competing host apps, `9,017 MiB` VRAM, `99%` util, `15 W P8 180 MHz`, and `nvidia-smi -pl 50/60/70/80` refused with `Insufficient Permissions`), preserving firmware thermal protections (`throttled_gpu_campaign_repeated = false`). Replaying all `154` real measured 80 W trials (`receipts/thermal_reliability_audit.json`, retaining all `30` censored trials) quantifies serial correlation and cold-start vs. sustained campaign reliability:

| Cohort (`core31_liveness_v5_80w_gpu.json`, `80 W` Measured) | `k / n` (`%`) | Naive IID CI95 vs. **Block-Bootstrap CI95 (`L=10`)** | Lag-1 `r_1` (`N_eff`) | Max Censored Run (Perm `p`) | Cold-Start Non-`P8` (`k/n`) | `M=8` / `M=16` Markov Campaign | Sustained `claims/hr` |
|---|---:|---|---:|---:|---:|---:|---:|
| `published_L80_422_n113` Control (`30 s`) | `10/10` (`100%`) | `[0.6915, 1.0000]` / `[1.0000, 1.0000]` | — (`10.0`) | `0` (`1.0`) | `7/7` (`100%`) | `1.000 / 1.000` | `585.7` |
| **`reduced_224_n74` (`L79-eq`, Priority)** | **`71/72` (`98.6%`)** | `[0.9250, 0.9996]` / **`[0.9583, 1.0000]`** | `-0.014` (`72.0`) | `1` (`1.0`) | **`56/56` (`100%`)** | **`0.914 / 0.837`** | **`184.0`** |
| **`reduced_422_n74` (`L80-eq`)** | **`43/72` (`59.7%`)** | `[0.4750, 0.7112]` / **`[0.3889, 0.7778]`** | **`+0.702` (`18.4`)** | **`10` (`p=0.003`)** | **`36/36` (`100%`)** (`7/36` in `P8`) | **`0.176 / 0.056`** | **`33.2`** |

Calibrating thermal resistance (`0.515 °C/W`, `46 °C` baseline) and Blackwell sub-linear V/f scaling (`P^0.68`) against our measured 80 W trace (explicitly labeled **projected** for `50/60/70 W` because `nvidia-smi -pl` lacks OS elevation):
- **`50 W` (Projected, `71.8 °C`, `+14.2 °C` headroom):** `224 n=74`: `258.4 claims/hr` (`M16 = 0.9968`); `422 n=74`: `122.1 claims/hr` (`M8 = 0.8919`).
- **`60 W` (Projected, `76.9 °C`, `+9.1 °C` headroom):** `224 n=74`: **`292.6 claims/hr`** (`M16 = 1.000`); `422 n=74`: **`139.0 claims/hr`** (**`4.19×`** over unpaced 80 W!).
- **`70 W` (Projected, `82.1 °C`, `+3.9 °C` headroom):** `224 n=74`: **`305.0 claims/hr`** (**`1.66×`** over unpaced 80 W!); `422 n=74`: `137.3 claims/hr` (`M8 = 0.9622`).
- **`80 W` (Measured `liveness-v5`, `87.2 °C`, trips `86 °C` latch):** `224 n=74`: `184.0 claims/hr` (`M16 = 0.8374`); `422 n=74`: `33.2 claims/hr` (`M8 = 0.1762`).

---

## 2. Executed Recursive WHIR Batching (`recursive_whir_batch_v6.json`, `K = 32..8,192`)

Executed externally on 16 Zen 5 cores (`-C target-cpu=native`, `whir-bitvm@c2060240`, `spartan-whir@14d6da4`, `260.4 MiB` peak RSS, strictly off-chain [`grants_onchain_custody_certificate = false`]). **Explicit Security & Recursion Boundaries:** `spartan-whir@14d6da4` enforces `MAX_SECURITY_BITS = 123` (8-element KoalaBear Poseidon2 digest), rejecting `128`-bit (`SecurityAboveMaximum`) and `123`-bit composed setup (`ComposedSecurityUnavailable { attainable_bits: 121 }`); `128`-bit widened-digest sizes and full SNARK-in-SNARK in-circuit IVC folding arithmetization (`in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes = false`) are explicitly reported as **projected**:

| Security Regime / Batch Mode (`recursive_whir_batch_v6.json`) | Status | Proof Bytes | Prove / Tree Wall | Native Verify | Verifier Non-Free Gates | Garbled Traffic & Live Wall | Tamper Rejected? |
|---|---|---:|---:|---:|---:|---:|:---:|
| `80-bit CapacityBound` (Fold Root) | **Measured** | `2,164 B` | `0.27 ms` | `0.22 ms` | `69,065,753` | `1.029 GiB` / `9.92 s` | **Yes (Garbled)** |
| `100-bit CapacityBound` (Default Fold Root) | **Measured** | `2,296 B` | `0.25 ms` | `0.14 ms` | `76,165,384` | `1.135 GiB` / `6.93 s` | **Yes (Exec)** |
| **`120-bit CapacityBound` (Max Composed Root)** | **Measured** | **`2,372 B`** | **`0.20 ms`** | **`0.17 ms`** | **`85,296,441`** (`1.235×`) | **`1.271 GiB` / `7.77 s`** | **Yes (Garbled)** |
| `100-bit JohnsonBound` (Fold Root) | **Measured** | `2,324 B` | `0.33 ms` | `0.21 ms` | `106,627,789` (`1.40×`) | — | **Yes (Exec)** |
| `123-bit` Composed / `128-bit` Requested | **Neg. Control** | — | — | — | **Rejected** (`attainable=121` / `MAX=123`) | — | — |
| `128-bit` Classical (`10`-elem) / PQ (`16`-elem) | **Projected** | — | — | — | `~113.7M` / `~168.3M` | `~1.69 GiB` / `~2.51 GiB` | Projected |
| **Binary Tree `120-bit` `K = 8,192` (`511` proofs)** | **Measured Tree** | **`2,244 B` root** (`0.274 B/t`) | **`0.039 s`** (`16` cores) | `0.17 ms` root | **`85.30M` `O(1)`** (`10.4k/t`) | **`0.159 MiB/t`** / `7.77 s` | **Yes (Garbled)** |
| Monolithic `DirectSparse` `120-bit` `K = 128` | **Measured** | `9,696 B` | `0.6 ms` | `0.45 ms` | **`353,100,201`** (`4.14×` root!) | `~5.26 GiB` | **Yes (Exec)** |
| Monolithic `DirectSparse` `120-bit` `K = 8,192` | **Measured** | `36,924 B` (`4.51 B/t`) | `53.7 ms` | `5.80 ms` | `O(K)` (`>> 10B`, infeasible) | `O(K)` | — |

---

## 3. Batched Native PQ Consensus, Stateful/Stateless Crossover & Concurrent Exchange Recovery

Strictly separated from stock Bitcoin Core 31.1 (`bad-txns-nonstandard-inputs` rejection on SegWit v2 P2MR), our extended experimental engine (`86` blocks mined, `experimental_pq_consensus_audit.json` Scenarios 7–8 + `batch_dlc_settlement.json`) establishes three operational thresholds:
1. **Stateful `SHRINCS` vs. Stateless `SLH-DSA-128s` Wire Crossover:** On `O(1)` pool-root rollovers (`246 vB` stateful vs. `2,129 vB` stateless, `OP_RETURN` root tamper rejected by `OP_CTV`), stateless costs **`8.65×`** (`+1,883 vB`), favoring stateful `SHRINCS` with physical TPM 2.0 NV counters. Conversely, on `K = 8,192` direct net counterparty payouts (`44,237 vB` SatsHedgeZero / `22,221 vB` Lightninger), stateless `SLH-DSA-128s` adds only **`+4.26%` / `+8.47%`** (`46,120 / 24,104 vB`) while eliminating ALL persistent counter rollback exposure!
2. **Physical TPM 2.0 NV Wear Ceiling (`100,000` write cycles):** Unbatched individual Lightninger signing (`6 × 8,192 = 49,152` writes/day) exhausts a physical TPM 2.0 NV monotonic counter in **`2.03 days`**, whereas batched settlement cuts writes to `6/day` (**`45.6 years`** Lightninger; **`273.8 years`** SatsHedgeZero). SQLite WAL+`fsync` crash recovery verified (`restored_counter = 3`, explicitly non-hardware-backed).
3. **Concurrent Multi-Batch Recovery (`C ∈ {1, 2, 4, 8}` simultaneous disputed `K = 8,192` batches):**

| Workload & Concurrent Disputed Batches `C` (`K = 8,192` each) | Total Trades | Stock `n=74` Disprove Blocks | Unfolded Native PQ Stress Verify (`Fits?`) | **Recursive `120-bit` `O(1)` Verify (`Fits?`)** | Permissionless Disprove / Dynamic CPFP Weight | CPFP Reserve (`250 sat/vB`) |
|---|---:|---:|---:|---:|---:|---:|
| SatsHedgeZero `C = 1` (`24`-blk window) | `8,192` | `36.92` blk | `2,923 s` (Fits) | **`7.77 s` (Fits)** | `133 vB` / `249 vB` | `62,250 sat` |
| SatsHedgeZero `C = 4` (`24`-blk window) | `32,768` | `147.69` blk | **`11,693 s` (MISS)** | **`31.08 s` (Fits)** | `532 vB` / `996 vB` | `249,000 sat` |
| **SatsHedgeZero `C = 8` (`24`-blk window)** | **`65,536`** | **`295.37` blk** | **`23,386 s` (MISS)** | **`62.16 s` (Fits)** | **`1,064 vB` / `1,992 vB`** | **`498,000 sat`** |
| Lightninger `C = 1` (`12`-blk window) | `8,192` | `36.92` blk | **`5,831 s` (MISS)** | **`7.77 s` (Fits)** | `133 vB` / `249 vB` | `62,250 sat` |
| **Lightninger `C = 8` (`12`-blk window)** | **`65,536`** | **`295.37` blk** | **`46,646 s` (MISS)** | **`62.16 s` (Fits)** | **`1,064 vB` / `1,992 vB`** | **`498,000 sat`** |

---

## 4. Formal Verification (`CorrelatedThermalBatch.lean`, 140 Lean Theorems) & Reproducibility

`lean/EspressoVM/CorrelatedThermalBatch.lean` adds 15 machine-checked theorems (total **18 modules, 140 audited Lean 4.19.0 theorems, 0 `sorry`, 0 custom axioms**): `thermal_budget_below_trip_prevents_latch`, `thermal_trip_induces_hysteretic_latch`, `latch_persists_above_recovery_threshold`, `latch_induces_correlated_failure_run`, `correlated_run_failure_exceeds_iid_product`, `campaign_reliability_strictly_bounded_by_per_claim`, `batch_bilateral_netting_preserves_total_value`, `multi_batch_epoch_conservation`, `recursive_binary_tree_preserves_batch_conservation`, `recursive_binary_tree_leaf_tamper_invalidates_root`, `independent_claim_root_prevents_cross_batch_replay`, `concurrent_batch_isolation_under_correlated_outage`, `persistent_counter_crash_recovery_prevents_reuse`, `volatile_crash_rollback_permits_leaf_reuse`, and `stateless_auth_immune_to_storage_rollback`.

All six stock-consensus reduced wrappers retain **`UNVERIFIED`** (`0/6` native PQ certificates) under `BitVMArena` v7 (`33/33` negative controls).

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm thermal-reliability --out receipts/thermal_reliability_audit.json
PYTHONPATH=src python3 -m espressovm batch-dlc --out receipts/batch_dlc_settlement.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json
python3 research/espressovm_track/evaluator.py --check research/espressovm_track/receipt.json
```
