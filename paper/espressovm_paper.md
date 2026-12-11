# EspressoVM: Scalable Post-Quantum BitVM Settlement Under Stock Consensus vs. Native PQ Architecture

**Status:** Research Technical Report (EspressoVM-15 — Scalable Native PQ BitVM Settlement)  
**Target Consensus (Stock Baseline):** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Experimental Comparator (Strictly Separate):** Isolated `P2MR + OP_CTV/OP_TXHASH + SHRINCS` consensus prototype (`active_in_stock_bitcoin_core_31_1 = false`)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Pinned Spartan-WHIR Verifier:** `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`integrations/bitvm3-nova/whir-bitvm`, GPL-3.0-only, invoked externally)  
**Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v7`):**
- **Axis 1 (Structural Compatibility):** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` (`6/6` exact-identity reduced wrappers fit `<= 3,600 B / <= 201 ops`; `19/19` Core 31.1 controls; `0/40` published profiles fit directly).
- **Axis 2 (Measured Liveness):** `PUBLISHED_CPU_N72_PASSES_95PCT_LB_AND_80W_GPU_N72_MEASURED_THERMAL_HYSTERESIS_EXPOSED` (After the operator capped the RTX 5080 Laptop GPU to **80 W** and cleared competing VRAM, `core31_liveness_v5_80w_gpu.json` passed our unmodified hardware gate [`1,001.29 M/s`, `1,500 MHz P4`, `0` competing apps] and executed **154 live Core 31.1 + `ML-DSA-44` BFT trials**: published `n=113` control **`10/10`** [`p50 = 1.02 s`], `reduced_224_n74` **`71/72` (`98.61%`, CI95 `[0.9250, 0.9996]`, KM `p50 = 5.71 s / p95 = 77.45 s`)**, and `reduced_422_n74` **`43/72` (`59.72%`, CI95 `[0.4750, 0.7112]`, KM `p50 = 46.71 s` vs. success-only `11.32 s`, `p75/p90/p95 = UNIDENTIFIED`)** — exposing an `86–87 °C → P8 (180 MHz / ~18 W)` laptop firmware thermal-protection latch responsible for `30/30` right-censored trials across both cohorts).
- **Axis 3 (Conditional Settlement Safety):** `BATCHED_CONSERVATION_STATEFUL_COUNTER_AND_NATIVE_PQ_FRONTIER_ESTABLISHED_CONDITIONAL_ON_HW_COUNTER_AND_FINALITY` (**125 audited Lean 4.19.0 theorems** across 17 modules, `0 sorry`, `0 custom axioms`, adding `BatchedSettlement.lean`, live isolated experimental `P2MR+CTV/TXHASH+SHRINCS` prototype strictly separated from Core 31.1 rejection, optimized Rust `ML-DSA-44` BFT clusters, `4.26×`-accelerated `8.46 claims/min` WHIR verification, and SatsHedgeZero / Lightninger `K = 32..8,192` batch DLC models).
- **Axis 4 (Cryptographic Assurance):** **`UNVERIFIED`** (`6/6` stock-consensus reduced dual-pool wrappers remain **`UNVERIFIED`**, `0/6` native PQ certificates granted).

---

## Abstract

We establish a reproducible performance and assurance frontier for **post-quantum BitVM settlement at realistic exchange and liquidity-pool batch sizes (`K = 32..8,192` trades)**, comparing **stock-consensus EspressoVM** (Bitcoin Core v31.1, standard P2WSH) against an **isolated experimental native PQ consensus prototype (`P2MR + CTV/TXHASH + SHRINCS`)**:

1. **Isolated Experimental Native PQ Consensus Prototype (`experimental_pq_consensus.py`, `experimental_pq_consensus_audit.json`):** Extending EspressoVM-14's simulator into a standalone wire-format UTXO/block execution engine with a 5-leaf zero-ECC SegWit v2 P2MR script tree (`OP_CHECKTEMPLATEVERIFY`, `OP_TXHASH_OUTPUTS_VERIFY`, `OP_CHECKSIG_SHRINCS_STATEFUL`, `OP_CHECKSIG_SHRINCS_STATELESS`, `OP_CHECKSEQUENCEVERIFY`) confirms strict separation from unmodified Bitcoin Core 31.1 (which rejects spending SegWit v2 P2MR outputs with `bad-txns-nonstandard-inputs`). Across 43 mined experimental blocks, we verify **`207 vB`** (`826 wu`) positive stateful `SHRINCS` (`324 B` WOTS+C/XMSS) + CTV settlement, CTV destination-tamper rejection (`ctv_template_hash_mismatch`), **`249 vB`** dynamic CPFP fee-bumping via `OP_TXHASH_OUTPUTS_VERIFY` up to **`249.0 sat/vB`** while locking outputs, full 16-leaf stateful lifecycle with anti-reuse enforcement and exhaustion fallback, **`2,090 vB`** (`8,358 wu`) stateless `SLH-DSA-SHA2-128s` (`7,856 B`) recovery, **`133 vB`** permissionless disprove (zero PQ sig, zero disclosure quorum), and **`101 vB`** matured CSV payout.
2. **Batch DLC Settlement Frontier — SatsHedgeZero & Lightninger (`batch_dlc.py`, `batch_dlc_settlement.json`, `K ∈ {32, 128, 512, 2048, 8192}`):** Across **`21,824` synthetic trades** verified for exact value conservation, single-trade tamper root invalidation, and per-trade isolation, individual stock EspressoVM (`4,287 vB/trade`) requires **`35.12` full Bitcoin blocks** for a single `K = 8,192` batch, whereas individual native PQ requires `462 vB/trade` (`3.78` blocks lifecycle / `1.70` blocks single-tx). Single-tx native PQ aggregation reduces direct L1 payout footprints to **`5.42 vB/trade`** (SatsHedgeZero, `6.79×` capital compression) and **`2.73 vB/trade`** (Lightninger, `15.55×` capital compression), but unfolded per-leaf stress disputes (`820` leaves at 10% dispute rate) take **`5,830.8 s` (`1.62 h`)**, missing Lightninger's 12-block safety margin even with our accelerated WHIR verifier. Recursive WHIR aggregation collapses off-chain dispute verification to **`O(1)` (`33.69 s`, `0.419 MiB/trade`)** and pool-root on-chain footprint to **`0.0305 vB/trade` (`140,476×` vs. stock)**, clearing both workloads' dispute deadlines (with recursive proving work explicitly tagged as modeled).
3. **WHIR Verification Acceleration (`whir_acceleration_v5.json`, `whir-bitvm@c2060240`, off-chain only):** Profiling EspressoVM-14's `1.986 claims/min` (`W=8`, `241.64 s`, `113.7 MiB/s`, `3,265.5 MiB` RSS) exposed three concrete bottlenecks: default x86-64 compilation omitted `target_feature=aes` (silently running software AES in `hw.rs`), per-chunk heap allocation churn across 16 threads, and single-lane producer duplication. Compiling with `-C target-cpu=native` (`aesni`, `avx2`, `avx512f`, `vaes`) + thin-LTO + zero-allocation recycled 16 MiB ring buffers (`109,920` recycled chunks) achieves **`8.461 claims/min`** (**`484.43 MiB/s`**, `56.73 s` for 8 full `3.3546 GiB` claims = **`4.26×` speedup**, `-12.0%` lower peak RSS `2,872.3 MiB`) while `W=4` reaches **`7.10 claims/min`** (`33.69 s` mean/claim, `0` fresh allocs, `1,435.3 MiB` RSS). Producer-parallel `MultigarblingMode<4>` (`1×4`: `3.22 claims/min`; `2×4`: `4.17 claims/min`, `2.10×` over v14) preserves strictly independent garbling domains (`indep=true`) yet trails independent AES-NI lanes by `2.03×` because 4-lane wire state (`64 B` vs `16 B`) serializes on a single producer core once AES-NI removes hash latency.
4. **Optimized Rust ML-DSA-44 BFT Authorization & Formal Verification (`rust_mldsa_bft_benchmark.json`, `BatchedSettlement.lean`):** Replacing Python loops with compiled Rust (`fips204 0.5.0`, `-C target-cpu=native`) multi-process BFT clusters cuts `N=4/Q=3` commit latency **`5.35×`** (`162.25 → 30.35 ms`, fsync-bound), `N=7/Q=5` **`4.68×`** (`165.54 → 35.40 ms`), and quorum verification **`44.2×–55.0×`** (`0.631 / 0.845 ms`, scaling to **`4,041.1 certs/sec`** on 8 threads), with all Rust certificates cross-verified bit-exact in pure Python and `BitVMArena` v7 while retaining explicitly labeled simulated monotonic storage (`provides_physical_hardware_assurance = false`). Lean 4.19.0 expands to **17 modules and 125 audited theorems (`0 sorry`, `0 custom axioms`)**, proving batched value conservation, per-trade policy isolation, aggregate root binding, batch cumulative reorg budgets, and atomic stateful signature counter anti-reuse / epoch handover / rollback failure / stateless fallback invariants.
5. **Preregistered 80 W Thermal-Guarded RTX 5080 Laptop GPU `n = 72` Liveness Campaign (`liveness_v5_preregistration.json`, `core31_liveness_v5_80w_gpu.json`):** After configuring an operator 80 W GPU power cap and releasing competing VRAM, the host passed our unmodified hardware gate (`1,001.29 M/s`, `1,500 MHz P4`, `0` competing apps) and executed **154 live Core 31.1 + `ML-DSA-44` BFT trials**: `published_L80_422_n113` control **`10/10`** (`p50 = 1.02 s`), `reduced_224_n74` **`71/72` (`98.61%`, exact CI95 `[0.9250, 0.9996]`, KM `p50 = 5.71 s / p95 = 77.45 s`)**, and `reduced_422_n74` **`43/72` (`59.72%`, exact CI95 `[0.4750, 0.7112]`, KM `p50 = 46.71 s` vs. success-only `11.32 s`, `KM p75/p90/p95 = UNIDENTIFIED_BEYOND_FOLLOWUP`)**. Neither cohort clears the preregistered `> 95%` two-sided lower bound at `120 s`; post-hoc telemetry decomposition traces **`30/30` (`100%`)** of right-censored trials (`1/1` in `224 n=74`, `29/29` pre-or-post in `422 n=74`, versus `56/56` and `36/36` confirmed in non-`P8` trials) to an **`86–87 °C → P8 (180 MHz, 15.9–21.1 W)` laptop firmware thermal-protection hysteresis latch** lasting up to 10 consecutive 120 s trials until die temperature drops to `50–51 °C`.

---

## 1. 80 W GPU `liveness-v5` (`n = 72`) Frontier & Lean 125-Theorem Audit (`BatchedSettlement.lean`)

Our initial EspressoVM-15 GPU gate check (`v15_gpu_hardware_gate.json`) recorded `NVIDIA GeForce RTX 5080 Laptop GPU` clamped at `P4, 202 MHz / 3,090 MHz, 76.41 W, 82 °C, 12,766 MiB VRAM occupied` (`BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU`, `throttled_gpu_campaign_repeated = false`). Once competing VRAM cleared and the operator configured an **80 W thermal power cap**, our unmodified hardware gate passed (`EXCLUSIVE_UNTHROTTLED_GPU_VERIFIED`, `1,001.29 M/s`, `1,500 MHz P4`, `24.98–77.91 W`, `78–84 °C`, `0` competing apps, `load1 = 2.40`). Before Trial #1, we committed `receipts/liveness_v5_preregistration.json` fixing `n = 10` published control (`30 s` deadline) and `n = 72` per reduced dual-pool cohort (`3,578 B / 199 ops`, `120 s` deadline, `<= 80 °C` inter-trial thermal cooldown guard) on live Bitcoin Core 31.1 (`-acceptnonstdtxn=0`) + live 4-process `ML-DSA-44` `N=4/Q=3` BFT disclosure (`124/124` confirmed trials authenticated; `cryptographic_qualification = UNVERIFIED`):

| Preregistered Cohort (`core31_liveness_v5_80w_gpu.json`, 80 W Cap) | Confirmed (`k/n`) | Exact Clopper-Pearson 95% CI | `>95%` LB? | Success-Only `p50 / p90` | **Kaplan-Meier Cohort `p50 / p90 / p95`** | `30s / 60s / 120s` Completion | Post-Hoc `P8` Thermal-Latch Diagnostic |
|---|---:|---:|:---:|---:|---:|---:|---|
| `published_L80_422_n113` Control (`30 s` budget) | `10/10` (`100.0%`) | `[0.6915, 1.0000]` | No (`n=10`) | `1.02 s / 4.49 s` | **`1.02 s / 4.49 s / 9.53 s`** | `100% / UNID / UNID` | `0` censored (`ML-DSA` `p50 = 0.145 s`) |
| `reduced_224_n74` (`L79-eq`, `120 s` budget) | **`71/72` (`98.61%`)** | **`[0.9250, 0.9996]`** | **No** (`1` shy) | `5.71 s / 43.59 s` | **`5.71 s / 46.53 s / 77.45 s`** | `86.1% / 91.7% / 98.6%` | **`1/1` censored in `P8` (`r02`)**; `56/56` non-`P8` confirmed |
| `reduced_422_n74` (`L80-eq`, `120 s` budget) | **`43/72` (`59.72%`)** | **`[0.4750, 0.7112]`** | **No** | `11.32 s / 62.68 s` | **`46.71 s / UNID / UNID`** | `45.8% / 52.8% / 59.7%` | **`29/29` censored pre/post `P8`**; `36/36` non-`P8` confirmed |

**Operational Thermal-Hysteresis Finding:** Even under an 80 W cap, short-burst `224 n=74` emergencies complete reliably (`71/72 = 98.61%`, `KM p95 = 77.45 s`, with `180/300 s` marked `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP`), whereas sustained `422 n=74` bursts cross `86–87 °C` and trip a laptop firmware **`P8 / 180 MHz / 15.9–21.1 W` thermal-protection latch** across five multi-trial blackout windows (`r07..r12`, `r23..r31`, `r42..r51`, `r56..r58`, `r71` — up to `10` consecutive `120 s` trials until cooling to `50–51 °C`), exposing a **`4.13×`** gap between naive success-only median (`11.32 s`) and true Kaplan-Meier cohort median (`46.71 s`). Sustained multi-claim stock-consensus `n=74` dispute bursts therefore require datacenter/desktop cooling holding die temperature strictly `< 84 °C` — directly reinforcing the operational advantage of deterministic `4.68 ms` native PQ signatures.

Expanding our zero-Mathlib Lean 4.19.0 suite to **17 modules and 125 audited theorems** (standard `[propext, Quot.sound, Classical.choice]` only), `BatchedSettlement.lean` adds 15 checked theorems:

| Theorem Group (`BatchedSettlement.lean`) | Checked Formal Property |
|---|---|
| `batch_conservation_of_value`, `batch_net_payout_le_escrow` | Exact sum conservation across arbitrary `K`-trade batches (`Σ(long + short + fee) = Σ escrow`) and total net payout bounded by total escrow. |
| `batch_trade_isolation_under_update`, `batch_dispute_on_trade_i_preserves_trade_j_conservation` | Updating or disputing trade `i` preserves untouched trade `j ≠ i` policy and value conservation identically. |
| `aggregate_proof_binds_every_trade`, `single_trade_tamper_invalidates_aggregate_root` | Collision-free aggregate proof/Merkle binding guarantees every trade is committed; tampering any single trade invalidates the batch root. |
| `batch_single_tx_beats_per_trade_capacity_starvation`, `batch_cumulative_reorg_budget_preserves_all_trades`, `batch_reorg_eviction_requires_one_reinclusion_slot` | Single batched settlement UTXO clears `K > W*B` trades in 1 block slot (eliminating per-trade pigeonhole starvation), requires only 1 re-inclusion slot after eviction, and preserves all `K` trades under cumulative reorg budget `spent < k`. |
| `atomic_reservation_preserves_invariant`, `stateful_trace_no_leaf_reuse`, `epoch_handover_preserves_counter_floor`, `rollback_permits_stateful_leaf_reuse`, `exhaustion_triggers_stateless_fallback_without_leaf_reuse`, `rust_and_python_mldsa_quorum_bounds_invariant` | Proves atomic pre-sign counter increment prevents leaf reuse across arbitrary traces and epoch handovers, constructs an explicit rollback leaf-reuse counterexample, proves safe transition to stateless `SLH-DSA` upon exhaustion, and confirms `N=4/Q=3` & `N=7/Q=5` quorum bounds hold implementation-independently. |

---

## 2. Isolated Experimental Native PQ Consensus Prototype (`experimental_pq_consensus_audit.json`)

**Strict Evidence Separation:** Stock Bitcoin Core v31.1 (`-regtest -connect=0 -acceptnonstdtxn=0`) rejects spending a real SegWit v2 `OP_2 <32B>` P2MR output (`bad-txns-nonstandard-inputs`, `active_in_stock_bitcoin_core_31_1 = false`). All experimental consensus checks run inside an isolated standalone UTXO/block engine (`43` blocks mined, `0` ECC keys):

| Scenario (`ExperimentalPQConsensusChain`) | Script / Opcode Path | Result | Sig Size | Tx Size (`WU`) | Fee (`10 / 50 / 250 sat/vB`) |
|---|---|---|---:|---:|---:|
| Stock Core 31.1 Non-Activation Control | SegWit v2 P2MR spend | **Rejected** (`bad-txns-nonstandard-inputs`) | — | — | N/A (not active in Core 31.1) |
| 1. Positive Stateful Settlement | `OP_CTV + OP_CHECKSIG_SHRINCS_STATEFUL` | **Accepted** | `324 B` | **`207 vB`** (`826`) | `2.1k / 10.4k / 51.8k` |
| 2. CTV Destination Tamper Control | Modified payout `scriptPubKey` | **Rejected** (`ctv_template_hash_mismatch`) | `324 B` | — | `0` diverted |
| 3. Dynamic CPFP Fee-Bump (`249 sat/vB`) | `OP_TXHASH_OUTPUTS_VERIFY` + 2nd input | **Accepted** (output tamper rejected) | `324 B` | **`249 vB`** | `62,000 sat` (`249.0 sat/vB`) |
| 4. 16-Leaf Stateful Lifecycle & Anti-Reuse | Leaves `0..15` + rollback + leaf `16` | **16/16 mined; reuse & #17 blocked** | `324 B` | `207 vB` | `4.68 ms` median py sign |
| 5. Stateless Fallback After Exhaustion | `OP_CTV + OP_CHECKSIG_SHRINCS_STATELESS` | **Accepted** (`SLH-DSA-128s`) | `7,856 B` | **`2,090 vB`** (`8,358`) | `20.9k / 104.5k / 522.5k` |
| 6. Permissionless Disprove & CSV Payout | Hashlock+CTV (`133 vB`) / CSV (`101 vB`) | **Premature CSV rejected; both accepted** | **`0 B`** | **`133 / 101 vB`** | `1.3k / 6.7k / 33.3k` |

---

## 3. WHIR Verification Acceleration (`whir_acceleration_v5.json`) & Rust ML-DSA-44 BFT (`rust_mldsa_bft_benchmark.json`)

Executed externally against `whir-bitvm@c2060240` (`225,127,040` ciphertexts = `3.3547 GiB/claim`, strictly off-chain [`grants_onchain_custody_certificate = false`]) with `RUSTFLAGS="-C target-cpu=native"` (`aes_ni=true, avx2=true, avx512f=true, vaes=true`, `lto="thin"`) and recycled `16 MiB` zero-allocation chunk ring buffers:

| Configuration (Independent Garbling Domains Verified Everywhere) | Active Threads | Makespan | Throughput (`claims/min`) | Speedup vs. v14 (`1.986`) | Bandwidth (`MiB/s`) | Peak RSS (`MiB`) | Ring Reused / Fresh |
|---|---:|---:|---:|---:|---:|---:|---:|
| EspressoVM-14 Baseline (`W=8`, software AES, 64 MiB allocs) | 16 | `241.64 s` | `1.986` | `1.00×` | `113.7` | `3,265.5` | `0 / 109,928` |
| v15 SIMD + Ring `W=1` (cold/loaded host `load1=5.9`) | 2 | `112.75 s` | `0.532` | `0.27×` | `30.5` | `369.7` | `13,741 / 0` |
| v15 SIMD + Ring `W=2` | 4 | `59.92 s` | `2.003` | `1.01×` | `114.7` | `726.6` | `27,482 / 0` |
| **v15 SIMD + Ring `W=4` (`33.69 s` mean/claim)** | **8** | **`33.80 s`** | **`7.101`** | **`3.58×`** | **`406.6`** | **`1,435.3`** | **`54,964 / 0`** |
| **v15 SIMD + Ring `W=8` (Best Throughput)** | **16** | **`56.73 s`** | **`8.461`** | **`4.26×`** | **`484.4`** | **`2,872.3`** | **`109,920 / 8`** |
| v15 Producer-Parallel `1× MultiGarble<4>` (`indep=true`) | 5 | `74.51 s` | `3.221` | `1.62×` | `184.4` | `2,872.3` | recycled |
| v15 Producer-Parallel `2× MultiGarble<4>` (`indep=true`) | 10 | `115.03 s` | `4.173` | `2.10×` | `238.9` | `2,872.3` | recycled |

For off-chain PQ disclosure authorization (`rust_mldsa_bft_benchmark.json`), optimized Rust `fips204 0.5.0` multi-process clusters (`25` commits, atomic pre-sign simulated monotonic counter `provides_physical_hardware_assurance = false`) cut `N=4/Q=3` commit latency **`5.35×`** (`162.25 → 30.35 ms`), `N=7/Q=5` **`4.68×`** (`165.54 → 35.40 ms`), and `Q=3 / Q=5` quorum verification **`44.22× / 55.03×`** (`0.631 / 0.845 ms`, **`4,041.1 certs/sec`** across 8 threads), with all Rust `N=4`, `N=7`, and Epoch 1 → 2 handover certificates cross-verified bit-exact by pure Python and `BitVMArena` v7.

---

## 4. Batch DLC Settlement Frontier (`batch_dlc_settlement.json` — SatsHedgeZero & Lightninger)

All `10` synthetic batches (`21,824` synthetic trades) pass exact value conservation, single-trade tamper root invalidation, and per-trade isolation. On-chain vBytes are anchored in `experimental_pq_consensus_audit.json` and `architectures.py`; off-chain dispute costs use our accelerated `8.461 claims/min` (`33.69 s` per-claim) WHIR measurements; recursive binary-tree folding prover costs are explicitly labeled `MODEL_DERIVED_FROM_MEASURED_LEAF_WHIR_PROVER`:

| Workload & Batch `K` | Individual Stock `n=74` (`vB/t` / Blocks) | Individual Native PQ (`vB/t`) | Aggregated Native PQ (`vB/t` / Stress Dispute) | **Recursive WHIR + Native PQ (`Pool` / `Direct Net` `vB/t`)** | `O(1)` Outer Garble (`MiB/t`) & Modeled Prover | Capital Compression vs. Stock |
|---|---:|---:|---:|---:|---:|---:|
| **SatsHedgeZero `K=32`** (`M_net=4`) | `4,287` (`0.14` blk) | `462` | `16.66` (`14.2 s`, fits 24b) | **`7.81` / `16.66`** | `33.7 s` (`107.3 MiB/t`) / `1.6 s` | `6.01×` |
| **SatsHedgeZero `K=128`** (`M_net=16`) | `4,287` (`0.55` blk) | `462` | `8.20` (`49.9 s`, fits 24b) | **`1.95` / `8.20`** | `33.7 s` (`26.8 MiB/t`) / `6.6 s` | `6.58×` |
| **SatsHedgeZero `K=512`** (`M_net=64`) | `4,287` (`2.19` blk) | `462` | `6.08` (`185.4 s`, fits 24b) | **`0.49` / `6.08`** | `33.7 s` (`6.71 MiB/t`) / `26.5 s` | `6.74×` |
| **SatsHedgeZero `K=2,048`** (`M_net=256`) | `4,287` (`8.78` blk) | `462` | `5.55` (`734.4 s`, fits 24b) | **`0.12` / `5.55`** | `33.7 s` (`1.68 MiB/t`) / `106.3 s` | `6.78×` |
| **SatsHedgeZero `K=8,192`** (`M_net=1,024`) | `4,287` (**`35.12` blk**) | `462` | `5.42` (`2,923 s`, fits 24b) | **`0.0305` / `5.42`** | `33.7 s` (**`0.42 MiB/t`**) / `425.2 s` | **`6.79×`** |
| **Lightninger `K=32`** (`M_net=2`) | `4,287` (`0.14` blk) | `462` | `13.97` (`28.4 s`, fits 12b) | **`7.81` / `13.97`** | `33.7 s` (`107.3 MiB/t`) / `1.6 s` | `11.07×` |
| **Lightninger `K=512`** (`M_net=32`) | `4,287` (`2.19` blk) | `462` | `3.39` (`369.7 s`, fits 12b) | **`0.49` / `3.39`** | `33.7 s` (`6.71 MiB/t`) / `26.5 s` | `15.19×` |
| **Lightninger `K=2,048`** (`M_net=128`) | `4,287` (`8.78` blk) | `462` | `2.86` (`1,458 s`, fits 12b) | **`0.12` / `2.86`** | `33.7 s` (`1.68 MiB/t`) / `106.3 s` | `15.47×` |
| **Lightninger `K=8,192`** (`M_net=512`) | `4,287` (**`35.12` blk**) | `462` | `2.73` (**`5,831 s`, MISSES 12b!**) | **`0.0305` / `2.73`** (**FITS 12b**) | `33.7 s` (**`0.42 MiB/t`**) / `425.2 s` | **`15.55×`** |

---

## 5. Remaining Cryptographic & Consensus Assumptions of Proposed Native PQ BitVM (`architecture_comparison.json` v5)

Even with `P2MR + CTV/TXHASH + SHRINCS` and `K = 8,192` recursive batching, five explicit assumptions remain open (`architecture_comparison.json` v5):
1. **Hash-Based & `SLH-DSA` Assumptions (`NPQ-A1`):** SHA-256 QROM collision/preimage security and FIPS 205 tweakable-hash PRF security; stateless `SLH-DSA-128s` fallback (`2,090 vB`) incurs `522,500 sats` at `250 sat/vB`.
2. **Stateful Monotonic Counter Anti-Reuse (`NPQ-A2`):** Any storage rollback permitting `WOTS+C/XMSS` leaf reuse immediately breaks one-time unforgeability (`BatchedSettlement.rollback_permits_stateful_leaf_reuse`); production requires physical TPM 2.0 NV / FIPS HSM monotonic counters (not software simulation).
3. **Lattice Assumptions (`NPQ-A3`):** Off-chain `ML-DSA-44` BFT authentication relies on Module-LWE/SIS (NIST Category 2); pure hash-only security requires `SLH-DSA-128s` (`3.0×` larger certs).
4. **WHIR & Garbled-Circuit Soundness (`NPQ-A4`):** Fixed-key `AES-128` circular correlation robustness, strict per-claim independent garbling domains, Poseidon2 algebraic hardness, WHIR capacity-bound proximity gap, 128-bit production circuit scaling (beyond our 80-bit pinned fixture), and end-to-end executed recursive IVC proving.
5. **Shared L1 Bitcoin Consensus & Inclusion (`NPQ-A5`):** Requires soft-fork activation (inactive in Core 31.1) and STILL depends on cumulative reorg budget `spent < k`, absence of sustained `Δ_CSV`-block miner censorship, and shared block capacity `W * B`. All six stock-consensus reduced wrappers remain **`UNVERIFIED`** (`0/6` native PQ certificates, `BitVMArena` v7, `29/29` negative controls including `NEG-29` 80 W laptop GPU `86 °C → P8` thermal-latch hysteresis regression).

---

## 6. Reproducibility Guide

```sh
# 1. Offline deterministic assurance, pure-Python FIPS 204/205 cross-checks, experimental consensus & Batch DLC parity
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm batch-dlc --out receipts/batch_dlc_settlement.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json

# 2. Machine-checked Lean 4.19.0 assurance audit (17 modules, 125 theorems, 0 sorry, 0 custom axioms)
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json

# 3. Isolated experimental native PQ consensus prototype + live Bitcoin Core 31.1 non-activation control
PYTHONPATH=src python3 -m espressovm experimental-pq-consensus \
  --bitcoind-dir /path/to/bitcoin-31.1/bin --out receipts/experimental_pq_consensus_audit.json

# 4. Preregistered 80W thermal-guarded GPU n=72 live Core 31.1 + ML-DSA-44 BFT liveness-v5 campaign
PYTHONPATH=src python3 -m espressovm regtest liveness-v5 \
  --pqsb /path/to/PQSB --out receipts/core31_liveness_v5_80w_gpu.json

# 5. Independent BitVMArena 4-axis v7 qualification (125 Lean theorems, 154 raw liveness-v5 trials, 29 neg controls)
python3 research/espressovm_track/evaluator.py --check research/espressovm_track/receipt.json
```
