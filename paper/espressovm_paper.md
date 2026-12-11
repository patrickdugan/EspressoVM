# EspressoVM: Global Chain Semantics, Byzantine Disclosure, Dedicated Liveness, and Operational Cost of Post-Quantum BitVM

**Status:** Research Technical Report (EspressoVM-13 — Global Chain Semantics, Byzantine Disclosure and Dedicated Liveness)  
**Target Consensus:** Stock Bitcoin Core v31.1 (`9be056a8a72b624dae9623b2f7bded92c2a21c91`), standard P2WSH relay policy (`-acceptnonstdtxn=0`)  
**Upstream PQSB Pin:** `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`  
**Pinned Spartan-WHIR Verifier:** `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`integrations/bitvm3-nova/whir-bitvm`, GPL-3.0-only, invoked externally)  
**Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v5`):**
- **Axis 1 (Structural Compatibility):** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` (`6/6` exact-identity reduced wrappers fit `<= 3,600 B / <= 201 ops`; `19/19` Core 31.1 controls; `0/40` published profiles fit directly).
- **Axis 2 (Measured Liveness):** `PUBLISHED_CPU_N72_CLEARS_95PCT_LB_REDUCED_GPU_BLOCKED_BY_HARDWARE_GATE_NO_REDUCED_RELIABILITY_GUARANTEE` (GPU hardware gate caught `180 MHz P8 / 16.83 M/s` throttling and refused to repeat the throttled reduced-wrapper campaign; redirected compute achieved `72/72` on the CPU-verifiable published standalone `L80` control with live `N=4, Q=3` Ed25519 BFT disclosure, exact two-sided 95% Clopper-Pearson CI `[0.9501, 1.0000]`, strict success-only vs. Kaplan-Meier cohort quantile separation, and explicit `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP` / `UNIDENTIFIED_BEYOND_FOLLOWUP` discipline).
- **Axis 3 (Conditional Settlement Safety):** `GLOBAL_CHAIN_FINALITY_AND_BFT_QUORUM_SAFETY_CONDITIONAL_ON_BOUNDED_REORG_CAPACITY_AND_HARDWARE_COUNTER` (**99 audited Lean 4.19.0 theorems** across 15 modules, `0 sorry`, `0 custom axioms`, including `GlobalChainSettlement.lean` and `ByzantineDisclosure.lean`, plus independently Ed25519-verified `N=4/Q=3` & `N=7/Q=5` multi-process clusters and Epoch 1 → Epoch 2 membership handover).
- **Axis 4 (Cryptographic Assurance):** **`UNVERIFIED`** (`6/6` reduced dual-pool wrappers `UNVERIFIED`, `0/6` native PQ certificates granted).

---

## Abstract

Optimistic verifiable computation protocols on Bitcoin (BitVM2 and BitVM3) separate off-chain proof verification from on-chain transaction-graph custody. Evaluating hash-based proximity proofs (WHIR) inside symmetric-key garbled circuits protects the *proof layer* against quantum ECDLP compromise, yet leaves the *settlement custody layer* vulnerable whenever presigned Taproot/ECDSA transactions govern payouts and disproves.

We advance **EspressoVM** into a global-chain, Byzantine-resilient, operationally measured settlement-assurance framework under unmodified Bitcoin consensus (Bitcoin Core v31.1, standard P2WSH relay policy), restricting all architectural conclusions strictly to our six explicitly modeled designs and separating checked theorems from empirical models and open conjectures:

1. **Global Shared-Chain Semantics, Parameterized `k`-Confirmation Finality & Safety-vs-Liveness Isolation (`GlobalChainSettlement.lean`, 99 Lean 4.19.0 theorems across 15 modules, `0 sorry`, `0 custom axioms`):** Extending `SmallStepSettlement.lean` to a single shared chain with unique `BlockId`s, confirmation depth, correlated reorganizations, and finite per-block inclusion capacity (`blockCapacity`), we replace immediate abstract finalization with explicitly parameterized `k`-confirmation finality (`RecoveryKFinal k`). We derive `global_bounded_reorg_finality_preserves_principal` under bounded reorgs (`depth < k`), prove exact tightness (`global_unbounded_reorg_breaks_k_finality` at `depth = k`), preserve the `260,000`-sat censorship regression (`global_regtest_260000_sat_censorship_preserved`), and establish a machine-checked **multi-claim isolation dichotomy**: per-claim policy immutability, outpoint disjointness, and CSV maturity remain strictly isolated (`global_policy_safety_remains_isolated_under_shared_chain`), whereas confirmation and pre-maturity liveness are **provably coupled** by correlated reorgs (`global_correlated_reorg_couples_multi_claim_eviction`) and finite `blockCapacity = 1` (`global_shared_capacity_couples_concurrent_liveness`).
2. **Byzantine-Resilient Disclosure Authority (`ByzantineDisclosure.lean`, `bft_disclosure.py`, `bft_disclosure_audit.json`):** We prove `2Q > N + f` honest quorum intersection (`bft_quorum_intersection_honest`), `Q <= N - f` fault-tolerant availability (`bft_availability_under_f_faults`), and epoch-handover safety (`bft_reconfiguration_epoch_safety`) in Lean, alongside constructive equivocation failures for `N=3/Q=2` (`f=1`) and `N=4/Q=3` (`2 > f`). In live isolated loopback TCP clusters using synthetic mock payloads and pure-Python RFC 8032 Ed25519 replica identities, **`N=4, Q=3, f=1`** (`4` OS PIDs, `102.33 ms` median commit) and **`N=7, Q=5, f=2`** (`7` OS PIDs, `180.80 ms` median commit) produce independently verifiable public-key reservation certificates, cryptographic equivocation fraud proofs, `SIGKILL` exact-byte recovery under `f` crashes, and a verified **Epoch 1 (`N=4, Q=3`) → Epoch 2 (`N=7, Q=5`) handover certificate**. Because host TPM/HSM access is unavailable without admin privileges, rollback detection uses an explicitly labeled **`SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED`** backend (`provides_physical_hardware_assurance = false`); we keep quorum arithmetic, simulated monotonic storage, and live single-shot implementation evidence strictly separated.
3. **Dedicated GPU Hardware Gate & `n = 72` CPU-Verifiable Liveness Control (`liveness_v4_preregistration.json`, `core31_liveness_v4.json`):** Refusing to repeat heavily throttled GPU reduced-wrapper campaigns, our hardware gate measured active `180 MHz / P8 / 16.9–18.1 W` clamping (`16.83 M/s` published `L80` GPU control vs. `500 M/s` gate threshold, `load1 = 5.28–5.55`) and explicitly blocked the reduced `224/422 n=74` GPU cohorts (`BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU`, `throttled_gpu_campaign_repeated = false`). Redirecting compute to the CPU-verifiable **`published_L80_standalone_cpu_60s_n72`** control on isolated Core 31.1 + live 4-process `N=4, Q=3` Ed25519 BFT disclosure yielded **`72/72` (`100.0%`, exact two-sided 95% Clopper-Pearson CI `[0.9501, 1.0000]` — exceeding `0.95` from the `15 s` deadline onward)** with KM cohort quantiles `p50 = 1.904 s`, `p90 = 6.255 s`, `p95 = 7.827 s`, live BFT disclosure `92.8 ms`, inclusion `5.6 ms`, and complete ex-proof median `2.193 s`. All post-follow-up survival queries (`90 s, 120 s, 300 s`) are marked `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP`, and a retroactive audit of `liveness-v3` demonstrates why `224 n=74`'s success-only median (`28.27 s`) cannot be conflated with its `UNIDENTIFIED_BEYOND_FOLLOWUP` Kaplan-Meier cohort median (`min S = 0.9333`).
4. **End-to-End 64 MiB Streaming WHIR Operational Cost & Multi-Claim Scheduling (`whir_operational_scheduling_v3.json`):** Against pinned `whir-bitvm@c2060240`, matched 64 MiB streaming runs emit bit-identical `225,126,203` half-gate ciphertexts (`3.3546 GiB`, `0.0 ms` producer blocking) for Honest (`52.87 s`, `64.98 MiB/s`), Wrong Statement (`42.89 s`, `80.10 MiB/s`), and Mutated Opening (`68.61 s`, `50.06 MiB/s`), while native pre-filtering takes **`0.880 / 0.011 / 0.474 ms`** (`1.365 ms` total) and framing takes `0.14–0.21 ms`. Across 3 simultaneous claims arriving at `t = 0`: FIFO without pre-filtering takes **`164.38 s`** (`10.064 GiB`, queue waits `0 / 52.87 / 95.76 s`, `362.9 MiB` RSS); native-prefilter-gated FIFO skips the honest claim (**`33.33%` traffic saved**, `6.709 GiB`, **`111.50 s`**); and parallel `K = 2` concurrent disproves (`2 × 64 MiB = 128 MiB`, 4 active threads) cut makespan to **`81.57 s`** (**`1.367×`** speedup) at the cost of **`1.461×`** per-claim shared-host contention slowdown and **`2.02×` peak RSS (`731.8 MiB`, `+368.9 MiB`)**. Strictly off-chain (`grants_onchain_custody_certificate = false`).
5. **Modeled Architecture Frontier & Independent Arena Qualification (`architecture_comparison.json` v4, `BitVMArena` v5):** Comparing the modeled stock-consensus designs against the separate `P2MR + CTV/TXHASH + native PQ-signature` soft-fork comparator quantifies settlement latency, capital lockup, BFT vs. permissionless authorization availability, transaction fees, and shared `k`-confirmation finality assumptions, explicitly avoiding universal impossibility claims beyond the modeled architectures. `BitVMArena` independently re-verifies all Ed25519 BFT/handover/fraud-proof signatures, replays all 72 raw `liveness-v4` trials, records `20/20` negative controls (`NEG-01`..`NEG-20`), and retains **`6/6 UNVERIFIED`** (`0/6` native PQ certificates).

---

## 1. Global Shared-Chain Semantics & Parameterized Finality (`GlobalChainSettlement.lean`)

EspressoVM-13 upgrades our zero-Mathlib Lean 4.19.0 assurance suite to **15 modules, 99 audited theorems, 0 `sorry`, and 0 custom axioms** (`receipts/lean_audit_receipt.json`, standard `[propext, Quot.sound, Classical.choice]` only).

| Lean Theorem (`GlobalChainSettlement.lean` & `ByzantineDisclosure.lean`) | Machine-Checked Property |
|---|---|
| `global_step_preserves_policy` / `global_reach_preserves_policy` | Every shared-chain transition preserves immutable `policy` and `destinationBound` for every concurrent claim slot. |
| `global_k_final_survives_bounded_reorg` | Derived from `GlobalStep.correlatedReorg`: any recovery at confirmation depth `>= k` (`RecoveryKFinal k`) cannot be evicted by a reorg of depth `< k`. |
| `global_bounded_reorg_finality_preserves_principal` | Under parameterized `GlobalReachBounded k` (`depth < k` without compounding below `confH`) and `destinationBound = true`, `k`-confirmed recovery preserves `conformsToPolicy p tx ∧ divertedPrincipal p tx = 0` with `csvConfirmed = none`. |
| `global_unbounded_reorg_breaks_k_finality` | Exact tightness negative control: a reorg of depth `depth = k = 2` evicts a `2`-confirmed recovery and permits a subsequent `260,000`-sat CSV diversion. |
| `global_regtest_260000_sat_censorship_preserved` | Preserves the Core 31.1 6-block `260,000`-sat censorship regression directly on the shared global chain. |
| `global_policy_safety_remains_isolated_under_shared_chain` | **Safety isolation holds:** shared chain events, reorgs, and capacity limits NEVER violate per-claim outpoint disjointness, policy immutability, or CSV maturity invariants. |
| `global_correlated_reorg_couples_multi_claim_eviction` | **Liveness coupling 1:** a single shared depth-1 reorg simultaneously evicts recovery confirmations for both Claim 0 and Claim 1 confirmed in the same block. |
| `global_shared_capacity_couples_concurrent_liveness` | **Liveness coupling 2:** with `blockCapacity = 1` and two concurrent ready claims, NO consensus-valid block can confirm both — forcing at least one claim to increment `censoredBlocks`. |
| `bft_quorum_intersection_honest` & `bft_quorum_safety_under_equivocation` | Pure pigeonhole proof: `2Q > N + f` with `<= f` Byzantine replicas guarantees an honest intersection replica `r ∉ byz`, forcing exact spend agreement despite arbitrary Byzantine equivocation. |
| `bft_availability_under_f_faults` & `bft_configurations_n4_q3_and_n7_q5` | `Q <= N - f` ensures surviving honest availability under `<= f` faults; verifies `N=4, Q=3, f=1` and `N=7, Q=5, f=2` while showing `N=3, Q=2, f=1` fails `2Q > N + f`. |
| `bft_cft_n3_q2_broken_by_one_equivocator` & `bft_n4_q3_broken_by_two_equivocators` | Constructive equivocation counterexamples breaking `N=3/Q=2` at `f=1` and `N=4/Q=3` at `2 > f=1`. |
| `bft_reconfiguration_epoch_safety` | Proves exact-byte continuity across membership reconfiguration (`N=4/Q=3 -> N=7/Q=5`) via an old-epoch BFT handover certificate. |

---

## 2. Byzantine-Resilient Disclosure Authority (`bft_disclosure.py`)

Using mock reservation payloads and pure-Python RFC 8032 Ed25519 replica identities (verified against RFC 8032 TEST 1), `src/espressovm/bft_disclosure.py` deploys isolated loopback TCP multi-process clusters (`receipts/bft_disclosure_audit.json`):

| Configuration | Quorum Bounds | Live OS PIDs | 10-Commit Median (Range) | Crash & Exact-Byte Recovery | Byzantine Equivocation | Rollback & Negative Controls |
|---|---|---:|---|---|---|---|
| **`N=4, Q=3, f=1`** | `2(3)=6 > 5`, `3 <= 3` | `4` | **`102.33 ms`** (`87.7–140.8 ms`) | Survives `f=1` `SIGKILL` + exact recovery; unavailable under `2` faults (safe) | `f=1` equivocation blocked; **verified Ed25519 fraud proof** | Simulated NV counter detects disk rollback; **`2 > f` equivocators break safety** |
| **`N=7, Q=5, f=2`** | `2(5)=10 > 9`, `5 <= 5` | `7` | **`180.80 ms`** (`165.8–185.0 ms`) | Survives simultaneous `f=2` `SIGKILL` + exact recovery; unavailable under `3` faults (safe) | Simultaneous `f=2` equivocation blocked | Receives verified **Epoch 1 (`N=4`) → Epoch 2 (`N=7`) handover cert**; rejects Epoch-2 conflict |

**Explicit Three-Way Assurance Separation:**
1. **Abstract BFT quorum arithmetic (`ByzantineDisclosure.lean`):** Necessary for single-shot intersection, **never sufficient alone** for complete BFT protocol security (`sufficient_for_complete_bft_security = false`).
2. **Monotonic storage interface:** Host TPM/HSM probe reported no user-accessible `/dev/tpm*` or unprivileged Windows TPM NV (`hardware_tpm_hsm_available = false`). Rollback defense uses an explicitly labeled **`SIMULATED_MONOTONIC_STORAGE_NOT_HARDWARE_BACKED`** store (`provides_physical_hardware_assurance = false`).
3. **Distributed implementation evidence:** Real multi-process loopback TCP + independently verifiable public-key Ed25519 certificates (`BitVMArena` re-verifies every signature directly!), explicitly **not** claiming full asynchronous/partial-synchrony BFT view-change SMR liveness (`complete_asynchronous_bft_smr_consensus_claimed = false`).

---

## 3. Dedicated GPU Hardware Gate & `n = 72` CPU-Verifiable Liveness Control (`core31_liveness_v4.json`)

Preregistered before execution (`receipts/liveness_v4_preregistration.json`), our hardware gate tested exclusive GPU access first:
- **GPU Hardware Gate Verdict:** **`BLOCKED_NO_EXCLUSIVE_UNTHROTTLED_GPU`** — active GPU clock stayed clamped at **`180 MHz / P8 / 16.92–18.05 W / 65–66 C`** under shared-host contention (`load1 = 5.28–5.55`), capping the published standalone `L80` GPU control at **`16.83 M/s`** (`< 500 M/s` threshold; earlier momentary uncontended burst hit `1,130.15 M/s` at `1500 MHz P4` before competing host PIDs clamped VRAM/utilization to `3,937 MiB / 100%`). Consistent with scientific discipline, we **did not repeat** the throttled `224/422 n=74` GPU campaign (`throttled_gpu_campaign_repeated = false`).
- **CPU-Verifiable `n = 72` Control (`published_L80_standalone_cpu_60s_n72`, isolated Core 31.1 + live 4-process `N=4, Q=3` Ed25519 BFT disclosure):**

| Preregistered Deadline | Confirmed / `72` | Empirical Completion `1 - S(t)` | Exact 95% Clopper-Pearson CI | Clears `> 95%` LB? | KM / Survival Status |
|---:|---:|---:|---|---|---|
| `5 s` | `59 / 72` | `81.94%` | `[0.7111, 0.9002]` | No | `IDENTIFIED` (`S(5s) = 0.1806`) |
| `10 s` | `71 / 72` | `98.61%` | `[0.9250, 0.9996]` | No | `IDENTIFIED` (`S(10s) = 0.0139`) |
| **`15 s` / `20 s` / `30 s` / `45 s` / `60 s`** | **`72 / 72`** | **`100.00%`** | **`[0.9501, 1.0000]`** | **Yes (`CI_lo > 0.95`)** | `IDENTIFIED` (`S = 0.0000`) |
| `90 s` / `120 s` / `300 s` | — | — | — | — | **`UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP`** |

- **Quantiles & Stage Separation (`n = 72`):** KM cohort quantiles: `p25 = 0.783 s`, **`p50 = 1.904 s`**, `p75 = 3.947 s`, **`p90 = 6.255 s`**, `p95 = 7.827 s` (`max = 13.191 s`). Stage medians: `N=4, Q=3` Ed25519 BFT disclosure **`92.8 ms`**, signing **`1.904 s`**, tx prep **`147.1 ms`**, Core 31.1 inclusion **`5.6 ms`**, complete ex-proof **`2.193 s`** (`p90 = 6.610 s`).
- **Retroactive Survival Hygiene (`liveness-v3` `224 n=74`):** With `2/30` confirmed and `28/30` censored at `30 s`, the success-only median (`28.27 s`) is strictly distinguished from Kaplan-Meier cohort quantiles (`p25..p95`), which are **all `UNIDENTIFIED_BEYOND_FOLLOWUP`** (`min S = 0.9333`), while `S(45 s)` / `S(60 s)` / `S(120 s)` are **`UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP`**.

---

## 4. End-to-End 64 MiB Streaming WHIR Operational Cost & Multi-Claim Scheduling (`whir_operational_scheduling_v3.json`)

Using the **64 MiB streaming channel** (`chunk = 16,384` [256 KiB], `cap = 256` = 64 MiB) on pinned `whir-bitvm@c2060240` (`225,126,203` exact ciphertexts = `3.3546 GiB`, `check_statement_digest = true`, `setup = 0.186 ms`, `prove = 56.384 ms`):

| Run / Multi-Claim Schedule (`load1 = 5.1–9.3`, `prod_blk = 0.0 ms`) | Native Prefilter / Framing | Queue Wait | Service Wall (`MiB/s`) | Turnaround / Makespan | Traffic (`GiB`) | Peak RSS (`VmHWM`) |
|---|---|---:|---:|---:|---:|---:|
| **Claim 0 (Honest, `ACCEPT`)** | `0.880 ms` / `0.211 ms` | `0.00 s` | `52.87 s` (`64.98`) | `52.87 s` | `3.3546` | `371,636 KiB` (`362.9 MiB`) |
| **Claim 1 (Wrong Stmt, `REJECT`)** | `0.011 ms` / `0.193 ms` | `52.87 s` | `42.89 s` (`80.10`) | `95.75 s` | `3.3546` | `371,636 KiB` |
| **Claim 2 (Mutated Open, `REJECT`)** | `0.474 ms` / `0.137 ms` | `95.76 s` | `68.61 s` (`50.06`) | `164.37 s` | `3.3546` | `371,636 KiB` |
| **Policy 1: FIFO All 3 (No Prefilter)** | — | `[0, 52.9, 95.8] s` | — | **`164.38 s`** | `10.0639` | **`362.9 MiB`** |
| **Policy 2: Native-Prefilter-Gated FIFO** | **`1.365 ms` total** (skips Claim 0) | `[0, 42.9] s` | — | **`111.50 s`** | **`6.7092` (`-33.33%`)** | **`362.9 MiB`** |
| **Policy 3: Parallel `K=2` Invalid (`128 MiB` ch.)** | `1.365 ms` total | **`[0.0, 0.0] s`** | `81.57 s` & `81.28 s` (`42.2`) | **`81.57 s` (`1.367×`)** | `6.7092` | **`731.8 MiB` (`+368.9 MiB`, `1.461×` contention)** |

Off-chain WHIR verification remains strictly separate from on-chain settlement enforcement (`grants_onchain_custody_certificate = false`).

---

## 5. Modeled Settlement Architecture Frontier (`architecture_comparison.json` v4)

**Scope Restriction:** Every architectural conclusion below applies strictly to our **six explicitly modeled architectures** (SegWit v0 P2WSH dual-pool wrappers, decoupled bare hash-lock assertion, segregated recovery custody, in-script and segregated multi-watcher P2WSH vaults, and the separate `P2MR + CTV/TXHASH + native PQ-signature` soft-fork comparator). We explicitly make **no universal impossibility claim** regarding unmodeled stock-consensus constructions.

| Dimension | Modeled Stock-Consensus Monolithic `n=74` | Separate Soft-Fork Comparator (`P2MR + CTV/TXHASH + Native PQ`) |
|---|---|---|
| **Settlement Latency** | WHIR prefilter (`~1 ms`) + 64 MiB streaming (`~43–82 s`) + BFT disclosure (`102–181 ms`) + `n=74` GPU signing (`11.8–18.9 s` unloaded; collapses under throttling) + inclusion + `k`-conf finality | WHIR prefilter (`~1 ms`) + 64 MiB streaming (`~43–82 s`) + deterministic ms-scale native PQ signing + inclusion + `k`-conf finality |
| **Capital & Fees (`10–100 sat/vB`)** | `1.0×` principal; `4,287 / 4,507 vB` (`45k–451k sats` dispute, `~6.4×–7.1×` comparator) | `1.0×` principal; `674 / 634 vB` (`6.3k–63.4k sats` dispute) |
| **Authorization Availability** | Permissioned recovery authority; BFT quorum (`N=4/Q=3` `f=1` or `N=7/Q=5` `f=2`) + hardware counter required | Permissionless `1-of-N` disprove via keyless covenant (compact stateful `SHRINCS` retains monotonic state + fallback) |
| **Destination Binding vs. Timely Inclusion** | PQSB binds destination permissionedly; **timely inclusion, `Δ_CSV` censorship margin, bounded reorg `< k`, and shared block capacity required** | `CTV/TXHASH` binds destination permissionlessly (closing zero-delay front-running); **identical timely-inclusion, `Δ_CSV`, bounded reorg `< k`, and block-capacity assumptions STILL required** |
| **Qualification Status** | **`UNVERIFIED`** (`6/6` reduced wrappers, `0/6` native PQ certs; `OP_HASH160` 80-bit Grover ceiling) | `OUT_OF_STOCK_CONSENSUS_SEPARATE_ARCHITECTURE` (requires Bitcoin consensus soft fork) |

---

## 6. Reproducibility Guide

```sh
# 1. Offline deterministic assurance & unit tests (including live CFT & BFT N=4/Q=3 & N=7/Q=5 Ed25519 clusters)
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm bft-disclosure --out receipts/bft_disclosure_audit.json

# 2. Machine-checked Lean 4.19.0 assurance audit (15 modules, 99 theorems, 0 sorry, 0 custom axioms)
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json

# 3. Isolated Bitcoin Core 31.1 hardware gate & n=72 CPU-verifiable published control
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest liveness-v4 \
  --pqsb /path/to/PQSB@3580b122 --out receipts/core31_liveness_v4.json

# 4. Independent BitVMArena 4-axis v5 qualification (re-verifies Ed25519 certs, 72-trial KM/CIs, 99 Lean theorems)
python3 research/espressovm_track/evaluator.py --check research/espressovm_track/receipt.json
```
