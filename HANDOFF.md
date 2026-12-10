# EspressoVM Handoff

## Completed Tranches

### EspressoVM-09 (Standalone Architecture & Baseline Qualification)
- **Branch:** `research/espressovm-09-architecture-20261209`
- Verbatim import of EspressoVM-01..08 from `patrickdugan/jurassic-bitcoin@c6cdc2d0c8ae67547c4bc0e99cd1a7ca900b27ea` (44 files, indexed in `manifests/imported_inventory.json`).
- Established 7 modular interfaces (`src/espressovm/`), 38-theorem Lean 4.19.0 assurance framework, 12/12 Core 31.1 boundary controls, and BitVM3+WHIR+L64 regtest lifecycle controls.

### EspressoVM-10 (Practical Settlement Frontier — Completed)
- **Research question answered:** *Can EspressoVM provide sufficiently reliable settlement completion within realistic dispute deadlines while preserving a defensible authorization and disclosure policy under stock consensus?*
- **Verdict:** `CONDITIONALLY_FEASIBLE_AT_L80_EQ_GPU_ONLY_CRYPTOGRAPHICALLY_UNVERIFIED` — all six reduced dual-pool wrappers retain **`UNVERIFIED`** (`0/6` native PQ certificates).
- **Item #1 — Simulation Audit & Local Solver Benchmarks (`receipts/simulation_audit_receipt.json`):**
  - `0/104` draw-by-draw mismatches vs. upstream `qsb2/p2wsh_tags.py`; exact bit-for-bit reproduction of upstream published `422`/`224` $n=113$ draw histograms; all EspressoVM-09 `sim_kept.rs` variances reconciled within binomial variance ($|z| \le 1.63$, $p \ge 0.103$) via 3-seed pooled upstream `count.cc` (`180k` / `60k` draws).
  - Exhaustive `BEST=1` tag search yields **100% identical histograms** to `BEST=0` first-fit (0.0% `kept` recovery).
  - Locally measured solver rates (Ryzen AI 9 365 20-thread SHA-NI CPU: `18.39M–77.65M/s` across all 7 profiles; RTX 5080 Laptop GPU `sm_120`: `481.36M–668.15M/s` across all 5 eight-position profiles; `h=9` CUDA timed out) strictly separated from upstream extrapolations (`RTX 5090`, `M3`, `Xeon`).
- **Item #2 — Lean 4.19.0 8-Position Arrangement Bounds (`lean/EspressoVM/ArrangementBounds.lean`, `receipts/lean_audit_receipt.json`):**
  - Extended framework from 38 to **57 audited theorems** across 10 modules (**0 `sorry`**, **0 custom axioms**, standard `[propext, Quot.sound, Classical.choice]` only).
  - Proved exact 8-position pool-removal bijections (`422` & `224`), distinctness/disjointness/length properties, `forward_tag_hash_no_extra_{422,224}`, `distinct_orders_le_arrangements`, `conditional_arrangement_union_bound` (explicitly parameterized by `CryptoAssumptions`), and kernel-checked $n=74$ concrete witnesses.
- **Item #3 — Extended Core 31.1 Wrapper Refinement (`lean/EspressoVM/ScriptRefinement.lean`, `receipts/core31_wrapper_refinement.json`):**
  - Lean 4-byte `CScriptNum` bounds + small-step `stepOp`/`execProg` altstack preservation (`smallstep_dual_pool_refinement`).
  - **19/19 isolated Core 31.1 full-size dual-pool wrapper controls passed** (`3,573 B / 195 ops` reserve & `3,578 B / 199 ops` assertion at $T=59$): `10/10` positive spends confirmed, `8/8` negative controls rejected (wrong altstack branch keys, cross-branch/cross-case replays, premature CSV, cleanstack), `1/1` SegWit v0 `MINIMALIF` policy-vs-consensus divergence observed, and `qsb2/model.py` missing `OP_IF` recorded.
- **Item #4 — Measured Core 31.1 Liveness, Deadline Failures & Censorship (`receipts/core31_liveness_campaign.json`):**
  - `20` live isolated Core 31.1 trials: `9/9` published standalone `L64/L72/L80` controls confirmed (`0.64–4.45 s`), `4/4` reduced `assertion_422_n74` confirmed at `L64-eq/L72-eq` (`0.66–1.58 s`), `5` measured `DEADLINE_FAILURE` runs (including `n=74 L80-eq/L79-eq` under 120 s budget during ~18 W shared laptop GPU contention, `n=74` CPU 20 s, `n=74 L88-eq` GPU 25 s, and `n=48 L85-eq` CPU 20 s), and `2` live 6-block censorship controls demonstrating **direct 260,000-sat custody loss** when disprove recovery is censored across CSV.
- **Item #5 — Architectural Comparison (`src/espressovm/architectures.py`, `receipts/architecture_comparison.json`):**
  - Documented exact trust, availability, capital-lockup, and disclosure trade-offs across monolithic `n=74`, decoupled two-stage recovery (`BLOCKED_COVENANT_FRONT_RUNNING_GAP`), in-script 1-of-3 P2WSH watchers (`INFEASIBLE_STOCK_P2WSH_LIMITS`, `8,066 B / 609 ops`, plus Taproot NUMS ECDLP vulnerability), segregated watcher vaults (`3.0x` capital lockup), and soft-fork comparator (`P2MR+SHRINCS+CTV`).
- **Item #6 — Real Pinned Spartan-WHIR Proof Verification (`receipts/whir_real_verifier_receipt.json`, `src/espressovm/proof_system.py`):**
  - Executed external `cargo test --locked --test spartan_whir_verifier` against pinned `patrickdugan/zk-rusto-no-bitcoino@c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only): `4/4` tests passed (`1,399.96 s`, `1.17 GiB` peak RSS); DirectSparse Control (`52,006,551` nonfree gates, `793.56 MiB`, `85.14 s` streaming garble+eval, `18/18` mutations rejected) and Multi-Round + PoW (`224,662,387` nonfree gates, implied `3.35 GiB`, `224.52 s` execute, `7/7` mutations rejected), strictly distinguishing off-chain verification from on-chain enforcement.
- **Item #7 & Paper:** Updated `paper/espressovm_paper.{md,tex,pdf}` and synchronized independent BitVMArena evaluation in `BitVMArena/research/espressovm_track/`.

## Remaining Open Proof Obligations (Why All 6 Wrappers Remain `UNVERIFIED`)
1. **Concrete quantum security & HASH160 ceiling:** Idealized QROM query counts (`39.15–42.15` bits at $T_0=56$; `OP_HASH160` 80-bit preimage ceiling) do not establish concrete fault-tolerant quantum security or NIST Level 1 (128-bit) security; 8-position Lean arrangement bounds remain conditional on `CryptoAssumptions`, and 9-position `424` lacks a Lean formalization.
2. **Global linearizable disclosure authority:** Local SQLite reservation cannot enforce cross-host linearizability or rollback resistance, and `assertion` shares one recovery pool across cases 0 and 1.
3. **Stock-consensus permissionless-disprove covenant gap:** Without `CTV`/`TXHASH` + `P2MR`, slashing is either front-runnable or permissioned.
4. **Complete Bitcoin Core `EvalScript` + BIP-143 refinement:** Lean `ScriptRefinement.lean` models 4-byte `CScriptNum` and small-step altstack preservation, not full Core 31.1 `EvalScript` + `SignatureHash`.

## Next Falsifiable Research Question (EspressoVM-11)

> **RQ-11:** For concrete post-quantum BitVM settlement under a minimal soft-fork comparator (`P2MR + SHRINCS + CTV/TXHASH` vs. `OP_CAT`-emulated keyless covenants + SPHINCS+/Winternitz), what is the exact fault-tolerant surface-code resource margin vs. on-chain witness/vsize/liveness cost when paired with end-to-end streaming garbled multi-round Spartan-WHIR (`224.66M` non-free gates) and durable replicated disclosure ledgers?
