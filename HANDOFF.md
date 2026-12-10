# EspressoVM Handoff

## Completed Tranches

### EspressoVM-09 & EspressoVM-10 (Baseline Architecture & Practical Frontier)
- Imported EspressoVM-01..08 lineage (`patrickdugan/jurassic-bitcoin@c6cdc2d0`), established 7 modular interfaces, 57-theorem Lean 4.19.0 suite, 3-seed pooled `count.cc` simulation audit (`0/104` parity mismatches, `BEST=1 == BEST=0`), 19/19 full-size Core 31.1 wrapper refinement controls, 20-trial Core 31.1 liveness/censorship campaign (identifying `260,000 sat` principal diversion under 6-block disprove censorship), and real ExecuteMode verification of pinned `whir-bitvm@c2060240`.

### EspressoVM-11 (Settlement Safety Under Contested Inclusion — Completed)
- **Objective answered:** Determined the weakest transaction-inclusion and recovery-availability assumptions guaranteeing settlement safety, and established the exact architectural feasibility frontier between stock Bitcoin consensus and additional consensus primitives.
- **Four-Axis Verdict:**
  1. `structural_compatibility`: `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY`
  2. `measured_liveness`: `OBSERVED_UNDER_CONTENTION_WITH_TAIL_DEADLINE_CENSORING_NO_RELIABILITY_GUARANTEE`
  3. `conditional_settlement_safety`: `CONDITIONAL_ON_INCLUSION_MARGIN_ROLLBACK_FREE_QUORUM_AND_DESTINATION_BINDING`
  4. `cryptographic_assurance`: **`UNVERIFIED`** (`6/6` reduced wrappers `UNVERIFIED`, `0/6` native PQ certificates)
- **Item #1 — Formal Settlement Safety (`lean/EspressoVM/ContestedInclusion.lean`, `receipts/lean_audit_receipt.json`):**
  - Extended Lean 4.19.0 suite to **12 modules, 69 audited theorems, 0 `sorry`, 0 custom axioms**.
  - Proved `contested_recovery_preserves_principal` under weakest operational assumptions (`recoveryAvailable = true`, `watcherSolveLatency + inclusionDelay + reorgDepth < Δ_CSV`, `destinationBound = true`), 4 individual tightness theorems (`inclusion_bound_is_tight`, `reorg_erodes_effective_dispute_window`, `missing_destination_binding_permits_zero_delay_frontrun`, `unavailability_permits_csv_diversion`), and the exact `260,000 sat` Core 31.1 censorship regression obligation (`regtest_260000_sat_censorship_regression`).
- **Item #2 — Measured Liveness v2 (`receipts/core31_liveness_v2.json`):**
  - Grouped multi-sequence CUDA launches with per-trial `nvidia-smi` clock/P-state/power/VRAM + `/proc/loadavg` contention telemetry (`15/15` trials logged transparently as `CONTENDED_SHARED_HOST`):
    - `published_L80_standalone_anchor`: `2/2` confirmed (`6.08 s` GPU, `15.16 s` CPU).
    - `reduced_422_n74_L80eq_gpu_300s`: `3/4` confirmed (`10.66 s`, `17.25 s`, `67.97 s`; med `17.25 s` vs unloaded est `18.85 s`), `1/4` heavy-tail right-censored miss at `300.42 s` after `42.95B` tries (`3.41×` mean), exact Clopper-Pearson 95% CI `[0.1941, 0.9937]`.
    - `reduced_224_n74_L79eq_gpu_300s`: `4/4` confirmed (`5.77–17.72 s`; med `12.84 s` vs unloaded est `11.81 s`), exact Clopper-Pearson 95% CI `[0.3976, 1.0000]`.
    - Tight 30 s GPU probes: `2/2` confirmed (`24.34 s` / `15.14 s`); CPU/L88-eq/n=48 stress probes: `3/3` right-censored.
- **Item #3 — Replicated Disclosure Authority (`lean/EspressoVM/ReplicatedDisclosure.lean`, `src/espressovm/disclosure.py`, `receipts/replicated_disclosure_audit.json`):**
  - Proved pure pigeonhole `quorum_intersection` (`2*Q > N`), `replicated_quorum_consistency`, `exact_byte_recovery_unique`, `partition_unavailability_preserves_consistency`, plus constructive negative controls for 1-replica silent rollback (`N=3, Q=2`) and non-intersecting split-brain (`N=4, Q=2`).
- **Item #4 — Architectural Comparison (`src/espressovm/architectures.py`, `receipts/architecture_comparison.json`):**
  - Quantified capital lockup, monthly OpEx, on-chain fees (10/50/100 sat/vB), trust assumptions, and policy-preservation conditions across 6 architectures (including `segregated_recovery_custody_p2wsh` and the separate soft-fork `minimal_keyless_covenant_comparator`), plus the `stock_consensus_frontier_matrix`.
- **Item #5 — Multi-Round Spartan-WHIR Streaming `GarbleMode+EvaluateMode` (`receipts/whir_multiround_streaming_receipt.json`):**
  - External release-mode Rust execution of pinned `whir-bitvm@c2060240` (`check_statement_digest = true`, `num_vars=9, whir_rounds=1, pow=5`): `225,126,451` non-free gates (`225,126,203` exact half-gate ciphertexts + `248` constant-folded; `3,602,019,248 B` = `3.3546 GiB` traffic), `360,864 KiB` (`352.4 MiB`) peak RSS, `60.39 s` unloaded (`3.73M` nonfree/s), honest accepted, both wrong statement-digest binding and mutated `round0_opening` rejected with garbled `reject_label`, strictly off-chain.
- **Items #6 & #7:** Extended BitVMArena (`research/espressovm_track/`) with 4-axis independent verdicts (`16` regression tests, `13/13` negative results) and revised `paper/espressovm_paper.{md,tex,pdf}`.

## Open Obligations & Next Research Question (EspressoVM-12)

1. **Dedicated uncontended hardware liveness sample ($n \ge 30$):** All 15 EspressoVM-11 trials ran on a contended shared workstation; establishing a tight lower confidence bound (`CI_lo > 0.90`) for `n=74 L79/L80-eq` requires an uncontended dedicated GPU campaign over larger $n$.
2. **Cryptographic & full-interpreter obligations (all 6 wrappers `UNVERIFIED`):** Concrete fault-tolerant quantum security (distinct from idealized QROM query complexity) under `OP_HASH160`'s 80-bit preimage ceiling; physical rollback-resistant HSM/quorum egress deployment; and full Bitcoin Core 31.1 `EvalScript` + BIP-143 refinement.
3. **Next Research Question (RQ-12):** On a dedicated uncontended GPU host with $n \ge 30$ trials per layout, what is the empirical 95th/99th-percentile tail latency of `422/224 n=74` vs. a minimal soft-fork regtest prototype (`P2MR + CTV + SHRINCS`), and how does end-to-end streaming multi-round WHIR garbling compose with physical rollback-resistant replicated quorum authorities under realistic Bitcoin fee-market spikes?
