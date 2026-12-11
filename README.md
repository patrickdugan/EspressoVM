# EspressoVM — Post-Quantum BitVM Under Stock Bitcoin Consensus

Research-grade BitVM settlement architecture using **Espresso PQSB** authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy `-acceptnonstdtxn=0`), paired with an independent four-axis qualification track in [`BitVMArena`](https://github.com/patrickdugan/BitVMArena/tree/research/espressovm-track-20261209/research/espressovm_track).

## Current Checkpoint: EspressoVM-13 (Global Chain Semantics, Byzantine Disclosure & Dedicated Liveness)

- **Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v5`):**
  1. **Structural Compatibility:** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` — `0/40` published PQSB profiles fit direct wrappers; `6/6` exact-identity reduced dual-pool wrappers (`n=74/56/48`) fit `<= 3,600 B / <= 201 ops` and pass `19/19` isolated Core 31.1 wrapper refinement controls.
  2. **Measured Liveness:** `PUBLISHED_CPU_N72_CLEARS_95PCT_LB_REDUCED_GPU_BLOCKED_BY_HARDWARE_GATE_NO_REDUCED_RELIABILITY_GUARANTEE` — GPU hardware gate detected `180 MHz P8 / 16.83 M/s` host throttling and halted repeating the throttled reduced-wrapper campaign (`throttled_gpu_campaign_repeated = false`). Redirected compute executed `n = 72` fresh-pool trials of the CPU-verifiable published standalone `L80` control on isolated Core 31.1 + live 4-process `N=4, Q=3` Ed25519 BFT disclosure: **`72/72` (`100%`, exact Clopper-Pearson 95% CI `[0.9501, 1.0000]` from `15 s` onward, KM `p50 = 1.904 s / p90 = 6.255 s`, BFT disclosure `92.8 ms`, inclusion `5.6 ms`, complete ex-proof `2.193 s`)**, strictly marking post-follow-up survival (`90/120/300 s`) as `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP` and censored `liveness-v3` KM quantiles as `UNIDENTIFIED_BEYOND_FOLLOWUP`.
  3. **Conditional Settlement Safety:** `GLOBAL_CHAIN_FINALITY_AND_BFT_QUORUM_SAFETY_CONDITIONAL_ON_BOUNDED_REORG_CAPACITY_AND_HARDWARE_COUNTER` — **99 audited Lean 4.19.0 theorems** across 15 modules (`0 sorry`, `0 custom axioms`), including `GlobalChainSettlement.lean` (shared chain, `BlockId`, parameterized `k`-confirmation finality, depth-`k` tightness, correlated reorg eviction, and finite `blockCapacity` liveness coupling vs. preserved per-claim safety isolation) and `ByzantineDisclosure.lean` (`2Q > N+f`, `Q <= N-f`, `N=4/Q=3` & `N=7/Q=5`, equivocation counterexamples, epoch handover). Live multi-process loopback TCP Ed25519 clusters verify `N=4/Q=3` (`102.3 ms` median) and `N=7/Q=5` (`180.8 ms` median) with independently verifiable reservation certificates, fraud proofs, Epoch 1 → Epoch 2 handover, and an explicitly labeled simulated monotonic-storage backend (`provides_physical_hardware_assurance = false`).
  4. **Cryptographic Assurance:** **`UNVERIFIED`** — all six reduced dual-pool wrapper candidates remain **`UNVERIFIED`** (`0/6` native PQ certificates granted).
- **Off-Chain 64 MiB Streaming WHIR & Multi-Claim Scheduling (`whir-bitvm@c2060240`, GPL-3.0-only, invoked externally):** Matched 64 MiB streaming runs emit bit-identical `225,126,203` ciphertexts (`3.3546 GiB`, `0.0 ms` producer stall) across Honest (`52.87 s`), Wrong Statement (`42.89 s`), and Mutated Opening (`68.61 s`). Native pre-filtering (`1.365 ms` total) skips honest claims (`33.33%` traffic saved: `10.06 -> 6.71 GiB`, makespan `164.38 -> 111.50 s`), while parallel `K=2` disproves (`128 MiB` channels, 4 threads) achieve `81.57 s` (`1.367×` speedup) at `1.461×` per-claim contention slowdown and `731.8 MiB` peak RSS (`+368.9 MiB`). Strictly off-chain (`grants_onchain_custody_certificate = false`).

## Repository Structure

- [`src/espressovm/`](src/espressovm/) — Modular interfaces: `policy.py`, `authorization.py`, `disclosure.py`, `replicated_service.py`, `bft_disclosure.py`, `accounting.py`, `semantics.py`, `regtest.py`, `proof_system.py`, `architectures.py`, `qualification.py`, `bundle.py`, `cli.py`.
- [`lean/EspressoVM/`](lean/EspressoVM/) — Zero-Mathlib Lean 4.19.0 assurance framework (**15 modules, 99 audited theorems, 0 `sorry`, 0 custom axioms**), including `GlobalChainSettlement.lean`, `ByzantineDisclosure.lean`, `SmallStepSettlement.lean`, `ContestedInclusion.lean`, `ReplicatedDisclosure.lean`, `ArrangementBounds.lean`, `ScriptRefinement.lean`, and `AxiomAudit.lean`.
- [`receipts/`](receipts/) — Deterministic offline receipts, 99-theorem Lean axiom inventory, live CFT & BFT (`N=4/Q=3`, `N=7/Q=5`) audits, GPU hardware gate + `n=72` `liveness-v4`, `whir_operational_scheduling_v3.json`, and canonical `evidence_bundle.json`.
- [`paper/`](paper/) — Technical report ([`espressovm_paper.md`](paper/espressovm_paper.md), [`espressovm_paper.tex`](paper/espressovm_paper.tex), [`espressovm_paper.pdf`](paper/espressovm_paper.pdf)).
- [`history/`](history/) & [`manifests/`](manifests/) — Preserved EspressoVM-01..08 lineage (`patrickdugan/jurassic-bitcoin@c6cdc2d0`) and pinned dependency manifests.

## Quick Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm qualify --out receipts/espressovm09_qualification.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm bft-disclosure --out receipts/bft_disclosure_audit.json
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json
```

See [`AGENTS.md`](AGENTS.md), [`HANDOFF.md`](HANDOFF.md), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for safety boundaries, attribution, and open proof obligations.
