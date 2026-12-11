# EspressoVM — Post-Quantum BitVM Under Stock Bitcoin Consensus

Research-grade BitVM settlement architecture using **Espresso PQSB** authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy `-acceptnonstdtxn=0`), paired with an independent four-axis qualification track in [`BitVMArena`](https://github.com/patrickdugan/BitVMArena/tree/research/espressovm-track-20261209/research/espressovm_track).

## Current Checkpoint: EspressoVM-14 (End-to-End Settlement and Native PQ Architecture)

- **Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v6`):**
  1. **Structural Compatibility:** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` — `0/40` published PQSB profiles fit direct wrappers; `6/6` exact-identity reduced dual-pool wrappers (`n=74/56/48`) fit `<= 3,600 B / <= 201 ops` and pass `19/19` isolated Core 31.1 wrapper refinement controls.
  2. **Measured Liveness:** `PUBLISHED_CPU_N72_CLEARS_95PCT_LB_REDUCED_GPU_BLOCKED_BY_HARDWARE_GATE_V14` — EspressoVM-14 GPU hardware gate (`receipts/v14_gpu_hardware_gate.json`) re-confirmed `180 MHz P8 / 19.0–19.5 W / 13.38 M/s` throttling (`< 500 M/s` gate) and halted reduced GPU cohorts (`throttled_gpu_campaign_repeated = false`), redirecting compute to Lean formal verification, PQ BFT disclosure, isolated-regtest comparator, WHIR `K=1..32` throughput scaling, and end-to-end settlement sweeps.
  3. **Conditional Settlement Safety:** `COMMON_PREFIX_CUMULATIVE_FINALITY_AND_PQ_BFT_DISCLOSURE_CONDITIONAL_ON_CAPACITY_REORGS_AND_HW_COUNTER` — **110 audited Lean 4.19.0 theorems** across 16 modules (`0 sorry`, `0 custom axioms`), adding `CumulativeFinality.lean` (proving cumulative shallow reorgs break per-step bounds, discharging Bitcoin Backbone common-prefix safety from cumulative reorg budget `< k`, proving `hnoCompoundBelow` was strictly over-strengthened, and formalizing `W`-block multi-claim capacity pigeonhole starvation `M > W*B`). Live multi-process loopback TCP clusters replace Ed25519 with bit-exact NIST **FIPS 204 `ML-DSA-44`** (`16.1/26.6 KiB`, `0.388 ms` native sign, `0.343/0.572 ms` `Q=3/Q=5` verify) and **FIPS 205 `SLH-DSA-SHA2-128f/128s`** (`48.8–173.4 KiB`, hash-only) across `N=4/Q=3` & `N=7/Q=5`, with explicitly labeled simulated monotonic storage (`provides_physical_hardware_assurance = false`).
  4. **Cryptographic Assurance:** **`UNVERIFIED`** — all six reduced dual-pool wrapper candidates remain **`UNVERIFIED`** (`0/6` native PQ certificates granted).
- **Executable Isolated-Regtest Native PQ Comparator (`receipts/native_pq_comparator_regtest.json`):** Confirms Core 31.1 rejects spending a SegWit v2 P2MR output (`bad-txns-nonstandard-inputs`) and quantifies explicitly labeled `SIMULATED_PROPOSED_SOFTFORK_CONSENSUS_NOT_ACTIVE_IN_CORE_31_1` `P2MR + CTV/TXHASH + SHRINCS`: **`199 vB`** (`-73.1%`) stateful SHRINCS (`324 B` WOTS+C/XMSS), **`2,082 vB`** (`2.81×`) stateless `SLH-DSA-128s` (`7,856 B`), and **`117 vB`** (`-84.2%`, zero disclosure authority) permissionless CTV disprove vs. `740–820 vB` stock EspressoVM.
- **Multi-Claim WHIR Streaming Scaling (`K = 1, 2, 4, 8, 16, 32`, `receipts/whir_throughput_scaling_v4.json`):** `16` live 64 MiB streaming runs (`53.67 GiB` real half-gate ciphertexts, `whir-bitvm@c2060240`) scale parallel workers `W = 1..8` (`0.77 → 1.99 claims/min`, `113.7 MiB/s`, `3.19 GiB` peak RSS) and cut `K = 32` (`25%` disputed) makespan **`10.32×`** (`2,493.7 s → 241.7 s`, `-75%` ciphertext traffic: `107.35 → 26.84 GiB`) via `61.89 ms` native pre-filtering + `W = 8` parallel streaming, strictly off-chain (`grants_onchain_custody_certificate = false`).
- **End-to-End Settlement Simulation (`receipts/end_to_end_settlement_sim.json`):** 400-trial/cell deterministic sweeps over block capacity `B`, fee pressure (`10–250 sat/vB`), confirmation depth `k`, and `Δ_CSV` strictly separate conditional custody safety from legitimate completion.

## Repository Structure

- [`src/espressovm/`](src/espressovm/) — Modular interfaces: `policy.py`, `authorization.py`, `disclosure.py`, `replicated_service.py`, `bft_disclosure.py`, `pq_sigs.py`, `pq_bft_disclosure.py`, `native_pq_comparator.py`, `settlement_sim.py`, `accounting.py`, `semantics.py`, `regtest.py`, `proof_system.py`, `architectures.py`, `qualification.py`, `bundle.py`, `cli.py`.
- [`lean/EspressoVM/`](lean/EspressoVM/) — Zero-Mathlib Lean 4.19.0 assurance framework (**16 modules, 110 audited theorems, 0 `sorry`, 0 custom axioms**), including `CumulativeFinality.lean`, `GlobalChainSettlement.lean`, `ByzantineDisclosure.lean`, `SmallStepSettlement.lean`, `ContestedInclusion.lean`, `ReplicatedDisclosure.lean`, `ArrangementBounds.lean`, `ScriptRefinement.lean`, and `AxiomAudit.lean`.
- [`receipts/`](receipts/) — Deterministic offline receipts, 110-theorem Lean axiom inventory, PQ BFT (`ML-DSA-44` / `SLH-DSA-128f/s`), isolated-regtest `P2MR+CTV+SHRINCS` comparator, WHIR `K=1..32` throughput scaling, end-to-end settlement sweeps, and canonical `evidence_bundle.json`.
- [`paper/`](paper/) — Technical report ([`espressovm_paper.md`](paper/espressovm_paper.md), [`espressovm_paper.tex`](paper/espressovm_paper.tex), [`espressovm_paper.pdf`](paper/espressovm_paper.pdf)).
- [`history/`](history/) & [`manifests/`](manifests/) — Preserved EspressoVM-01..08 lineage (`patrickdugan/jurassic-bitcoin@c6cdc2d0`) and pinned dependency manifests.

## Quick Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm pq-bft-disclosure --out receipts/pq_bft_disclosure_audit.json
PYTHONPATH=src python3 -m espressovm settlement-sim --trials 400 --out receipts/end_to_end_settlement_sim.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json
```

See [`AGENTS.md`](AGENTS.md), [`HANDOFF.md`](HANDOFF.md), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for safety boundaries, attribution, and open proof obligations.
