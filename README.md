# EspressoVM — Post-Quantum BitVM Under Stock Bitcoin Consensus

Research-grade BitVM settlement architecture using **Espresso PQSB** authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy `-acceptnonstdtxn=0`), alongside an isolated experimental **native PQ consensus comparator (`P2MR + CTV/TXHASH + SHRINCS`)** and an independent four-axis qualification track in [`BitVMArena`](https://github.com/patrickdugan/BitVMArena/tree/research/espressovm-track-20261209/research/espressovm_track).

## Current Checkpoint: EspressoVM-16 (Thermal Reliability and Batched PQ Settlement)

- **Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v7`):**
  1. **Structural Compatibility:** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` — `0/40` published PQSB profiles fit direct wrappers; `6/6` exact-identity reduced dual-pool wrappers (`n=74/56/48`) fit `<= 3,600 B / <= 201 ops` and pass `19/19` isolated Core 31.1 wrapper refinement controls.
  2. **Measured Liveness & Thermal Reliability:** `PUBLISHED_CPU_N72_PASSES_95PCT_LB_AND_80W_GPU_CORRELATED_THERMAL_HYSTERESIS_QUALIFIED` — `receipts/v16_gpu_thermal_gate.json` caught competing host workloads (`2` apps, `9,017 MiB` VRAM, `99%` util, `15 W P8 180 MHz`) and OS permission refusal on `nvidia-smi -pl 50/60/70/80` (`Insufficient Permissions`, exit 4), preserving firmware thermal protections and skipping throttled hardware repeats. Replaying all 154 real measured `liveness-v5` 80 W trials (`receipts/thermal_reliability_audit.json`, retaining all `30` censored trials) quantifies `422 n=74` serial correlation (`r_1 = +0.7019`, `N_eff = 18.4`, max blackout run `10`, permutation `p = 0.003`, block-bootstrap CI `[0.3889, 0.7778]`, `33.2 claims/hr`), `224 n=74` cold-start (`56/56` non-`P8`) vs. sustained `M=16` campaign reliability (`0.8374`, `184.0 claims/hr`), and calibrated `50/60/70/80 W` thermal pacing (`60–70 W` `< 84 °C` projects `292.6–305.0 claims/hr` on `224 n=74`, `1.66×`–`4.19×` higher sustained throughput than unpaced 80 W).
  3. **Conditional Settlement Safety:** `CORRELATED_THERMAL_BATCHED_RECURSIVE_AND_PERSISTENT_PQ_FRONTIER_ESTABLISHED_CONDITIONAL_ON_HW_COUNTER_AND_FINALITY` — **140 audited Lean 4.19.0 theorems** across 18 modules (`0 sorry`, `0 custom axioms`), adding `CorrelatedThermalBatch.lean` (hysteretic thermal-latch runs, thermal-budget latch prevention, correlated-vs-IID separation, bilateral netting & binary-tree folding conservation/tamper invalidation, domain-separated `(claimId, batchRoot)` anti-replay, concurrent outage isolation, and persistent crash recovery vs. volatile rollback leaf reuse vs. rollback-immune stateless PQ authorization).
  4. **Cryptographic Assurance:** **`UNVERIFIED`** — all six stock-consensus reduced dual-pool wrapper candidates retain **`UNVERIFIED`** (`0/6` native PQ certificates granted, `33/33` negative controls in `BitVMArena` v7).
- **Executed Recursive WHIR Batching (`receipts/recursive_whir_batch_v6.json`, `whir-bitvm@c2060240`, `spartan-whir@14d6da4`):** Exposed upstream's `MAX_SECURITY_BITS = 123` ceiling (8-element KoalaBear Poseidon2 digest) and composed ceiling (`121` bits), measuring **`80`-bit (`69.07M` gates / `1.029 GiB` / `9.92 s`), `100`-bit (`76.17M` / `1.135 GiB` / `6.93 s`), and `120`-bit (`85.30M` / `1.271 GiB` / `7.77 s`, honest + `+1 sat` garbled tamper reject)** alongside `100`-bit `JohnsonBound` (`106.63M` gates), while explicitly classifying `128`-bit widened digests and full in-circuit SNARK-in-SNARK IVC arithmetization as projected. Executing all `511` real tree proofs at `K = 8,192` (`120`-bit) finishes in `0.039 s` (`2,244 B` `O(1)` root, `0.159 MiB/trade`, `260.4 MiB` RSS), vs. monolithic `DirectSparse` blowing up to `353.1M` gates at `K = 128`.
- **Batched Experimental Native PQ Consensus (`receipts/experimental_pq_consensus_audit.json`):** Strictly separated from stock Bitcoin Core 31.1 (`bad-txns-nonstandard-inputs`). Across `86` experimental blocks, pool-root rollovers measure `246 vB` stateful `SHRINCS` vs. `2,129 vB` stateless `SLH-DSA-128s` (`8.65×`, root tamper rejected by `OP_CTV`), while `K = 8,192` direct-net payouts show a **`+4.26% / +8.47%`** stateless crossover eliminating persistent counter risk; TPM 2.0 NV wear (`100k` cycles) drops from `2.03 days` unbatched to **`45.6–273.8 years`** batched; `C = 8` concurrent disputed `K = 8,192` batches (`65,536` trades) clear in `62.16 s` and `1,064 vB` (`receipts/batch_dlc_settlement.json`).

## Repository Structure

- [`src/espressovm/`](src/espressovm/) — Modular interfaces: `policy.py`, `authorization.py`, `disclosure.py`, `replicated_service.py`, `bft_disclosure.py`, `pq_sigs.py`, `pq_bft_disclosure.py`, `native_pq_comparator.py`, `experimental_pq_consensus.py`, `batch_dlc.py`, `thermal_scheduling.py`, `settlement_sim.py`, `accounting.py`, `semantics.py`, `regtest.py`, `proof_system.py`, `architectures.py`, `qualification.py`, `bundle.py`, `cli.py`.
- [`lean/EspressoVM/`](lean/EspressoVM/) — Zero-Mathlib Lean 4.19.0 assurance framework (**18 modules, 140 audited theorems, 0 `sorry`, 0 custom axioms**), including `CorrelatedThermalBatch.lean`, `BatchedSettlement.lean`, `CumulativeFinality.lean`, `GlobalChainSettlement.lean`, `ByzantineDisclosure.lean`, `SmallStepSettlement.lean`, `ContestedInclusion.lean`, `ReplicatedDisclosure.lean`, `ArrangementBounds.lean`, `ScriptRefinement.lean`, and `AxiomAudit.lean`.
- [`receipts/`](receipts/) — Deterministic offline receipts, 140-theorem Lean axiom inventory, `v16` GPU prerequisite gate & correlated thermal reliability audit, executed recursive WHIR `v6` (`K = 32..8,192`, `80/100/120`-bit), 86-block experimental native PQ consensus audit, Batch DLC SatsHedgeZero/Lightninger concurrent recovery frontier, architecture comparison v5, and canonical `evidence_bundle.json`.
- [`paper/`](paper/) — Technical report ([`espressovm_paper.md`](paper/espressovm_paper.md), [`espressovm_paper.tex`](paper/espressovm_paper.tex), [`espressovm_paper.pdf`](paper/espressovm_paper.pdf)).
- [`history/`](history/) & [`manifests/`](manifests/) — Preserved EspressoVM-01..08 lineage (`patrickdugan/jurassic-bitcoin@c6cdc2d0`) and pinned dependency manifests.

## Quick Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm thermal-reliability --out receipts/thermal_reliability_audit.json
PYTHONPATH=src python3 -m espressovm batch-dlc --out receipts/batch_dlc_settlement.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json
```

See [`AGENTS.md`](AGENTS.md), [`HANDOFF.md`](HANDOFF.md), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for safety boundaries, attribution, and open proof obligations.

## PQGC-03 staging artifact admission

The [artifact admission client](docs/PQGC03_ARTIFACT_ADMISSION.md) connects the
pinned F6/F2 session transport through a bounded subprocess. It binds all
`ProofStatement` fields into the external application context and returns a
distinct `ArtifactAdmission` result. Ciphertext readiness carries no verifier
acceptance or settlement authorization. The focused tests include the actual
pinned transport rejecting a forged small artifact.
