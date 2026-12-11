# EspressoVM — Post-Quantum BitVM Under Stock Bitcoin Consensus

Research-grade BitVM settlement architecture using **Espresso PQSB** authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy `-acceptnonstdtxn=0`), alongside an isolated experimental **native PQ consensus comparator (`P2MR + CTV/TXHASH + SHRINCS`)** and an independent four-axis qualification track in [`BitVMArena`](https://github.com/patrickdugan/BitVMArena/tree/research/espressovm-track-20261209/research/espressovm_track).

## Current Checkpoint: EspressoVM-15 (Scalable Native PQ BitVM Settlement)

- **Four-Axis Compositional Verdict (`bitvm-arena-espressovm-verdict-v7`):**
  1. **Structural Compatibility:** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` — `0/40` published PQSB profiles fit direct wrappers; `6/6` exact-identity reduced dual-pool wrappers (`n=74/56/48`) fit `<= 3,600 B / <= 201 ops` and pass `19/19` isolated Core 31.1 wrapper refinement controls.
  2. **Measured Liveness:** `PUBLISHED_CPU_N72_CLEARS_95PCT_LB_REDUCED_GPU_BLOCKED_BY_HARDWARE_GATE_V15` — EspressoVM-15 GPU hardware gate (`receipts/v15_gpu_hardware_gate.json`) recorded `202 MHz P4 / 76.41 W / 82 C / 12,766 MiB` occupied VRAM and skipped further throttled GPU campaigns (`throttled_gpu_campaign_repeated = false`), redirecting compute to Zen 5 CPU SIMD, Rust ML-DSA-44, experimental consensus, Batch DLC modeling, and Lean 4.19.0.
  3. **Conditional Settlement Safety:** `BATCHED_CONSERVATION_STATEFUL_COUNTER_AND_NATIVE_PQ_FRONTIER_ESTABLISHED_CONDITIONAL_ON_HW_COUNTER_AND_FINALITY` — **125 audited Lean 4.19.0 theorems** across 17 modules (`0 sorry`, `0 custom axioms`), adding `BatchedSettlement.lean` (batch value conservation, per-trade policy isolation, aggregate proof/Merkle binding, batch cumulative reorg budgets, and durable stateful PQ signature counter anti-reuse / epoch handover / rollback counterexample / stateless fallback invariants).
  4. **Cryptographic Assurance:** **`UNVERIFIED`** — all six stock-consensus reduced dual-pool wrapper candidates retain **`UNVERIFIED`** (`0/6` native PQ certificates granted).
- **Isolated Experimental Native PQ Consensus Prototype (`receipts/experimental_pq_consensus_audit.json`):** Stock Core 31.1 regtest (`-acceptnonstdtxn=0`) rejects spending a SegWit v2 P2MR output (`bad-txns-nonstandard-inputs`, strictly separated: `active_in_stock_bitcoin_core_31_1 = false`). Across 43 mined blocks in a standalone zero-ECC UTXO/block engine, a 5-leaf P2MR tree validates **`207 vB`** stateful SHRINCS (`324 B` WOTS+C/XMSS) + CTV, **`249 vB`** dynamic CPFP fee-bumping up to `249.0 sat/vB` via `OP_TXHASH_OUTPUTS_VERIFY`, full 16-leaf stateful lifecycle & anti-reuse enforcement, **`2,090 vB`** stateless `SLH-DSA-128s` (`7,856 B`) recovery, **`133 vB`** permissionless disprove, and **`101 vB`** matured CSV payout.
- **WHIR Acceleration (`receipts/whir_acceleration_v5.json`):** Profiling v14's `1.986 claims/min` (`W=8`) bottleneck identified missing compile-time AES-NI (`hw.rs` software AES fallback) and per-chunk allocation churn. Compiling with `-C target-cpu=native` (`aesni/avx2/avx512f/vaes`, `lto="thin"`) + zero-allocation recycled 16 MiB rings achieves **`8.461 claims/min`** (**`4.26×` speedup**, `484.4 MiB/s`, `56.73 s` for 8 full `3.3547 GiB` claims, `-12.0%` peak RSS `2,872.3 MiB`) while `W=4` hits `7.10 claims/min` (`33.69 s` mean/claim, `0` fresh allocs) and `2× MultiGarble<4>` hits `4.17 claims/min` (`2.10×`) with verified independent garbling domains, strictly off-chain (`grants_onchain_custody_certificate = false`).
- **Optimized Rust ML-DSA-44 BFT Authorization (`receipts/rust_mldsa_bft_benchmark.json`):** Compiled Rust `fips204 0.5.0` multi-process clusters cut `N=4/Q=3` commit latency **`5.35×`** (`30.35 ms`), `N=7/Q=5` **`4.68×`** (`35.40 ms`), and quorum verification **`44.2×–55.0×`** (`0.631 / 0.845 ms`, **`4,041.1 certs/s`** on 8 threads), cross-verified bit-exact by pure Python and `BitVMArena` v7 (`provides_physical_hardware_assurance = false`).
- **Batch DLC Settlement Frontier (`receipts/batch_dlc_settlement.json`):** Across `K ∈ {32, 128, 512, 2048, 8192}` (`21,824` verified synthetic trades) for **SatsHedgeZero** and **Lightninger**, individual stock EspressoVM requires **`35.12` full Bitcoin blocks** at `K=8,192` (`4,287 vB/trade`), single-tx native PQ aggregation reaches `5.42 / 2.73 vB/trade` (`6.79× / 15.55×` capital compression) yet misses Lightninger's 12-block stress dispute margin under unfolded proofs (`5,831 s`), whereas recursive WHIR collapses dispute verification to `O(1)` (`33.69 s`, `0.42 MiB/trade`) and pool-root L1 footprint to **`0.0305 vB/trade`** (`140,476×` vs. stock).

## Repository Structure

- [`src/espressovm/`](src/espressovm/) — Modular interfaces: `policy.py`, `authorization.py`, `disclosure.py`, `replicated_service.py`, `bft_disclosure.py`, `pq_sigs.py`, `pq_bft_disclosure.py`, `native_pq_comparator.py`, `experimental_pq_consensus.py`, `batch_dlc.py`, `settlement_sim.py`, `accounting.py`, `semantics.py`, `regtest.py`, `proof_system.py`, `architectures.py`, `qualification.py`, `bundle.py`, `cli.py`.
- [`lean/EspressoVM/`](lean/EspressoVM/) — Zero-Mathlib Lean 4.19.0 assurance framework (**17 modules, 125 audited theorems, 0 `sorry`, 0 custom axioms**), including `BatchedSettlement.lean`, `CumulativeFinality.lean`, `GlobalChainSettlement.lean`, `ByzantineDisclosure.lean`, `SmallStepSettlement.lean`, `ContestedInclusion.lean`, `ReplicatedDisclosure.lean`, `ArrangementBounds.lean`, `ScriptRefinement.lean`, and `AxiomAudit.lean`.
- [`receipts/`](receipts/) — Deterministic offline receipts, 125-theorem Lean axiom inventory, experimental native PQ consensus audit, Rust ML-DSA-44 BFT benchmark, WHIR acceleration v5, Batch DLC SatsHedgeZero/Lightninger frontier, architecture comparison v5, and canonical `evidence_bundle.json`.
- [`paper/`](paper/) — Technical report ([`espressovm_paper.md`](paper/espressovm_paper.md), [`espressovm_paper.tex`](paper/espressovm_paper.tex), [`espressovm_paper.pdf`](paper/espressovm_paper.pdf)).
- [`history/`](history/) & [`manifests/`](manifests/) — Preserved EspressoVM-01..08 lineage (`patrickdugan/jurassic-bitcoin@c6cdc2d0`) and pinned dependency manifests.

## Quick Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm batch-dlc --out receipts/batch_dlc_settlement.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json
```

See [`AGENTS.md`](AGENTS.md), [`HANDOFF.md`](HANDOFF.md), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for safety boundaries, attribution, and open proof obligations.
