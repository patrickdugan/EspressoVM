# EspressoVM — Post-Quantum BitVM Under Stock Bitcoin Consensus

Research-grade BitVM settlement architecture using **Espresso PQSB** authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy `-acceptnonstdtxn=0`), paired with an independent four-axis qualification track in [`BitVMArena`](https://github.com/patrickdugan/BitVMArena/tree/research/espressovm-track-20261209/research/espressovm_track).

## Current Checkpoint: EspressoVM-12 (Compositional Settlement Assurance & Operational Reliability)

- **Four-Axis Compositional Verdict:**
  1. **Structural Compatibility:** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` — `0/40` published PQSB profiles fit direct wrappers; `6/6` exact-identity reduced dual-pool wrappers (`n=74/56/48`) fit `<= 3,600 B / <= 201 ops` and pass `19/19` isolated Core 31.1 wrapper refinement controls.
  2. **Measured Liveness:** `PREREGISTERED_CONTENDED_HOST_SURVIVAL_CHARACTERIZED_BELOW_95PCT_LB_NO_RELIABILITY_GUARANTEE` — preregistered **90-trial** Core 31.1 `liveness-v3` campaign (`n=30`/cohort on contended shared host, live 3-process disclosure auth per trial): published standalone `n=113` CPU confirms **`30/30` (`100%`, CI `[0.8843, 1.0000]`, `p50` signing `5.89 s`, disclosure `81 ms`, inclusion `26 ms`, complete ex-proof `6.65 s`)**, whereas `180 MHz P8` GPU clamping collapses reduced `n=74` 30 s completion to **`2/30` (`6.7%`, CI `[0.0082, 0.2207]`)** for `224` and **`0/30` (`0.0%`, CI `[0.0000, 0.1157]`)** for `422`. Reaching a 95% Clopper-Pearson lower bound `> 0.95` requires `>= 72` all-success dedicated trials.
  3. **Conditional Settlement Safety:** `COMPOSITIONAL_SMALLSTEP_SAFETY_CONDITIONAL_ON_INCLUSION_MARGIN_CFT_QUORUM_AND_DESTINATION_BINDING` — **82 audited Lean 4.19.0 theorems** across 13 modules (`0 sorry`, `0 custom axioms`), including `SmallStepSettlement.lean` (small-step transitions, reorg eviction, 9-step `260,000 sat` censorship replay, and concurrent multi-claim policy/outpoint isolation), plus a live **3-process CFT (`N=3, Q=2`) replicated disclosure service** with HMAC-SHA256 evidence binding and explicit software-only rollback limit.
  4. **Cryptographic Assurance:** **`UNVERIFIED`** — all six reduced dual-pool wrapper candidates remain **`UNVERIFIED`** (`0/6` native PQ certificates granted).
- **Off-Chain Spartan-WHIR Streaming v2 (`whir-bitvm@c2060240`, GPL-3.0-only, invoked externally):** Native fast-path pre-filtering (`2.65 ms` honest / `0.47 ms` mutated rejection); matched `16,384`-ciphertext chunk-batched streaming runs emit bit-identical `225,126,203` ciphertexts (`3.3546 GiB`, `data_oblivious_ciphertext_parity = true`, `GARBLER_PRODUCER_BOUND`); `64 MiB` channel cuts producer stalls `11,571 ms -> 0.0 ms` at `324,288 KiB` (`316.7 MiB` = `11.85×` below materialized buffer). Strictly off-chain (`grants_onchain_custody_certificate = false`).

## Repository Structure

- [`src/espressovm/`](src/espressovm/) — Modular interfaces: `policy.py`, `authorization.py`, `disclosure.py`, `replicated_service.py`, `accounting.py`, `semantics.py`, `regtest.py`, `proof_system.py`, `architectures.py`, `qualification.py`, `bundle.py`, `cli.py`.
- [`lean/EspressoVM/`](lean/EspressoVM/) — Zero-Mathlib Lean 4.19.0 assurance framework (**13 modules, 82 audited theorems, 0 `sorry`, 0 custom axioms**), including `SmallStepSettlement.lean`, `ContestedInclusion.lean`, `ReplicatedDisclosure.lean`, `ArrangementBounds.lean`, `ScriptRefinement.lean`, and `AxiomAudit.lean`.
- [`receipts/`](receipts/) — Deterministic offline receipts, Lean axiom inventory, live multi-process disclosure service audit, preregistered Core 31.1 `liveness-v3` (`90` trials), `whir_streaming_perf_v2.json`, and canonical `evidence_bundle.json`.
- [`paper/`](paper/) — Technical report ([`espressovm_paper.md`](paper/espressovm_paper.md), [`espressovm_paper.tex`](paper/espressovm_paper.tex), [`espressovm_paper.pdf`](paper/espressovm_paper.pdf)).
- [`history/`](history/) & [`manifests/`](manifests/) — Preserved EspressoVM-01..08 lineage (`patrickdugan/jurassic-bitcoin@c6cdc2d0`) and pinned dependency manifests.

## Quick Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm qualify --out receipts/espressovm09_qualification.json
PYTHONPATH=src python3 -m espressovm bitvm3-whir --out receipts/bitvm3_whir_study.json
PYTHONPATH=src python3 -m espressovm architectures --out receipts/architecture_comparison.json
PYTHONPATH=src python3 -m espressovm verify-lean --out receipts/lean_audit_receipt.json
```

See [`AGENTS.md`](AGENTS.md), [`HANDOFF.md`](HANDOFF.md), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for safety boundaries, attribution, and open proof obligations.
