# EspressoVM — Post-Quantum BitVM Settlement Under Stock Bitcoin Consensus

Research implementation, 69-theorem Lean 4.19.0 formal verification suite, and empirical settlement-safety & liveness evaluation of post-quantum BitVM settlement using Espresso PQSB authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy).

> **EspressoVM-11 Four-Axis Verdict:**
> 1. **Structural Compatibility:** `PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY` (`6/6` reduced wrappers fit `<= 3,600 B / <= 201 ops`; `19/19` Core 31.1 wrapper refinement controls; `0/40` published profiles fit directly).
> 2. **Measured Liveness:** `OBSERVED_UNDER_CONTENTION_WITH_TAIL_DEADLINE_CENSORING_NO_RELIABILITY_GUARANTEE` (live grouped-CUDA Core 31.1 confirmations at `L79/L80-eq`, alongside heavy-tail right-censoring and wide small-sample exact Clopper-Pearson 95% CIs).
> 3. **Conditional Settlement Safety:** `CONDITIONAL_ON_INCLUSION_MARGIN_ROLLBACK_FREE_QUORUM_AND_DESTINATION_BINDING` (69 Lean 4.19.0 theorems, `0 sorry`, `0 custom axioms`, encoding the `260,000 sat` Core 31.1 censorship failure as a machine-checked regression obligation).
> 4. **Cryptographic Assurance:** **`UNVERIFIED`** (`6/6` reduced dual-pool wrappers `UNVERIFIED`; `0/6` native PQ certificates granted).

## Architecture & Interfaces (`src/espressovm/`)

| Module | Interface Responsibility |
|---|---|
| `espressovm.policy` | Immutable funded settlement policy, transaction-graph commitments, domain separation, separate custody safety vs. legitimate completion scoring |
| `espressovm.authorization` | Exact secp256k1 classical per-query bounds $\alpha(A,D)$, strictly separate idealized QROM query-complexity envelopes, and reduced-pool signer work separating locally measured workstation rates from upstream extrapolations |
| `espressovm.disclosure` | Local SQLite reservation ledger + EspressoVM-11 `ReplicatedReservationAuthority` (`N`-replica, quorum-`Q` crash recovery, exact-byte recovery, partitions, rollback & split-brain negative controls separating global consistency from availability) |
| `espressovm.accounting` | Static Bitcoin Script byte/op/witness/vsize metering for all 20 published profiles, 1,388 wrapper frontier entries (616 feasible, 338 grouped-tag), and soft-fork comparators |
| `espressovm.semantics` | Exhaustive 65,793 `CScriptNum` encoding audit and fail-closed scope-bound refinement certificate verifier |
| `espressovm.regtest` | Network-isolated disposable Bitcoin Core 31.1 regtest runner (`-connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`): 12 semantic boundaries, 19 wrapper refinement controls, BitVM3+WHIR+L64 controls, EspressoVM-10 liveness/censorship (`20` trials), and EspressoVM-11 grouped-CUDA `liveness-v2` (`15` trials with clock/P-state/contention telemetry & exact Clopper-Pearson 95% CIs) |
| `espressovm.proof_system` | Pluggable `ProofVerifier` including `PinnedSpartanWhirVerifier` auditing real ExecuteMode (`whir_real_verifier_receipt.json`) AND end-to-end multi-round streaming `GarbleMode+EvaluateMode` (`whir_multiround_streaming_receipt.json`) against pinned `whir-bitvm@c2060240` (GPL-3.0-only, invoked externally), strictly separating off-chain verification from on-chain enforcement |
| `espressovm.architectures` | Comparative evaluation of monolithic `n=74`, decoupled recovery, segregated recovery custody, in-script multi-watcher P2WSH (plus Taproot NUMS ECDLP analysis), segregated watcher bounty vaults, and the separate minimal keyless-covenant soft-fork architecture (`stock_consensus_frontier_matrix`) |
| `espressovm.qualification` | EspressoVM-09/10/11 explicit assurance cases & 4-axis verdicts for all 6 reduced wrappers with PQ-RACE-compatible manifests |
| `espressovm.bundle` | Canonical SHA-256-pinned evidence bundle (`receipts/evidence_bundle.json`) for independent evaluation in `BitVMArena` |

## Formal Verification (`lean/EspressoVM/`)

Machine-checked in **Lean 4.19.0** (`lean/lean-toolchain`), zero Mathlib dependency, **12 modules, 69 audited theorems, 0 `sorry`, 0 custom axioms**:
- `Assumptions.lean`, `Policy.lean`, `Disclosure.lean`, `Provenance.lean`, `WrapperInterface.lean`, `StateMachine.lean`, `Certificate.lean` (38 foundational compositional theorems)
- `ArrangementBounds.lean` & `ScriptRefinement.lean` (19 EspressoVM-10 theorems: 8-position `422/224 n=74` conditional arrangement bounds & small-step altstack/4-byte `CScriptNum` refinement)
- **`ContestedInclusion.lean`** (6 EspressoVM-11 theorems: weakest sufficient assumptions `recoveryAvailable ∧ (watcherSolveLatency + inclusionDelay + reorgDepth < Δ_CSV) ∧ destinationBound`, 4 individual tightness counterexamples, and the exact `260,000 sat` Core 31.1 censorship regression obligation `regtest_260000_sat_censorship_regression`)
- **`ReplicatedDisclosure.lean`** (6 EspressoVM-11 theorems: pure pigeonhole `quorum_intersection`, `replicated_quorum_consistency`, `exact_byte_recovery_unique`, `partition_unavailability_preserves_consistency`, plus rollback and split-brain negative controls)
- `AxiomAudit.lean`: automated `#print axioms` audit over all 69 theorems (`receipts/lean_audit_receipt.json`)

## Technical Report

See [`paper/espressovm_paper.md`](paper/espressovm_paper.md), [`paper/espressovm_paper.tex`](paper/espressovm_paper.tex), and [`paper/espressovm_paper.pdf`](paper/espressovm_paper.pdf).

## Quickstart & Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm qualify
PYTHONPATH=src python3 -m espressovm bitvm3-whir
PYTHONPATH=src python3 -m espressovm architectures
PYTHONPATH=src python3 -m espressovm replicated-disclosure
PYTHONPATH=src python3 -m espressovm verify-lean
```
