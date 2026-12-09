# EspressoVM — Post-Quantum BitVM Settlement Under Stock Bitcoin Consensus

Research implementation, formal verification suite, and empirical feasibility evaluation of post-quantum BitVM settlement using Espresso PQSB authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy).

> **Qualification Status:** All six reduced dual-pool wrapper candidates remain **`UNVERIFIED`**. Arithmetic resource feasibility, static structure checks, and isolated regtest positive controls do **not** constitute cryptographic or quantum security qualification.

## Architecture & Interfaces (`src/espressovm/`)

| Module | Interface Responsibility |
|---|---|
| `espressovm.policy` | Immutable funded settlement policy, transaction-graph commitments, domain separation, separate custody safety vs. legitimate completion scoring |
| `espressovm.authorization` | Exact secp256k1 classical per-query bounds $\alpha(A,D)$, distinct analytical quantum QROM/Grover/HASH160 envelopes, reduced-pool signer work estimation |
| `espressovm.disclosure` | One-time PQSB disclosure lifecycle, durable local SQLite reservation stickiness, quarantine monotonicity, finite state-space verification & split-brain negative controls |
| `espressovm.accounting` | Static Bitcoin Script byte/op/witness/vsize metering for all 20 published profiles, 1,388 wrapper frontier entries (616 feasible, 338 grouped-tag), and soft-fork comparators |
| `espressovm.semantics` | Exhaustive 65,793 `CScriptNum` encoding audit and fail-closed scope-bound refinement certificate verifier |
| `espressovm.regtest` | Network-isolated disposable Bitcoin Core 31.1 regtest runner (`-connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`) for 12 semantic boundary controls and BitVM3 + WHIR + L64 lifecycle controls |
| `espressovm.proof_system` | Pluggable `ProofVerifier` abstraction (`Groth16BitVM2Comparator`, `WHIRGarbledBitVM3Verifier`) and Verifier-Zoo-grounded BitVM3 + WHIR resource/fee/deadline/lockup study |
| `espressovm.qualification` | EspressoVM-09 explicit assurance cases for all 6 reduced wrappers with PQ-RACE-compatible manifests |
| `espressovm.bundle` | Canonical SHA-256-pinned evidence bundle (`receipts/evidence_bundle.json`) for independent evaluation in `BitVMArena` |

## Formal Verification (`lean/EspressoVM/`)

Machine-checked in **Lean 4.19.0** (`lean/lean-toolchain`), zero Mathlib dependency, **38 audited theorems**, **0 `sorry`**, **0 custom axioms**:
- `Assumptions.lean`: explicit typed hypotheses for Bitcoin Core 31.1 consensus and cryptographic assumptions
- `Policy.lean`: conservation, dispute-window enforcement, and zero-diversion theorems
- `Disclosure.lean`: reservation stickiness, quarantine monotonicity, cross-extension permit agreement, and multi-domain isolation
- `Provenance.lean`: compositional stack selection, partition preservation, fixed-ROLL conservation, key-width boundary, and cleanstack witness counts
- `WrapperInterface.lean`: dual-pool altstack park/restore, branch-key isolation, BIP-143 sighash non-invariance, and conditional route conformance
- `StateMachine.lean`: immutable policy preservation across all settlement stages, custody-safety invariant, and constructive proof that custody safety does not imply legitimate completion
- `Certificate.lean`: fail-closed rejection theorems for script, policy, dependency, scope, `sorry`, and open-obligation mismatches
- `AxiomAudit.lean`: automated `#print axioms` audit over all 38 theorems

## Imported Research History (`history/` & `manifests/`)

Verbatim imports of `EspressoVM-01` through `EspressoVM-08` from `patrickdugan/jurassic-bitcoin@c6cdc2d0c8ae67547c4bc0e99cd1a7ca900b27ea` (draft PR #12, latest hosted run `48317018005`), indexed with SHA-256 and Git blob SHA-1 digests in `manifests/imported_inventory.json`. Pinned dependency revisions and upstream `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5` license exclusions are recorded in `manifests/dependencies.json` and `THIRD_PARTY_NOTICES.md`.

## Technical Report

See [`paper/espressovm_paper.md`](paper/espressovm_paper.md) (and LaTeX source [`paper/espressovm_paper.tex`](paper/espressovm_paper.tex)) for the full study: *EspressoVM: The Cost of Post-Quantum BitVM Settlement Under Unmodified Bitcoin Consensus*.

## Quickstart & Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm audit
PYTHONPATH=src python3 -m espressovm qualify
PYTHONPATH=src python3 -m espressovm bitvm3-whir
PYTHONPATH=src python3 -m espressovm verify-lean
```

Isolated Bitcoin Core 31.1 regtest controls (requires `BITCOIN_BIN` and a clean checkout of `EspressoSystems/PQSB` at `3580b122962cca4089b92ae11cbd0ab1791682c5`):

```sh
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src \
  python3 -m espressovm regtest boundaries --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src \
  python3 -m espressovm regtest bitvm3-whir --pqsb /path/to/PQSB
```
