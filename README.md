# EspressoVM — Post-Quantum BitVM Settlement Under Stock Bitcoin Consensus

Research implementation, formal verification suite, and empirical settlement-frontier evaluation of post-quantum BitVM settlement using Espresso PQSB authorization under **unmodified Bitcoin consensus** (Bitcoin Core v31.1, standard P2WSH relay policy).

> **EspressoVM-10 Settlement-Feasibility Verdict:** `CONDITIONALLY_FEASIBLE_AT_L80_EQ_GPU_ONLY_CRYPTOGRAPHICALLY_UNVERIFIED`  
> All six reduced dual-pool wrapper candidates remain **`UNVERIFIED`**. Arithmetic resource feasibility, conditional Lean arrangement lemmas, real off-chain Spartan-WHIR proof verification, and isolated regtest executions do **not** constitute concrete quantum or cryptographic qualification.

## Architecture & Interfaces (`src/espressovm/`)

| Module | Interface Responsibility |
|---|---|
| `espressovm.policy` | Immutable funded settlement policy, transaction-graph commitments, domain separation, separate custody safety vs. legitimate completion scoring |
| `espressovm.authorization` | Exact secp256k1 classical per-query bounds $\alpha(A,D)$, strictly separate idealized QROM query-complexity envelopes, and reduced-pool signer work separating locally measured workstation rates from upstream extrapolations |
| `espressovm.disclosure` | One-time PQSB disclosure lifecycle, durable local SQLite reservation stickiness, quarantine monotonicity, finite state-space verification & split-brain negative controls |
| `espressovm.accounting` | Static Bitcoin Script byte/op/witness/vsize metering for all 20 published profiles, 1,388 wrapper frontier entries (616 feasible, 338 grouped-tag), and soft-fork comparators |
| `espressovm.semantics` | Exhaustive 65,793 `CScriptNum` encoding audit and fail-closed scope-bound refinement certificate verifier |
| `espressovm.regtest` | Network-isolated disposable Bitcoin Core 31.1 regtest runner (`-connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`) for 12 semantic boundaries, 19 full-size dual-pool wrapper refinement controls, BitVM3+WHIR+L64 lifecycle controls, and the 20-trial measured liveness/deadline/censorship campaign |
| `espressovm.proof_system` | Pluggable `ProofVerifier` abstraction including `PinnedSpartanWhirVerifier` auditing actual generated Spartan-WHIR proof verification against `whir-bitvm@c2060240` (GPL-3.0-only, invoked externally), strictly separating off-chain execution from on-chain settlement enforcement |
| `espressovm.architectures` | Comparative evaluation of monolithic dual-pool wrappers, decoupled two-stage recovery, in-script multi-watcher P2WSH (plus Taproot NUMS ECDLP analysis), segregated watcher vaults, and soft-fork comparators |
| `espressovm.qualification` | EspressoVM-09/10 explicit assurance cases for all 6 reduced wrappers with PQ-RACE-compatible manifests and settlement-feasibility verdict |
| `espressovm.bundle` | Canonical SHA-256-pinned evidence bundle (`receipts/evidence_bundle.json`) for independent evaluation in `BitVMArena` |

## Formal Verification (`lean/EspressoVM/`)

Machine-checked in **Lean 4.19.0** (`lean/lean-toolchain`), zero Mathlib dependency, **10 modules, 57 audited theorems, 0 `sorry`, 0 custom axioms**:
- `Assumptions.lean`: explicit typed hypotheses for Bitcoin Core 31.1 consensus and cryptographic assumptions
- `Policy.lean`: conservation, dispute-window enforcement, and zero-diversion theorems
- `Disclosure.lean`: reservation stickiness, quarantine monotonicity, cross-extension permit agreement, and multi-domain isolation
- `Provenance.lean`: compositional stack selection, partition preservation, fixed-ROLL conservation, key-width boundary, and cleanstack witness counts
- `WrapperInterface.lean`: dual-pool altstack park/restore, branch-key isolation, BIP-143 sighash non-invariance, and conditional route conformance
- `StateMachine.lean`: immutable policy preservation across all settlement stages, custody-safety invariant, and constructive proof that custody safety does not imply legitimate completion
- `Certificate.lean`: fail-closed rejection theorems for script, policy, dependency, scope, `sorry`, and open-obligation mismatches
- `ArrangementBounds.lean`: exact 8-position (`422/224`) pool-removal bijections, distinctness/disjointness/length properties, forward-tag-hash invariance, conditional arrangement union bound, and kernel-checked `n=74` concrete witnesses
- `ScriptRefinement.lean`: 4-byte `CScriptNum` 5-byte rejection, negative-zero policy-vs-consensus separation, and small-step altstack preservation & dual-pool refinement
- `AxiomAudit.lean`: automated `#print axioms` audit over all 57 theorems (`receipts/lean_audit_receipt.json`)

## EspressoVM-10 Empirical Receipts (`receipts/`)

- `simulation_audit_receipt.json`: 3-seed pooled upstream `count.cc` (`180k` / `60k` draws), `0/104` parity mismatches vs. `p2wsh_tags.py`, `BEST=1 == BEST=0` zero recovery, and locally measured Ryzen AI 9 365 SHA-NI CPU + RTX 5080 Laptop GPU (`sm_120`) benchmarks strictly separated from upstream extrapolations.
- `core31_wrapper_refinement.json`: `19/19` isolated Bitcoin Core 31.1 full-size dual-pool wrapper controls (`3,573 B / 195 ops` reserve, `3,578 B / 199 ops` assertion; `10` positive spends, `8` negative rejections, `1` SegWit v0 `MINIMALIF` policy-vs-consensus divergence).
- `core31_liveness_campaign.json`: `20` isolated Bitcoin Core 31.1 trials (`9/9` published standalone `L64/L72/L80` confirmed; `4/4` reduced `assertion_422_n74` confirmed at `L64-eq/L72-eq`; `5` measured `DEADLINE_FAILURE` runs; `2` live 6-block censorship controls including measured `260,000 sat` custody loss under disprove censorship).
- `whir_real_verifier_receipt.json`: actual generated Spartan-WHIR proof verification against pinned `whir-bitvm@c2060240` (`52.01M` nonfree / `793.56 MiB` / `85.14 s` streaming garble+eval / `18/18` mutations rejected; `224.66M` nonfree / `3.35 GiB` implied / `224.52 s` execute / `7/7` mutations rejected; `1.17 GiB` peak RSS).
- `architecture_comparison.json`, `espressovm09_qualification.json`, `bitvm3_whir_study.json`, `evidence_bundle.json`.

## Technical Report

See [`paper/espressovm_paper.md`](paper/espressovm_paper.md), [`paper/espressovm_paper.tex`](paper/espressovm_paper.tex), and [`paper/espressovm_paper.pdf`](paper/espressovm_paper.pdf): *EspressoVM: The Cost of Post-Quantum BitVM Settlement Under Unmodified Bitcoin Consensus*.

## Quickstart & Verification

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m espressovm audit
PYTHONPATH=src python3 -m espressovm qualify
PYTHONPATH=src python3 -m espressovm bitvm3-whir
PYTHONPATH=src python3 -m espressovm architectures
PYTHONPATH=src python3 -m espressovm verify-lean
```

Isolated Bitcoin Core 31.1 regtest controls (requires `BITCOIN_BIN` and clean `EspressoSystems/PQSB@3580b122962cca4089b92ae11cbd0ab1791682c5`):

```sh
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest boundaries --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest wrapper-refinement --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest bitvm3-whir --pqsb /path/to/PQSB
BITCOIN_BIN=/path/to/bitcoin-31.1/bin PYTHONPATH=src python3 -m espressovm regtest liveness --pqsb /path/to/PQSB
```
