# EspressoVM Handoff

## Completed Tranches (EspressoVM-09 Standalone Architecture)

- **Branch:** `research/espressovm-09-architecture-20261209`
- **Imported lineage:** Verbatim EspressoVM-01 through EspressoVM-08 from `patrickdugan/jurassic-bitcoin@c6cdc2d0c8ae67547c4bc0e99cd1a7ca900b27ea` (44 files, SHA-256 & Git blob SHA-1 indexed in `manifests/imported_inventory.json`), all independently replayed locally.
- **Standalone package (`src/espressovm/`):** Implemented all 7 architectural interfaces (`policy`, `authorization`, `disclosure`, `accounting`, `semantics`, `regtest`, `proof_system`), plus `qualification`, `bundle`, and `cli`. 16/16 unit tests passing.
- **EspressoVM-09 qualification:** Constructed explicit assurance cases and PQ-RACE-compatible manifests for all 6 reduced dual-pool wrappers (`receipts/espressovm09_qualification.json`). Executed 10k–20k draw simulations (`tools/sim_kept.rs`, cross-checked 100% against pinned upstream `PQSB@3580b122`) revealing a **52.6×–2,292.6×** compounding reduced-pool signing work penalty (`kept` collapses from `18.36%` to `1.43%` on `assertion_reduced_424_n48`). All 6 wrappers strictly retain `UNVERIFIED` status with five documented mathematical obstacles.
- **Lean 4.19.0 formal verification (`lean/EspressoVM/`):** Extended to 8 compositional modules (`Assumptions`, `Policy`, `Disclosure`, `Provenance`, `WrapperInterface`, `StateMachine`, `Certificate`, `AxiomAudit`), **38 audited theorems**, **0 `sorry`**, **0 custom axioms** (`receipts/lean_audit_receipt.json`).
- **BitVM3 + WHIR integration & Core 31.1 regtest:** Grounded off-chain garbled WHIR verifier costs in pinned BitVMArena `ZOO-GARBLING-01` measurements (`17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c`, run `48227378334`). Executed both isolated Bitcoin Core 31.1 regtest suites: 12/12 semantic boundary controls (`receipts/core31_boundary_receipt.json`) and BitVM3 + WHIR + L64 honest/reorg + disprove/recovery lifecycle (`receipts/core31_bitvm3_integration.json`). Identified the stock-consensus **permissionless-disprove vs. covenant-binding dilemma**.
- **Research report:** Published `paper/espressovm_paper.md` and `paper/espressovm_paper.tex`.

## Next Falsifiable Research Question (EspressoVM-10)

> **RQ-10:** Can a machine-checked Lean 4.19.0 proof generalize upstream `MultiPins113.lean`'s `relaxed_alpha_tagged` arrangement bound to reduced pools (`n=74` for `422`/`224`, `n=56`/`48` for `424`) AND pair it with a formal small-step Bitcoin Script numeric/altstack semantics (closing the 4 measured `qsb2/model.py` vs. Core 31.1 5-byte operand divergences), OR does a decoupled multi-watcher / threshold-recovery architecture outperform monolithic dual-pool wrappers in both signing latency and disclosure safety under stock consensus?

### Acceptance Criteria for EspressoVM-10
1. Machine-checked Lean 4.19.0 arrangement bound for at least one reduced dual-pool geometry (`n=74, 422`), zero `sorryAx`.
2. Small-step Bitcoin Script interpreter fragment in Lean covering `OP_IF`/`ELSE`/`ENDIF`, `OP_TOALTSTACK`/`FROMALTSTACK`, 4-byte `CScriptNum`, `OP_PICK`/`ROLL`, and `OP_CHECKSIGVERIFY` width exclusion, differentially validated against Core 31.1.
3. Concrete QROM analysis over 24-block and 144-block dispute windows separating single-spend from shared-recovery-pool multi-disclosure advantage.
4. Independent re-qualification of the updated pinned bundle in `BitVMArena` (`research/espressovm-track-20261209`).
