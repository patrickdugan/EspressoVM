# SHZ-ESPRESSO-01 — Espresso Vaults (`espresso-vaults/v1`), BIP-325 Signet Causal BitVM Dispute & SatsHedgeZero Integration

> **Qualification Status:** `security_qualification = "UNVERIFIED"`, `release_qualified = false`.
> **Signet Scope Policy ([`docs/SIGNET_SCOPE_POLICY.md`](../../docs/SIGNET_SCOPE_POLICY.md)):**
> - **Isolated BIP-325 Custom Signet (`-signet -signetchallenge=51 -connect=0 -networkactive=0 -acceptnonstdtxn=0`):** Authorized for owned synthetic execution & live causal BitVM dispute testing (`tb1q...`, `0xecc7daa2`, real `0x1e0377ae` PoW).
> - **Public Default Signet Observation:** Authorized strictly read-only (`broadcast_allowed: false`, `disablewallet=1`) for header & BIP-325 coinbase STARK proving (`pq-signet01`).
> - **Public Default Signet / Mainnet Broadcast:** Strictly forbidden (`public_broadcast_allowed: false`).

## 1. Selected Pinned Revisions

| Component | Repository | Pinned Commit | License / Boundary |
|---|---|---|---|
| **EspressoVM base** | `patrickdugan/EspressoVM` | `8b91b9890db2cd48de1bb894768df751f238449f` | MIT (`research/pqgc05` `9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e`) |
| **SatsHedgeZero base** | `patrickdugan/SatsHedgeZero` | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` | MIT |
| **Rust sidecar (`pq-signet01`)** | `patrickdugan/zk-rusto-no-bitcoino` | `0ef5d7928f4c0218a428a522a88c531a1676bd36` | Dedicated `SGZK\x01` BIP-325 Signet RISC Zero 3.1.0 STARK profile (`PR #94`) |
| **Upstream Espresso PQSB** | `EspressoSystems/PQSB` | `3580b122962cca4089b92ae11cbd0ab1791682c5` | MIT core `qsb2/` ONLY (`Paper/` and 7 explorer files strictly excluded) |
| **Flock prover/verifier** | `succinctlabs/flock` | `d5050a6baaccec3270c0609dd74c9f8d75dd5f24` | Compiled on hosted Linux (`ubuntu-latest`) |
| **Garbled SNARK Verifier (GSV)** | `patrickdugan/garbled-snark-verifier` | `af374b4a5bb5a805ecaea749c61ff446986e8f10` | Real `GarbleMode` + separate-process `EvaluateMode` (`PQGC-06` Milestone A) |
| **Bitcoin Core** | Stock Bitcoin Core `v31.1.0` | Linux SHA-256 `986e63b3...` / Win64 `f79eeb94...` | Stock consensus, `-acceptnonstdtxn=0` |

## 2. Discharged Obligations & Architectural Components

### A. Reusable Espresso Vaults Interface (`espresso-vaults/v1`)
Implemented in [`src/espressovm/vaults.py`](../../src/espressovm/vaults.py), [`src/espressovm/pqsb_interface.py`](../../src/espressovm/pqsb_interface.py), and [`src/espressovm/settlement_proof.py`](../../src/espressovm/settlement_proof.py), with byte-for-byte cross-repo Rust parity in `SatsHedgeZero/crates/shz-espresso-vault`:
- Exact SHZ integer inverse BTC/USD payoff (`$100` `2x Long / 1x Short` @ `$100k -> $110k` $\Rightarrow$ `59,091` Long / `90,909` Short, `0` protocol fee).
- Exact satoshi conservation across funding, PQSB L64 2-output epoch split + fresh rollover P2WSH (`135,909` sats), and terminal settlement (`59,091 + 135,909 + 2,500 + 2,500 = 200,000` sats).
- SQLite restart durability & Core 31.1 `invalidateblock`/`reconsiderblock` reorg recovery preserving sticky one-time reservations.

### B. Live Stock Core 31.1 BIP-325 Signet Causal BitVM Dispute (`run_signet_dispute.py`)
Replaces the wallet-only comparator with a funded causal BitVM Assertion P2WSH executed live on isolated BIP-325 Signet (`-signet -signetchallenge=51 -acceptnonstdtxn=0`, official genesis `00000008819873e9...`, `tb1q...`, BIP-325 `0xecc7daa2`, `118` real `0x1e0377ae` PoW blocks via `signet_grind.rs`):
```text
OP_IF
    OP_SHA256 <H_reject> OP_EQUALVERIFY <pk_challenger> OP_CHECKSIG
OP_ELSE
    <6> OP_CHECKSEQUENCEVERIFY OP_DROP <pk_asserter> OP_CHECKSIG
OP_ENDIF
```
- **Causal GSV Label Handover (`gsv_authority_gym.rs` @ `GSV@af374b4a`):** Real `GarbleMode` + separate-process `EvaluateMode` over the 63-AND `shz_eq64` settlement equality circuit supplies `H_reject = SHA256(label_reject)` and the evaluator's output wire label directly into `run_signet_dispute.py`.
- **Branch A (Honest `59,091 == 59,091`):** Evaluator emits ONLY `label_accept` $\to$ wrong-preimage slash rejected (`OP_EQUALVERIFY`) $\to$ premature CSV(6) rejected (`non-BIP68-final`) $\to$ non-standard bare script probe rejected (`scriptpubkey`) $\to$ Honest CSV(6) Release mined at depth 6 (`129 vB`, `516 WU`, `111 B` witnessScript, `9/201` ops) $\to$ Signet restart durable + `invalidateblock`/`reconsiderblock` reorg verified.
- **Branch B (Dishonest `59,092 != 59,091`):** Garbler-alone setup slash (knows `label_reject`, lacks `sk_challenger`) **REJECTED** by Core 31.1 (`Signature must be zero for failed CHECK(MULTI)SIG operation`) $\to$ Challenger combines evaluator-derived `label_reject` + `sk_challenger` to mine the Causal Disprove Slash tx at depth 1 (`134 vB`, `534 WU`, `< 6` blocks) $\to$ Asserter's delayed CSV(6) release **REJECTED** (`missing-inputs`).
- Status: `BITVM_CAUSAL_DISPUTE_EXECUTED_SIGNET_STAGING` (`custody_authorized = false`, `UNVERIFIED`).

### C. PQGC-06 Milestones A & B (`gsv_authority_gym.rs`, `flock_boundary.rs`)
- **Milestone A (Real-GSV Output Authority Gym, `receipts/gsv_authority_gym_receipt.json`):** Hosted Linux `--locked` run [`49148596586`](https://github.com/patrickdugan/EspressoVM/actions/runs/49148596586) executes all 7 cases against `GSV@af374b4a`: `4/4` honest `and2` truth table, `2/2` pre-HMAC swapped output attacks (HMAC passes, semantic oracle rejects), `or2_wrong_fn` vs `and2` identical-profile (`1` AND / `16 B`) substitution counterexample preserved, `63`-AND `shz_eq64` honest & dishonest sessions, complete branch-witness role knowledge table (`hash_only` failing construction vs `hash_and_challenger_checksig` staging), and durable controller replay / crash / software-only rollback counterexample vs simulated monotonic counter.
- **Milestone B (Separate-Process Authoritative Flock Boundary, `receipts/flock_boundary_receipt.json`):** Hosted Linux `--locked` run [`49148596586`](https://github.com/patrickdugan/EspressoVM/actions/runs/49148596586) enforces strict bounded `FM06` wire framing (`167,360 B` frame, `30` rows, `circuit_digest = f42aa1d23be87bcfa3bcf8e77fb46af64492f97645b7f6241976a8a78fd840b4`, `prove_ms = 1389`, `verify_ms = 967`, reusing `research/pqgc06/math/decode.rs`, max `336 KiB`, zero wire size hints), `15/15` malformed parser negative controls (`parser_rejected` exit `2` separated from `crypto_rejected` exit `3`), the inferred **dual-copy outpoint substitution attack** (`public[23]` & `public[28]` mutated simultaneously: raw relation accepts peer record, authoritative verifier derives expected record and REJECTS), `3/3` semantic negatives, and `5/5` numeric boundary controls.

### D. Formal Lean 4.19.0 Qualification (`6/6` Wrappers + QROM Exposure Theorem)
- Extended `lean/EspressoVM/ArrangementBounds.lean` with full 9-position `424` proofs (`reserve_reduced_424_n56`, `assertion_reduced_424_n48`) completing **6/6** reduced P2WSH wrappers in Lean 4.19.0 (`0 sorryAx`, `0 custom axioms`, hosted CI green on [`49148596572`](https://github.com/patrickdugan/EspressoVM/actions/runs/49148596572)).
- Added `lean/EspressoVM/QromExposureBounds.lean` proving why `<= 86`-bit classical layouts (`L79`/`L80`/`L85`) are bounded by `<= 43`-bit idealized QROM security (`2^k <= (2 * 2^43 + 1)^2`), formally justifying why all 6 reduced configurations MUST retain `UNVERIFIED` against 128-bit NIST-L1 PQ security.

### E. Dedicated Signet RISC Zero 3.1.0 STARK Profile (`pq-signet01`, `SGZK\x01`, `receipts/pq_signet01_stark_receipt.json`)
- Built and verified on hosted Linux (`ubuntu-24.04`, `dev_mode = false`, `groth16_wrapper = false`) in `patrickdugan/zk-rusto-no-bitcoino@0ef5d792` (`PR #94`, runs [`49141398817`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/49141398817) & [`49142750676`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/49142750676)) with deterministic `image_id = bf27675e29cab7db5ec8bc024666ca12f6619fa2e0694aac2508df9138562e19`:
  - `signet_genesis` (`0..4`, `150 B` `SGZK\x01\x00`): `568,166 B` Poseidon2 composite STARK, `65,536` cycles, `24.43 s`, `3/3` verify controls passed.
  - `signet_tip` (`#334997..#335009` + BIP-325 `#335008` stripped coinbase `0xecc7daa2`, `218 B` `SGZK\x01\x01`): `628,399 B` Poseidon2 composite STARK, `131,072` cycles, `49.74 s`, `3/3` verify controls passed.
  - `testnet4_genesis_rejected_control = true`, audited fail-closed by `verify_pinned_signet_stark_receipt`.

## 3. Reproducible Commands

```bash
# 1. Disk capacity preflight + EspressoVM vaults & PQGC unit tests
PYTHONPATH=src:. python3 research/pqgc06/resource_preflight.py .
PYTHONPATH=src:. python3 -m unittest discover -s tests -p 'test_vaults.py' -v

# 2. Live Stock Bitcoin Core 31.1 BIP-325 Signet causal BitVM dispute harness
PYTHONPATH=src:. python3 research/shz_espresso_01/run_signet_dispute.py \
  --pqsb /path/to/PQSB \
  --out-dir /tmp/signet_dispute_out

# 3. Verify public reproduction bundle SHA-256 integrity & fail-closed receipt invariants
PYTHONPATH=src:. python3 research/shz_espresso_01/bundle.py verify
```

## 4. Remaining Fundamental / Governance Boundaries (Honest Scope)

1. **Malicious-garbler soundness:** The staging Signet causal dispute relies on honest single-garbling setup + Challenger co-signature liveness; full malicious-garbler cut-and-choose / distributed-setup soundness remains open.
2. **Complete garbled Flock compiler (`PQGC-06-C`):** End-to-end garbled lowering of the `pqgc05` Fast 13-lane / 19-gather Flock verifier remains open (`BLOCKED_COMPILER_UNAVAILABLE`).
3. **128-bit NIST-L1 QROM security:** Mathematically impossible for the 6 reduced stock-consensus wrappers (`QromExposureBounds.lean`, `<= 43`-bit idealized QROM ceiling), so all 6 retain `security_qualification = "UNVERIFIED"` and `release_qualified = false`.
4. **Public Signet / Mainnet broadcast:** Disabled by policy (`public_broadcast_allowed = false`); public Signet remains read-only observation only.
