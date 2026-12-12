# SHZ-ESPRESSO-01 — Espresso Vaults (`espresso-vaults/v1`) & SatsHedgeZero Integration

> **Qualification Status:** `security_qualification = "UNVERIFIED"`, `release_qualified = false`.
> **Signet Scope Gate:** Bitcoin Signet configuration is **strictly read-only** (`broadcast_allowed: false`, `disablewallet=1`) pending formal approval revising EspressoVM's regtest-only execution scope in [`AGENTS.md`](../../AGENTS.md).

## 1. Selected Pinned Revisions

| Component | Repository | Pinned Commit | License / Boundary |
|---|---|---|---|
| **EspressoVM base** | `patrickdugan/EspressoVM` | `8b91b9890db2cd48de1bb894768df751f238449f` | MIT (`research/pqgc05` `9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e`) |
| **SatsHedgeZero base** | `patrickdugan/SatsHedgeZero` | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` | MIT |
| **Rust sidecar (read-only ref)** | `patrickdugan/zk-rusto-no-bitcoino` | `b899bbfabced1707812c2cf5cf73888aeee963e8` | `d21455cb3333` PQ-Testnet4 + `pq-stark02` header continuity |
| **Upstream Espresso PQSB** | `EspressoSystems/PQSB` | `3580b122962cca4089b92ae11cbd0ab1791682c5` | MIT core `qsb2/` ONLY (`Paper/` and 7 explorer files strictly excluded) |
| **Flock prover/verifier** | `succinctlabs/flock` | `d5050a6baaccec3270c0609dd74c9f8d75dd5f24` | Compiled on hosted Linux (`ubuntu-latest`) |
| **Bitcoin Core** | Stock Bitcoin Core `v31.1.0` | Linux SHA-256 `986e63b3...` / Win64 `f79eeb94...` | Stock consensus, `-acceptnonstdtxn=0` |

## 2. Reusable Espresso Vaults Interface (`espresso-vaults/v1`)

Implemented in [`src/espressovm/vaults.py`](../../src/espressovm/vaults.py), [`src/espressovm/pqsb_interface.py`](../../src/espressovm/pqsb_interface.py), and [`src/espressovm/settlement_proof.py`](../../src/espressovm/settlement_proof.py), with cross-repo Rust parity in `SatsHedgeZero/crates/shz-espresso-vault`:

1. Vault registration & immutable policy identification (`network`, `custody_profile`, `funding_outpoint`, `policy_version`, `policy_digest`).
2. Confirmed deposit observation (`gettxout` verification).
3. Available & reserved collateral accounting with exact satoshi conservation (`0` protocol fee).
4. Settlement epoch identification & SHZ exact integer inverse payoff (`$100` BTC/USD `2x Long / 1x Short` @ `$100k -> $110k` $\Rightarrow$ `59,091` Long / `90,909` Short).
5. Withdrawal request preparation with sticky pre-disclosure one-time PQSB reservation & fresh rollover P2WSH enforcement.
6. Pluggable typed proof verification (`shz-espresso-settlement-statement/v1`) consuming real external verifier results — **never hardcoded**.
7. Strict separation between off-chain proof acceptance (`offchain_verification_only: true`) and custody authorization (`custody_authorized: false`, `BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED`).
8. Confirmed settlement byte-hash reconciliation & exact rollover UTXO audit (`59,091 + 135,909 + 2,500 + 2,500 = 200,000` sats).
9. SQLite restart durability & Core 31.1 `invalidateblock`/`reconsiderblock` reorg recovery preserving sticky one-time reservations.

## 3. PQSB One-Time Semantics vs. SHZ Taproot/DLC

- **PQSB (`qsb2/p2wsh_tags.py` `TagLock`)** uses SegWit v0 P2WSH `OP_CODESEPARATOR` + BIP-143 ECDSA DER-length predicates + `nLockTime`/`nSequence` grinding over a strictly single-use commitment pool (`201/201` ops standalone `L64`/`L80`, `195-199/201` ops reduced `422-n74` wrappers).
- **Cannot drop into Taproot/MuSig2/BIP-340 adaptors** (fixed 64B Schnorr signatures lack DER-length gates, pre-signed DLC CETs fix `nLockTime`/`nSequence`, and `0`–`2` spare ops preclude embedded multisig or BitVM state checks).
- **Partial withdrawals** MUST route remaining collateral to a **fresh rollover P2WSH domain** (`135,909` sats) and use **CPFP** (never RBF) so the single-use pool never signs two distinct BIP-143 digests.
- **Conventional SHZ Taproot/DLC (`shz_taproot_dlc_p2tr_v0`)** is preserved intact as a separate compatibility profile (`5120b9e8d1bb16d684e2d08709a501a31c4a88f8bba4f6ae3cf4d1d1c9e891cf164d`).

## 4. Proof Backend Matrix

| Backend | Status | Statement Binding | Custody Authorization |
|---|---|---|---|
| **Native Flock Circuit-Mode (`pqgc05`, `flock@d5050a6b`)** | **LIVE VERIFIED (hosted Linux)** — see `receipts/canonical_native_flock_receipt.json` | Circuit `8201823c...`, `public_192b` `23226458...`, `3/3` tampered inputs rejected | `false` (off-chain only) |
| **W5 Spartan-WHIR Garbled** | Compatible 20-bit profile (`61,591 < 2^20`, spec `a7ded230...`) | 80-bit research parameter setting; 5.35 GB hosted session | `false` |
| **Complete Garbled Flock** | `BLOCKED_COMPILER_UNAVAILABLE` | `pqgc05` Fast 13-lane/19-gather compiler unavailable | `false` |
| **RISC Zero Public Bitcoin State** | `BLOCKED_NETWORK_PROFILE_MISSING` on Signet | Historical Testnet4 windows (`0..4`, `3980..3992`) explicitly rejected for Signet | `false` |

## 5. Standard Bitcoin Core 31.1 Compatibility Summary

Full report: [`receipts/STANDARD_BITCOIN_COMPATIBILITY.md`](receipts/STANDARD_BITCOIN_COMPATIBILITY.md).

All indispensable transactions passed stock Bitcoin Core `31.1.0` with `-acceptnonstdtxn=0` (and a non-standard script probe was rejected with `scriptpubkey`):
- `1_espresso_vault_funding_p2wsh`: `657 WU` (`165 vB`), standard relay `PASS`
- `2_espresso_epoch_split_and_rollover_p2wsh` (`L64` live solved in `3.344 s`, `model.run = true`): `4,891 WU` (`1,223 vB`), `2,686 B` witnessScript, `201/201` ops, `45` items, max item `72 B`, fee `2,500` sats, standard relay `PASS`, mined on Core 31.1
- `3_terminal_withdrawal_wallet_bip68_comparator` (`CSV(6)`): `437 WU` (`110 vB`), fee `2,500` sats, premature rejected (`non-BIP68-final`), mature confirmed at `+6`, duplicate rejected, restart + reorg verified (**wallet comparator ONLY — not proof-conditioned custody**)
- `4a/4b_espresso_reduced_wrapper_{reserve,assertion}_422_n74`: `3,573 B` (`195 ops`, `1,428 vB`) & `3,578 B` (`199 ops`, `1,429 vB`), wrong disprove preimage rejected on Core 31.1 (`UNVERIFIED`)
- `5_shz_conventional_taproot_dlc_p2tr_v0`: `616 WU` (`154 vB`), confirmed on Core 31.1 regtest

## 6. Reproducible Execution

```bash
# 1. Disk capacity preflight + unit & vaults tests
PYTHONPATH=src:. python3 research/pqgc06/resource_preflight.py .
PYTHONPATH=src:. python3 -m unittest discover -s tests -p 'test_vaults.py' -v

# 2. Isolated Bitcoin Core 31.1 regtest + Signet read-only dry-run (with pinned PQSB@3580b122)
PYTHONPATH=src:. python3 research/shz_espresso_01/run_demo.py \
  --pqsb /path/to/PQSB \
  --flock-receipt research/shz_espresso_01/receipts/canonical_native_flock_receipt.json

# 3. Verify public reproduction bundle SHA-256 integrity
PYTHONPATH=src:. python3 research/shz_espresso_01/bundle.py verify
```

Hosted Linux native Flock CI workflow: [`.github/workflows/shz-espresso-01.yml`](../../.github/workflows/shz-espresso-01.yml) — verified live in run [`48998639944`](https://github.com/patrickdugan/EspressoVM/actions/runs/48998639944) (job `150709764705`: canonical & live regtest native Flock `VERIFIED_LIVE`, `163,207 B` proof, `3/3` tampered controls rejected, Core 31.1 `L64` solve `0.61 s`, `controls_all_true = true`, `authorization_status = BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED`, `custody_authorized = false`).

## 7. Remaining Open Proof & Custody Obligations

1. **BitVM on-chain enforcement:** Off-chain native Flock verification does not yet gate Bitcoin Script custody authorization; closing this requires either a complete garbled Flock compiler or an audited post-quantum garbled verifier bound to funded BitVM challenge/disprove scripts.
2. **Reduced wrapper cryptographic qualification:** All six reduced P2WSH candidates (including `422-n74`) remain `UNVERIFIED` pending arrangement-bound classical & QROM security proofs.
3. **Signet scope approval & continuous Signet state proofs:** Public Signet broadcasts require explicit revision of `EspressoVM/AGENTS.md` plus a Signet-specific header-continuity proof profile (distinct from Testnet4 RISC Zero windows).
