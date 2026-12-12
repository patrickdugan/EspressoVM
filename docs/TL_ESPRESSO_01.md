# TL-ESPRESSO-01: Espresso Vaults Integration for UTXORef and TradeLayer

**Status: research-only, UNVERIFIED, not production-qualified (`production_qualified: false`, `post_quantum_certified: false`, `public_signet_broadcast_approved: false`, `full_tradelayer_economic_validity_proved: false`, `covenant_cross_input_binding_enforced: false`).**

## 1. Reused `espresso-vaults/v1` Interface

This integration extends the `espresso-vaults/v1` profile catalog (`src/espressovm/pqsb_interface.py`) and read-only Bitcoin Signet configuration (`SignetReadOnlyConfig`, `build_signet_readonly_config()` in `src/espressovm/tradelayer_vaults.py`) to UTXORef V2 (`utxoref_taproot_v2`, `utxoref_espresso_pqsb_v1`) and TradeLayer (`tl-espresso-rpc/v1`).

## 2. Section 3 Multisignature Compatibility Study (Bitcoin Core v31.1.0 Regtest, `-acceptnonstdtxn=0`)

Public scrubbed receipt: `receipts/tl_espresso_multisig_study.json` (8/8 live regtest controls PASS).

| Control / Construction | Script Bytes | Counted Ops | Witness Stack | Tx vSize | Signing Latency | Core 31.1 `-acceptnonstdtxn=0` | Enforced By |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| Baseline P2WSH `2-of-3` + CSV recovery | `146 B` | `10` | `4` | `157 vB` (`138 vB` CSV) | `0.016 s` | **PASS** (relay + block; early CSV rejected `non-BIP68-final`) | Bitcoin script |
| Published PQSB L64 + 1 guardian `OP_CHECKSIG` inline | `2,721 B` | **`202`** (`> 201`) | `45` | — | `1.531 s` (`2,699` trials) | **REJECTED** (mempool & block: `Operation limit exceeded`) | Consensus op limit |
| Unmodified dual-pool reserve wrapper + inline `2-of-3` | **`3,679 B`** (`> 3,600 B`) | `200` | `49` | — | — | **REJECTED** (`bad-witness-nonstandard`) | Standardness limit |
| Inline reduced `n=74` + `2-of-3` classical (T=59 control) | `1,946 B` | `187` | `47` | `1,032 vB` | `0.219 s` (`484` trials; ~68.2x penalty at L80) | **PASS** (BIP-143 locktime mutation rejected; no PQ recovery; 15-guardian exceeds `201 ops`) | Bitcoin script (classical guardians only) |
| Unmodified EspressoVM dual-pool reserve (`224/n=74`) | `3,573 B` | `195` | `47` | `1,419 vB` | `0.031 s` (`369` trials, T=59) | **PASS** | Bitcoin script |
| **Separated domains: PQSB L64 input 0 + `2-of-3` guardian input 1** | `2,686 B` + `105 B` | `201` + `4` | `44` + `4` | **`1,316 vB`** | `0.969 s` (`2,743` trials) + `0.000 s` | **PASS** (relay + block) | Per-input Bitcoin script; **cross-input binding external** |
| Covenant gap negative control (unilateral PQSB spend omitting guardian input) | `2,686 B` | `201` | `44` | `1,180 vB` | `0.110 s` (`314` trials) | **ACCEPTED & MINED** without guardian input | Proves stock Bitcoin lacks cross-input covenant |

### Custody Decision & One-Time PQSB Implications

1. **Retain existing UTXORef V2 Taproot custody (`utxoref-taproot-v2`) as default**; add opt-in Bitcoin-only separated-domain profile `utxoref-espresso-pqsb-v1` alongside it.
2. **One-time PQSB discipline**:
   - Exact rebroadcast of the identical signed transaction after crash or reorg is idempotent and allowed.
   - Standard RBF (mutating outputs/fee and re-signing the same PQSB input) is **forbidden**; fee bumping must use CPFP or recovery.
   - Conflicting `proposal_digest` requests on an already-reserved PQSB pool trigger durable quarantine across restarts.
   - Residual reserve rollovers MUST pay to a fresh, disjoint PQSB commitment pool.
3. **Single PQSB input per transaction (`SIGHASH_ALL` grinding boundary)**:
   - Because BIP-143 `SIGHASH_ALL` commits to global `hashSequence` and `nLockTime`, spending `k > 1` independent PQSB inputs in a single transaction multiplies locktime grinding exponentially.
   - Multi-participant deposits are therefore batched via separated `2-of-3` guardian intake inputs (or an intake sweep) alongside a single PQSB L64 vault input, consolidating residual reserves into one fresh PQSB L64 UTXO per epoch.

## 3. Integrated 3-Participant, 2-Epoch Isolated Regtest Demonstration

Public scrubbed receipt: `receipts/tl_espresso_regtest_demo.json`.

- Exercises live stock Bitcoin Core v31.1.0 (`-regtest -connect=0 -networkactive=0 -dnsseed=0 -listen=0 -acceptnonstdtxn=0`), live authenticated TradeLayer Espresso RPC (`tl-espresso-rpc/v1`, Rust WAL engine), external `ExternalEspressoCoAuthProvider` (keys strictly external, `DurableSQLiteLedger`), UTXORef V2 (`utxoref_v2_espresso_statement.js`), EspressoVM `WHIRGarbledBitVM3Verifier`, and compiled `zk-rusto-no-bitcoino` `verify_p2wsh_settlement`.
- Covers 3 participants (`alice` 500,000 + `bob` 400,000 + `carol` 300,000 = `1,200,000` sats), collateral reserve/release, balance updates, Epoch 1 (`300,000` payouts + `2,500` fee + `897,500` fresh PQSB L64 residual), true RPC server + SQLite restart recovery, Epoch 2 (`450,000` payouts + `2,500` fee + `445,000` fresh PQSB L64 residual), forced `invalidateblock` chain reorg, sticky conflict rejection during reorg, exact rebroadcast/remine, and final exact conservation `1,200,000 == 750,000 + 5,000 + 445,000` matching live regtest `gettxout`.
- Verifies bit-for-bit identical UTXORef V2 `outputVectorHashV2` across `UTXO-Ref` (Node.js), `TradeLayer-Rust` (Rust), and `zk-rusto-no-bitcoino` (Rust `bitcoin 0.32.102`).

## 4. Persistent Signet Preparation (Read-Only Pending Scope Revision)

Public scrubbed receipt: `receipts/tl_espresso_signet_readonly_config.json`.

- Uses the identical `espresso-vaults-signet-readonly-config/v1` standard-policy requirements as `SHZ-ESPRESSO-01` (`signet=1`, `disablewallet=1`, `txindex=1`, `acceptnonstdtxn=0`, `broadcast_allowed=False`, `risc0_testnet4_usable_for_signet=False`).
- Offline Bitcoin Core v31.1.0 Signet preflight confirmed BIP-325 Signet genesis `00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6` with `connections=0` and `networkactive=false`.
- Public Signet transaction creation, signing, and broadcast remain blocked (`SIGNET_BROADCAST_BLOCKED`) pending explicit repository scope approval.

## 5. Remaining Blockers (Qualification Flags Strictly `false`)

1. **No stock Bitcoin cross-input covenant**: Unilateral PQSB spend without the separated guardian input is consensus-valid; cross-input co-authorization depends on external provider honesty and operational key separation.
2. **Post-quantum security UNVERIFIED**: Concrete QROM soundness for PQSB L64/L80 and complete garbled Flock compiler availability remain open (`BLOCKED_COMPILER_UNAVAILABLE`).
3. **Full TradeLayer economic validity separate**: UTXORef conformance binds the epoch statement within its declared relation only; `tradelayer_economic_validity_verified` stays `false` until authenticated ledger state-transition proofs cover the full history.
4. **Public Signet scope gate**: Active public Signet execution remains gated on explicit `EspressoVM/AGENTS.md` scope revision.
