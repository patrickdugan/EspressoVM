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

## 5. Phase 2: Miner-Direct Inclusion (P2Pool v2 + Cooperating Miners) & Live 4-Node BIP-325 Signet Integration

Public scrubbed receipts:
- `receipts/tl_espresso_signet_miner_direct_demo.json` (live 4-node Bitcoin Core v31.1.0 custom BIP-325 Signet run, `chain: "signet"`, `final_height: 123`)
- `receipts/tl_espresso_miner_direct_liveness_model.json` (inclusion quantiles, failover hashrate, CSV dispute-window risk)
- `receipts/tl_espresso_native_flock_proof_receipt.json` (real compiled native `succinctlabs/flock@d5050a6b` `pqgc05` PQ proofs)

### 5.1 Stock Consensus Frontier Unlocked Without Soft Forks (`<= 10,000 B`, `<= 201 ops`, `<= 1,000` items, `<= 520 B`/item)

| Construction / Signet Control | Script Bytes | Counted Ops | Witness Stack | Signer Work vs `n=113` | Default Node `-acceptnonstdtxn=0` Mempool | Cooperating Signet Miner Block + Default Node P2P Sync |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| `M1`: `reserve_224_n74` + inline `2-of-3` guardian (Phase 1 Control 3) | `3,679 B` | `200` | `51` | `33.95x` | **REJECTED** (`bad-witness-nonstandard`) | **MINED** (`p2pool_v2_miner`) & **ACCEPTED** by default node |
| **`M1-Opt` (`n=90` inline `2-of-3` + disjoint PQ CSV recovery)** | **`4,223 B`** | **`201`** | **`48`** | **`6.60x`** | **REJECTED** (`bad-witness-nonstandard`) | **MINED** (`p2pool_v2_miner`) & **ACCEPTED** by default node |
| `M1-Opt` negative control: unilateral PQSB spend without `2-of-3` guardians | `4,223 B` | `201` | `48` | — | — | **REJECTED AT BLOCK CONSENSUS** (`OP_CHECKMULTISIGVERIFY` failed) |
| `M1-Opt` disjoint `n=90` PQ CSV recovery (`csv=4`) | `4,223 B` | `201` | `45` | `6.60x` | **REJECTED** (`bad-witness-nonstandard`) | Early **REJECTED** (`bad-txns-nonfinal`); mature **MINED** (`coop_miner_a`) & **ACCEPTED** |
| `M2`: 3-branch `n=78` (BitVM3 `SHA256` disprove \| inline `2-of-3`+PQSB \| PQ CSV) | `3,784 B` | `201` | `49` | `21.82x` | **REJECTED** (`bad-witness-nonstandard`) | Disprove slash **MINED** (`coop_miner_b`) & **ACCEPTED** by default node |
| Consensus large-item (`256 B`) + `9,612 B` P2WSH script control | `9,612 B` | `21` | `2` | — | **REJECTED** (`bad-witness-nonstandard`) | **MINED** (`p2pool_v2_miner`) & **ACCEPTED** by default node |
| `M1-3of5`: `n=86` inline `3-of-5` guardian + disjoint PQ CSV (static frontier) | `4,120 B` | `201` | `49` | `9.64x` | Non-standard | Consensus-valid |
| Ceiling negative control: inline `10-of-15` guardian + PQSB | `2,459 B` | **`206`** | `58` | — | Invalid | **CONSENSUS INVALID** (`> 201` ops; impossible without soft fork) |

### 5.2 Live 4-Node Custom BIP-325 Signet Lifecycle + Real Native Flock PQ Proofs + Real TradeLayer Ledger Replay

- **Topology**: 4 stock Bitcoin Core v31.1.0 nodes on loopback `127.0.0.1` sharing a 1-of-3 BIP-325 Signet challenge (`p2pool_v2_miner`, `coop_miner_a`, `coop_miner_b`) plus strict `-acceptnonstdtxn=0` observer `public_default_node` (BIP-325 genesis `00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6`, zero external network traffic). Public default Signet (`bitcoin-signet`) remains strictly `SIGNET_BROADCAST_BLOCKED`.
- **Deposit Merkle-header verification**: All 3 real Signet deposits (`500k + 400k + 300k = 1,200,000` sats) verified inside `TradeLayer-Rust` (`tl_espresso_verify_deposit_merkle`) against live 80-byte Signet block headers and SHA-256d Merkle branches extracted from `public_default_node`.
- **Native compiled `pqgc05` Flock PQ proofs** (`succinctlabs/flock@d5050a6b`, pinned circuit digest `8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1`, `163,207 B` proof + `4,145 B` commitment):
  - Epoch 1 (`1,200,000 -> 300,000` payouts + `2,500` fee + `897,500` fresh `M1-Opt` residual): honest `accepted` (`5.297 s`), tampered payout `rejected` (`6.265 s`).
  - Epoch 2 (`897,500 -> 450,000` payouts + `2,500` fee + `445,000` fresh `M1-Opt` residual): honest `accepted` (`10.406 s`), tampered payout `rejected` (`7.407 s`), cross-epoch Epoch1→Epoch2 substitution `rejected`.
- **Restart recovery & Signet reorg cross-miner failover**: Epoch 1 mined by `p2pool_v2_miner` → full TradeLayer RPC server + SQLite restart → Epoch 2 mined via failover on `coop_miner_a` (P2Pool v2 offline) → forced BIP-325 Signet reorg (2 competing blocks by `coop_miner_b`) → sticky PQSB ledger blocked conflicting RBF → failover to `p2pool_v2_miner` re-mined exact byte-identical Epoch 2 tx at Signet height `123` → accepted by strict `-acceptnonstdtxn=0` `public_default_node` → live `gettxout == 445,000` sats.
- **Real `TradeLayer-Rust` Ledger replay**: `tl_espresso_verify_ledger_economics` replayed all 13 vault events (`22` `tradelayer_core::ledger::Ledger` ops), passing `Ledger::verify_conservation()` and exact per-account bisimulation (`total_supply_sats == remaining_reserve_sats == 445,000`, `tradelayer_ledger_snapshot_sha256: d3c3e43d...`).
- **P2Pool v2 liveness & formal verification**: Reference coalition (`2%` P2Pool v2 + `5%` Miner A + `3%` Miner B = `10%` nominal, `5%` worst-case single-miner failover) yields `p99.9999` inclusion in `132` blocks nominal / `270` blocks failover; recommended `W_CSV >= 576` blocks gives `1.475e-13` failover missed-inclusion risk. Formal proofs added in `EspressoVM/lean/EspressoVM/MinerDirectInclusion.lean` (Lean 4.19.0, 147 audited theorems, 0 `sorry`, 0 custom axioms) and `TradeLayer-Rust/formal/TradeLayerFormal.lean` Stage 23 (Lean 4.35.0, `leanchecker` PASS).

## 6. Remaining Open Boundaries (Qualification Flags Strictly `false`)

1. **No stock Bitcoin arbitrary output-introspection covenant (`OP_CTV` / `OP_TXHASH`)**: Inline `M1-Opt` closes unilateral PQSB spends at Bitcoin consensus by requiring both PQSB and `2-of-3` guardians inside one P2WSH UTXO; output binding still relies on BIP-143 `SIGHASH_ALL` of both domains rather than a recursive script covenant.
2. **Complete garbled Flock verifier & QROM reduction**: Complete garbled Flock compiler remains `BLOCKED_COMPILER_UNAVAILABLE` (W5 DirectSparse fallback remains staging-only with verifier-side hash preprocessing); concrete QROM multi-spend reduction for reduced PQSB parameters remains an open cryptographic research obligation (`UNVERIFIED`).
3. **Full multi-block chain ZK economic validity**: Local `tradelayer_core::ledger::Ledger` replay and live 80-byte Signet header Merkle proofs are verified (`ledger_replay_economic_validity_verified: true`, `deposit_merkle_inclusion_verified: true`), while a single succinct multi-block ZK proof of all L1 TradeLayer history remains open (`full_tradelayer_economic_validity_proved: false`).
4. **Public default Signet scope gate**: Active broadcast on default public Signet (`bitcoin-signet`) remains fail-closed (`SIGNET_BROADCAST_BLOCKED`) pending explicit `EspressoVM/AGENTS.md` scope revision.
