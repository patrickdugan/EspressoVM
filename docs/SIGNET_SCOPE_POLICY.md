# EspressoVM Signet Testing Scope Policy (`signet-scope-policy/v1`)

> **Status:** Scoped Signet testing authorized for isolated BIP-325 Signet execution and read-only public default Signet observation/STARK proving.
> **Qualification Boundary:** `security_qualification = "UNVERIFIED"`, `release_qualified = false`.

## 1. Authorized Test-Network Execution Modes

| Mode | Network / Genesis | Permitted Operations | Forbidden Operations |
|---|---|---|---|
| **Isolated Regtest** | `regtest` (`-connect=0 -networkactive=0 -acceptnonstdtxn=0`) | Disposable funding, PQSB P2WSH, causal BitVM assertion/disprove/timeout, restart & reorg tests | Exporting raw keys, openings, signed spend bytes, or `lock.json` |
| **Isolated BIP-325 Signet** | `signet` (`-signetchallenge=51 -connect=0 -networkactive=0 -acceptnonstdtxn=0`, official genesis `00000008819873e9...`, `bits=0x1e0377ae`, `tb1...` Bech32) | Full BIP-325 Signet block mining (`0xecc7da2f` coinbase commitment), disposable funding, PQSB epoch split + fresh rollover, causal GSV-gated BitVM disprove slash & CSV(6) release, restart & Signet reorg | Public peer connections when mining custom challenge; exporting secret material |
| **Public Default Signet (Read-Only Observation & STARK Proving)** | Default Signet (`genesis 00000008819873e9...`, challenge `512103ad5e0e...52ae`) | Read-only header/block/coinbase fetching, BIP-325 commitment inspection, RISC Zero STARK header-continuity proving (`pq-signet01`), offline Core 31.1 verification | Any transaction broadcast without operator-provisioned synthetic Signet UTXOs; accessing external wallets; bypassing CAPTCHA faucets |
| **Public Default Signet (Operator-Provisioned Synthetic Broadcast)** | Default Signet (`tb1...`) | Optional test relay ONLY when the human operator explicitly supplies dedicated synthetic Signet test UTXOs and authorizes broadcast | Mainnet, third-party funds, production custody claims |

## 2. Mandatory Pre-Flight Gate Before Any Public Signet Broadcast

1. Stock Bitcoin Core `31.1.0` with `-acceptnonstdtxn=0` active and nonstandard probe rejected (`scriptpubkey`).
2. All indispensable transaction roles pass `testmempoolaccept` under default relay policy (zero custom miner policy dependency).
3. Isolated BIP-325 Signet full lifecycle + causal BitVM disprove slash + restart + reorg passed cleanly.
4. Verified Signet-specific continuous header-continuity STARK profile (`pq-signet01`, `SGHDRCP1`) — historical Testnet4 proofs (`T4ZK`) remain rejected on Signet.
5. Zero raw keys, commitment openings, signed spend bytes, or `lock.json` committed to Git.
6. Dedicated operator-funded synthetic Signet UTXO explicitly provisioned outside external/personal wallets.
