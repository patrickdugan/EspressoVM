# Working on EspressoVM

## Scope and safety boundaries

- Target **unmodified Bitcoin consensus** (stock Bitcoin Core 31.1, `-acceptnonstdtxn=0` for standard P2WSH controls). Soft-fork alternatives (e.g., native PQ signature opcodes or keyless covenants) are analytical comparators only.
- **No mainnet transactions, external wallet access, third-party funds, key recovery, signature forgery, or live exploitation.** Native execution must run exclusively on disposable, network-isolated **regtest** (`-regtest -connect=0 -networkactive=0 -dnsseed=0`) or **isolated BIP-325 Signet** (`-signet -signetchallenge=<test_script> -connect=0 -networkactive=0 -dnsseed=0 -acceptnonstdtxn=0`) nodes with synthetic public fixtures, plus **read-only public Bitcoin Signet** (`genesis 00000008819873e9...`) header/block observation and offline STARK proving. Broadcasting to public Signet requires dedicated owned synthetic Signet coins explicitly provisioned by the human operator (never external wallets or automated CAPTCHA bypass); see `docs/SIGNET_SCOPE_POLICY.md`.
- **Never commit raw keys, commitment openings, signed spend transactions, or `lock.json` files.** Export only aggregate receipts, public dummy-commitment digests, and deterministic metadata.
- Respect upstream attribution and license exclusions in `THIRD_PARTY_NOTICES.md`. Never copy unlicensed files from `EspressoSystems/PQSB` (`Paper/introspection-pqsb.{tex,pdf}`, `Paper/references.bib`, or the 7 excluded explorer files).

## Scientific rigor and qualification discipline

- Preserve the strict separation between:
  1. Static resource accounting / arithmetic feasibility
  2. Finite model / differential interpreter comparisons
  3. Machine-checked Lean 4.19.0 theorems (with explicit assumption registries and axiom inventories)
  4. Native Bitcoin Core 31.1 regtest observations
  5. Complete cryptographic and quantum security qualification
- **Never** grant a security qualification or assign a quantum security level based solely on resource feasibility, static structure, or passing synthetic fixtures.
- Retain `UNVERIFIED` whenever a proof obligation (e.g., modified-layout arrangement theorem, full Script interpreter refinement, global linearizable disclosure authority, or concrete QROM lifetime bound) cannot be discharged, and record the exact mathematical obstacle.
- Distinguish historical reported results from newly reproduced results in all receipts and documentation.
- Keep **custody safety** (policy conformance, unauthorized release, diverted principal) strictly separated from **legitimate completion** (liveness / signing latency / censored runs).

## Environment and verification commands

Python 3.11+ (standard library only), Lean 4.19.0 (`lean/lean-toolchain`), and optional Bitcoin Core 31.1 (`BITCOIN_BIN`) + pinned `EspressoSystems/PQSB` (`3580b122962cca4089b92ae11cbd0ab1791682c5`).

```sh
python -m unittest discover -s tests -v
PYTHONPATH=src python -m espressovm audit
PYTHONPATH=src python -m espressovm qualify
PYTHONPATH=src python -m espressovm bitvm3-whir
cd lean && lake build
```

Configure Git with `core.autocrlf=false` and `core.eol=lf` so pinned Git blob SHA-1 checks remain deterministic across platforms.
