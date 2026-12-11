# Third-Party Notices and Attribution

EspressoVM is licensed under the MIT License (see `LICENSE`). It builds upon, references, and audits the following pinned external and sibling research repositories:

## 1. EspressoSystems/PQSB

- **Repository:** https://github.com/EspressoSystems/PQSB
- **Pinned commit:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Copyright:** Copyright (c) 2026 Espresso Systems
- **License scope (from upstream `LICENSE`):**
  - The MIT License applies to `pqai-btc-everything/` (excluding the explorer files below), `pqsb-lean/`, and `Paper/introspection-lean/`.
  - **Excluded (unlicensed) upstream files — NOT vendored or copied here:**
    - `Paper/introspection-pqsb.tex`
    - `Paper/introspection-pqsb.pdf`
    - `Paper/references.bib`
    - `pqai-btc-everything/implementation-app/explorer/`
    - `pqai-btc-everything/implementation-app/qsb2/scan.py`
    - `pqai-btc-everything/implementation-app/qsb2/rpc.py`
    - `pqai-btc-everything/implementation-app/qsb2/esplora.py`
    - `pqai-btc-everything/implementation-app/tests/scan.py`
    - `pqai-btc-everything/implementation-app/tests/explorer_ui.py`
    - `pqai-btc-everything/implementation-app/docs/explorer.md`
- **Usage in EspressoVM:** EspressoVM does not vendor upstream PQSB source files. Verification scripts accept an external path to a clean pinned checkout of `EspressoSystems/PQSB` at `3580b122962cca4089b92ae11cbd0ab1791682c5` and fail closed on commit and Git blob SHA-1 mismatches.

## 2. patrickdugan/jurassic-bitcoin (EspressoVM-01 through EspressoVM-08 lineage)

- **Repository:** https://github.com/patrickdugan/jurassic-bitcoin
- **Pinned branch/commit:** `research/espressovm-01-20261209` at `c6cdc2d0c8ae67547c4bc0e99cd1a7ca900b27ea`
- **Draft PR:** https://github.com/patrickdugan/jurassic-bitcoin/pull/12
- **Imported artifacts:** `history/espressovm-01/` through `history/espressovm-08/` are verbatim copies of `research/espressovm-01/` through `research/espressovm-08/` at commit `c6cdc2d0c8ae67547c4bc0e99cd1a7ca900b27ea`, indexed with SHA-256 and Git blob SHA-1 digests in `manifests/imported_inventory.json`.

## 3. patrickdugan/BitVMArena

- **Repository:** https://github.com/patrickdugan/BitVMArena
- **Pinned references:**
  - `main` at `2953eed03fccf30e0545f147ff4f2be35baa7dc3`
  - `research/pq-race-01-20261209` at `fc908b7d2ab9cd92ceee708beb366db04e4cbb6e` (PR #9, PQ-RACE-01 through PQ-RACE-03)
  - `research/verifier-zoo-20261208` at `17c52a4159b5e016ed22fcaa2b6c1c6e19aa323c` (PR #8, ZOO-GARBLING-01 empirical Spartan-WHIR garbled verifier measurements)

## 4. Bitcoin Core and Lean 4

- **Bitcoin Core:** v31.1 (`v31.1`, commit `9be056a8a72b624dae9623b2f7bded92c2a21c91`), MIT License. Used strictly as an isolated regtest consensus/policy oracle.
- **Lean 4:** `leanprover/lean4:v4.19.0`, Apache-2.0 License.
