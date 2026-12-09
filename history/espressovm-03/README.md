# EspressoVM-03: two-branch resource frontier

Resource audit of the existing reserve and assertion wrappers. Stock Bitcoin
consensus and standard P2WSH policy only. No new spend, signing scheme, or
cryptographic security claim. Based on c1c6ff9e10a8f96373255d9dd77b52a09b012f40.

## Previous native qualification

EspressoVM-02 workflow run
[48272321229](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/48272321229)
completed successfully for both L72 and L80 at the pinned parent. The native
graph steps and artifact uploads passed. The two recorded artifact IDs/digests
are 16268006929 (L72, sha256:36cc7c46279140d6b91c307e9c2cdba628c10bb9b4f5e9583395bdb29cd959b9)
and 16268280808 (L80, sha256:319ecc4ab04cbdaf4fbf1315979b1e6796d8f9994fa0375844e232a68255e86a).
These are GitHub-reported artifact metadata; archive contents were not independently
downloaded or revalidated in this tranche. The original dispute authorization is
unchanged, only one holding alternative is spent per native arm, and the local
ledger is not rollback-resistant.

## Pinned inputs and arithmetic

- research/jb-pqvm-04/hybrid_option_b_dispute.py at parent, blob 871b27ea94263ba7e5b2a7320d7df5e704d6da2a.
- research/jb-pqvm-02/dispute_graph.py at parent, blob 725e529720d477be27eae68892181dc0a85712af.
- research/espressovm-01/budget.py, blob 053695b98277b196d59eee7168d6b57821d89298; all 20 published profiles previously checked against pinned upstream builders.
- Espresso upstream 3580b122962cca4089b92ae11cbd0ab1791682c5.
- No AGENTS.md found at parent revision.

Let B and O be the standalone script byte and counted-op totals, n the
commitments per pool. Preserving the existing two independently populated
branch wrappers, one extra pool costs 21n bytes and its compressed key push
34 bytes. The shared tail adds two altstack operations. The reserve prefix
costs 143 bytes / 11 ops; the assertion prefix costs 148 bytes / 15 ops
(including inactive branches and the existing six-block delay push).

Under the same stack-layout accounting, the resulting totals are:
reserve B + 21n + 179 bytes and O + 13 ops;
assertion B + 21n + 184 bytes and O + 17 ops.
The old n=54, h=8, k=6 pin control reproduces 2758/197 and 2763/201.
All 40 published-profile substitutions fail both 201 counted ops (consensus)
and 3600 witnessScript bytes (standard P2WSH policy). The smallest is
3823 bytes / 214 ops. This is a result for direct substitution into the
current wrappers, not an impossibility theorem for other constructions.

We also enumerate the six existing geometry families, varying only pool
size from the minimum number of consumed entries to 127. Of 1388
wrapper/geometry/size triples, 616 satisfy both arithmetic resource
limits. The scope is necessary resource conditions: no claim that the
selection model, actual signature issuance, arrangement cutoff, stack
semantics, standardness, or quantum bound hold for modified layouts.
Neither all resource-feasible entries nor any particular pool size are
recommended for deployment. The old shared-tail control is still an
experimental security profile.

## Verification

Local Python: 6/6 tests passed. SHA-256:
frontier.py d36feaf310d3edabfabe40d59d8d559737ee56ea61013dae794902ec7776cfcb
receipt.json bc881f0506aaac118e9bb91b57f83c2ecd989c0dfe5550bbb86fa8428294e8db

    python3 research/espressovm-03/frontier.py --test
    python3 research/espressovm-03/frontier.py > /tmp/espressovm03.json
    cmp /tmp/espressovm03.json research/espressovm-03/receipt.json

New hosted replay checks the same receipt. No new Core or Lean run was
performed locally; direct repository DNS access unavailable. Native
security qualification remains zero. No existing dispute code or
consensus rules changed.

## Advancement gate

Before any stronger reserve/assertion candidate proceeds to a disposable
regtest graph, establish an independent security argument for the exact
modified geometry and wrapper, including cumulative disclosure, alternate
branches, and the original fixed settlement policy. Preserve all prior
claim, fee-anchor, delayed release and reorg controls. Separate measured
legitimate completion from binding assurance and report censored runs.
