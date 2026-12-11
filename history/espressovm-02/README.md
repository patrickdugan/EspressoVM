# EspressoVM-02: opt-in grouped-tag holding qualification

Stacked on EspressoVM-01 at 7bbaa2b94806b0e7d1b8acb97165173bab3bb956.
Its hosted workflow run 48271033365 completed successfully (independent
model replay, pinned builder comparison, isolated real-length L64 spend).
Read the pinned baseline's README and PQSB-06 lifecycle notes. AGENTS.md
was not found at this revision.

## Change

The existing JB-PQVM-04 fixture originally planned both disprove outcomes
with one shared holding script and commitment pool; only A is actually
swept. The optional holding adapter provisions two fresh grouped-tag
locks and registers each distinct planned output identity. The original
default branch of the fixture retains its prior behavior and receipt
shape. The opt-in mode leaves assertion and reserve scripts unchanged.

A fixed-policy gate checks exact confirmed input identity, input amount,
script, beneficiary and amount. Local disclosure_ledger reservation is
durable before the fixture returns the signed bytes for RPC submission.
The same exact bytes must be observed at confirmation; the ledger is
checked after the existing reorg. Only the A holding output is confirmed
and swept in this fixture. The B holding domain is planned and registered,
not funded or spent. No general-purpose wallet or signer is added.

## Local evidence

Python 3.13.5: 7/7 tests passed. All 32 combinations of five synthetic
policy flags were evaluated: one conforming case accepted, all 31
nonconforming cases rejected. Domain overlap and duplicate outpoints or
scripts are rejected. This is host-side policy behavior, not a Bitcoin
consensus or quantum security proof.

SHA256:
- holding_policy.py: a940b7647b91b51c53b660d246edba7026ca45f378e0b5e73e7e87ab576c5ae1
- receipt.json: da136bea094de894c24d4df215f0fb9148841c4ddf29fee5d912dfe50ce77a77

## Hosted gate

The workflow runs independent L72 and L80 arms on checksum-pinned Core
31.1, disposable regtest only, with upstream 3580b122962cca4089b92ae11cbd0ab1791682c5.
Each arm executes the existing fixture's controls and the new adapter.
Timeouts and upstream compatibility failures remain qualification failures
or censored results, never passed checks. No raw keys, commitments,
signed transactions or witness bytes are exported in receipts.

No local Core binary or upstream checkout was available: direct GitHub
DNS resolution failed. Local native execution, default-path replay, and
full repository tests are unverified. The new optional graph code and
CI native arms are submitted for hosted qualification.

## Boundaries

The local SQLite ledger does not solve rollback, concurrent authority,
or all-egress mediation. The existing fixture's broader setup, direct
legacy control and terminal custody are outside the new holding-domain
gate; earlier terminal profile remains reduced-D. The dispute's weaker
authorization is unchanged. Grouped-tag long-duration cryptographic
security, exact-byte recovery after process loss, and global registry
integration are unresolved. No mainnet or testnet deployment.

Reproduce local policy checks:
    python3 research/espressovm-02/holding_policy.py --test
    python3 research/espressovm-02/holding_policy.py
