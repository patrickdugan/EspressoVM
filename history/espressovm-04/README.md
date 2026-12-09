# EspressoVM-04: modified-layout evidence and release history

Scope: defensive, finite assurance model. No keys, signatures, transaction
construction, real funds, or new consensus behavior. Parent 097e39ac009c872aecc2e0eab249c2e2d4cf3bed.
No AGENTS.md found at root or research directory.

## Source boundary

- [EspressoVM-03 resource receipt](https://github.com/patrickdugan/jurassic-bitcoin/blob/097e39ac009c872aecc2e0eab249c2e2d4cf3bed/research/espressovm-03/receipt.json), blob ab47c6013b9f3461c214ce322ef0423d34c06603. Of 616 resource-feasible configurations, 338 are grouped-tag configurations across six geometry/wrapper entries. These are arithmetic feasibility results only.
- Espresso upstream [tags.md](https://github.com/EspressoSystems/PQSB/blob/3580b122962cca4089b92ae11cbd0ab1791682c5/pqai-btc-everything/implementation-app/docs/tags.md), blob ae39aa98c70aaba91a118717557a288f89447a1b; [security.md](https://github.com/EspressoSystems/PQSB/blob/3580b122962cca4089b92ae11cbd0ab1791682c5/pqai-btc-everything/implementation-app/docs/security.md), blob ac3970d741aa86609c7bc0700e9119bd0d07b364. The advertised bounds are classical, per try, conditional on one disclosed spend within the arrangement cap and fresh pools. The tag proof covers a selection abstraction for specific published layouts, not complete Script execution. The docs identify unproved variable stack-index semantics and simulated signing acceptance rates; do not import their assurance to a modified wrapper.
- [PQSB-06D history-bound notes](https://github.com/patrickdugan/jurassic-bitcoin/blob/097e39ac009c872aecc2e0eab249c2e2d4cf3bed/research/pqsb-06/HISTORY-BOUND.md) concern the earlier pins model; no automatic transfer to grouped tags.
- [PQSB-06H registry](https://github.com/patrickdugan/jurassic-bitcoin/blob/097e39ac009c872aecc2e0eab249c2e2d4cf3bed/research/pqsb-06/FINALITY-REGISTRY.md) motivates the common authoritative-history premise. The local EspressoVM-02 ledger cannot prove it.

## Evidence contract

For each exact candidate (including wrapper, ordered commitments, parameters,
Script version, immutable funded policy and evidence revision), require:
resource replay against actual builders; a Script-to-selection refinement;
joint ordinary and exceptional event bounds under the intended conditional
history; justified adaptive-disclosure treatment; arrangement-cap enforcement;
fresh independent domains and complete egress mediation; complete route
coverage against the fixed settlement policy; a lifetime-appropriate bound.
The nine fields in the model separate these obligations. A failed or mismatched
claim blocks admission; missing evidence is unresolved. An all-checked input
gives only a conditional classical gate in the synthetic checker, not an
authenticated review or a proof. Synthetic layout/policy IDs are not
cryptographic identifiers. Before a real adapter, independently pin source,
proof, receipt and evaluator inputs; bind every evidence record to the actual
candidate and policy. Keep all existing native controls, liveness, and
censored signing runs separate.

Quantum security requires a separately justified quantum oracle, query and
lifetime model, including commitment security and any correlations; no
classical exponent is promoted to a quantum bound. An actual production
release authority needs authenticated linearizable globally scoped grants,
rollback resistance, durable exact-byte recovery, full egress mediation and
availability evaluation. Bitcoin reorgable confirmation is not that authority.

## Executed finite model

The exact audit function was run in an ECMAScript tool runtime; source is
generated from the same executed function. 19683 ternary
evidence assignments: 1
conditional, 19171 blocked, 511
unverified. 27 identity/missing-evidence checks passed.
All 338 actual resource-feasible grouped-tag
entries remain unverified because no modified-layout proof packet was supplied.

Two abstract, independently registered pools; two possible fingerprints per
pool; an ideal shared append-only authority. Exhaustive reachable-state
traversal: 256 states, 7168 transitions,
0 invariant violations. 9 explicit
scenario checks include exact replay, conflicts, reorg, unavailable/stale
authority, domain isolation and independent-registry / stale-snapshot negative
controls. Every release permit conservatively records possible disclosure at
grant time. Unmediated observations can create conflicting disclosure history;
the model quarantines such a domain, without undoing already disclosed bytes.
No network, persistence, real commitment data, keys, Script or signing was
used. This is finite synthetic coverage, not measured attack probability or
a real finality protocol.

The Lean source proves reservation stickiness and agreement of permits across
one common log extension. It abstracts away quarantine changes and relies on
external freshness/egress assumptions. A local kernel is unavailable; hosted
Lean verification is requested, status pending at authoring.

## Reproduce

    node research/espressovm-04/qualification.mjs
    lean research/espressovm-04/Disclosure.lean

CI compares the deterministic receipt and checks the Lean declarations. No
existing dispute code was changed. No native graph candidate is admitted.
Next: independently prove the exact reduced-layout selection/interpreter
relation and conditional event bounds, with review before a fresh owned
regtest integration.
