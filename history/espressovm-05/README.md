# EspressoVM-05: bounded selection-to-stack refinement

Parent 51e579ef4514b51b811fa8f4bb9d4d240189ea6f; upstream Espresso PQSB
3580b122962cca4089b92ae11cbd0ab1791682c5. No AGENTS.md found at root,
research, or prior research directory. No existing settlement code modified.

## Purpose and scope

The previous frontier contains 338 resource-feasible grouped-tag entries
(counted per wrapper). Select the two eight-position shapes at pool size 74
and the nine-position shape at sizes 48 and 56. These are representative
resource-boundary geometries, not security-optimized or qualified choices.
A toy 3-position/1-group/5-entry layout is used for exhaustive numeric coverage.

Independent models: (1) a reference on an ordered list of pool identities,
with explicitly listed group membership and event order; (2) a symbolic
fixed-depth compiler and a separate stack interpreter that indexes the
entire stack. The latter models typed, distinct commitment/opening/tag
tokens, integer ranks, duplication, joins, removal, checks and clean-stack
completion. It is not Bitcoin Script byte semantics and assumes a fixed
witness shape. No signature gates, ECDSA, exceptional signatures, arrangement
cap, script wrapper, cryptographic collisions, numeric encoding anomalies
or arbitrary byte witness shapes are included.

The exact ECMAScript audit function was executed in the tool runtime.
6165 vectors: 1039 accepted,
5126 rejected, 0 disagreements.
For the toy all 1,000 tuples over integers -1..8 were tested. For each
reduced layout, 512 seeded index draws were tested; valid selections also
have simple wrong-opening, wrong-tag and negative-index controls. The same
seed and generator produce the hosted replay vectors. These samples are
not signer output, arrangement counts, proof of a cryptographic bound,
or statistical estimates of security.

The hosted adapter independently builds the actual pinned upstream
selection-only bytecode (gates=False) on distinct public dummy commitments
and evaluates the same fixed-shape vectors in upstream qsb2.model.run,
with no transaction and no signature checks. This compares concrete
selection bytecode and the reference on the tested vectors, not the full
script, actual two-branch wrapper, or Core consensus. The upstream builder
and model blob identities are checked. No secrets, raw spend transactions,
or production data are involved.

## Formal layer

Disclosure.lean in EspressoVM-04 proved an abstract reservation invariant.
Selection.lean now states the elementary top-first stack offset relation:
if a rank is known to lie within the contiguous pool, selecting it at the
offset above.length + rank yields the same item as the pool selection.
That conditional theorem alone cannot establish that arbitrary bytecode
execution enforces the rank premise or preserves the layout.

No local Lean kernel or Core execution. Hosted replay and Lean compilation
are requested; record their actual verdict separately. No candidate
passes the EspressoVM-04 cryptographic qualification gate on this evidence.

## Reproduce

    node research/espressovm-05/selection.mjs
    node research/espressovm-05/selection.mjs --vectors > /tmp/selection-vectors.json
    python3 research/espressovm-05/upstream_compare.py /path/to/pinned/PQSB /tmp/selection-vectors.json
    lean research/espressovm-05/Selection.lean

## Next

Expand refinement to the full witness shape with independently justified
byte/numeric semantics and the actual wrapper, using a defensive isolated
fixture and proof review. Establish complete coverage and conditional event
bounds separately; no transition to real funds or live-network testing.
