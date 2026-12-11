# EspressoVM-06: conditional full-witness boundary audit

Parent b2b6023d6415a30bdc6a38b3240cceb7b33e342b. Espresso upstream 3580b122962cca4089b92ae11cbd0ab1791682c5.
Root/research/target AGENTS.md absent. No existing protocol code changed.

## Evidence

The exact ECMAScript function in boundary.mjs ran in the tool runtime:
65793 raw signed-magnitude encodings (all length 0, 1 and 2),
19 integer boundary round trips, 23976 generic whole-stack
selection cases and 11016 within-pool removal checks.
All assertions passed. There are twelve intended full-witness schema rows, with both branches accounted for separately for each shared geometry. Both branches in each candidate wrapper must use the same geometry.
They count the ordinary signature, group tags, five items per position
(T, A, opening, B, index), and the old wrapper's branch-prefix items.
These are shape/resource contracts only; no grouped-tag shared wrapper is
implemented and the schema is not inferred from arbitrary accepted witnesses.
All data in the finite model are invented integers and distinct region labels.
No real commitments, signature bytes, keys, transaction construction, solver,
or live network were used. No new native Core execution.

The pinned upstream numeric helper comparison is a separate hosted check.
The upstream model's PICK/ROLL and ADD paths decode without an explicit
four-byte numeric operand check, whereas SUB/ABS check input length.
Source: qsb2/model.py blob ff9c7fb923da782111ce2da0431bfa6c011bee1c,
script.py blob 14c16855e3444abf1e4c48e3598259b785ef5089.
The independent number model separates value decoding, minimal encodings,
and the four-byte operand limit. Helper parity is not evidence of exact Core
consensus/policy semantics. Minimal encoding and numeric range are distinct;
nonminimal encodings are counted rather than automatically called consensus
invalid. Arithmetic intermediates and arbitrary byte witnesses are open.

## Formal boundary

For a top-first partition above ++ pool ++ below and an index selecting
a value v, if v is absent from above and below, the index lies in pool.
Removing at that index preserves the two surrounding lists and removes
one pool entry at its relative rank. The Lean source includes two target
theorems and supporting list lemmas. Kernel check is hosted; no local Lean
run. The finite comparison enumerates generic partitions and a small
membership truth table, with premise-unavailable negative controls.

This is strictly conditional. A real accepted execution must establish
the intended witness shape, actual selected-value match, exclusion of
outside values, and invariant preservation at each variable selection.
The published selection-only tests and a length-only argument do not
establish these premises for arbitrary full witness bytes. In particular
the complete witness contains variable-length signature fields; a role
label or nominal length is not an enforced Script type. Do not treat
the abstract premise as a property of the existing scripts. The selected
layouts retain UNVERIFIED status; no cryptographic or quantum bound.
The proof does not model the full shared branch prefix, altstack,
signature semantics, collisions, or exact wrapper compilation.

## Reproduce

    node research/espressovm-06/boundary.mjs
    python3 research/espressovm-06/upstream_numbers.py /path/to/pinned/PQSB
    lean research/espressovm-06/Boundary.lean

The dedicated workflow replays the exact model receipt, compares the
pinned upstream numeric helpers, and checks Lean 4.19.0.
Full native graph and repository suites are not run in this tranche.
Next: obtain an independently justified concrete shape/exclusion argument
and a reviewed interpreter refinement before moving any modified layout
to a fresh isolated-regtest graph. No mainnet or testnet funds.
