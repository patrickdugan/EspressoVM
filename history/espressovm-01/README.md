# EspressoVM-01: grouped-tag custody compatibility

Independent resource-accounting pilot; stock Bitcoin Core only. No real funds,
new script construction, private signing scheme or consensus changes. Stacked
on PQSB-06H, revision 5bb43d9c79c4bd6aa658d823585517211b8324c4.
No AGENTS.md was found in the selected revision.

## Pinned evidence

* [Espresso revision 3580b122962cca4089b92ae11cbd0ab1791682c5](https://github.com/EspressoSystems/PQSB/tree/3580b122962cca4089b92ae11cbd0ab1791682c5), implementation-app/docs/{tags,pins,security}.md and qsb2/{p2wsh_tags,p2wsh_pins,script}.py.
* [JB-PQVM-04 native receipt](https://github.com/patrickdugan/jurassic-bitcoin/blob/5bb43d9c79c4bd6aa658d823585517211b8324c4/research/jb-pqvm-04/local-core31-receipt.json), blob f32c000c948db4d06ed2cfe02fd0f8d26236715c. The saved receipt reports 77/77 checks, including 41 hybrid checks; the terminal spend in that suite is a reduced-D CPU control.
* [JB-PQVM-05 real-level evidence](https://github.com/patrickdugan/jurassic-bitcoin/blob/a9799a8fc29d9fa8cfdabf3a1132aa1209839262/research/jb-pqvm-05/README.md), separate pinned-signature branch, records older pin L80/L87 and legacy L124/L132 real-level regtest runs on RTX 5080. These are previous reported results, not grouped-tag measurements.
* [PQSB-06 disclosure registry](https://github.com/patrickdugan/jurassic-bitcoin/tree/5bb43d9c79c4bd6aa658d823585517211b8324c4/research/pqsb-06) remains an independent custody prerequisite.

## Executed local results

Python 3.13.5, 7/7 regressions passed. Independently tracked public layout
depths, number encodings, counted operations and bytes for all ten pins
and ten tags profiles. All 20 agreed with the published budgets; all 20
consume 201 counted operations. Witness counts exclude the witnessScript.
No script evaluator, signatures or native node ran locally. The published
expected signing trial ratios for tags over pins are about 6.96x to 20.11x;
same-name levels have slightly different advertised classical bounds. These
are work ratios, not measured speedups or quantum security bounds.

| Component | Bytes | Counted ops | Remaining ops |
|---|---:|---:|---:|
| Existing reserve | 2758 | 197 | 4 |
| Existing assertion | 2763 | 201 | 0 |
| Existing holding | 1660 | 189 | 12 |
| New standalone tags, three-group layouts | 2036 or 2686 | 201 | 0 |
| Existing terminal bare legacy | 9987 | 199 | 2 |

An unmodified 201-op lock cannot take another counted opcode, irrespective
of the byte headroom. SegWit v0 P2WSH output program length is independent
of the witnessScript length, but changing the committed script changes
the output identity. Reconstruct and reauthorize descendants in a fresh
owned fixture; never substitute it in an already-funded or presigned graph.
The existing reduced-security upstream dispute stages retain their own
security and availability obligations. Improving a downstream vault does
not improve their guarantees.

Upstream docs/tags.md begins with an older "none ... on a node" status,
but its later section and implementation README report six real-length
L80 regtest spends on M3. Treat those as upstream-reported, not locally
reproduced. Upstream code and proofs remain experimental.

## Implementation order

1. Reproduce independent layout counts against actual pinned builders.
   The added hosted job uses deterministic dummy commitments, checks the
   saved baseline blob and tests an honest standalone L64 grouped-tag
   spend on isolated Core 31.1 with nonstandard relay disabled. It is a
   low-cost positive control, not a deployment security profile. Native
   graph composition, library verification and full suite are not in this job.
2. On a fresh regtest fixture, qualify the standalone holding-output
   replacement at L72/L80. Preserve existing dispute behavior, verify
   conservation, output identity and independent CPFP, and measure
   signing latency plus censored timeouts. Keep all original baseline
   controls, with the old pin profiles as comparators.
3. Require independent, globally unique disclosure domains, exact
   witness recovery and one-use egress authorization before admitting
   a long-lived graph. The current grouped-tag bound is a one-spend
   result; prior pin-history results cannot automatically certify tags.
4. A verifier/dispute integration needs a new resource-budget and
   transaction-binding argument. No full-strength stock-consensus
   EspressoVM claim follows from the standalone controls. Do not use
   testnet or mainnet funds in this tranche.

## Replay and status

From repository root:

    python3 research/espressovm-01/budget.py --test
    python3 research/espressovm-01/budget.py > /tmp/espressovm-budget.json
    cmp /tmp/espressovm-budget.json research/espressovm-01/receipt.json
    python3 research/espressovm-01/verify_upstream.py /path/to/pinned/PQSB

The hosted workflow adds the isolated L64 smoke test. Local GitHub DNS
resolution failed and no local Core or Lean executable was present;
repository publication uses the GitHub connector. Upstream builder replay
and native smoke status are pending until the hosted job executes. No
new Lean theorem or complete repository test run was attempted.

Locally verified SHA-256:
* budget.py: 3e2d2201a6f8305f7fe4fc01a319ede91b970263142a19767ed74b17c5866266
* receipt.json: a2208beffbbd1622922d685b3dad3f5c8eb363d47d7003fc9713228846e907fc
