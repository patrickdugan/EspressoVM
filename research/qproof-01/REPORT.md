# QPROOF-01 | Asynchronous compromise and standing

Date: 2026-12-14. Independent research; synthetic fixtures only. No wallet changes,
real coins, keys, or network transactions. Upstream reference:
https://github.com/timechainimmortality/q-proof/tree/415fe22f85de662fc7afa2a175ae870996ee83dc

## Exact root theorem

Read upstream core/src/standing.ts, policy.ts, custody.ts, shadow-key.ts,
address-types.ts, core/CORE.md, core/VERIFICATION.md, README.md and
docs/models/README.md. The existing theorem in standing.ts already gives a
per-output sufficient safety disjunction; the following makes the multi-output,
multi-verifier feasibility condition exact under the specified abstraction.

Let h_i be the settled anchor block of honest root i; c_i the last block
before the corresponding Bitcoin key is compromised, so h_i <= c_i.
Assume unforgeable shadow signatures, binding/timing-sound settled anchors,
valid funding confirmed no later than h_i, no second honest shadow key,
sufficient work and depth, no reorg, and all relevant headers available.
An attacker-controlled competing root can anchor at a_i >= c_i+1.
The presentation itself is in the candidate set. Let E_vi be 1 when verifier
v has the earlier honest receipt available while verifying a competing one;
assume it can verify that receipt. q_v is the verifier's inclusive cutoff.

For the fixed world with a_i, the honest root is accepted iff h_i <= q_v.
A competing root is accepted iff a_i <= q_v and E_vi=0. Proof: if the
honest receipt is present, its strictly earlier anchor makes the competing
root superseded under S3; otherwise S4 alone decides, since the candidate
is signature-valid and anchored. The honest receipt is earlier than every
competing one; S4 determines its acceptance. Thus all honest roots are
accepted and all competing roots refused, for every feasible a_i, iff
for every i,v:

    h_i <= q_v AND (q_v <= c_i OR E_vi=1).

Necessity for universal safety follows by taking the earliest feasible
competing anchor c_i+1 if E_vi=0. If an independent lower bound on competing
anchor is later, replace c_i+1 with that lower bound.

In the worst case of withheld evidence, for one uniform cutoff q this is

    max_i h_i <= q <= min_i c_i.

Hence a uniform cutoff exists iff the intervals [h_i,c_i] have a common
intersection. This is independent of the number of verifying wallets.
Even distinct *global* cutoffs q_v cannot repair an empty intersection
if each verifier must accept every root and tolerate withheld evidence.
Per-output cutoffs h_i work with an ex-post oracle but are not a deployable
oracle for compromise times. A trusted, authentically pre-compromise pinned
root digest supplies an alternative source of evidence; a timestamp alone
does not establish that the signer remained uncompromised.

This result is a policy theorem, not a new cryptanalytic technique, and
does not extend the upstream per-output theorem beyond its cryptographic
assumptions. If a key is already compromised before honest registration,
the hypothesis fails. Two worlds can expose identical valid root records
and timestamps, with different private-key provenance. A verifier seeing
only that record returns the same decision in both worlds; no cutoff inferred
from those observations can distinguish them. Under a randomized rule the
acceptance probability is also identical. An independent trust assumption
is required to recover both safety and availability in such a case.

## Bounded independent checks

Run in JavaScript (V8 isolate); no upstream package or Tamarin run claimed.
Height bound 6, 15 intervals, 35 early-honest worlds, 980 single-verifier
presentation/view combinations; 27,440 ordered two-verifier view pairs;
3,920 common-cutoff pairs, 840 with distinct-key acceptance across separate
presentations. Over 225 ordered two-output interval pairs, 70 have empty
intersection (155 feasible). Two-root two-view cases: 176,400, including
25,200 with common cutoff. 184,638 assertions passed, zero failures.
Counts are overlapping enumerations, not additive or real-world probabilities.
Different-key acceptance is defined as an honest presentation accepted by
one verifier and a competing presentation accepted by another, each with
its own source view. Even the same cutoff does not guarantee agreement.
The model excludes chain reorgs, competing invalid anchors, receipt floods,
shadow-key compromise and proof availability outside the E bits. It models
roots rather than full custody chains. See model.json.

## Two other engineering observations

* The README says all commitments before Q-Day are equally valid. Current
  standing.ts selects the earliest key and treats equal-height different
  keys as tied. A specification decision is needed before interoperability.
* The custody verifier applies allocate(values, claimed) independently
  per sender link; each link may only use its own inputs. For two distinct
  senders with 100 standing units each and two 100-unit outputs, separate
  link allocations both cover output 0 and give output 1 zero. The union
  bounded by each actual output is (100,0); a joint allocation is (100,100).
  This is a bounded coverage-loss observation in the allocation abstraction,
  not a demonstration of Bitcoin inflation or a production code exploit.
  Multi-sender aggregation needs an explicit transaction-wide rule and
  authenticated input provenance; test fee, change and collaborative
  transaction semantics in actual upstream code before proposing a change.

## Signature cost

OpenSSL 3.5.5 on a shared Xeon Platinum 8573C, 20 successful sign/verify
pairs per algorithm plus two warmups and a mutated-message rejection each.
Median elapsed CLI process milliseconds (includes startup, file I/O, and
provider initialization; median openssl version 3.952 ms):
128f 24.723 sign / 6.636 verify; 128s 383.342 / 6.953; ML-DSA-65 8.043 /
6.170. These are native provider measurements, not Noble, mobile, or
end-to-end Q-Proof measurements. Keys are generated in ephemeral temp
storage and deleted. No keys or signed objects are retained.

One root plus 64 custody links gives 65 signatures: 1,110,720 raw bytes for
128f; 510,640 for 128s; 215,085 for ML-DSA-65. Base64url signature fields
alone require 1,480,960 / 680,875 / 286,780 characters respectively.
Metadata, keys, inclusion proofs, receipts with multiple roots, etc. add
more. 128s is a same-category hash-based parameter alternative with
2.18x smaller signatures and ~15.5x slower measured CLI signing.
ML-DSA-65 has a different hardness assumption and category; legacy
support is upstream. These are comparisons, not equivalent security
recommendations or a wallet-ready substitution. Stateful signatures
introduce rollback/reuse risks. Default upstream maxDepth=64 creates
a long-term custody liveness question; raising it cannot bound proof size.

## Candidate checkpoint research

EspressoVM could maintain a PQ-authenticated map of (outpoint, root
commitment, standing amount, policy epoch) and commit checkpoint digests
to Bitcoin. Design needs a pre-compromise enrollment trust contract,
independent anchor verification, quorum/availability and equivocation
semantics, confidential indexing, and a proof of global allocation
conservation. Fingerprint-only registries cannot establish completeness
for a specific outpoint. Post-compromise consensus among registry nodes
cannot establish historical signer provenance on its own. A recursively
verified PQ proof could compress custody computation with a suitably
specified soundness and data-availability contract. Neither measure
changes Bitcoin spend validity, and no funded production experiment is
authorized by this study.

## Reproduction

From this directory: node model.mjs > fresh-model.json
and compare to model.json (deterministic). python3 benchmark.py >
fresh-benchmark.json with OpenSSL >=3.5 (timings will differ).
The model was executed twice with the same counts, including the exact
committed function. Benchmark command completed successfully on the
reported host. Upstream test and integration runs, Lean/Tamarin
formalization and independent production audit remain outstanding.
