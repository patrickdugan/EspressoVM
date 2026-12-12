# PQGC-06: bind verifier output to authorized dispute behavior

Continue the authorized EspressoVM production research. Use this branch's
preparation and the pinned PQGC-05 results below. Read each repository's
AGENTS.md before changing it. Carry all useful partial results into Git and
provide a verified, commit-pinned continuation when the work budget ends.

## Starting points

| Component | Pin |
|---|---|
| EspressoVM final PQGC-05 evidence | `9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e` |
| Executed W5 implementation | `288743932f1eb556168532334b47d39c371f0486` |
| Sidecar W5 transport | `5bde9ade668c740185b62fe8c384abe22fd68e31` |
| Flock | `d5050a6baaccec3270c0609dd74c9f8d75dd5f24` |
| Spartan-WHIR integration | sidecar `c206024010dd04d505f89e2802d5b4b87a0e8574` |
| GSV | `af374b4a5bb5a805ecaea749c61ff446986e8f10` |
| Frozen F6 / PQGC-04 evidence | sidecar `81ea5a90d0ebeb9939d590fd0e8352b7ff17b22a` |

Start from the delivered `research/pqgc06-authority-prep` commit, recording its
full SHA in the new run receipt. Use fresh research branches in both repos.
Keep application policy and lifecycle logic in EspressoVM; put reusable proof
or transport code in the sidecar. Frozen F6 and W5 evidence must retain their
original identities. Use CPU/hosted Linux for this task.

## Accepted baseline and scope

PQGC-05 supplies a complete native Flock circuit verifier for its bounded,
caller-encoded public fixture. Four valid cases pass, nineteen freshly proved
semantic negatives fail verification, and twelve cross-statement substitutions
fail. Native proof objects currently remain in process. Its structured record
and canonical messages depend on the verifier's trusted encoder.

W5 demonstrates an independently evaluated garbled Spartan-WHIR fallback with
verifier-side SHA-256 preprocessing. It uses an 80-bit parameter setting and
emits 5,347,382,976 ciphertext bytes per session. Its nineteen semantic negatives
are direct R1CS satisfaction checks; the rejecting garbled session substitutes
a valid proof against another valid statement. Preserve these exact test types.
The complete Flock garbled compiler remains open.

The Core result used a wallet-signed P2WPKH output and a six-block BIP68 lock.
Signing preceded the proof calls. Garbled output has yet to control a funded
branch. Malicious-garbler consistency, reject authority, and cryptographic
qualification remain unresolved. Keep `settlement_authorized=false`, every
release qualification false, `STAGING_ONLY`, and `UNVERIFIED`.

## Work order and budget

First run the public bundle checker, prep verifier, and cheap authority probe.
Prioritize milestone A and an enforceable native verifier boundary in B.
The compiler work in C can proceed independently after its transcript is
captured. Move to D when a complete role and witness design passes A.
Preserve partial source, negative controls, exact blockers and an executable
continuation before exhausting the model budget. Measure the compute spent.

Avoid another full W5 run until a concrete changed behavior requires it.
Use a tiny circuit to develop the authority protocol. The user accepted about
1 GB earlier; W5's 5.347 GB is a separate measured fallback. Treat about 1 GB
as a design target for a future complete Flock path, whose size is still unknown.

The prior local run exhausted physical D: storage and WSL stopped restarting.
Keep that installation untouched. Before compilation or materializing streams,
run the resource preflight on the volume that will hold targets and spools.
Its default 8 GiB build allowance and 2 GiB headroom are planning inputs.
Record overrides and the observed free space. On WSL, independently check the
physical backing volume in Windows and provide that observation too. If that
capacity cannot be read, use hosted Linux. Keep source and receiver copies in
the accounting, and schedule full sessions serially on a shared volume.

## A. Real-GSV output authority gym

Use the pinned GSV implementation with an identity or two-input AND circuit.
Retain the W5 setup encoding, separately launched evaluator, commitment-before-
selection order, authenticated transcript, and one-use handling. Add an explicit
model of roles: funder, garbler, evaluator, claimant, challenger, signer, and
any trusted controller. One person may fill several roles; record that fact.

The preparatory Python model already shows that a producer can authenticate a
reassigned output mapping and that the current fixture oracle catches the
mismatch. Repeat the relevant cases through real garbling and evaluation:

| Case | Evidence to capture |
|---|---|
| Honest truth table | Every input evaluates to the independently computed answer |
| Output meaning changed before authentication | Delivery integrity result and independent semantic failure |
| Wrong function under the expected profile | The exact independent check that detects the substitution, or a preserved counterexample |
| Reject value known at setup | Which parties can already assemble the complete proposed branch witness |
| Old session at a restarted controller | Durable replay result and the scope of its trusted state |
| Crash after claim and before evaluation | Chosen retry/retirement semantics with an observed restart |
| Restored earlier consumption state | Rollback counterexample or evidence for the external state assumption |

Reuse the existing `src/espressovm/disclosure.py`, `replicated_service.py`, and
`bft_disclosure.py` where their contracts fit. They already contain durable
reservation and rollback controls. Preserve their declared fault model and
the boundary between a simulated monotonic counter and physical rollback
protection. Connect the session identity to the existing authority's domain;
record any additional trust introduced by that integration.

Record `accept == want` as a fixture oracle. A production authority check must
derive its decision from an independently bound function and output meaning.
Authenticate the complete expanded circuit identity, parameters, application
context and output convention before funding. A producer signature on its own
unverified setup records authorship; correctness still needs its own argument.

Write every proposed Bitcoin branch as a complete witness and list who knows
each element at setup, after evaluation, after disclosure, and after a crash.
Keep the raw Bitcoin preimage encoding distinct from W5's salted and indexed
label commitment. If a role can already satisfy every reject condition at
setup, save the concrete trace as a failing construction. A co-signature or
external controller changes the trust assumption; state that dependency and
its liveness cost.

Investigate established constructions using their primary papers and code.
For cut-and-choose, identify the challenge order, input/output consistency,
execution count and soundness bound for the actual protocol. For distributed
setup, specify the threshold and honest-party assumption. A trusted-controller
staging design is acceptable as an explicitly limited result. Leave malicious
and quantum security qualifications open until their proof obligations are met.
Use exact per-execution bytes if an approach repeats a complete W5 stream.

Acceptance for A: a runnable real-GSV gym with honest controls, preserved attack
traces, a full branch-witness table, and a decision about which construction can
proceed to a disposable funded regtest. A documented blocked construction with
a reproducible counterexample is a complete research result for this milestone.

## B. Native Flock verifier boundary

Expose a verifier interface that takes authoritative typed policy, expected
statement, trusted state anchor and authenticated decoded transaction. Derive
the structured public record inside the verifier. Peer data may supply bounded
proof and commitment bytes. A peer-supplied replacement record cannot supply
the policy or expected public vector.

Add a separate prover process and verifier process with bounded framing.
Set limits from actual schema bounds, cap allocation before decoding, reject
trailing bytes and noncanonical or invalid field elements, and keep complete
nondeferred verification. Test malformed lengths and nested vectors without
allowing unbounded memory or recursion. Record parser failures separately from
cryptographic rejection.

Reproduce the inferred encoding-boundary case: change both structured outpoint
copies while retaining the original canonical policy and metadata messages.
Measure the raw relation's behavior, then show the authoritative verifier API
derives the original expected fields and rejects substitution. This is a test
of the documented trusted-encoder boundary, not a pre-established native bug.

Retain all nineteen freshly proved semantic negatives and twelve substitutions.
Add useful numeric boundaries: payout 1, payout equal to funding, fees exactly
at and above their caps, delay at and below its window, values near the native
MAX_MONEY bound, and SHA messages around padding and profile-size boundaries.
Keep W5's 20-bit amount restriction distinct from native Flock's range.

Acceptance for B: independently executed native proof transfer with a verifier-
owned public record, bounded decoding and explicit rejection receipts. Use the
same four baseline fixtures and retain their oracle identity.

## C. Complete Flock compiler, with a transcript as the oracle

Capture the native v2 statement binding and each fork/join boundary before
writing a new Boolean lowering. At the baseline, the circuit digest is
`8201823c95df8c1ec11116c0d4999e2d8d35eba0e1e02fdf3aeb47e12b39eac1`
and the public-vector digest is
`442c36a1639861fbdf7215cd47812e3c325d4fd04ff41ec29477bd91e6e56c20`.
The instrumented profile has 29 active rows, 158 public words, 192 wire
classes, 12 product layers, 66 sumcheck rounds, 91 grinding nonces and 19
gathered values. Its PCS uses Fast, m=22, log inverse rate 1, log batch 6,
13 lanes and BLAKE3 Merkle hashing.

Lower all the following as one new profile: v2 statement/public binding;
forked wiring transcript; live-mask and sigma assertion; product GKR; updated
sparse Boolean matrix; all 19 gathered claims; merged PCS opening and current
Merkle geometry. Close every deferred claim. Match the native transcript at
each challenge and absorption, including byte order and domain tags.

Use exact native/Boolean differential controls before producing ciphertext.
Then perform fresh honest and rejecting garbling through separate evaluation,
binding each session to its own statement and using the real admission client.
Count physically emitted tables independently of logical gate counts. Capture
proof/setup/selected-label bytes, disk copies, total transferred bytes, peak
memory and separate setup/proving/garbling/evaluation time.

The frozen F6 mixed-class profile has a different matrix, lanes, and packed
proof layout. Preserve it as a historical cohort. A projected operation count
cannot determine the new physical ciphertext size. If complete lowering is
blocked, commit the matched subcomponents and first failing transcript boundary
with precise missing equations; keep full size and timings null.

## D. Funded dispute behavior on isolated regtest

Proceed with disposable synthetic funds only after A defines the entire witness
and role assumptions. Use stock Core 31.1 with the required isolation flags.
Exercise the intended standard P2WSH branches and preserve PQSB custody scope.

Make the observed authorized output causally necessary for the selected branch.
An independently pre-signed wallet spend cannot supply this evidence. Test valid
release, invalid claim, malicious mapping, proof substitution, premature spend,
timeout recovery, replay, restart and invalidate/reconsider. Demonstrate what
each role can spend before receiving the result. Export only aggregate receipts
and public dummy commitments, keeping keys, labels, openings and signed spends
in disposable storage.

If the design relies on a signer/controller, exercise its real decision path
and record its trust requirement. A regtest pass leaves the security proof and
global disclosure assumptions as separate obligations.

## Deliverable and handoff

Commit and push code, source audits, measured results, useful negative results,
and a public reproduction bundle to the appropriate research branches. Verify
remote heads and all bundle hashes. Open or update draft PRs. Each milestone
must say COMPLETE, PARTIAL, BLOCKED, or NOT_RUN and identify its evidence.

The handoff must include the exact source commits, a test matrix with execution
types, scope changes, new resource costs, and the first remaining blocker.
Provide commit-pinned GitHub URLs and an executable continuation. Keep raw
ephemeral material and protected data out of Git. Preserve `UNVERIFIED` and all
false release flags until their independent qualification requirements are met.
