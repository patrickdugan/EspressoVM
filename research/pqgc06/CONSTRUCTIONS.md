# Setup alternatives and source audit

STAGING_ONLY · UNVERIFIED · settlement_authorized=false · all release qualifications false

## Cut and choose

[Lindell, full version, protocol and analysis](https://eprint.iacr.org/2013/079.pdf#page=8)
uses s garblings of the main function. In the modified single-choice batch
cut-and-choose OT the evaluator privately chooses the check set J. It obtains
both input alternatives there, one consistent input elsewhere and challenge
tokens for evaluation positions. The sender transmits garbled gates, input
commitments and ordered hashes of shared output keys before J and tokens are
revealed. Evaluation keys for the sender must represent a common input, with a
consistency proof covering the main and auxiliary computations. Checked seeds
and gate correctness must also be verified.

Two different valid keys on one output wire supply evidence to a separate
[recovery computation](https://eprint.iacr.org/2013/079.pdf#page=9) before
opening check circuits. It conditionally releases the sender input so the
evaluator can compute the answer. This uses parameter 3s for the smaller
circuit. In particular a conflict is not resolved by a majority vote.
Do not publish both keys as transferable spending capabilities.

The [analysis](https://eprint.iacr.org/2013/079.pdf#page=14) gives a 2^-s
cheating term for guessing the entire partition under independent fair choices
in the hybrid. Step 2 excludes checking all circuits. Literal uniform resampling
of that outcome gives 1/(2^s - 1) per admissible partition. Retain this
distinction for concrete accounting and include the auxiliary protocol, OT,
proof and computational errors separately. For s=40 the 40 full W5 streams
alone cost 213,895,319,040 bytes, before 120 smaller recovery garblings,
OT, consistency proofs, framing or extra disk copies. This arithmetic confers
no security level on the W5 parameters.

The [MPC-Benchmark batch verifier](https://github.com/cryptobiu/MPC-Benchmark/blob/7f09f39c29d41f6382075e16a9eeac53839aed14/MaliciousYaoBatch/lib/src/OfflineOnline/subroutines/CutAndChooseVerifier.cpp)
receives circuits, commits to selection and mapping, receives commitments,
reveals selection, checks openings and allocates buckets before placement-mask
checks. Its bucketed schedule is a related implementation. Do not transplant
the single-execution probability to it. Neither protocol was run here.

## Distributed setup

[Lindell, Pinkas, Smart and Yanai](https://eprint.iacr.org/2015/523.pdf)
compute BMR garbling material through offline MPC, with a malicious-security
SPDZ instantiation. The [MP-SPDZ real BMR entry](https://github.com/data61/MP-SPDZ/blob/9db52b9c8e9b988b936a9071289bbfd7e742c1b3/Machines/BMR/real-bmr-party.cpp)
selects RealProgramParty with binary-field shares and includes SPDZ and
MASCOT machinery. This is a code reference only.

A candidate deployment would require three independent operators with at
least one honest (up to two corrupt, security with abort), all three needed
for progress. Keep output preimage material shared and authorize only the
selected branch inside the computation. Proving that extension, binding
public keys, authenticated inputs and output meaning to the funded template,
verifying consistency across evaluations and preventing selective restart
remain open. Simply distributing a seed to everyone would recreate the
hash-only failure. A threshold signer alone cannot validate a false setup.
The current trusted operator offers none of these distributed guarantees.
