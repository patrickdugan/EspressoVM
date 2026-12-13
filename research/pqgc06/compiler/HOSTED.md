# PQGC-06-C2 hosted result

**COMPLETE for the F128 component differential; PARTIAL for the complete Flock compiler.** UNVERIFIED, staging only, all custody/release/broadcast flags false.

Source commit: [7f77975875778f2e42b1b6b418148d5ab050354a](https://github.com/patrickdugan/EspressoVM/tree/7f77975875778f2e42b1b6b418148d5ab050354a/research/pqgc06/compiler). All six final source-commit workflows succeeded (C1, C2 and Assurance on push and PR). The C2 [push job](https://github.com/patrickdugan/EspressoVM/actions/runs/49177697411/job/151282930045) and [PR job](https://github.com/patrickdugan/EspressoVM/actions/runs/49177702484/job/151282947537) ran independently. Both built against pinned Flock and GSV sources, with matching resolved Cargo.lock SHA-256 `bcd2b348e186a90881623571222bb839c870f2ac066467f767719c639def047a`. That lockfile itself was not retained by the workflow; its exact bytes must be exported and checked in for a future dependency lock.

## Observed physical measurements

| F128 component, 256 input bits / 128 output bits | Karatsuba | GF(256) evaluation |
|---|---:|---:|
| Logical ANDs | 2,187 | 837 |
| Logical XORs (clear model) | 12,608 | 23,623 |
| Physical blocks (GSV writer) | 2,187 | 837 |
| Ciphertext bytes | 34,992 | 13,392 |
| Setup bytes | 24,624 | 24,624 |
| Selected-label bytes | 4,096 | 4,096 |
| Sum of the preceding three byte classes | 63,712 | 42,112 |

Ciphertext reduction 61.73%; this small fixture's setup, selected labels and ciphertext together shrink 33.90%. Public graph/fixture transfer, real admission, networking and larger connected circuit memory are outside that sum. Both runs produced identical physical sizes and expanded graph digests across all three input values per scheme (a general pair, zero and a modulus-reduction boundary), with fresh randomized garbling. Each run has 76 native differential cases, six successful GSV sessions and two corrupted-selected-label rejections. The native JSON receipts are byte-identical. The PR run took 0.66 s for its six-session suite including two negative evaluations, peak child RSS reported as 65,108 KiB. The push run took 1.02 s, 64,412 KiB. Individual times are noisy (see receipts); no throughput generalization to the full verifier is supported.

The native parity receipt covers multiplication (including public fixed multipliers), squaring, inversion and the F256 extension. GSV physical measurements cover F128 multiplication only. Complete transcript parity, connected GKR/Boolean/PCS checks, F256 and inverse physical garbling, malicious-garbler soundness and Bitcoin branch authority remain open. No private labels or proofs were exported.

## Continuation

Use [FIELD.md](FIELD.md) for the arithmetic construction, [README.md](README.md) for the transcript compiler. Retain this source pin as the C2 execution identity. Next capture the complete accepted native tape with independently derived literal/Back/Scaled slots, payload provenance and public-vector digest. Handle the historical 29-row and canonical SHZ 30-row profiles separately. Run clear-wire replay of every squeeze and PoW check, then close the arithmetic claims and measure the single connected graph. The next receipt must keep complete verifier size null unless the full graph has executed.

The hosted receipts were transcribed verbatim from successful job tee output. The push and PR native receipt content matches. Source and evidence manifests are separate so that adding evidence does not rewrite the executed code identity.

```sh
sha256sum -c research/pqgc06/compiler/FIELD_SHA256SUMS
sha256sum -c research/pqgc06/compiler/HOSTED_SHA256SUMS
node research/pqgc06/compiler/wire_field.js | diff - research/pqgc06/compiler/field_receipt.json
```
