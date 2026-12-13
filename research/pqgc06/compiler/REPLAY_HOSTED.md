# PQGC-06-C3 hosted result

**COMPLETE for the accepted-transcript wire differential across both selected profiles. PARTIAL for the connected Flock verifier.** Staging only; UNVERIFIED; all release, custody and public broadcast flags remain false.

Executed source: [8e85ea272eb151a49432d6bd1c331fc2f2f4cf44](https://github.com/patrickdugan/EspressoVM/tree/8e85ea272eb151a49432d6bd1c331fc2f2f4cf44/research/pqgc06/compiler). Native Flock workspace locked at `d5050a6baaccec3270c0609dd74c9f8d75dd5f24`. [Historical push job](https://github.com/patrickdugan/EspressoVM/actions/runs/49178553137/job/151285686440) and [canonical SHZ PR job](https://github.com/patrickdugan/EspressoVM/actions/runs/49178557393/job/151285699660) succeeded. The [SHZ push job](https://github.com/patrickdugan/EspressoVM/actions/runs/49178553137/job/151285686721) reproduced its aggregate byte for byte. The independent historical PR job also reproduced its aggregate byte for byte. Source workflow status at capture: 7/7 succeeded; the push C3 workflow passed all three jobs.

## Exact native parity and logical circuit counts

| Per fixture | Historical (29 rows) | Canonical SHZ (30 rows) |
|---|---:|---:|
| Unique accepted fixtures | 4 | 1 |
| Public F128 words | 158 | 162 |
| Observed words matched | 1,201 | 1,201 |
| Squeezes | 231 | 231 |
| Challenge words matched | 772 | 772 |
| Nonce checks passed | 201 | 201 |
| Forks / merges | 2 / 2 | 2 / 2 |
| Seed / merge words sharing exact wire identities | 8 | 8 |
| Scaled F128 slots | 1 | 1 |
| BLAKE3 compressions | 2,465 | 2,466 |
| Clear logical ANDs | 23,702,669 | 23,713,070 |
| Clear logical XORs | 111,871,999 | 111,921,145 |
| Physical ciphertext | unmeasured | unmeasured |

Both profiles independently match the native transcript shape digest `76956ace9251b97e72607ac48551cb3af72f3292597a367086c1f9da7855fbb9`. Their circuit digests and diagnostic graph fingerprints remain distinct. The 30-row case was captured and replayed independently; the historical symbolic binding also happened to match this canonical 30-row schedule. This is observed compatibility for these two circuits, not evidence for arbitrary row counts.

All five cases match the native Flock public-vector digest, observations, challenges and grinding decisions. For each case a deterministic nonce mutation is rejected on the same full logical topology. The synthetic regression additionally tests oracle isolation by corrupting an expected challenge without changing the gate graph or grinding predicate. The historical job also reruns and rejects all 12 directed native cross-statement proof substitutions. The earlier 19 semantic negatives are not newly rerun here. Native substitution rejections are ordinary verifier results rather than connected-circuit negative controls.

The historical replay suite took 58.28 s, peak child RSS 1,163,060 KiB. The SHZ PR suite took 11.02 s, peak child RSS 1,163,004 KiB, and its independent push rerun 13.73 s. These include native work and clear replay, not GSV garbling. At a strictly conditional 16 bytes per emitted AND, with every logical AND emitted, the transcript-only projections are 379,242,704 B and 379,409,120 B respectively. Physical writer count and whole-verifier size remain null. The transcript predicate only certifies the grinding conditions; Flock acceptance additionally requires closure of the arithmetic and opening checks.

## Reproduce and continue

The exact aggregate JSONs are `hosted_replay_historical.json` and `hosted_replay_shz.json`, copied from successful job tee output. The source and evidence manifests are independent; the committed raw data contain no proof openings, private labels or signed transactions.

```sh
sha256sum -c research/pqgc06/compiler/REPLAY_SHA256SUMS
sha256sum -c research/pqgc06/compiler/REPLAY_HOSTED_SHA256SUMS
node research/pqgc06/compiler/wire_replay.js --selftest | diff - research/pqgc06/compiler/replay_selftest.json
```

For PQGC-06-C4, expose the shared transcript graph state (derived challenges, observed proof words, public vector and cap wires) to the wiring checker. Preserve actual variable identity across both halves of the verifier. Derive its live mask and sigma table from the authoritative circuit. Use the existing checked-auxiliary division equation for product GKR with an explicit nonzero denominator condition, or compare it against a fully wired inverse. The prior sidecar component accepted externally supplied challenges; C4 must use the challenge wires from C3, with native checkpoints only as diagnostics or checked auxiliary inputs. Include every terminal sigma and gather relation, and keep proof-field provenance explicit. Continue with the Boolean/matrix and PCS claims after the connected wiring checker passes all applicable native and mutation controls. The next complete graph must include the full expanded topology digest and actual GSV writer receipts before projecting custody or deployment.
