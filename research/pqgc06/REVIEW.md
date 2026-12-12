# PQGC-05 review and PQGC-06 preparation

Review date: 2026-12-12. Status: **STAGING_ONLY**. Release and settlement
qualification remain false; cryptographic security remains **UNVERIFIED**.

## Evidence checked

The reviewed EspressoVM head is
[`9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e`](https://github.com/patrickdugan/EspressoVM/tree/9c2d8431c6e16d308cd346d67d1a01e04e5b6e5e).
The sidecar head is
[`5bde9ade668c740185b62fe8c384abe22fd68e31`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/5bde9ade668c740185b62fe8c384abe22fd68e31).
Both draft PRs are open and their final push workflows passed.

This review locally reran the public bundle checker and the nine statement
reference tests. Regenerating the 23 fixtures reproduced the committed oracle
byte for byte. All 24 bundle members matched, totaling 158,648 bytes. The
2,540-byte manifest has SHA-256
`28d73d8da31a97d102ef4838cec2ef3637397b391ea9b2d505a0485db4f014d3`.
The committed [audit receipt](receipts/pqgc05_review.json) records these checks.
The Windows ZIP was unavailable. Native Rust proving, garbling and Core were
reviewed through source and hosted receipts during this audit.

| Hosted evidence | Observation |
|---|---|
| [Final assurance 48932781705](https://github.com/patrickdugan/EspressoVM/actions/runs/48932781705) | Python 3.11 and 3.12 each passed 51 tests; Lean and existing Core assurance passed |
| [Final staging 48932781860](https://github.com/patrickdugan/EspressoVM/actions/runs/48932781860) | Native and Core lifecycle passed; the expensive W5 job was skipped |
| [W5 execution 48932089278](https://github.com/patrickdugan/EspressoVM/actions/runs/48932089278) | Honest and substituted-proof sessions passed at `288743932f1eb556168532334b47d39c371f0486` |
| [Sidecar transport 48932015903](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48932015903) | Passed |
| [Sidecar Rust 48932015842](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48932015842) | Passed |

The six W5 implementation files used by the executed sessions match the final
evidence head exactly: `sessions.py`, `fallback/profile.sh`,
`fallback/session.rs`, `fallback/settlement.rs`, `vectors.py`, and
`src/espressovm/artifact_admission.py`. Each of the twelve measurement lines
in each W5 receipt appears in its corresponding hosted log. Ciphertexts and
ephemeral setup material were outside this audit.

## What the native proof now establishes

The [native receipt](../pqgc05/receipts/native.txt) records four accepted
fixtures, nineteen freshly proved semantic negatives rejected at product GKR,
and twelve rejected cross-statement substitutions. The harness invokes the
complete nondeferred circuit verifier. Source review found no definite
arithmetic or wiring defect in the inspected relation.

The application still owns an essential encoding boundary.
[`Records.encode`](../pqgc05/vectors.py) constructs both the structured header
and canonical JSON messages. The circuit hashes those messages, checks the
header constraints, and relies on the caller to keep the two representations
consistent. The documented interface requires caller-owned records.

A useful next adversarial case follows from the constraints: change both
structured outpoint copies together while preserving the original canonical
messages and their digests. Equality between the header copies survives that
change. The inference is that the raw relation can accept this representation
while the authorized encoder cannot produce it. This case has **not** been
executed. It belongs in the next API boundary tests, with the expected policy
and decoded transaction supplied independently by the verifier.

The native proof and commitment currently stay in process. Bincode size
measurements do not provide a hostile-input decoder. A deployable verifier
interface needs capped framing, bounded allocation, exact field validation,
and a separate evaluator process. The full verifier remains the acceptance
oracle for every parser and substitution control.

## Where the Bitcoin result ends

[`lifecycle.py`](../pqgc05/lifecycle.py) calls `signrawtransactionwithwallet`
before its proof calls. It checks the resulting bytes against the expected
policy, exercises native Flock, and relays a wallet-owned P2WPKH spend with a
six-block relative lock. Its receipt supports the 97,500-sat release and
the restart/replay/reorg observations.

Garbled output does not enter that signing or spending path. The funded reject
hashlock and the authority required to spend it remain open. The current
README's **PARTIAL** lifecycle classification captures this scope.

## Output commitments and the role that can spend

The producer in [`fallback/session.rs`](../pqgc05/fallback/session.rs) holds
both output labels and creates their choice-tagged commitments. The controller
authenticates the supplied setup with HMAC. The evaluator decodes its active
label against that setup, then checks `accept == want` using the fixture's
known answer.

The new [probe](authority_probe.py) imports the pinned controller's actual
authentication helpers and implements the Rust label hash byte for byte.
It supplies ephemeral labels to the decoder formula. The four cases show:

| Mapping | Authenticated before delivery | Decoded value | Fixture oracle |
|---|---|---|---|
| Honest reject | yes | reject | passes |
| Honest accept | yes | accept | passes |
| Reassigned reject label committed as accept | yes | accept | catches mismatch |
| Reassigned accept label committed as reject | yes | reject | catches mismatch |

Changing the setup digest after HMAC fails authentication. This is an executed
**DECODER_PROTOCOL_MODEL**, with no GSV run and no false accept through the
existing harness. Both malicious mappings fail the harness's known-answer
assertion. A production construction must establish the function and output
meaning independently of a fixture answer.

The same probe includes a finite witness-availability example. A producer
that already knows the raw reject label can satisfy a hash-only condition at
setup time. A branch that also requires an unavailable counterparty signature
stays unsatisfied in that model. This is a Boolean model of availability; it
does not execute Bitcoin Script or verify signatures. The complete branch
witness and the parties' roles determine whether knowledge of that label is
an authority failure.

## Size and disk budget

W5's measured ciphertext is **5,347,382,976 bytes** per session. Its largest
accounted payload is **5,356,419,045 bytes**. The transport temporarily keeps
both a producer copy and a received copy. The two ciphertexts alone require
**10,694,765,952 bytes**; builds and setup files add to that requirement.
These measurements come from the [W5 receipts](../pqgc05/receipts/valid0.txt)
and the pinned session code. The old F6 result belongs to another relation and
does not predict the complete Flock compiler's size.

[`resource_preflight.py`](resource_preflight.py) checks one filesystem against
two full accounted payload copies per concurrent session. Its default build
reserve is 8 GiB with 2 GiB additional headroom. Those are explicit planning
allowances, giving **21,450,256,330 bytes** required for one concurrent session.
The tool makes no reservation and deletes nothing. A later process or larger
build can consume the remaining capacity. It must run immediately before a
heavy stage, with build targets and temporary copies on the checked volume.

For WSL, guest free space alone cannot satisfy the check. The caller must also
supply a separately observed free-byte count from the Windows volume backing
the guest disk; the tool uses the smaller capacity. Recovering or modifying the
user's failed WSL installation is outside this preparation.

## Run this preparation

The local full Python suite passed **56/56**, including the five new capacity
tests. The authority receipt reproduced exactly under normal Python and
`python -O`. Both public bundle checks passed. A read-only capacity check on
the current Linux worker returned exit 2 because 16,101,666,816 free bytes
were below the default 21,450,256,330-byte plan. That observation concerns the
review worker; the user's Windows backing volume was not inspected.

```sh
python3 research/pqgc05/bundle.py
python3 research/pqgc06/verify_prep.py
python3 -m unittest discover -s tests -p test_pqgc_resource_preflight.py -v
python3 research/pqgc06/authority_probe.py
python3 research/pqgc06/resource_preflight.py /path/to/build-and-spool-volume
```

The [next goal](GOAL.md) starts with a tiny real-GSV authority experiment,
then makes the native record boundary enforceable. It carries the exact
Flock compiler obligations forward and conditions funded regtest work on a
complete witness design. All release flags remain false through this prep.
