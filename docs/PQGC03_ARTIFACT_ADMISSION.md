# PQGC-03 artifact admission for EspressoVM

`espressovm.artifact_admission.PqgcArtifactClient` receives, inspects and reserves
a PQGC-03 ciphertext artifact for later evaluation. Its return type is
`ArtifactAdmission`. It carries transport status and an external statement
context; `evaluator_verdict` stays null, `settlement_authorized` stays false and
security qualification stays `UNVERIFIED`.

This integration uses F6 by default, with F2 available through an explicit
profile selection. The accepted ciphertext sizes are 1,013,709,616 bytes for
F6 and 1,047,925,840 bytes for F2. Input-label delivery remains an outstanding
protocol requirement.

## Source pins

| Component | Pin |
| --- | --- |
| EspressoVM starting implementation | `07cb0048101ba7749f17a1217bd5df0972eab818` |
| PQGC-03 transport commit | `876f6df5a400c0600bded5123a3c4bb62bfe29bd` |
| External script | `integrations/flock-gym/pqgc03/pqgc_session.py` |
| Script SHA-256 | `1ff592b5bc6b6a5acf0b3868e8c0eac4392528bec2ee2be4edcd8185a79b99e8` |

The [pinned transport source](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/876f6df5a400c0600bded5123a3c4bb62bfe29bd/integrations/flock-gym/pqgc03/pqgc_session.py)
stays in its own repository. The client reads a bounded regular source file,
checks its digest and runs those verified bytes in an isolated Python
subprocess. It never imports the transport package into EspressoVM. Executing
the checked snapshot avoids a source-path replacement between verification and
process startup.

Both stdout and stderr have a 64 KiB limit. The default deadline is 120 seconds,
configurable up to one hour. A timeout or output overflow kills the process
group and fails admission. The operator controls the local Python installation,
the source checkout and the private spool. POSIX is required by the transport.

## Statement context

The context digest includes all existing `ProofStatement` fields:

- `statement_id`
- `policy_digest`
- `claimed_state_root_hex`
- `expected_state_root_hex`
- `payout_amount_sats`

The encoding adds schema `espressovm-pqgc-context/v1`, domain
`espressovm/artifact-admission/v1`, application `espressovm` and the network.
It uses sorted compact ASCII JSON with a final newline, then SHA-256.
`fixtures/pqgc03_context_vector.json` supplies a deterministic synthetic vector.
The monetary field must be an integer number of satoshis; booleans and floating
point values fail validation.

This digest associates an artifact with the application's requested statement.
An audited mapping from the settlement statement to F6's public-input relation
is still required before circuit execution can establish that statement.

## Run the staging flow

Use an operator-owned statement file containing the five fields above. Produce
its context digest with:

```bash
PYTHONPATH=src python3 -m espressovm.artifact_admission context \
  --statement /operator/private/statement.json --network regtest
```

Supply that digest to the pinned PQGC-03 packer with a retained F6 or F2
ciphertext and its public producer receipt. Obtain the resulting manifest
digest through an authenticated control channel. The caller supplies that
digest explicitly on every adapter invocation.

```bash
PYTHONPATH=src python3 -m espressovm.artifact_admission receive \
  --statement /operator/private/statement.json \
  --core-script /operator/zk-rusto-no-bitcoino/integrations/flock-gym/pqgc03/pqgc_session.py \
  --manifest /operator/private/manifest.json \
  --expected-manifest-sha256 MANIFEST_DIGEST_FROM_CONTROL_CHANNEL \
  --ciphertext /operator/private/ciphertext.ct \
  --spool /operator/private/pqgc-spool --profile F6 --network regtest
```

The spool's parent directory must exist. It and its ancestors remain under
operator control. Interrupted receives can be repeated with the same original
manifest and source file; the transport rechecks saved chunks before resuming.

Replace `receive` with `inspect` and omit `--ciphertext` to recheck a complete
artifact. `claim` additionally requires `--request-id`, a caller-held lowercase
SHA-256 identifier which the application must save before invoking the command.
Repeating a claim with that identifier recovers the same handoff reservation.
A different identifier is rejected after the reservation has been consumed.

The adapter rejects synthetic artifacts, unknown receipt fields, changed
profile counts, mismatched context or manifest digests, and any asserted proof
or settlement authority. Its result contains no acceptance boolean or dispute
preimage. Existing `ProofVerifier` implementations and settlement transitions
continue through their existing APIs.

Completed payloads can be retired through the pinned transport's `retire`
command. That operation preserves replay history. The application must finish
using a handed-off artifact before arranging retirement.

## Python integration

```python
from pathlib import Path
from espressovm.artifact_admission import PqgcArtifactClient
from espressovm.proof_system import ProofStatement

statement = ProofStatement(
    statement_id="owned-claim-1",
    policy_digest="11" * 32,
    claimed_state_root_hex="22" * 32,
    expected_state_root_hex="33" * 32,
    payout_amount_sats=10_000,
)
client = PqgcArtifactClient(Path("/operator/pqgc_session.py"))
admission = client.inspect(
    statement,
    Path("/operator/private/manifest.json"),
    Path("/operator/private/pqgc-spool"),
    expected_manifest_sha256=manifest_digest_from_control_channel,
    expected_profile="F6",
    expected_network="regtest",
)
```

The values in this example describe a synthetic application statement. The
artifact is available only after a producer has created a matching manifest
and the receiver has admitted the exact ciphertext bytes.

## Verification and remaining work

```bash
PYTHONPATH=src \
PQGC03_CORE_SCRIPT=/operator/zk-rusto-no-bitcoino/integrations/flock-gym/pqgc03/pqgc_session.py \
python3 -m unittest discover -s tests -p test_artifact_admission.py -v

PYTHONPATH=src python3 -m unittest discover -s tests -v
```

The focused suite checks the subprocess adapter with explicitly mocked tools
and a real subprocess using the pinned transport to reject a forged tiny F6
manifest. CI checks out that exact external source and runs the control on
Python 3.11 and 3.12. Mock outputs never count as actual garbling evidence.

Independent evaluator execution and output-label verification remain to be
connected. Malicious-garbler qualification, authenticated evaluator-label
delivery and the statement-to-circuit mapping also remain open. No Bitcoin
transaction or custody transition is performed by this module.
