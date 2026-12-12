# Testnet4 proof verification in EspressoVM

**STAGING_ONLY | UNVERIFIED**. These are read-only historical demonstrations.
There is no wallet, signing, deployment, chain submission or settlement path.
The default qualification and release settings stay unchanged.

The [verification module](../../src/espressovm/testnet4.py) invokes the
[isolated sidecar](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/4eb0b8c5b2d18e455d5d3a73cca0befd868f4986/integrations/pq-testnet4).
The backend checks a RISC Zero 3.1.0 STARK against a fixed guest identity
and the exact journal that EspressoVM constructs independently. It rejects
non-composite receipts, assumptions, non-Poseidon2 segments, incorrect
images, changed journals and altered seals. Its binary is trusted code.
A caller must obtain the executable and its SHA-256 from a trusted build.
Neither hash metadata nor the JSON report is a substitute for verification.

This is a post-quantum candidate under the
[upstream STARK assumptions](https://dev.risczero.com/api/3.0/security-model).
The upstream ZK target is subject to caveats including execution-length leakage.
The proof inputs here are public. There is no quantum security qualification
or claim of a post-quantum Bitcoin signature. This backend operates separately
from the unfinished garbled Flock verifier.

## What the two statements establish

1. From Testnet4 genesis through height 4, prove links, proof of work, time
   checks, the four single-coinbase roots and the resulting UTXO commitment.
   Genesis creates no UTXOs. Each successor contributes one immature output
   and skips one OP_RETURN. Four coins total 20,000,000,000 satoshis.
   Cumulative work including genesis is 0x500050005. The tip agrees with
   the [existing independent header fixture](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/4eb0b8c5b2d18e455d5d3a73cca0befd868f4986/integrations/bitvm3-nova/m12/fixtures/testnet4-k1-0-4.statement.json).
   The custom commitment is
   `2655e4229ee06b99ef2709ffbad0d7901f56c5a3d3a70b083f2045123985e17b`.
2. For [this historical transaction](https://mempool.space/testnet4/tx/2064dea73e5c94407ec53be8fa6c93bf3a4958ccd6efc4c53e7a6a557c13caed),
   prove output 1 pays 6,102 sats to script
   `0014693ae286bae3d1301ff222e2f3074099748ba105`.
   Recompute the TXID from the witness-free body, open the Merkle root
   at index 1 in block 3991, and check through block 3992. The pinned
   3980..3990 headers provide prior context. Two confirmations at the
   historical tip contribute 0x800080008 work.

These statements use separate windows. The proof makes no assertion about
the intervening blocks. Endpoint selection, the one- and two-transaction
block shapes and the difficulty periods are fixed by the fixtures. The
Bitcoin checks cover this restricted profile. Full consensus, canonical
chain selection, input signatures, payer intent, current UTXO status and
finality are outside the statements. The payment proof provides evidence
of inclusion, with no wallet interaction.

## Executed evidence

[EspressoVM run](https://github.com/patrickdugan/EspressoVM/actions/runs/48967437637/job/150610338187)
at [f73aae2](https://github.com/patrickdugan/EspressoVM/tree/f73aae2604cae4fc05cc512123ff2df1c3a87800)
used the pinned Rust sidecar and both default capacity checks succeeded.
The [aggregate log](hosted.txt) contains both application results. Each
execution took a single 65,536-cycle segment. Separate verifier timings
include the three cryptographic controls. Two witness mutation suites
and the independent rust-bitcoin cross-check also passed.
The [sidecar handoff](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/d21455cb333314a655005d3bba29872f3b7be837/integrations/pq-testnet4)
has the same image and two journal hashes on two other CPU runs.

| Statement | Proof JSON bytes | Proving seconds | Prover peak KiB | Verification seconds |
|---|---:|---:|---:|---:|
| Chainstate | 568,046 | 29.99 | 619,964 | 0.06 |
| Payment | 568,615 | 29.24 | 620,360 | 0.06 |

[Assurance](https://github.com/patrickdugan/EspressoVM/actions/runs/48967437577)
passed 59/59 tests on each of Python 3.11 and 3.12, deterministic
qualification comparisons and Lean checks. This research branch skips
the wallet-based regtest job. The previous math manifest is refreshed
for that CI file only.

## Reproduce

Use a fresh Linux x86-64 CPU worker with Git, Python 3.11+, Rust/Cargo,
GNU time, curl and tar. The committed capacity check runs before setup and
compilation. Temporary and build files must reside on the checkout volume.
The Bitcoin data is local. Network access is needed to fetch code and tools.

```bash
set -euo pipefail
sha256sum -c research/pq-testnet4/SHA256SUMS
git clone --no-checkout https://github.com/patrickdugan/zk-rusto-no-bitcoino.git _side
git -C _side checkout --detach 4eb0b8c5b2d18e455d5d3a73cca0befd868f4986
bash research/pq-testnet4/demo.sh _side "$(mktemp -d "$PWD/run.XXXXXXXX")"
```

The harness regenerates proofs and checks them in separate processes.
The guest image and journals must match on rerun. STARK bytes, timings
and RSS may vary. Only aggregate evidence is retained. To check another
encoding of one of these two claims, supply its proof file and a locally
trusted verifier build.

```bash
PYTHONPATH=src python3 -m espressovm.testnet4 payment "$PROOF" \
    --verifier "$VERIFIER" --trusted-sha256 "$VERIFIER_SHA256"
```

Replace `payment` with `state` for the genesis proof. Use the image
`dec5a1de564e1302928082092df23d2030d30b8420f52db126c5360712628908`.
The CLI has no override for the image, network or expected output. Use only
the pinned build in a trusted directory. The offline process limits proof
inputs to 8 MiB. This interface has no public network listener.
