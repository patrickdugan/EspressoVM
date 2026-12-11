# EspressoVM-07: provenance of accepted selections

Parent: `9b95fc65c84345fef35cf2877a579ccfb7f218b4`.
Research branch: `research/espressovm-01-20261209`, draft PR #12.
The repository and pinned upstream trees contain no AGENTS.md.

## Result

The conservation argument establishes that every variable selection in an
accepted execution of the audited standalone gateful programs removes an
original script-pushed commitment entry. The evidence combines a mathematical
induction over the emitted schedule, an executable certificate of its fixed
depths and stack effects, and Lean lemmas for conservation and cleanup.
The bytecode and Core semantics connection is documented in PROOF.md and
SOURCE-AUDIT.md. Formalization of the complete interpreter remains open.

The argument permits witness bytes to equal commitment bytes. This matters
for EspressoVM-06: its generic list lemma assumed the selected value was
absent from surrounding regions. Entry provenance supplies the appropriate
distinction for this program. A raw-byte exclusion premise remains stronger
than the property established here.

| Reduced standalone geometry | Original entries | Variable selections | Fixed cleanup drops | Forced initial witness items | Minimum fixed ROLL margin |
| --- | ---: | ---: | ---: | ---: | ---: |
| 422, eight positions | 74 | 11 | 63 | 44 | 0 |
| 224, eight positions | 74 | 11 | 63 | 44 | 0 |
| 424, nine positions | 48 | 12 | 36 | 49 | 0 |
| 424, nine positions | 56 | 12 | 44 | 49 | 0 |

The margin is `fixed_depth - initial_pool_size - entries_above_originals`,
measured after consuming the pushed numeric operand. Fixed PICK margins can
reach -1 because copying preserves the original entry. The witness counts
exclude witnessScript and apply to the standalone body. EspressoVM-06's
larger reserve/assertion counts remain intended wrapper shape contracts.

## Why cleanup enforces the pool boundary

Let `E=h+g` be the number of selections. Only a variable ROLL can remove an
original entry: each fixed ROLL clears the entire initial pool plus the
upper stack region. An attempted selection above the originals returns a
saved numeric operand, whose at-most-four-byte encoding fails equality with
the following 20-byte hash result.

Suppose `k` selections remove originals and a remaining selection reaches
into the witness. Selection ends with `n-k` originals on top. The fixed
cleanup drops `n-E`, leaving `E-k` originals. The first gate uses its incoming
top entry as the public key in its second CHECKSIGVERIFY. A surviving
20-byte original fails that check. An accepted execution therefore has
`k=E`, which also makes every event's provenance flag true.

The exact witness count follows independently from stack effects: a
successful straight-line execution ends with `w-5h-g` items. P2WSH requires
one true final item, so `w=5h+g+1`. After the provenance argument, the fixed
depths identify the intended opening and tag fields.

Appendix D of the pinned Espresso paper gives the original n=113, 422
conservation argument. This tranche checks its premises for the reduced
geometries and records the emitted-byte evidence and native boundary controls.

## Executed Core controls

`core_probe.py` uses isolated Core 31.1 regtest nodes with network activity
disabled, zero peers, and standard mempool policy enabled. Every candidate
has a funded synthetic input. Both testmempoolaccept and block admission
are recorded in native-receipt.json.

| Result | Count |
| --- | ---: |
| Fixtures with expected outcomes | 12/12 |
| Python-model accepts | 10 |
| Core mempool accepts | 5 |
| Core block accepts | 6 |
| Model/Core consensus disagreements | 4 |
| Mempool-policy/consensus disagreements | 1 |
| Unexpected outcomes | 0 |

The four consensus disagreements are five-byte operands to PICK, ROLL and
ADD. The pinned Python model accepts them; Core rejects them during Script
evaluation. Negative-zero PICK passes block validation and fails mempool
policy. The remaining controls exercise canonical numbers, a valid signature
under a compressed key, rejection of a 20-byte key, and the final stack count.
Two fresh local native runs produced identical aggregate receipts.

The committed probe validates the pinned upstream source blobs, the Core
harness blob, and the extracted bitcoind digest. Per-run transaction and
outpoint suffixes are removed from aggregate block errors; the exact Script
error prefix is retained.

## Certificate and Lean scope

The static replay checks seven emitted programs, 139 fixed fetches (80 ROLL
and 59 PICK), and 5,928 in-pool rank choices for erased stack shape.
All 35 deliberate bytecode mutations are rejected. The finite rank checks
cover the enumerated program shapes; the general accepted-execution argument
uses the induction and conservation lemmas described above.

`certificate.py` recognizes the actual gateful output of the pinned upstream
builder for the four reduced geometries and three published controls. Its
independent schedule and bytecode checks validate the fixed fetch targets,
the initial-pool ROLL margin, every in-pool rank's erased stack shape, and
the exact cleanup/gate instructions. Public dummy commitment bytes make the script hashes and receipts
reproducible. The certificate uses
59-byte T-length constants throughout; this does not qualify a security level.

An automatic cybersecurity filter stopped the parallel worker during the
concrete witness-construction subtask. That fixture is omitted from the
committed code and receipt. The delivered certificate performs static
bytecode checks. The separate native probes record the 12 completed Core
boundary controls.

`Conservation.lean` checks the generic fixed-ROLL preservation lemma, numeric
width exclusion, residual-count identity and key-boundary argument. Its
event-list corollary forces every selection flag to record an original.
Eight target declarations print their axiom inventory. Seven use Lean's
`propext` and `Quot.sound`; the concrete count declaration uses no axioms.
The source has no sorry terms or custom axioms.

EspressoVM-06 hosted run
[48308302202](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/48308302202)
also completed successfully, including its two conditional boundary theorems.

## Reproduce

Use a clean PQSB checkout at commit
`3580b122962cca4089b92ae11cbd0ab1791682c5`. Run from this repository's root:

```bash
sha256sum -c research/espressovm-07/MANIFEST.sha256
python3 research/espressovm-07/certificate.py /path/to/PQSB --check research/espressovm-07/receipt.json
lean research/espressovm-07/Conservation.lean
BITCOIN_BIN=/path/to/bitcoin-31.1/bin python3 research/espressovm-07/core_probe.py /path/to/PQSB --check research/espressovm-07/native-receipt.json
```

The workflow `.github/workflows/espressovm-07.yml` pins the checkout and upload
actions and verifies both downloaded compiler/node archives. It replays the
certificate and native receipts in separate jobs and retains their outputs
along with the Lean log. The manifest binds the committed source and receipts.

| Dependency | SHA-256 |
| --- | --- |
| Lean 4.19.0 Linux archive | `6fe3ce97a58f44e2b3567d455b994eacec5bfe9ae7774f2a573444480ba813fe` |
| Core 31.1 Linux x86_64 archive | `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e` |
| Extracted bitcoind | `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08` |

## Remaining work

The emitted shared reserve/assertion wrappers still need a branch and
altstack certificate. Their intended shape counts in EspressoVM-06 do not
establish that connection. The cryptographic event bounds for the modified
pool sizes, adaptive disclosure composition and fixed settlement policy
remain separate obligations. Every reduced security profile retains
UNVERIFIED status. Full Core interpreter formalization also remains open.

This tranche changes research code and evidence. Existing dispute scripts,
the node's consensus rules and public-chain state are unchanged. Native
execution covers small semantic probes. No reduced candidate graph was
funded or executed.
