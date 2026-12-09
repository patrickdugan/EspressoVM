# Bitcoin Core 31.1 source audit for EspressoVM-07

Core tag `v31.1` resolves through annotated tag object `bfa6a4b79cd4c1562fd32857e3147763efae37fb` to commit `9be056a8a72b624dae9623b2f7bded92c2a21c91`. Read through the GitHub connector on 2026-12-09. The findings below record the initial source inspection. The later native run is recorded in native-receipt.json: all 12 expected outcomes passed on Core 31.1 with network activity disabled and zero connections. Four five-byte operands accepted by the Python model failed Core block validation. Negative-zero PICK passed block validation and failed mempool policy. Two fresh native runs produced identical aggregate receipts.

## Pins

| Path | Git blob SHA |
| --- | --- |
| src/script/interpreter.cpp | 443714ceedaf6b0cc695316882080f79fb50316e |
| src/script/script.h | b06be9c975d3b48b704a02966d53a6c57907e001 |
| src/pubkey.h | 02ad7371a7964d17236f2f21f53f6e47fab792fe |
| src/pubkey.cpp | 264f861bc7a4c60a19599e5f414a84d156f74816 |
| src/policy/policy.h | 0bc7b32770833211913b82204f1b8fc4bdb4dfd0 |
| src/policy/policy.cpp | 46ec238c3b18fd1c0a5ce35f25d1b619317dafda |

Root source links:

- https://github.com/bitcoin/bitcoin/blob/9be056a8a72b624dae9623b2f7bded92c2a21c91/src/script/interpreter.cpp
- https://github.com/bitcoin/bitcoin/blob/9be056a8a72b624dae9623b2f7bded92c2a21c91/src/script/script.h
- https://github.com/bitcoin/bitcoin/blob/9be056a8a72b624dae9623b2f7bded92c2a21c91/src/pubkey.h
- https://github.com/bitcoin/bitcoin/blob/9be056a8a72b624dae9623b2f7bded92c2a21c91/src/pubkey.cpp
- https://github.com/bitcoin/bitcoin/blob/9be056a8a72b624dae9623b2f7bded92c2a21c91/src/policy/policy.h
- https://github.com/bitcoin/bitcoin/blob/9be056a8a72b624dae9623b2f7bded92c2a21c91/src/policy/policy.cpp

## Exact consequences

1. `CScriptNum` takes at most four bytes by default (`script.h`, lines 243–269). This size rejection applies regardless of `fRequireMinimal`. Arithmetic may *produce* a five-byte result; a later four-byte numeric operand rejects that result.
2. `OP_PICK` and `OP_ROLL` decode their index with that constructor (`interpreter.cpp`, lines 823–838). `OP_ADD`, `OP_SUB` and `OP_MIN` decode both operands with it (945–973). Unary `OP_ABS` does likewise near line 929.
3. `fRequireMinimal` comes from `SCRIPT_VERIFY_MINIMALDATA` (`interpreter.cpp`, line 432). An execution under standard mempool flags is stricter than witness consensus for nonminimal four-byte-or-shorter numbers. Never substitute minimality for the unconditional four-byte bound.
4. A 20-byte vector cannot be an ECDSA public key. `CPubKey::GetLen` recognizes lengths 33 or 65 from their prefix; `CPubKey::Set` invalidates every length mismatch (`pubkey.h`, lines 60–95). `GenericTransactionSignatureChecker::CheckECDSASignature` first constructs `CPubKey`, then rejects an invalid result (`interpreter.cpp`, lines 1692–1697). This holds without `STRICTENC` or `WITNESS_PUBKEYTYPE`. Those flags can reject earlier. A successful `CHECKSIGVERIFY` therefore excludes a 20-byte vector in its *public-key* operand.
5. Strict DER encoding checks allow total lengths 9 through 73, including the sighash byte (`interpreter.cpp`, lines 108–142). Length 20 is possible as an encoding. Do not claim that a commitment's 20-byte length excludes all DER-signature roles. Example encoding, without a valid-signature claim: `3011020101020c01000000000000000000000001` (one byte for r, 12 for s, seven bytes of overhead).
6. An empty signature passes `CheckSignatureEncoding` by design but evaluates false in ordinary ECDSA checking. Successful `CHECKSIGVERIFY` cannot use it.
7. A successful witness-v0 P2WSH script execution ends with exactly one true stack item (`interpreter.cpp`, lines 1832–1869), independently of the general `CLEANSTACK` flag. P2WSH removes the last witness item as the witness script, verifies its SHA256, then passes the rest to that executor (1922–1936). This statement is scoped to witness v0; the Tapscript `OP_SUCCESS` path can return before the final-stack check.
8. A standard P2WSH witness has at most 100 items *excluding* the witness script, item lengths at most 80, script length at most 3,600 (`policy.h`, lines 53–59 and `policy.cpp`, lines 294–304). The exact initial count for the standalone gateful tag program follows from its checked stack deltas and the final one-item requirement, as described in PROOF.md. Branch and altstack handling for the proposed reserve/assertion wrappers remains open.

## Minimal differential fixtures

All input witnesses below exclude the script. Each has been executed by PQSB `model.run(..., legacy=False)` at commit 3580b122962cca4089b92ae11cbd0ab1791682c5; every row returned accepted. The Core outcomes were subsequently observed through both `testmempoolaccept` and isolated block admission in core_probe.py and are recorded in native-receipt.json.

| Fixture | Script hex | Witness item hex, bottom first | Observed Core outcome |
| --- | --- | --- | --- |
| PICK with zero encoded in five bytes | 796d51 | 78;0000000000 | Numeric-size rejection under consensus |
| ROLL with zero encoded in five bytes | 7a7551 | 78;0000000000 | Numeric-size rejection under consensus |
| ADD with zero encoded in five bytes | 93 | 0000000000;01 | Numeric-size rejection under consensus |
| ADD with minimal minus 2^31 | 93 | 0000008080;ffffff7f | Numeric-size rejection under consensus |
| PICK with negative zero | 796d51 | 78;80 | Block accepts; mempool rejects |
| PICK with canonical zero | 796d51 | 78;empty | Block and mempool accept |
| ROLL with canonical zero | 7a7551 | 78;empty | Block and mempool accept |
| ADD with canonical zero and one | 93 | empty;01 | Block and mempool accept |

The four five-byte cases provide concrete executions accepted by the model and rejected by Core consensus. They do not establish a general inclusion relation between the interpreters' accepted programs. Source inspection shows that the upstream `PICK/ROLL/ADD/MIN` paths omit operand bounds; the native cases exercise `PICK`, `ROLL` and `ADD`. Its `SUB/ABS` paths already check a four-byte bound.

The additional key fixture uses `CHECKSIGVERIFY OP_1` with a valid signature for its funded transaction and a compressed public key truncated to 20 bytes. Before truncation, the corresponding 33-byte-key witness passes the Python model. The truncated witness fails the model, mempool evaluation and block validation. A separate transaction signed with the same public test scalar and the full 33-byte key passes all three checks. The signing scalar is one on a disposable regtest chain. These are executed ECDSA controls. The DER encoding example above establishes only that a 20-byte signature encoding can satisfy the syntax rules.

## Executed native replay

core_probe.py uses the existing Core 31.1 regtest harness to fund P2WSH outputs with these tiny scripts. It checks each funding output, then submits the candidate to `testmempoolaccept` and to `generateblock` on the isolated node. The node runs with `-connect=0`, `-networkactive=0`, `-dnsseed=0` and `-acceptnonstdtxn=0`; version 310100, regtest, disabled network activity and zero connections are checked. A separate nonstandard-output control verifies that standard mempool policy is enabled.

The receipt records model, mempool and block outcomes separately. Rejected candidates are required to reach Script evaluation, and failed block attempts must preserve the chain tip. Negative-zero PICK is accepted in a generated block after its mempool rejection, which supplies the observed policy/consensus distinction. The final-stack controls use a one-opcode true script with either zero initial items or one extra item. The empty initial stack passes both native checks; the extra-item witness fails both with the exact-one-item error.

Two fresh executions produced the same aggregate receipt. The exact Core Script error prefix is retained, while per-run transaction identifiers and outpoint suffixes are omitted. The executed programs are small semantic probes; the reduced standalone tag programs and reserve/assertion graph were not executed by this harness.

## Remaining proof obligation

Byte-length facts exclude commitments from numerical operands and public-key operands. They do not prove every dynamically selected 20-byte value originated in the pool, because an unconstrained witness can also contain 20-byte values. PROOF.md supplies the conservation argument for the audited schedules, while Conservation.lean checks the list and counting lemmas. The bytecode certificate tracks fixed ROLL margins and copied values. Full interpreter refinement remains open.
