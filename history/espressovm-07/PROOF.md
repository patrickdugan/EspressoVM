# EspressoVM-07: provenance of accepted selections

Audited upstream commit: `3580b122962cca4089b92ae11cbd0ab1791682c5` in EspressoSystems/PQSB. The grouped-tag builder blob is `61dcf99efeb6b198fe70caf7e94ae91668f31106`; `model.py` is `ff9c7fb923da782111ce2da0431bfa6c011bee1c`; the paper is `3b754ad1cfc153764ce6bf0d7b6913f30e316b25`; `MultiPins113.lean` is `de10f100cb1e27950a65c9b3d614462b29ff898b`.

## Claim and scope

For the gateful standalone scripts at the four reduced geometries, the following structural argument forces every variable selection in an accepting execution to remove a script-pushed commitment entry. Track entries by provenance. Raw-byte inequality between witness values and commitments is unnecessary and is not established by acceptance. New dual-pool wrappers require a separate certificate of their emitted bytes.

Let `n` be the initial number of originals, `h` the number of openings, `g` the number of tags, and `q=h+g`, with `n>=q` and `h>=1`. Every original has exactly 20 bytes. Start with an arbitrary witness stack under their contiguous block.

## Count first

The full straight-line script has a fixed net stack effect on any successful execution. It ends with `w0-5*h-g` items when the witness begins with `w0` items. CLEANSTACK therefore forces `w0=5*h+g+1`, giving 44 or 49. This count uses no witness-role assumptions or pool-selection premise. Successful execution ensures all intermediate stack requirements, avoiding any issue with truncating natural-number subtraction.

Derivation: commitment pushes add `n`; selection events remove `2*(h+g)` items in total; cleanup removes `n-h-g`; each of the `h` gates removes four; the final public-key push and CHECKSIG have combined net effect zero. Fixed numeric-depth pushes are included in the net effect of their fetch operations.

## Conservation argument

Induct through completed selection events of a hypothetically accepting execution. Pending witness numbers form a known-length prefix above a contiguous block of surviving originals. Other witness entries remain below. The pending-count recurrence remains valid after a selection below the originals, since that selection leaves the original block unchanged.

Every fixed ROLL has depth `d>=n+t`, where `t` is the actual number of entries above the originals after its pushed depth operand is consumed. The bound uses initial `n`, so every such extraction remains below all surviving originals even if a previous variable selection reached below them. Opening PICK operations copy entries and leave originals in place. Only variable selections can remove originals, at most one per event.

At a variable ROLL, a negative or out-of-stack index fails. An above-block selection moves a pending number of at most four bytes. The ensuing EQUALVERIFY compares that number with a 20-byte digest and fails. For a tag event, its intervening fixed tag ROLL is still below the block: selecting a pending number reduces the actual top count by one, which makes its depth bound stronger. A fixed PICK can copy any value; its hash still has 20 bytes and the selected number remains immediately beneath that digest.

The four-byte bound on pending values follows from their earlier use through copies in arithmetic. The present candidates use only joins 2 and 4. Join2 is `2DUP SUB ABS`, so SUB checks both saved operands. Join4 is `3DUP SUB SUB`, whose two SUB operations collectively check all three saved operands. Any five-byte intermediate or final result is rejected by the next SUB, ABS, or variable ROLL. No claim about minimal numeric encoding is needed.

Thus every completed variable selection in an accepting execution takes an original or an entry below the block. Let `m<=q` count selections of originals. At the end of selection the schedule leaves zero pending entries, placing `n-m` originals at the top. If any selection chose below the block, `m<q`. Cleanup removes `n-q`, leaving `q-m>=1` originals at the top.

The first gate preserves its incoming top entry through its first CHECKSIGVERIFY. Its second CHECKSIGVERIFY uses that incoming top entry as public key B. A residual 20-byte original cannot be a valid ECDSA public key, so execution fails. Acceptance therefore forces `m=q`. Every variable selection removes an original. Removed entries cannot be selected twice.

## Fixed-depth arithmetic

The independent scheduling audit produced the values below. certificate.py also checks the emitted bytes, including every fixed depth and the exact cleanup and gate instructions.

| Geometry | Fixed ROLLs | Minimum `d-n-t` for ROLL | Minimum for PICK | Maximum fixed depth | Pending counts at variable selections |
|---|---:|---:|---:|---:|---|
| 422, n74, h8 | 11 | 0 | -1 | 116 | 3,2,1,3,2,4,3,2,1,0,0 |
| 224, n74, h8 | 11 | 0 | -1 | 116 | 2,1,3,2,1,4,3,2,1,0,0 |
| 424, n48, h9 | 12 | 0 | -1 | 95 | 3,2,1,3,2,5,4,3,2,1,0,0 |
| 424, n56, h9 | 12 | 0 | -1 | 103 | 3,2,1,3,2,5,4,3,2,1,0,0 |

ROLL margins: 422 `[30,5,0,38,20,5,32,12,7,27,18]`; 224 `[30,0,39,7,2,34,17,12,7,27,18]`; 424 `[35,5,0,43,25,5,37,17,12,7,31,21]`.

The negative fixed-PICK margin is permitted because PICK leaves the selected original in place. An assertion that every fixed fetch lies below the initial pool would fail on these scripts.

## Closing the field correspondence

After deriving the exact witness count and proving every variable selection removes an original, the fixed depths fetch their intended witness fields. The opening copied into each hash check is the same entry later checked by its gate. This establishes the appropriate bridge to the abstract pool-index model for the standalone selection and gate skeleton, subject to the verified opcode semantics and bytecode certificate.

EspressoVM-06's membership lemma can be instantiated over entries with unique provenance IDs. Acceptance does not generally prove its premises when entries are interpreted as raw bytes: tags have no enforced 32-byte input length, and witness bytes can duplicate commitment bytes. The proof here avoids that stronger premise.

## Remaining boundaries

The pinned Python model omits four-byte operand checks in PICK, ROLL and ADD. It cannot serve as the consensus oracle for this argument. There is no join3 in these candidate schedules. A separate semantics or Core control must check the numeric behavior.

This note supplies a mathematical induction argument. Finite execution replay and a Lean theorem conditioned on conservation premises must be described at their own scope. Full formal compilation and interpreter refinement, a cryptographic forgery bound, and integration into a dual-pool wrapper remain separate obligations.

The argument follows and generalizes the paper's Appendix D, whose original geometry is 422 with n113. Its initial-pool fixed-ROLL margins survive reductions of n because each fixed depth shifts by the same amount as n.
