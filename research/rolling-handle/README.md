# Rolling handle 01 • one contact, fresh invoices

**Scope** Synthetic local host model. Cryptographic assurance UNVERIFIED.
No real wallet, chain transactions or live directory. Python 3.11+ standard library.

A sender saves $olive after checking the recipient's contact fingerprint through
a trusted channel. For a new payment the wallet generates a new random 128-bit
invoice ID. The person sees a familiar contact and amount. The wallet reserves
a fresh destination for that invoice. If connectivity drops, retrying the same
ID returns the same unexpired ticket. A separate payment, even for the same
amount, needs a new invoice. Never cache the last destination as the contact.

## Boundary with EspressoVM

This is an application experiment above the [architecture checkpoint](https://github.com/patrickdugan/EspressoVM/tree/07cb0048101ba7749f17a1217bd5df0972eab818).
The fixture supplies a batch of distinct P2WSH-shaped scriptPubKeys. Dummy hashes
have no associated spend path. A future wallet would prepare independently
controlled receive scripts and authenticate the batch against a pinned recipient
identity. The host must verify the live epoch and exact invoice binding before
showing the proposed output to the signer. The model now checks a complete
synthetic input and output list. The directory has no signing power.

* install models trusted enrollment or a sequential batch replacement. A change
  to the contact pin requires separate recovery and re-verification, outside the model.
* reserve serializes allocation with SQLite BEGIN IMMEDIATE. Exposing a destination
  removes it from the pool permanently. Tickets last 600 synthetic seconds.
* admit consumes one matching invoice and its inputs after wallet review. The
  simulator makes no payment. If interrupted after admission, reconcile the prior
  payment before making any new request. Expiry cannot invalidate a Bitcoin output.
  Keep monitoring issued scripts for late payments.
* Exhaustion stops issuance until the recipient provides a fresh batch. Replacement
  invalidates pending tickets. A future service needs authenticated request quotas
  to prevent exhaustion and a way to refill securely after device loss.

[BIP 353](https://bips.dev/353/) discusses human-readable names and rotation.
Here a name is local and each new invoice gets its own slot, even within one DNS
cache interval. A directory operator can still correlate requests. The host
assumes trusted time, local persistence, honest enrollment and one authoritative
database. A database rollback, forked replicas or compromised directory could
violate these assumptions. A deployable design needs authenticated manifests,
a verifiable current epoch and an allocation service that survives rollback.
Preventing substitution also requires a trusted confirmation display beyond model control.

Fresh scripts reduce simple address linkage. They cannot protect an exposed key
or secure a vulnerable spending or recovery path. The experiment verifies no
post-quantum signature, consensus constraint, spend authorization or ZK proof.
The recipient can accept ordinary Bitcoin only through compatible wallet software.
A Bitcoin slot cannot rotate an exchange address or a Trust Wallet USDC address.
This protocol has no Cash App integration.

## Wallet intent and admission

Only `admit(intent, proposal, now)` can admit a payment in this model. The earlier
scalar signature has been retired. The expected `WalletIntent` comes from
the local wallet's independent record of the recipient and the reviewed payment.
A caller must never fill it in from the proposal or a model's interpretation of
a chat message. The wallet supplies the exact script it verified independently
of the directory, the input IDs with their values, the expected change output
if any, a fee ceiling and the approval expiry.

The transaction reader supplies a separate immutable `Proposal` including the
complete ordered output list. The host compares that list with one recipient
and at most one wallet change output. It computes the fee from wallet-known
inputs. SQLite checks the original live reservation, marks the invoice consumed
and claims all input IDs in one transaction. Rejection rolls back all changes.
A successful admission returns the computed fee for testing.

A prior destination for the same contact can still be valid in another system.
Its acceptability there says nothing about what the user approved for this invoice.
The local policy requires the current reviewed script. This model has no
exchange account evidence and gives no guarantee about an exchange credit.

### Assumptions and limits

The wallet's confirmation display, script ownership check, input values,
time source and transaction reader are trusted. There is no raw transaction
parser or signer here. A real wallet would need to check that the exact
transaction it signs matches the final reviewed representation. The model
does not implement actual input selection, change ownership derivation,
replacement transactions or post-crash reconciliation. Tests use a fresh
database. Never import a previous experiment's ledger as a trusted source
of input usage history. The previous version recorded only invoice usage.

## Replay

Run in this directory with Python 3.11 or later.

```sh
python -m unittest -v
python test_intent.py
```

The suite passed 10/10 on Python 3.12.10. The second command reproduces
[intent-receipt.json](intent-receipt.json). The unit suite checks it for equality.

| Check | Observed result |
| --- | --- |
| Different recipient, invalid ticket, changed inputs or outputs, amount, time and fee controls | 38 of 38 rejected |
| Matching payment with change after the refusals | Admitted with 150 sats fee |
| Exact payment without change at the fee ceiling | Admitted with 200 sats fee |
| Concurrent admission of the same invoice | One admission in 16 attempts |
| Distinct invoices from eight workers | 32 distinct slots |
| Two different invoices sharing an input | Second refused, then admitted with a fresh input |

The receipt counts only the first two rows. The other rows are separate tests.
These are finite observations on synthetic inputs. Native Bitcoin execution,
formal proof and quantum security qualification are outside this exercise.
