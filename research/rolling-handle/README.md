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
showing the proposed output to the signer. The wallet still needs to check the
whole transaction, including change and fees. The directory has no signing power.

* install models trusted enrollment or a sequential batch replacement. A change
  to the contact pin requires separate recovery and re-verification, outside the model.
* reserve serializes allocation with SQLite BEGIN IMMEDIATE. Exposing a destination
  removes it from the pool permanently. Tickets last 600 synthetic seconds.
* admit consumes one matching invoice before a separate wallet decision. The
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

## Replay

Run `python -m unittest -v` in this directory. The focused suite passed 6/6
on Python 3.12.10. Eight workers across 32 invoices received 32 distinct slots.
A subsequent request stopped on exhaustion. Controls cover restart, replay,
expiry, amount and destination substitution, pin changes, duplicate scripts,
wrong network and stale epochs. Results are finite observations only.
