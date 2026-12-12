# Authority decision before funding

STAGING_ONLY · UNVERIFIED · settlement_authorized=false · all release qualifications false

The only candidate admitted to disposable regtest is a trusted controller with
separate branch keys. One operator plays every role. Separation below is a
protocol convention, with no protection against that operator. No PQSB vault
is created, replaced or released. The toy AND joins two controller-supplied
bits (native verification and local policy). GSV does not verify a Flock proof.

**Blocked hash-only design.** For script H = SHA256 <h0> EQUAL, the entire
witness is [L0,H]. The producer creates both 16-byte LE output labels. The
auditor recreates both before selection, computes SHA256(L0) = h0 and has H.
Both can therefore spend at setup as soon as an output exists, without an
evaluation. The experiment checks this equality on each honest instance.
W5's SHA256(domain || salt16 || index_u64le || bit_u8 || label16) is a
different hash. Neither hash authorizes an independent signature.

**Candidate S** (script numbers 6 and 12 use small-integer opcodes)

    IF SHA256 <h0> EQUALVERIFY <K0> CHECKSIG
    ELSE IF 6 CHECKSEQUENCEVERIFY DROP SHA256 <h1> EQUALVERIFY <K1> CHECKSIG
         ELSE 12 CHECKSEQUENCEVERIFY DROP <KT> CHECKSIG ENDIF
    ENDIF

Stacks below run bottom to top including witnessScript. e is an empty
vector and 01 is a one-byte vector. Each signature is DER with SIGHASH_ALL
for the actual outpoint, amount, version-2 transaction, sequence, outputs
and S. Use distinct keys because the selectors are outside the signature.

|Path and complete witness|At setup and funding|After evaluation|After disclosure|Crash before decision|
|---|---|---|---|---|
|Reject [sig0,L0,01,S], sequence 0|Garbler and controller know L0. Only signer 0 can make sig0.|Evaluator learns L0 on false. Controller authenticates that branch and exact request. Signer 0 signs only then.|Challenger can submit. Observers can rebroadcast the same spend.|No signature. Retire.|
|Release [sig1,L1,01,e,S], sequence 6|Garbler and controller know L1. Only signer 1 can make sig1.|Evaluator learns L1 on true. Signer 1 needs the corresponding controller grant.|Claimant can submit after maturity. Observers can rebroadcast.|No signature. Retire.|
|Recovery [sigT,e,e,S], sequence 12|Recovery signer can sign immediately but must wait to spend.|Independent of either decision.|Recovery party or any relay can submit the signed transaction after maturity if unspent.|Recovery remains available with that key.|

The script, public keys, selectors and candidate transaction templates are
public to funder, claimant, challenger, evaluator, garbler and all signers.
The funder has only the funding wallet. Claimant and challenger have no keys
or labels by default. Each signer knows only its own secret by design. No
signature exists at setup. The controller knows the seed, both labels and
grant key. Together with the signer it can spend without evaluating. An
honest signer trusts the controller's result. Losing either service stops
normal progress. Recovery can race an unconfirmed spend after 12 blocks.
A crash after signature disclosure cannot revoke a spend even on reorg.

The audited binary and host must be honest. Reconstruct the exact one-gate
AND, both output meanings, constants, table and commitments before registration.
Use private per-session randomness. The authenticated profile and domain bind
context, policy and S before funding. The later grant binds the funded request.
The fixture equality is a diagnostic only. The SQLite writer uses a process
lock and refuses even an identical repeat reservation. A simulated independent
counter detects database-only restore. Rolling both back defeats it. This
single writer does not exercise replicated_service quorum or claim Byzantine,
hardware, secure erasure, global disclosure or post-quantum protection.

## Delivery and crash boundaries

The auditor retains the reconstructed 320-byte frame digest. Registration
fixes the session, script and policy domain. After durable reservation the
controller authenticates that domain, profile, frame, exact request, selected
bits and selected labels. The receiver recomputes these bindings before
launching the evaluator. This is a local shared-key check. The auditor,
receiver and grant issuer still share a trust boundary. The signer's used
flag is volatile. On process loss discard all grant keys and retire pending
sessions. The restart test exercises the reservation service only.

For H, setup knowledge of L0 persists through evaluation for anyone retaining
the seed or label. The evaluator additionally has L0 on reject. After
disclosure every observer has the full witness. A crash cannot revoke any
retained copy. For S, a crash after evaluation but before signing leaves the
same label holders without a signature. Once signed, anyone retaining the
stack can submit at maturity. In the single operator experiment the operator
has all signing keys and both labels at funding, so can assemble **every**
stack before evaluation. The delays limit when each transaction can confirm.
Honest adherence to the controller path is essential.
