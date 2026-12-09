# EspressoVM-08: shared wrapper interface certificate

Parent f9514778c06dbbf51660067cc4f05dda561d2ec6. Existing dispute builders and protocol code are unchanged.
No AGENTS.md at root, research, or target directory. The previous tranche's
automatic worker block on concrete witness construction is respected; no
such fixture is attempted here.

## Scope and method

Audit the original reserve and assertion prefix builders from their pinned
source definitions. The existing builders are used only to emit the prefix
on public dummy constants in memory; the old shared-tail call is intercepted
by an empty stub that validates the expected argument shape. The static
harness combines that prefix with a common grouped-tag middle from the
pinned upstream standalone builder and the park/restore instructions, for
resource measurement and inspection only. No spendable witness, transaction,
signature, keypair, solver, or network operation is constructed. No raw
candidate bytes are emitted in reports or installed in existing graph code.

The six candidates come from EspressoVM-03's arithmetic boundary and the
four reduced standalone programs in EspressoVM-07 (all T constants 59).
For both independent dummy pools in each wrapper, the prior standalone
certificate must pass and the branch-specific projected bytecode must
equal the pinned standalone builder output for that pool. The middle
must contain no conditional or altstack operations. The abstract prefix
interpreter tracks stack roles under modeled hash equalities and a supplied
CSV predicate. It checks both reserve paths, both recovery claim cases,
and delayed release. These are symbolic prefix controls, not actual Script
witness execution, signature checks, real preimages, CSV consensus checks,
or proof of settlement binding. Distinct dummy constants allow exact
symbolic branch identity checking.

The expected receipt is independently calculated from pinned previous
receipts. The hosted test compares all resulting byte/op counts and
symbolic outcomes with it. There are 6 wrappers, 15 successful-path
controls, 39 guard-failure controls, and 12 branch projections. Both
branches of each wrapper use the same geometry. The two recovery case
choices share one recovery pool in the model, as in the existing prefix;
this does not establish safe multi-disclosure.

Lean Wrapper.lean states the branch-key park/restore relation for a body
with no altstack access and the intended body count. Signature checking,
transaction digest semantics, actual bytecode execution, arbitrary witness
semantics, and the prefix guard truth predicates remain external. In
particular projecting the branch's middle does not preserve transaction
signature digests: changing the committed witnessScript and CODESEPARATOR
context changes those digests. The old presigned graph cannot be reused.

## Test status at authoring

The expected aggregate contract was calculated in an ECMAScript tool
runtime from the pinned EspressoVM-06/07 receipts. Direct repository access
in the local container failed DNS resolution; Lean and Core executables
were absent. The Python emitted-byte/prefix replay and Lean compilation
are submitted for hosted verification. Actual CI verdict is to be read
from the pinned run. No fresh native candidate graph execution or
cryptographic qualification. The full repository suite is not run.

## Replay

    python3 research/espressovm-08/interface.py /path/to/pinned/PQSB
    lean research/espressovm-08/Wrapper.lean

Upstream pinned at 3580b122962cca4089b92ae11cbd0ab1791682c5.
Read EspressoVM-07/PROOF.md and its green hosted run 48313447388.

Next gate: review the conditional branch-to-body interface against
complete Core semantics and separately establish the modified-layout
security and lifetime evidence required by EspressoVM-04. All candidates
remain UNVERIFIED. No live funds or public-chain activity.
