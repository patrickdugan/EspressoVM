/-!
Explicit assumption registry for EspressoVM formal verification.

All native Bitcoin Core 31.1 consensus semantics and cryptographic assumptions
are passed as explicit hypothesis structures rather than declared as global
Lean `axiom`s. Every theorem's dependency boundary therefore remains auditable.
-/
namespace EspressoVM

/-- Native Bitcoin Core 31.1 semantic assumptions justified (but not fully
    refined) by source inspection (`SOURCE-AUDIT.md`) and 12 native Core 31.1
    boundary probes (`core31_boundary_receipt.json`). -/
structure CoreSemanticAssumptions (Script Tx Witness : Type) where
  /-- Consensus interpreter acceptance predicate (Core 31.1 EvalScript). -/
  coreAccepts : Script → Witness → Tx → Prop
  /-- CScriptNum numeric operands are bounded to <= 4 bytes regardless of MINIMALDATA. -/
  numericOperandMaxFourBytes : Prop
  /-- CPubKey::Set rejects any public key whose byte length is neither 33 nor 65. -/
  pubkeyWidth33Or65 : Prop
  /-- Witness v0 P2WSH enforces exact single true item on the final stack. -/
  p2wshCleanstackExactOne : Prop
  /-- BIP-143 sighash commits to the executed witnessScript and active CODESEPARATOR. -/
  bip143ScriptBinding : Prop

/-- Cryptographic and operational assumptions explicitly separated from
    machine-checked combinatorial / state-machine theorems. -/
structure CryptoAssumptions where
  /-- HASH160 = RIPEMD160(SHA256) preimage and second-preimage resistance. -/
  hash160PreimageResistant : Prop
  /-- Distinct BIP-143 digests behave as independent random oracle outputs. -/
  bip143DigestIndependence : Prop
  /-- Single-spend arrangement cap holds for the exact audited layout parameters. -/
  layoutArrangementBound : Prop
  /-- Globally linearizable, rollback-resistant egress authority mediates every spend. -/
  globalLinearizableEgress : Prop
  /-- Concrete quantum / QROM security over the actual BitVM dispute exposure window. -/
  quantumExposureWindowBound : Prop

/-- Combined assurance boundary bundle showing exactly what remains external. -/
structure ExternalBoundary (Script Tx Witness : Type) where
  core : CoreSemanticAssumptions Script Tx Witness
  crypto : CryptoAssumptions

/-- Predicate asserting all external cryptographic and consensus assumptions hold. -/
def ExternalBoundary.allHold {S T W : Type} (b : ExternalBoundary S T W) : Prop :=
  b.core.numericOperandMaxFourBytes ∧
  b.core.pubkeyWidth33Or65 ∧
  b.core.p2wshCleanstackExactOne ∧
  b.core.bip143ScriptBinding ∧
  b.crypto.hash160PreimageResistant ∧
  b.crypto.bip143DigestIndependence ∧
  b.crypto.layoutArrangementBound ∧
  b.crypto.globalLinearizableEgress ∧
  b.crypto.quantumExposureWindowBound

end EspressoVM
