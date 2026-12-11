/-!
Fail-closed scope-bound refinement certificate verifier.

Proves that any certificate referring to a different script hash, policy hash,
dependency revision, or evidence scope — or containing unfinished proofs
(`hasSorry = true`) or open obligations at cryptographic qualification scope —
MUST be rejected.
-/
namespace EspressoVM

inductive EvidenceScope where
  | staticStructure
  | finiteModel
  | leanTheorem
  | nativeRegtest
  | cryptoQualification
  deriving DecidableEq, Repr

structure TargetSpec where
  scriptHash : Nat
  policyHash : Nat
  depRevision : Nat
  requiredScope : EvidenceScope
  deriving DecidableEq, Repr

structure RefinementCert where
  scriptHash : Nat
  policyHash : Nat
  depRevision : Nat
  scope : EvidenceScope
  hasSorry : Bool
  openObligations : Nat
  deriving DecidableEq, Repr

def verifyCert (c : RefinementCert) (t : TargetSpec) : Bool :=
  (c.scriptHash == t.scriptHash) &&
  (c.policyHash == t.policyHash) &&
  (c.depRevision == t.depRevision) &&
  (c.scope == t.requiredScope) &&
  (!c.hasSorry) &&
  (if t.requiredScope == .cryptoQualification then c.openObligations == 0 else true)

theorem reject_script_mismatch (c : RefinementCert) (t : TargetSpec)
    (hne : c.scriptHash ≠ t.scriptHash) :
    verifyCert c t = false := by
  have hb : (c.scriptHash == t.scriptHash) = false := beq_false_of_ne hne
  simp [verifyCert, hb]

theorem reject_policy_mismatch (c : RefinementCert) (t : TargetSpec)
    (hne : c.policyHash ≠ t.policyHash) :
    verifyCert c t = false := by
  have hb : (c.policyHash == t.policyHash) = false := beq_false_of_ne hne
  simp [verifyCert, hb]

theorem reject_dependency_mismatch (c : RefinementCert) (t : TargetSpec)
    (hne : c.depRevision ≠ t.depRevision) :
    verifyCert c t = false := by
  have hb : (c.depRevision == t.depRevision) = false := beq_false_of_ne hne
  simp [verifyCert, hb]

theorem reject_scope_mismatch (c : RefinementCert) (t : TargetSpec)
    (hne : c.scope ≠ t.requiredScope) :
    verifyCert c t = false := by
  have hb : (c.scope == t.requiredScope) = false := beq_false_of_ne hne
  simp [verifyCert, hb]

theorem reject_unfinished_proof (c : RefinementCert) (t : TargetSpec)
    (hs : c.hasSorry = true) :
    verifyCert c t = false := by
  simp [verifyCert, hs]

theorem reject_crypto_with_open_obligations (c : RefinementCert) (t : TargetSpec)
    (hscope : t.requiredScope = .cryptoQualification)
    (hopen : 0 < c.openObligations) :
    verifyCert c t = false := by
  have hne : c.openObligations ≠ 0 := by omega
  have hb : (c.openObligations == 0) = false := beq_false_of_ne hne
  simp [verifyCert, hscope, hb]

theorem verifyCert_sound (c : RefinementCert) (t : TargetSpec)
    (h : verifyCert c t = true) :
    c.scriptHash = t.scriptHash ∧
    c.policyHash = t.policyHash ∧
    c.depRevision = t.depRevision ∧
    c.scope = t.requiredScope ∧
    c.hasSorry = false ∧
    (t.requiredScope = .cryptoQualification → c.openObligations = 0) := by
  simp only [verifyCert, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true'] at h
  rcases h with ⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩
  refine ⟨h1, h2, h3, h4, h5, ?_⟩
  intro hcr
  simp [hcr] at h6
  exact h6

end EspressoVM
