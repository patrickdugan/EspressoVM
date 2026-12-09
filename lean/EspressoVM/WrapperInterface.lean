import EspressoVM.Assumptions
import EspressoVM.Policy

/-!
Dual-pool branch interface, altstack isolation, sighash non-invariance, and
conditional route-coverage composition.
-/
namespace EspressoVM

structure StackFrame (α : Type) where
  main : List α
  alt : List α
  deriving DecidableEq, Repr

def enterBranch (key : α) (pool witness : List α) : StackFrame α :=
  ⟨key :: (pool ++ witness), []⟩

def parkKey (f : StackFrame α) : Option (StackFrame α) :=
  match f.main with
  | [] => none
  | k :: rest => some ⟨rest, k :: f.alt⟩

def restoreKey (f : StackFrame α) : Option (StackFrame α) :=
  match f.alt with
  | [] => none
  | k :: rest => some ⟨k :: f.main, rest⟩

def liftAltFreeBody (body : List α → List α → Prop) (a b : StackFrame α) : Prop :=
  body a.main b.main ∧ a.alt = b.alt

theorem branch_park (key : α) (pool witness : List α) :
    parkKey (enterBranch key pool witness) = some ⟨pool ++ witness, [key]⟩ := by
  rfl

theorem branch_key_survives (body : List α → List α → Prop)
    (key : α) (pool witness : List α) (out : StackFrame α)
    (h : liftAltFreeBody body ⟨pool ++ witness, [key]⟩ out) :
    out.alt = [key] := by
  exact h.2.symm

theorem restore_selected_key (body : List α → List α → Prop)
    (key sig : α) (pool witness : List α) (out : StackFrame α)
    (h : liftAltFreeBody body ⟨pool ++ witness, [key]⟩ out)
    (hs : out.main = [sig]) :
    restoreKey out = some ⟨[key, sig], []⟩ := by
  have ha := branch_key_survives body key pool witness out h
  simp [restoreKey, hs, ha]

/-- Distinct branch keys remain strictly isolated across altstack-free body execution. -/
theorem branch_key_isolation (body : List α → List α → Prop)
    (keyA keyB sigA sigB : α) (poolA poolB witnessA witnessB : List α)
    (outA outB : StackFrame α)
    (hA : liftAltFreeBody body ⟨poolA ++ witnessA, [keyA]⟩ outA)
    (hB : liftAltFreeBody body ⟨poolB ++ witnessB, [keyB]⟩ outB)
    (hsA : outA.main = [sigA]) (hsB : outB.main = [sigB])
    (hne : keyA ≠ keyB) :
    restoreKey outA ≠ restoreKey outB := by
  rw [restore_selected_key body keyA sigA poolA witnessA outA hA hsA]
  rw [restore_selected_key body keyB sigB poolB witnessB outB hB hsB]
  intro hEq
  have hFrame := Option.some.inj hEq
  have hMain : [keyA, sigA] = [keyB, sigB] := congrArg StackFrame.main hFrame
  have hKey : keyA = keyB := (List.cons.inj hMain).1
  exact hne hKey

/-- Under an injective BIP-143 sighash commitment over witnessScript, replacing
    the committed script strictly changes the transaction signature digest:
    presigned graphs cannot be reused across wrapper substitutions. -/
theorem sighash_non_invariance {Script CodeSep Tx Digest : Type}
    (sighash : Script → CodeSep → Tx → Digest)
    (hInj : ∀ s₁ s₂ cs tx, sighash s₁ cs tx = sighash s₂ cs tx → s₁ = s₂)
    (s₁ s₂ : Script) (cs : CodeSep) (tx : Tx) (hne : s₁ ≠ s₂) :
    sighash s₁ cs tx ≠ sighash s₂ cs tx := by
  intro heq
  exact hne (hInj s₁ s₂ cs tx heq)

/-- Compositional conditional wrapper conformance theorem:
    Explicitly separates the pure logical implication from `ExternalBoundary`. -/
theorem conditional_wrapper_conformance
    {Script Witness Route : Type}
    (boundary : ExternalBoundary Script SettlementTx Witness)
    (p : SettlementPolicy)
    (coveredRoutes : List Route)
    (routeAccepts : Route → Script → Witness → SettlementTx → Prop)
    (routeSurvivesPQ : Route → Prop)
    (hAssumptions : boundary.allHold)
    (hCoverage : ∀ r s w tx, routeAccepts r s w tx → r ∈ coveredRoutes)
    (hAllCoveredSurvive : ∀ r ∈ coveredRoutes, routeSurvivesPQ r)
    (hSound : ∀ r s w tx, boundary.allHold → routeSurvivesPQ r → routeAccepts r s w tx → conformsToPolicy p tx)
    (r : Route) (s : Script) (w : Witness) (tx : SettlementTx)
    (hAcc : routeAccepts r s w tx) :
    conformsToPolicy p tx := by
  have hMem := hCoverage r s w tx hAcc
  have hSurv := hAllCoveredSurvive r hMem
  exact hSound r s w tx hAssumptions hSurv hAcc

theorem wrapper_witness_counts (w body extra : Nat)
    (hprefix : w = body + extra) (hbody : body = 44 ∨ body = 49) :
    w = 44 + extra ∨ w = 49 + extra := by
  rcases hbody with h | h <;> simp [hprefix, h]

end EspressoVM
