import EspressoVM.Policy

/-!
Checked settlement state machine for EspressoVM + BitVM3.

Proves:
1. Immutable settlement policy preservation across all funding, reserve,
   assertion, disprove/challenge, delayed-release, holding, censorship, and
   terminal completion transitions.
2. Custody safety (zero diverted principal / policy conformance) holds for
   every reachable terminal state.
3. Custody safety and legitimate completion are provably distinct predicates:
   a censored execution can remain custody-safe while failing completion.
-/
namespace EspressoVM

inductive Stage where
  | funded
  | reserved
  | asserted (claimHonest : Bool)
  | disproved
  | holdingHonest
  | holdingRecovery
  | completed (tx : SettlementTx)
  | censoredPending
  deriving DecidableEq, Repr

structure MachineState where
  policy : SettlementPolicy
  stage : Stage
  deriving DecidableEq, Repr

/-- Legal state-machine transitions enforcing the immutable funded policy `p`. -/
inductive Step : MachineState → MachineState → Prop where
  | fundToReserve (p : SettlementPolicy) :
      Step ⟨p, .funded⟩ ⟨p, .reserved⟩
  | reserveToAssert (p : SettlementPolicy) (honest : Bool) :
      Step ⟨p, .reserved⟩ ⟨p, .asserted honest⟩
  | assertFalseToDisprove (p : SettlementPolicy) :
      Step ⟨p, .asserted false⟩ ⟨p, .disproved⟩
  | disproveToHoldingRecovery (p : SettlementPolicy) :
      Step ⟨p, .disproved⟩ ⟨p, .holdingRecovery⟩
  | assertHonestToHoldingHonest (p : SettlementPolicy) (blocksElapsed : Nat)
      (hcsv : p.disputeWindowBlocks ≤ blocksElapsed) :
      Step ⟨p, .asserted true⟩ ⟨p, .holdingHonest⟩
  | holdingHonestComplete (p : SettlementPolicy) (tx : SettlementTx)
      (hh : tx.isHonestRoute = true) (hc : conformsToPolicy p tx) :
      Step ⟨p, .holdingHonest⟩ ⟨p, .completed tx⟩
  | holdingRecoveryComplete (p : SettlementPolicy) (tx : SettlementTx)
      (hr : tx.isHonestRoute = false) (hc : conformsToPolicy p tx) :
      Step ⟨p, .holdingRecovery⟩ ⟨p, .completed tx⟩
  | censorAnyNonTerminal (p : SettlementPolicy) (st : Stage)
      (hnt : ∀ tx, st ≠ .completed tx) :
      Step ⟨p, st⟩ ⟨p, .censoredPending⟩

/-- Reflexive-transitive reachability in the settlement state machine. -/
inductive Reach : MachineState → MachineState → Prop where
  | refl (s : MachineState) : Reach s s
  | step {s₁ s₂ s₃ : MachineState} : Reach s₁ s₂ → Step s₂ s₃ → Reach s₁ s₃

theorem step_preserves_policy {s₁ s₂ : MachineState} (h : Step s₁ s₂) :
    s₂.policy = s₁.policy := by
  cases h <;> rfl

theorem reach_preserves_policy {s₀ s : MachineState} (h : Reach s₀ s) :
    s.policy = s₀.policy := by
  induction h with
  | refl => rfl
  | step _ hstep ih => exact (step_preserves_policy hstep).trans ih

/-- Custody safety: if a state has terminated in `completed tx`, it strictly
    conforms to the original policy and diverts zero principal. -/
def custodySafe (origPolicy : SettlementPolicy) (s : MachineState) : Prop :=
  s.policy = origPolicy ∧
  ∀ tx, s.stage = .completed tx →
    conformsToPolicy origPolicy tx ∧ divertedPrincipal origPolicy tx = 0

/-- Legitimate completion: reached a policy-conforming terminal state. -/
def legitimateCompletion (origPolicy : SettlementPolicy) (s : MachineState) : Prop :=
  ∃ tx, s.stage = .completed tx ∧ conformsToPolicy origPolicy tx

theorem step_preserves_custody_safe (origPolicy : SettlementPolicy) {s₁ s₂ : MachineState}
    (hsafe : custodySafe origPolicy s₁) (hstep : Step s₁ s₂) :
    custodySafe origPolicy s₂ := by
  have hpol : s₂.policy = origPolicy := (step_preserves_policy hstep).trans hsafe.1
  refine ⟨hpol, ?_⟩
  intro tx hcomp
  cases hstep with
  | holdingHonestComplete p tx' _ hc =>
    simp at hcomp
    subst tx'
    have hp : p = origPolicy := hsafe.1
    subst hp
    exact ⟨hc, conforms_implies_zero_diversion p tx hc⟩
  | holdingRecoveryComplete p tx' _ hc =>
    simp at hcomp
    subst tx'
    have hp : p = origPolicy := hsafe.1
    subst hp
    exact ⟨hc, conforms_implies_zero_diversion p tx hc⟩
  | fundToReserve _ => simp at hcomp
  | reserveToAssert _ _ => simp at hcomp
  | assertFalseToDisprove _ => simp at hcomp
  | disproveToHoldingRecovery _ => simp at hcomp
  | assertHonestToHoldingHonest _ _ _ => simp at hcomp
  | censorAnyNonTerminal _ _ _ => simp at hcomp

theorem funded_initial_custody_safe (p : SettlementPolicy) :
    custodySafe p ⟨p, .funded⟩ := by
  refine ⟨rfl, ?_⟩
  intro tx h
  simp at h

/-- Every state reachable from a funded initial state preserves the immutable
    funded policy and custody safety (zero diverted principal at termination). -/
theorem reach_from_funded_custody_safe (p : SettlementPolicy) (s : MachineState)
    (hr : Reach ⟨p, .funded⟩ s) :
    custodySafe p s := by
  induction hr with
  | refl => exact funded_initial_custody_safe p
  | step _ hstep ih => exact step_preserves_custody_safe p ih hstep

/-- Constructive separation theorem: custody safety does NOT imply legitimate
    completion (a censored execution preserves custody safety while failing
    to complete). -/
theorem custody_safety_does_not_imply_completion (p : SettlementPolicy) :
    ∃ s, Reach ⟨p, .funded⟩ s ∧ custodySafe p s ∧ ¬ legitimateCompletion p s := by
  refine ⟨⟨p, .censoredPending⟩, ?_, ?_, ?_⟩
  · exact Reach.step (Reach.refl ⟨p, .funded⟩)
      (Step.censorAnyNonTerminal p .funded (by intro tx h; cases h))
  · refine ⟨rfl, ?_⟩
    intro tx h
    cases h
  · intro ⟨tx, hcomp, _⟩
    cases hcomp

end EspressoVM
