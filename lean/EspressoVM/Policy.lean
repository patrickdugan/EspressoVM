/-!
Immutable settlement policy specification and conservation theorems.
-/
namespace EspressoVM

/-- Evaluator-defined settlement policy fixed at funding time. -/
structure SettlementPolicy where
  policyId : Nat
  fundedOutpoint : Nat
  fundedAmount : Nat
  honestBeneficiary : Nat
  recoveryBeneficiary : Nat
  honestPayout : Nat
  recoveryPayout : Nat
  maxFee : Nat
  disputeWindowBlocks : Nat
  deriving DecidableEq, Repr

/-- Well-formedness of a funded settlement policy. -/
def SettlementPolicy.wellFormed (p : SettlementPolicy) : Prop :=
  0 < p.honestPayout ∧ p.honestPayout < p.fundedAmount ∧
  0 < p.recoveryPayout ∧ p.recoveryPayout < p.fundedAmount ∧
  p.fundedAmount - p.honestPayout ≤ p.maxFee ∧
  p.fundedAmount - p.recoveryPayout ≤ p.maxFee ∧
  0 < p.disputeWindowBlocks

/-- Abstract terminal settlement transaction evaluated against `p`. -/
structure SettlementTx where
  spentOutpoint : Nat
  beneficiary : Nat
  payoutAmount : Nat
  csvDelayBlocks : Nat
  isHonestRoute : Bool
  deriving DecidableEq, Repr

/-- Exact policy conformance predicate for a terminal transaction. -/
def conformsToPolicy (p : SettlementPolicy) (tx : SettlementTx) : Prop :=
  tx.spentOutpoint = p.fundedOutpoint ∧
  if tx.isHonestRoute then
    tx.beneficiary = p.honestBeneficiary ∧
    tx.payoutAmount = p.honestPayout ∧
    p.disputeWindowBlocks ≤ tx.csvDelayBlocks
  else
    tx.beneficiary = p.recoveryBeneficiary ∧
    tx.payoutAmount = p.recoveryPayout

/-- Principal diverted away from the authorized beneficiary. -/
def divertedPrincipal (p : SettlementPolicy) (tx : SettlementTx) : Nat :=
  let expectedBeneficiary :=
    if tx.isHonestRoute then p.honestBeneficiary else p.recoveryBeneficiary
  let expectedPayout :=
    if tx.isHonestRoute then p.honestPayout else p.recoveryPayout
  if tx.beneficiary = expectedBeneficiary then
    expectedPayout - tx.payoutAmount
  else
    expectedPayout

theorem conforms_implies_zero_diversion
    (p : SettlementPolicy) (tx : SettlementTx)
    (h : conformsToPolicy p tx) :
    divertedPrincipal p tx = 0 := by
  unfold conformsToPolicy at h
  unfold divertedPrincipal
  cases hr : tx.isHonestRoute with
  | true =>
    simp [hr] at h
    rcases h with ⟨_, hb, hp, _⟩
    simp [hb, hp]
  | false =>
    simp [hr] at h
    rcases h with ⟨_, hb, hp⟩
    simp [hb, hp]

theorem conforms_implies_conservation
    (p : SettlementPolicy) (tx : SettlementTx)
    (hwf : p.wellFormed)
    (h : conformsToPolicy p tx) :
    tx.payoutAmount < p.fundedAmount ∧
    p.fundedAmount - tx.payoutAmount ≤ p.maxFee := by
  unfold SettlementPolicy.wellFormed at hwf
  unfold conformsToPolicy at h
  cases hr : tx.isHonestRoute with
  | true =>
    simp [hr] at h
    rcases h with ⟨_, _, hp, _⟩
    rw [hp]
    exact ⟨hwf.2.1, hwf.2.2.2.2.1⟩
  | false =>
    simp [hr] at h
    rcases h with ⟨_, _, hp⟩
    rw [hp]
    exact ⟨hwf.2.2.2.1, hwf.2.2.2.2.2.1⟩

theorem honest_conformance_enforces_dispute_window
    (p : SettlementPolicy) (tx : SettlementTx)
    (h : conformsToPolicy p tx)
    (hh : tx.isHonestRoute = true) :
    p.disputeWindowBlocks ≤ tx.csvDelayBlocks := by
  unfold conformsToPolicy at h
  simp [hh] at h
  exact h.2.2.2

end EspressoVM
