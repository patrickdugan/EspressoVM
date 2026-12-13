/-!
# Miner-Direct Non-Standard P2WSH Inclusion & Inline Guardian Consensus Closure

Formalizes the security and liveness properties unlocked when P2Pool v2 and
cooperating Bitcoin miners accept consensus-valid non-standard P2WSH
transactions (`<= 10,000 B`, `<= 201 ops`, `<= 1,000` witness stack items,
`<= 520 B` stack item, `<= 4,000,000` WU — strictly stock Bitcoin consensus,
zero soft forks):

1. Inline PQSB + guardian consensus closure (`pqsbOk && guardianOk`),
   eliminating unilateral PQSB spends at Bitcoin block consensus.
2. Multi-pool cooperating-miner failover liveness: if total cooperating
   hashrate exceeds the largest single miner/pool share, losing any single
   cooperating miner leaves strictly positive inclusion hashrate.
3. Exact integer missed-inclusion risk monotonicity across wider CSV dispute
   windows (for fixed cooperating share `alpha = p / q`).
4. Inclusion of stock standard-relay bounds inside stock consensus bounds,
   with explicit witness for Construction M1 (`3,679 B / 200 ops / 49 items`).
-/

namespace EspressoVM

/-- Inline M1 P2WSH consensus conjunction: BOTH the PQSB branch and the inline
    guardian quorum `OP_CHECKMULTISIG` execute inside the same UTXO witnessScript. -/
def inlineM1SpendValid (pqsbValid guardianQuorumValid : Bool) : Bool :=
  pqsbValid && guardianQuorumValid

theorem inline_guardian_closes_unilateral_pqsb_spend
    (pqsbValid : Bool) :
    inlineM1SpendValid pqsbValid false = false := by
  cases pqsbValid <;> rfl

theorem inline_guardian_requires_both_pqsb_and_quorum
    (pqsbValid guardianQuorumValid : Bool)
    (hValid : inlineM1SpendValid pqsbValid guardianQuorumValid = true) :
    pqsbValid = true ∧ guardianQuorumValid = true := by
  cases pqsbValid <;> cases guardianQuorumValid <;>
    simp [inlineM1SpendValid] at hValid ⊢

/-- Multi-pool cooperating-miner redundancy: if cooperating hashrate shares
    (represented in basis points, e.g. out of 10,000) have sum strictly greater
    than the single largest miner share, losing any single miner leaves strictly
    positive cooperating hashrate for failover inclusion. -/
theorem cooperating_miner_failover_positive_hashrate
    (totalShareBps largestMinerBps : Nat)
    (hRedundant : largestMinerBps < totalShareBps) :
    0 < totalShareBps - largestMinerBps := by
  omega

/-- Two-miner + P2Pool v2 three-entity cooperating set: removing any single
    entity leaves the sum of the remaining two strictly positive whenever every
    entity has positive share. -/
theorem three_miner_failover_preserves_inclusion
    (p2poolBps minerABps minerBBps : Nat)
    (hP : 0 < p2poolBps) (hA : 0 < minerABps) (hB : 0 < minerBBps) :
    0 < minerABps + minerBBps ∧
    0 < p2poolBps + minerBBps ∧
    0 < p2poolBps + minerABps := by
  exact ⟨by omega, by omega, by omega⟩

/-- Discrete missed-inclusion numerator `(q - p)^w`: widening the CSV dispute
    window from `w1` to `w2` (`w1 <= w2`) monotonically shrinks or preserves
    the missed-inclusion fraction `(q - p)^w / q^w`, expressed without reals via
    cross-multiplication `(q - p)^w2 * q^w1 <= (q - p)^w1 * q^w2`. -/
theorem missed_inclusion_risk_monotone_in_csv_window
    (q p w1 w2 : Nat)
    (hShare : p ≤ q)
    (hWin : w1 ≤ w2) :
    (q - p) ^ w2 * q ^ w1 ≤ (q - p) ^ w1 * q ^ w2 := by
  have hDiff : w2 = w1 + (w2 - w1) := by omega
  rw [hDiff, Nat.pow_add, Nat.pow_add]
  have hBase : (q - p) ^ (w2 - w1) ≤ q ^ (w2 - w1) :=
    Nat.pow_le_pow_left (Nat.sub_le q p) (w2 - w1)
  have hStep :
      (q - p) ^ w1 * (q - p) ^ (w2 - w1) * q ^ w1 ≤
      (q - p) ^ w1 * q ^ (w2 - w1) * q ^ w1 := by
    have h1 := Nat.mul_le_mul_left ((q - p) ^ w1) hBase
    exact Nat.mul_le_mul_right (q ^ w1) h1
  have hComm :
      (q - p) ^ w1 * q ^ (w2 - w1) * q ^ w1 =
      (q - p) ^ w1 * (q ^ w1 * q ^ (w2 - w1)) := by
    rw [Nat.mul_assoc, Nat.mul_comm (q ^ (w2 - w1)) (q ^ w1)]
  rw [hComm] at hStep
  exact hStep

/-- Stock Bitcoin Core default policy vs consensus P2WSH bounds. -/
def fitsStandardP2WSHBounds (scriptBytes ops stackItems itemBytes : Nat) : Prop :=
  scriptBytes ≤ 3600 ∧ ops ≤ 201 ∧ stackItems ≤ 100 ∧ itemBytes ≤ 80

def fitsConsensusMinerDirectBounds (scriptBytes ops stackItems itemBytes : Nat) : Prop :=
  scriptBytes ≤ 10000 ∧ ops ≤ 201 ∧ stackItems ≤ 1000 ∧ itemBytes ≤ 520

theorem consensus_nonstandard_bounds_contain_standard_bounds
    (scriptBytes ops stackItems itemBytes : Nat)
    (hStd : fitsStandardP2WSHBounds scriptBytes ops stackItems itemBytes) :
    fitsConsensusMinerDirectBounds scriptBytes ops stackItems itemBytes := by
  rcases hStd with ⟨hB, hO, hS, hI⟩
  exact ⟨by omega, hO, by omega, by omega⟩

theorem construction_m1_3679b_200ops_fits_consensus_not_standard :
    fitsConsensusMinerDirectBounds 3679 200 49 73 ∧
    ¬ fitsStandardP2WSHBounds 3679 200 49 73 := by
  constructor
  · exact ⟨by omega, by omega, by omega, by omega⟩
  · intro hStd
    rcases hStd with ⟨hB, _, _, _⟩
    omega

end EspressoVM
