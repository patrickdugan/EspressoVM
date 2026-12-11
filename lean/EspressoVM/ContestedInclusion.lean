import EspressoVM.Policy

/-!
EspressoVM-11: Formal settlement safety under contested inclusion, delayed
confirmation, recovery availability, competing claims, and chain reorganization.

Main results:
1. Establishes the weakest transaction-inclusion and recovery-availability
   assumptions (`ContestedSafetyAssumptions`) under which a valid recovery
   opportunity strictly beats any competing CSV claim and preserves principal
   (`contested_recovery_preserves_principal`).
2. Proves tightness of every assumption individually:
   - `inclusion_bound_is_tight`: relaxing `submitLatency + inclusionDelay + reorgDepth < Δ`
     to equality `= Δ` enables a competing CSV sweep diverting principal.
   - `reorg_erodes_effective_dispute_window`: chain reorganization of depth `r`
     combined with inclusion delay `d` shrinks effective margin to `Δ - r`.
   - `missing_destination_binding_permits_zero_delay_frontrun`: dropping covenant /
     output-destination binding allows mempool front-running theft even at 0 delay.
   - `unavailability_permits_csv_diversion`: dropping recovery availability (watcher
     offline or signing deadline miss) enables competing CSV diversion even at 0 delay.
3. Encodes the empirical EspressoVM-10 260,000-sat isolated Core 31.1 regtest
   censorship failure as an explicit machine-checked regression obligation
   (`regtest_260000_sat_censorship_regression`).
-/
namespace EspressoVM

/-- Observable timeline & network parameters for a contested false-claim dispute. -/
structure ContestedTrace where
  /-- Height at which the false assertion UTXO is confirmed on-chain. -/
  assertHeight : Nat
  /-- Blocks elapsed before the watcher detects the false claim and solves the recovery spend. -/
  watcherSolveLatency : Nat
  /-- Additional blocks the valid recovery spend is delayed/censored from inclusion. -/
  inclusionDelay : Nat
  /-- Chain reorganization depth rolling back or displacing recovery confirmation blocks. -/
  reorgDepth : Nat
  /-- Whether an authorized watcher actually produces a valid recovery spend. -/
  recoveryAvailable : Bool
  /-- Whether Bitcoin Script / covenant binds recovery output destination to `policy.recoveryBeneficiary`. -/
  destinationBound : Bool
  /-- Beneficiary chosen by the winning spend (honest recovery beneficiary, front-runner, or CSV sweeper). -/
  winningBeneficiary : Nat
  /-- Payout amount of the winning spend. -/
  winningPayout : Nat
  /-- Whether the winning spend used the CSV release branch (`true`) or recovery branch (`false`). -/
  wonViaCsvBranch : Bool
  /-- Block height at which the winning spend is finalized. -/
  finalHeight : Nat
  deriving DecidableEq, Repr

/-- Effective blocks elapsed until a recovery spend achieves un-reorged finality. -/
def effectiveRecoveryBlocks (tr : ContestedTrace) : Nat :=
  tr.watcherSolveLatency + tr.inclusionDelay + tr.reorgDepth

/-- Assertion height plus CSV dispute window. -/
def csvMaturityHeight (p : SettlementPolicy) (assertHeight : Nat) : Nat :=
  assertHeight + p.disputeWindowBlocks

/-- Consensus rule: CSV release cannot be mined before `assertHeight + Δ`, and
    if recovery is available and achieves un-reorged inclusion strictly before
    `assertHeight + Δ`, the UTXO is spent by recovery rather than the competing CSV claim. -/
structure ContestedExecutionRules (p : SettlementPolicy) (tr : ContestedTrace) : Prop where
  csvCannotWinPrematurely :
    tr.wonViaCsvBranch = true → csvMaturityHeight p tr.assertHeight ≤ tr.finalHeight
  recoveryPreemptsCompetingCsv :
    tr.recoveryAvailable = true →
    effectiveRecoveryBlocks tr < p.disputeWindowBlocks →
    tr.wonViaCsvBranch = false ∧
    tr.finalHeight = tr.assertHeight + effectiveRecoveryBlocks tr
  boundRecoveryEnforcesPolicy :
    tr.wonViaCsvBranch = false →
    tr.destinationBound = true →
    tr.winningBeneficiary = p.recoveryBeneficiary ∧
    tr.winningPayout = p.recoveryPayout

/-- Weakest sufficient operational assumptions for contested recovery safety. -/
structure ContestedSafetyAssumptions (p : SettlementPolicy) (tr : ContestedTrace) : Prop where
  watcherAndWitnessAvailable : tr.recoveryAvailable = true
  inclusionMarginHolds : effectiveRecoveryBlocks tr < p.disputeWindowBlocks
  outputDestinationBound : tr.destinationBound = true

/-- Convert the terminal winning spend of a contested false-claim trace into a `SettlementTx`. -/
def traceTerminalTx (p : SettlementPolicy) (tr : ContestedTrace) : SettlementTx :=
  { spentOutpoint := p.fundedOutpoint
    beneficiary := tr.winningBeneficiary
    payoutAmount := tr.winningPayout
    csvDelayBlocks := tr.finalHeight - tr.assertHeight
    -- Against a FALSE claim, the policy-authorized route is recovery (`isHonestRoute = false`).
    isHonestRoute := false }

/-- Main conditional settlement-safety theorem:
    Under consensus CSV rules plus the weakest operational assumptions
    (`recoveryAvailable`, `effectiveRecoveryBlocks < Δ`, and `destinationBound`),
    a valid recovery opportunity strictly preempts competing claims, conforms to
    the original funded policy, and preserves full principal (`divertedPrincipal = 0`). -/
theorem contested_recovery_preserves_principal
    (p : SettlementPolicy) (tr : ContestedTrace)
    (hrules : ContestedExecutionRules p tr)
    (hassump : ContestedSafetyAssumptions p tr) :
    tr.wonViaCsvBranch = false ∧
    conformsToPolicy p (traceTerminalTx p tr) ∧
    divertedPrincipal p (traceTerminalTx p tr) = 0 := by
  have hpre := hrules.recoveryPreemptsCompetingCsv
    hassump.watcherAndWitnessAvailable hassump.inclusionMarginHolds
  have hbound := hrules.boundRecoveryEnforcesPolicy hpre.1 hassump.outputDestinationBound
  have hconf : conformsToPolicy p (traceTerminalTx p tr) := by
    unfold conformsToPolicy traceTerminalTx
    simp [hbound.1, hbound.2]
  exact ⟨hpre.1, hconf, conforms_implies_zero_diversion p (traceTerminalTx p tr) hconf⟩

/-- Tightness theorem 1 (Exact Inclusion Boundary):
    Relaxing `effectiveRecoveryBlocks < Δ` to equality `= Δ` permits a valid
    contested execution where the competing CSV sweep confirms at maturity and
    diverts the full recovery principal (`divertedPrincipal = p.recoveryPayout > 0`). -/
theorem inclusion_bound_is_tight
    (p : SettlementPolicy) (hwf : p.wellFormed)
    (advBeneficiary : Nat) (hadv : advBeneficiary ≠ p.recoveryBeneficiary) :
    ∃ tr : ContestedTrace,
      ContestedExecutionRules p tr ∧
      tr.recoveryAvailable = true ∧
      tr.destinationBound = true ∧
      effectiveRecoveryBlocks tr = p.disputeWindowBlocks ∧
      tr.wonViaCsvBranch = true ∧
      ¬ conformsToPolicy p (traceTerminalTx p tr) ∧
      divertedPrincipal p (traceTerminalTx p tr) = p.recoveryPayout ∧
      0 < divertedPrincipal p (traceTerminalTx p tr) := by
  let tr : ContestedTrace :=
    { assertHeight := 100
      watcherSolveLatency := 0
      inclusionDelay := p.disputeWindowBlocks
      reorgDepth := 0
      recoveryAvailable := true
      destinationBound := true
      winningBeneficiary := advBeneficiary
      winningPayout := p.recoveryPayout
      wonViaCsvBranch := true
      finalHeight := 100 + p.disputeWindowBlocks }
  refine ⟨tr, ?_, rfl, rfl, ?_, rfl, ?_, ?_, ?_⟩
  · refine ⟨?_, ?_, ?_⟩
    · intro _; unfold csvMaturityHeight; exact Nat.le_refl _
    · intro _ hlt
      have heq : effectiveRecoveryBlocks tr = p.disputeWindowBlocks := by
        simp [effectiveRecoveryBlocks, tr]
      omega
    · intro hfalse; cases hfalse
  · simp [effectiveRecoveryBlocks, tr]
  · intro hconf
    unfold conformsToPolicy traceTerminalTx at hconf
    simp [tr] at hconf
    exact hadv hconf
  · unfold divertedPrincipal traceTerminalTx
    simp [tr, hadv]
  · unfold divertedPrincipal traceTerminalTx
    simp [tr, hadv]
    exact hwf.2.2.1

/-- Tightness theorem 2 (Reorg + Delay Window Erosion):
    Even when a recovery spend initially has delay `d < Δ`, a chain reorganization
    of depth `r` with `d + r ≥ Δ` erodes the effective dispute window and permits
    a competing CSV sweep to divert principal. -/
theorem reorg_erodes_effective_dispute_window
    (p : SettlementPolicy) (_hwf : p.wellFormed)
    (d r advBeneficiary : Nat)
    (hd : d < p.disputeWindowBlocks)
    (hge : p.disputeWindowBlocks ≤ d + r)
    (hadv : advBeneficiary ≠ p.recoveryBeneficiary) :
    ∃ tr : ContestedTrace,
      ContestedExecutionRules p tr ∧
      tr.inclusionDelay = d ∧
      tr.reorgDepth = r ∧
      tr.inclusionDelay < p.disputeWindowBlocks ∧
      p.disputeWindowBlocks ≤ effectiveRecoveryBlocks tr ∧
      divertedPrincipal p (traceTerminalTx p tr) = p.recoveryPayout := by
  let tr : ContestedTrace :=
    { assertHeight := 100
      watcherSolveLatency := 0
      inclusionDelay := d
      reorgDepth := r
      recoveryAvailable := true
      destinationBound := true
      winningBeneficiary := advBeneficiary
      winningPayout := p.recoveryPayout
      wonViaCsvBranch := true
      finalHeight := 100 + p.disputeWindowBlocks }
  refine ⟨tr, ?_, rfl, rfl, hd, ?_, ?_⟩
  · refine ⟨?_, ?_, ?_⟩
    · intro _; unfold csvMaturityHeight; exact Nat.le_refl _
    · intro _ hlt
      have : p.disputeWindowBlocks ≤ effectiveRecoveryBlocks tr := by
        simp [effectiveRecoveryBlocks, tr]; exact hge
      omega
    · intro hfalse; cases hfalse
  · simp [effectiveRecoveryBlocks, tr]; exact hge
  · unfold divertedPrincipal traceTerminalTx
    simp [tr, hadv]

/-- Tightness theorem 3 (Missing Covenant / Destination Binding -> Zero-Delay Front-Run):
    Even with ZERO latency, ZERO censorship delay, and ZERO reorg, dropping
    `destinationBound` (unauthenticated stock-consensus `SHA256(reject_label)`)
    admits immediate mempool front-running theft diverting `p.recoveryPayout`. -/
theorem missing_destination_binding_permits_zero_delay_frontrun
    (p : SettlementPolicy) (hwf : p.wellFormed)
    (frontrunner : Nat) (hfr : frontrunner ≠ p.recoveryBeneficiary) :
    ∃ tr : ContestedTrace,
      ContestedExecutionRules p tr ∧
      tr.recoveryAvailable = true ∧
      effectiveRecoveryBlocks tr = 0 ∧
      effectiveRecoveryBlocks tr < p.disputeWindowBlocks ∧
      tr.destinationBound = false ∧
      ¬ conformsToPolicy p (traceTerminalTx p tr) ∧
      divertedPrincipal p (traceTerminalTx p tr) = p.recoveryPayout := by
  let tr : ContestedTrace :=
    { assertHeight := 100
      watcherSolveLatency := 0
      inclusionDelay := 0
      reorgDepth := 0
      recoveryAvailable := true
      destinationBound := false
      winningBeneficiary := frontrunner
      winningPayout := p.recoveryPayout
      wonViaCsvBranch := false
      finalHeight := 100 }
  refine ⟨tr, ?_, rfl, rfl, ?_, rfl, ?_, ?_⟩
  · refine ⟨?_, ?_, ?_⟩
    · intro hcsv; cases hcsv
    · intro _ _; exact ⟨rfl, by simp [effectiveRecoveryBlocks, tr]⟩
    · intro _ hdb; cases hdb
  · exact hwf.2.2.2.2.2.2
  · intro hconf
    unfold conformsToPolicy traceTerminalTx at hconf
    simp [tr] at hconf
    exact hfr hconf
  · unfold divertedPrincipal traceTerminalTx
    simp [tr, hfr]

/-- Tightness theorem 4 (Recovery Unavailability / Signing Deadline Miss):
    Even with ZERO censorship delay and ZERO reorg, dropping `recoveryAvailable`
    (watcher offline or signing deadline failure) allows competing CSV diversion. -/
theorem unavailability_permits_csv_diversion
    (p : SettlementPolicy) (_hwf : p.wellFormed)
    (advBeneficiary : Nat) (hadv : advBeneficiary ≠ p.recoveryBeneficiary) :
    ∃ tr : ContestedTrace,
      ContestedExecutionRules p tr ∧
      tr.recoveryAvailable = false ∧
      tr.inclusionDelay = 0 ∧
      tr.reorgDepth = 0 ∧
      tr.destinationBound = true ∧
      divertedPrincipal p (traceTerminalTx p tr) = p.recoveryPayout := by
  let tr : ContestedTrace :=
    { assertHeight := 100
      watcherSolveLatency := 0
      inclusionDelay := 0
      reorgDepth := 0
      recoveryAvailable := false
      destinationBound := true
      winningBeneficiary := advBeneficiary
      winningPayout := p.recoveryPayout
      wonViaCsvBranch := true
      finalHeight := 100 + p.disputeWindowBlocks }
  refine ⟨tr, ?_, rfl, rfl, rfl, rfl, ?_⟩
  · refine ⟨?_, ?_, ?_⟩
    · intro _; unfold csvMaturityHeight; exact Nat.le_refl _
    · intro hav; cases hav
    · intro hcsv; cases hcsv
  · unfold divertedPrincipal traceTerminalTx
    simp [tr, hadv]

/-!
## Explicit Regression Obligation: EspressoVM-10 260,000-sat Core 31.1 Censorship Trace

Encodes `censored_disprove_bypassed_by_csv_422_n74_L64eq` from
`receipts/core31_liveness_campaign.json` directly in Lean:
- `fundedAmount = 300_000` sat
- `honestPayout = 260_000` sat, `recoveryPayout = 260_000` sat, `maxFee = 40_000` sat
- `disputeWindowBlocks = 6`
- Watcher's valid disprove recovery tx is mempool-valid immediately (`watcherSolveLatency = 0`),
  then censored across `inclusionDelay = 6` empty blocks (`reorgDepth = 0`), enabling
  adversary CSV sweep to `adversarySpk = 999 ≠ recoveryBeneficiary = 2` with
  `divertedPrincipal = 260_000` sat!
-/

def regtestCensorshipPolicy : SettlementPolicy :=
  { policyId := 10
    fundedOutpoint := 42
    fundedAmount := 300000
    honestBeneficiary := 1
    recoveryBeneficiary := 2
    honestPayout := 260000
    recoveryPayout := 260000
    maxFee := 40000
    disputeWindowBlocks := 6 }

def regtestCensorship260kTrace : ContestedTrace :=
  { assertHeight := 200
    watcherSolveLatency := 0
    inclusionDelay := 6
    reorgDepth := 0
    recoveryAvailable := true
    destinationBound := true
    winningBeneficiary := 999
    winningPayout := 260000
    wonViaCsvBranch := true
    finalHeight := 206 }

theorem regtest_260000_sat_censorship_regression :
    regtestCensorshipPolicy.wellFormed ∧
    ContestedExecutionRules regtestCensorshipPolicy regtestCensorship260kTrace ∧
    ¬ ContestedSafetyAssumptions regtestCensorshipPolicy regtestCensorship260kTrace ∧
    ¬ conformsToPolicy regtestCensorshipPolicy (traceTerminalTx regtestCensorshipPolicy regtestCensorship260kTrace) ∧
    divertedPrincipal regtestCensorshipPolicy (traceTerminalTx regtestCensorshipPolicy regtestCensorship260kTrace) = 260000 := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp [SettlementPolicy.wellFormed, regtestCensorshipPolicy]
  · refine ⟨?_, ?_, ?_⟩
    · intro _; simp [csvMaturityHeight, regtestCensorshipPolicy, regtestCensorship260kTrace]
    · intro _ hlt
      simp [effectiveRecoveryBlocks, regtestCensorshipPolicy, regtestCensorship260kTrace] at hlt
    · intro hcsv; cases hcsv
  · intro hassump
    have hlt := hassump.inclusionMarginHolds
    simp [effectiveRecoveryBlocks, regtestCensorshipPolicy, regtestCensorship260kTrace] at hlt
  · intro hconf
    unfold conformsToPolicy traceTerminalTx regtestCensorshipPolicy regtestCensorship260kTrace at hconf
    simp at hconf
  · unfold divertedPrincipal traceTerminalTx regtestCensorshipPolicy regtestCensorship260kTrace
    simp

end EspressoVM
