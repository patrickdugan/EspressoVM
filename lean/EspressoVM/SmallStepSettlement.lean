import EspressoVM.Policy
import EspressoVM.ContestedInclusion

/-!
EspressoVM-12: Small-Step Compositional Settlement Transition Model and
Concurrent Multi-Claim Policy Isolation.

Replaces terminal-outcome assumptions with explicit small-step transitions of:
  funding -> assertion -> recovery submission -> empty blocks (censorship) ->
  tentative confirmation -> chain reorganization (eviction) -> finality or CSV sweep,
plus independent tracking of availability failures, delayed settlement, and
principal preservation.

Explicitly separates:
  1. **Consensus-enforced rules** (`SmallStep` transition guards: immutable policy,
     relative CSV timelock maturity `assertHeight + Δ ≤ chainHeight`, UTXO mutual
     exclusion while recovery is confirmed, and destination binding when enabled).
  2. **Transaction-inclusion & availability assumptions** (external liveness
     hypotheses about watcher submission, pre-maturity confirmation, and bounded
     reorg depth — NEVER silently assumed by `SmallStep`).

Extends the single-claim transition model to concurrent multi-claim ledgers
(`MultiState`, `MultiStep`, `MultiReach`), proving policy and outpoint isolation
across arbitrary interleavings — including a constructive concurrent trace where
Claim 0 suffers the exact 260,000-sat Core 31.1 censorship diversion while
Claim 1 completes recovery safely with zero diverted principal.
-/
namespace EspressoVM

/-- Explicit lifecycle phase of a single funded EspressoVM claim. -/
inductive ClaimPhase where
  | funded
  /-- Assertion confirmed at `assertHeight`. `recoveryTentative = some (confH, ben, pay)`
      tracks an unfinalized recovery spend on the active branch (evictable by reorg). -/
  | asserted
      (assertHeight : Nat)
      (claimHonest : Bool)
      (recoverySubmitted : Bool)
      (recoveryTentative : Option (Nat × Nat × Nat))
  /-- Terminal finalized state carrying the assertion height, winning tx, final height,
      and whether settlement finalized through the CSV branch (`true`) or recovery (`false`). -/
  | finalized
      (assertHeight : Nat)
      (tx : SettlementTx)
      (finalHeight : Nat)
      (viaCsv : Bool)
  deriving DecidableEq, Repr

/-- Small-step operational state of one funded settlement claim. -/
structure ClaimState where
  policy : SettlementPolicy
  chainHeight : Nat
  destinationBound : Bool
  phase : ClaimPhase
  /-- Tracked independently from delay and principal preservation. -/
  availabilityFailed : Bool
  /-- Number of empty blocks mined while a recovery spend was submitted but unconfirmed. -/
  censoredBlocks : Nat
  /-- Number of chain reorganizations observed. -/
  reorgCount : Nat
  /-- Cumulative blocks rolled back by chain reorganizations. -/
  reorgBlocksLost : Nat
  deriving DecidableEq, Repr

/-- Canonical initial funded state for policy `p` at chain height `h0`. -/
def initialClaimState (p : SettlementPolicy) (h0 : Nat) (destBound : Bool) : ClaimState :=
  { policy := p
    chainHeight := h0
    destinationBound := destBound
    phase := .funded
    availabilityFailed := false
    censoredBlocks := 0
    reorgCount := 0
    reorgBlocksLost := 0 }

/-- Provenance classification distinguishing Bitcoin consensus rules from operational/inclusion events. -/
inductive StepRuleOrigin where
  | consensusEnforced
  | networkOrOperational
  deriving DecidableEq, Repr

/-- Observable small-step events for one claim. -/
inductive StepEvent where
  | confirmAssertion (claimHonest : Bool)
  | submitRecovery
  | recordAvailabilityFailure
  | mineEmptyBlock
  | confirmRecoveryTentative (beneficiary payout : Nat)
  | reorgRollback (depth : Nat)
  | finalizeRecovery
  | confirmCsvSweep (beneficiary payout : Nat)
  | confirmHonestRelease
  deriving DecidableEq, Repr

/-- Classify each event by whether its guard is enforced by Bitcoin consensus or operational liveness. -/
def eventOrigin : StepEvent → StepRuleOrigin
  | .confirmAssertion _ => .consensusEnforced
  | .mineEmptyBlock => .consensusEnforced
  | .confirmRecoveryTentative _ _ => .consensusEnforced
  | .reorgRollback _ => .consensusEnforced
  | .finalizeRecovery => .consensusEnforced
  | .confirmCsvSweep _ _ => .consensusEnforced
  | .confirmHonestRelease => .consensusEnforced
  | .submitRecovery => .networkOrOperational
  | .recordAvailabilityFailure => .networkOrOperational

/-- Evict tentative recovery confirmation if a chain reorg rolls tip height below `confH`. -/
def evictTentativeAfterReorg (newHeight : Nat) (tent : Option (Nat × Nat × Nat)) :
    Option (Nat × Nat × Nat) :=
  match tent with
  | none => none
  | some (confH, ben, pay) => if newHeight < confH then none else some (confH, ben, pay)

/-- Build finalized recovery transaction record. -/
def mkRecoveryTx (p : SettlementPolicy) (ah confH ben pay : Nat) : SettlementTx :=
  { spentOutpoint := p.fundedOutpoint
    beneficiary := ben
    payoutAmount := pay
    csvDelayBlocks := confH - ah
    isHonestRoute := false }

/-- Build finalized CSV sweep transaction record (against a false claim). -/
def mkCsvSweepTx (p : SettlementPolicy) (ah fh ben pay : Nat) : SettlementTx :=
  { spentOutpoint := p.fundedOutpoint
    beneficiary := ben
    payoutAmount := pay
    csvDelayBlocks := fh - ah
    isHonestRoute := false }

/-- Build finalized honest CSV release transaction record. -/
def mkHonestReleaseTx (p : SettlementPolicy) (ah fh : Nat) : SettlementTx :=
  { spentOutpoint := p.fundedOutpoint
    beneficiary := p.honestBeneficiary
    payoutAmount := p.honestPayout
    csvDelayBlocks := fh - ah
    isHonestRoute := true }

/-- Small-step transition relation `SmallStep s ev s'` encoding consensus rules directly.
    Note: `mineEmptyBlock` is ALWAYS consensus-legal (miners may censor mempool transactions).
    Transaction inclusion is NOT enforced by `SmallStep`; it is an operational assumption! -/
inductive SmallStep : ClaimState → StepEvent → ClaimState → Prop where
  | confirmAssertion (s : ClaimState) (honest : Bool)
      (hph : s.phase = .funded) :
      SmallStep s (.confirmAssertion honest)
        { s with
          chainHeight := s.chainHeight + 1
          phase := .asserted (s.chainHeight + 1) honest false none }
  | submitRecovery (s : ClaimState) (ah : Nat) (honest : Bool) (tent : Option (Nat × Nat × Nat))
      (hph : s.phase = .asserted ah honest false tent)
      (hav : s.availabilityFailed = false) :
      SmallStep s .submitRecovery
        { s with phase := .asserted ah honest true tent }
  | recordAvailabilityFailure (s : ClaimState) (ah : Nat) (honest sub : Bool) (tent : Option (Nat × Nat × Nat))
      (hph : s.phase = .asserted ah honest sub tent) :
      SmallStep s .recordAvailabilityFailure
        { s with availabilityFailed := true }
  | mineEmptyBlock (s : ClaimState) (ah : Nat) (honest sub : Bool) (tent : Option (Nat × Nat × Nat))
      (hph : s.phase = .asserted ah honest sub tent) :
      SmallStep s .mineEmptyBlock
        { s with
          chainHeight := s.chainHeight + 1
          censoredBlocks := if sub && tent.isNone then s.censoredBlocks + 1 else s.censoredBlocks }
  | confirmRecoveryTentative (s : ClaimState) (ah : Nat) (honest : Bool) (ben pay : Nat)
      (hph : s.phase = .asserted ah honest true none)
      (hbound : s.destinationBound = true →
        ben = s.policy.recoveryBeneficiary ∧ pay = s.policy.recoveryPayout) :
      SmallStep s (.confirmRecoveryTentative ben pay)
        { s with
          chainHeight := s.chainHeight + 1
          phase := .asserted ah honest true (some (s.chainHeight + 1, ben, pay)) }
  | reorgRollback (s : ClaimState) (ah : Nat) (honest sub : Bool)
      (tent : Option (Nat × Nat × Nat)) (depth : Nat)
      (hph : s.phase = .asserted ah honest sub tent)
      (hpos : 0 < depth)
      (hkeepAssert : ah ≤ s.chainHeight - depth) :
      SmallStep s (.reorgRollback depth)
        { s with
          chainHeight := s.chainHeight - depth
          phase := .asserted ah honest sub (evictTentativeAfterReorg (s.chainHeight - depth) tent)
          reorgCount := s.reorgCount + 1
          reorgBlocksLost := s.reorgBlocksLost + depth }
  | finalizeRecovery (s : ClaimState) (ah confH ben pay : Nat) (honest : Bool)
      (hph : s.phase = .asserted ah honest true (some (confH, ben, pay))) :
      SmallStep s .finalizeRecovery
        { s with phase := .finalized ah (mkRecoveryTx s.policy ah confH ben pay) confH false }
  | confirmCsvSweep (s : ClaimState) (ah : Nat) (honest sub : Bool) (ben pay : Nat)
      (hph : s.phase = .asserted ah honest sub none)
      (hmat : ah + s.policy.disputeWindowBlocks ≤ s.chainHeight) :
      SmallStep s (.confirmCsvSweep ben pay)
        { s with phase := .finalized ah (mkCsvSweepTx s.policy ah s.chainHeight ben pay) s.chainHeight true }
  | confirmHonestRelease (s : ClaimState) (ah : Nat) (sub : Bool)
      (hph : s.phase = .asserted ah true sub none)
      (hmat : ah + s.policy.disputeWindowBlocks ≤ s.chainHeight) :
      SmallStep s .confirmHonestRelease
        { s with phase := .finalized ah (mkHonestReleaseTx s.policy ah s.chainHeight) s.chainHeight true }

/-- Multi-step reflexive-transitive closure of `SmallStep`. -/
inductive SmallReach : ClaimState → ClaimState → Prop where
  | refl (s : ClaimState) : SmallReach s s
  | step {s₁ s₂ s₃ : ClaimState} (ev : StepEvent) :
      SmallReach s₁ s₂ → SmallStep s₂ ev s₃ → SmallReach s₁ s₃

/-- Invariant 1: Every small-step transition preserves immutable policy and `destinationBound`. -/
theorem smallstep_preserves_policy {s₁ s₂ : ClaimState} {ev : StepEvent}
    (h : SmallStep s₁ ev s₂) :
    s₂.policy = s₁.policy ∧ s₂.destinationBound = s₁.destinationBound := by
  cases h <;> exact ⟨rfl, rfl⟩

/-- Multi-step policy & destination-binding immutability. -/
theorem smallreach_preserves_policy {s₀ s : ClaimState}
    (h : SmallReach s₀ s) :
    s.policy = s₀.policy ∧ s.destinationBound = s₀.destinationBound := by
  induction h with
  | refl => exact ⟨rfl, rfl⟩
  | step _ _ hst ih =>
    have hp := smallstep_preserves_policy hst
    exact ⟨hp.1.trans ih.1, hp.2.trans ih.2⟩

/-- Core consensus invariant across all small-step states reachable from `.funded`:
    (1) Any tentative recovery confirmation under `destinationBound = true` pays exact
        `policy.recoveryPayout` to `policy.recoveryBeneficiary`.
    (2) Any finalized CSV spend satisfies consensus maturity `ah + Δ ≤ finalH`.
    (3) Any finalized recovery spend under `destinationBound = true` conforms strictly
        to `policy` and diverts zero principal. -/
def SmallStepInvariant (s : ClaimState) : Prop :=
  match s.phase with
  | .funded => True
  | .asserted _ _ _ none => True
  | .asserted _ _ _ (some (_, ben, pay)) =>
      s.destinationBound = true →
      ben = s.policy.recoveryBeneficiary ∧ pay = s.policy.recoveryPayout
  | .finalized ah tx fh viaCsv =>
      (viaCsv = true → ah + s.policy.disputeWindowBlocks ≤ fh) ∧
      (viaCsv = false → s.destinationBound = true →
        conformsToPolicy s.policy tx ∧ divertedPrincipal s.policy tx = 0)

theorem smallstep_preserves_invariant {s₁ s₂ : ClaimState} {ev : StepEvent}
    (hinv : SmallStepInvariant s₁) (hst : SmallStep s₁ ev s₂) :
    SmallStepInvariant s₂ := by
  cases hst with
  | confirmAssertion honest hph =>
    simp [SmallStepInvariant]
  | submitRecovery ah honest tent hph hav =>
    cases tent with
    | none => simp [SmallStepInvariant]
    | some t =>
      rcases t with ⟨confH, ben, pay⟩
      simp [SmallStepInvariant, hph] at hinv ⊢
      exact hinv
  | recordAvailabilityFailure ah honest sub tent hph =>
    exact hinv
  | mineEmptyBlock ah honest sub tent hph =>
    exact hinv
  | confirmRecoveryTentative ah honest ben pay hph hbound =>
    simp [SmallStepInvariant]
    exact hbound
  | reorgRollback ah honest sub tent depth hph hpos hkeep =>
    cases tent with
    | none => simp [SmallStepInvariant, evictTentativeAfterReorg]
    | some t =>
      rcases t with ⟨confH, ben, pay⟩
      simp [SmallStepInvariant, hph, evictTentativeAfterReorg] at hinv ⊢
      by_cases hlt : s₁.chainHeight - depth < confH
      · simp [hlt]
      · simp [hlt]; exact hinv
  | finalizeRecovery ah confH ben pay honest hph =>
    simp [SmallStepInvariant, hph, mkRecoveryTx] at hinv ⊢
    intro hdb
    have hb := hinv hdb
    have hconf : conformsToPolicy s₁.policy (mkRecoveryTx s₁.policy ah confH ben pay) := by
      unfold conformsToPolicy mkRecoveryTx
      simp [hb.1, hb.2]
    exact ⟨hconf, conforms_implies_zero_diversion s₁.policy _ hconf⟩
  | confirmCsvSweep ah honest sub ben pay hph hmat =>
    simp [SmallStepInvariant]
    exact hmat
  | confirmHonestRelease ah sub hph hmat =>
    simp [SmallStepInvariant]
    exact hmat

private theorem smallreach_preserves_invariant {s₀ s : ClaimState}
    (hinv : SmallStepInvariant s₀) (hr : SmallReach s₀ s) :
    SmallStepInvariant s := by
  induction hr with
  | refl => exact hinv
  | step _ _ hst ih => exact smallstep_preserves_invariant ih hst

theorem smallreach_from_funded_invariant (p : SettlementPolicy) (h0 : Nat) (destBound : Bool)
    (s : ClaimState) (hr : SmallReach (initialClaimState p h0 destBound) s) :
    SmallStepInvariant s :=
  smallreach_preserves_invariant (by simp [SmallStepInvariant, initialClaimState]) hr

/-- Consensus-enforced CSV maturity derived purely from small-step transitions:
    NO reachable execution from `.funded` can finalize via CSV before `assertHeight + Δ`. -/
theorem smallstep_csv_cannot_preempt_before_maturity
    (p : SettlementPolicy) (h0 : Nat) (destBound : Bool)
    (s : ClaimState) (ah fh : Nat) (tx : SettlementTx)
    (hr : SmallReach (initialClaimState p h0 destBound) s)
    (hfin : s.phase = .finalized ah tx fh true) :
    ah + p.disputeWindowBlocks ≤ fh := by
  have hinv := smallreach_from_funded_invariant p h0 destBound s hr
  have hpol : s.policy = p := (smallreach_preserves_policy hr).1
  simp [SmallStepInvariant, hfin, hpol] at hinv
  exact hinv

/-- Consensus-enforced UTXO mutual exclusion: while a recovery spend is confirmed on the
    active branch (`recoveryTentative = some _`), NO CSV sweep transition is enabled. -/
theorem smallstep_csv_blocked_while_recovery_confirmed
    (s : ClaimState) (ah confH ben pay : Nat) (honest sub : Bool)
    (hph : s.phase = .asserted ah honest sub (some (confH, ben, pay)))
    (advBen advPay : Nat) (s' : ClaimState) :
    ¬ SmallStep s (.confirmCsvSweep advBen advPay) s' := by
  intro hst
  cases hst with
  | confirmCsvSweep _ _ _ _ _ hph' _ =>
    rw [hph] at hph'
    cases hph'

/-- Compositional Conditional Settlement Safety derived from small-step transitions:
    Under consensus transition rules (`SmallReach`), destination binding (`destBound = true`),
    and the explicit inclusion/liveness assumption that recovery is finalized (after pre-maturity
    submission, confirmation, and no evicting reorg), any reachable recovery-finalized state
    preserves the immutable policy, conforms to `p`, and has `divertedPrincipal p tx = 0`. -/
theorem smallstep_conditional_settlement_safety
    (p : SettlementPolicy) (h0 : Nat)
    (s : ClaimState) (ah fh : Nat) (tx : SettlementTx)
    (hr : SmallReach (initialClaimState p h0 true) s)
    (hfin : s.phase = .finalized ah tx fh false) :
    s.policy = p ∧
    conformsToPolicy p tx ∧
    divertedPrincipal p tx = 0 := by
  have hpol := smallreach_preserves_policy hr
  have hinv := smallreach_from_funded_invariant p h0 true s hr
  simp [SmallStepInvariant, hfin, hpol.2, initialClaimState] at hinv
  have hp : s.policy = p := hpol.1
  rw [hp] at hinv
  exact ⟨hp, hinv.1, hinv.2⟩

/-- Explicit small-step derivation of the EspressoVM-10 260,000-sat Core 31.1 censorship
    regression (`funded=300,000`, `payout=260,000`, `Δ=6`):
    Reproduces step-by-step: assertion at height 200 -> watcher submits recovery ->
    6 consensus-legal empty blocks mined (`censoredBlocks = 6`, `availabilityFailed = false`) ->
    adversary CSV sweep at height 206 diverts `260,000 sat`! -/
theorem smallstep_regtest_260000_sat_censorship_trace :
    ∃ s_end : ClaimState, ∃ tx : SettlementTx,
      SmallReach (initialClaimState regtestCensorshipPolicy 199 true) s_end ∧
      s_end.phase = .finalized 200 tx 206 true ∧
      s_end.censoredBlocks = 6 ∧
      s_end.availabilityFailed = false ∧
      ¬ conformsToPolicy regtestCensorshipPolicy tx ∧
      divertedPrincipal regtestCensorshipPolicy tx = 260000 := by
  let s0 := initialClaimState regtestCensorshipPolicy 199 true
  let s1 := { s0 with chainHeight := 200, phase := .asserted 200 false false none }
  let s2 := { s1 with phase := .asserted 200 false true none }
  let s3 := { s2 with chainHeight := 201, censoredBlocks := 1 }
  let s4 := { s3 with chainHeight := 202, censoredBlocks := 2 }
  let s5 := { s4 with chainHeight := 203, censoredBlocks := 3 }
  let s6 := { s5 with chainHeight := 204, censoredBlocks := 4 }
  let s7 := { s6 with chainHeight := 205, censoredBlocks := 5 }
  let s8 := { s7 with chainHeight := 206, censoredBlocks := 6 }
  let txAdv := mkCsvSweepTx regtestCensorshipPolicy 200 206 999 260000
  let s9 := { s8 with phase := .finalized 200 txAdv 206 true }
  have r1 : SmallReach s0 s1 := SmallReach.step _ (SmallReach.refl s0)
    (SmallStep.confirmAssertion s0 false rfl)
  have r2 : SmallReach s0 s2 := SmallReach.step _ r1
    (SmallStep.submitRecovery s1 200 false none rfl rfl)
  have r3 : SmallReach s0 s3 := SmallReach.step _ r2
    (SmallStep.mineEmptyBlock s2 200 false true none rfl)
  have r4 : SmallReach s0 s4 := SmallReach.step _ r3
    (SmallStep.mineEmptyBlock s3 200 false true none rfl)
  have r5 : SmallReach s0 s5 := SmallReach.step _ r4
    (SmallStep.mineEmptyBlock s4 200 false true none rfl)
  have r6 : SmallReach s0 s6 := SmallReach.step _ r5
    (SmallStep.mineEmptyBlock s5 200 false true none rfl)
  have r7 : SmallReach s0 s7 := SmallReach.step _ r6
    (SmallStep.mineEmptyBlock s6 200 false true none rfl)
  have r8 : SmallReach s0 s8 := SmallReach.step _ r7
    (SmallStep.mineEmptyBlock s7 200 false true none rfl)
  have hmat8 : 200 + s8.policy.disputeWindowBlocks ≤ s8.chainHeight := by
    change 200 + 6 ≤ 206; omega
  have r9 : SmallReach s0 s9 := SmallReach.step _ r8
    (SmallStep.confirmCsvSweep s8 200 false true 999 260000 rfl hmat8)
  refine ⟨s9, txAdv, r9, rfl, rfl, rfl, ?_, ?_⟩
  · intro hconf
    unfold conformsToPolicy at hconf
    simp [txAdv, mkCsvSweepTx, regtestCensorshipPolicy] at hconf
  · unfold divertedPrincipal
    simp [txAdv, mkCsvSweepTx, regtestCensorshipPolicy]

/-- Independent tracking theorem: delayed settlement, availability failure, and reorg-evicted
    diversion are provably distinct observable traces in `SmallReach`.
    (1) Delayed-but-safe trace: `censoredBlocks = 2`, `availabilityFailed = false`, `diverted = 0`.
    (2) Availability-failure trace: `availabilityFailed = true`, `censoredBlocks = 0`, non-finalized.
    (3) Reorg-eviction trace: recovery tentatively confirmed at `201 < 206`, evicted by depth-1
        reorg (`reorgCount = 1`, `reorgBlocksLost = 1`), then 6 empty blocks lead to CSV diversion. -/
theorem smallstep_tracks_availability_delay_safety_independently :
    (∃ s_del tx, SmallReach (initialClaimState regtestCensorshipPolicy 199 true) s_del ∧
      s_del.phase = .finalized 200 tx 203 false ∧
      s_del.censoredBlocks = 2 ∧ s_del.availabilityFailed = false ∧
      divertedPrincipal regtestCensorshipPolicy tx = 0) ∧
    (∃ s_unavail, SmallReach (initialClaimState regtestCensorshipPolicy 199 true) s_unavail ∧
      s_unavail.availabilityFailed = true ∧ s_unavail.censoredBlocks = 0 ∧
      ∀ ah tx fh vc, s_unavail.phase ≠ .finalized ah tx fh vc) ∧
    (∃ s_reorg tx, SmallReach (initialClaimState regtestCensorshipPolicy 199 true) s_reorg ∧
      s_reorg.reorgCount = 1 ∧ s_reorg.reorgBlocksLost = 1 ∧
      s_reorg.phase = .finalized 200 tx 206 true ∧
      divertedPrincipal regtestCensorshipPolicy tx = 260000) := by
  let s0 := initialClaimState regtestCensorshipPolicy 199 true
  let s1 := { s0 with chainHeight := 200, phase := .asserted 200 false false none }
  let s2 := { s1 with phase := .asserted 200 false true none }
  have r1 : SmallReach s0 s1 := SmallReach.step _ (SmallReach.refl s0)
    (SmallStep.confirmAssertion s0 false rfl)
  have r2 : SmallReach s0 s2 := SmallReach.step _ r1
    (SmallStep.submitRecovery s1 200 false none rfl rfl)
  refine ⟨?_, ?_, ?_⟩
  · -- Trace 1: 2 empty blocks delay, then recovery confirms at 203 and finalizes with 0 diversion
    let d1 := { s2 with chainHeight := 201, censoredBlocks := 1 }
    let d2 := { d1 with chainHeight := 202, censoredBlocks := 2 }
    let d3 := { d2 with chainHeight := 203, phase := .asserted 200 false true (some (203, 2, 260000)) }
    let txOk : SettlementTx :=
      { spentOutpoint := 42, beneficiary := 2, payoutAmount := 260000, csvDelayBlocks := 3, isHonestRoute := false }
    let d4 := { d3 with phase := .finalized 200 txOk 203 false }
    have rd1 : SmallReach s0 d1 := SmallReach.step _ r2 (SmallStep.mineEmptyBlock s2 200 false true none rfl)
    have rd2 : SmallReach s0 d2 := SmallReach.step _ rd1 (SmallStep.mineEmptyBlock d1 200 false true none rfl)
    have rd3 : SmallReach s0 d3 := SmallReach.step _ rd2
      (SmallStep.confirmRecoveryTentative d2 200 false 2 260000 rfl (fun _ => ⟨rfl, rfl⟩))
    have rd4 : SmallReach s0 d4 := SmallReach.step _ rd3
      (SmallStep.finalizeRecovery d3 200 203 2 260000 false rfl)
    refine ⟨d4, txOk, rd4, rfl, rfl, rfl, ?_⟩
    unfold divertedPrincipal; simp [txOk, regtestCensorshipPolicy]
  · -- Trace 2: watcher unavailable recorded before submission, non-finalized
    let u1 := { s1 with availabilityFailed := true }
    have ru1 : SmallReach s0 u1 := SmallReach.step _ r1
      (SmallStep.recordAvailabilityFailure s1 200 false false none rfl)
    refine ⟨u1, ru1, rfl, rfl, ?_⟩
    intro ah tx fh vc hfin; cases hfin
  · -- Trace 3: tentative recovery at 201 evicted by depth-1 reorg back to 200, then 6 empty blocks -> CSV sweep
    let t1 := { s2 with chainHeight := 201, phase := .asserted 200 false true (some (201, 2, 260000)) }
    let t2 := { t1 with chainHeight := 200, phase := .asserted 200 false true none, reorgCount := 1, reorgBlocksLost := 1 }
    let t3 := { t2 with chainHeight := 201, censoredBlocks := 1 }
    let t4 := { t3 with chainHeight := 202, censoredBlocks := 2 }
    let t5 := { t4 with chainHeight := 203, censoredBlocks := 3 }
    let t6 := { t5 with chainHeight := 204, censoredBlocks := 4 }
    let t7 := { t6 with chainHeight := 205, censoredBlocks := 5 }
    let t8 := { t7 with chainHeight := 206, censoredBlocks := 6 }
    let txAdv := mkCsvSweepTx regtestCensorshipPolicy 200 206 999 260000
    let t9 := { t8 with phase := .finalized 200 txAdv 206 true }
    have rt1 : SmallReach s0 t1 := SmallReach.step _ r2
      (SmallStep.confirmRecoveryTentative s2 200 false 2 260000 rfl (fun _ => ⟨rfl, rfl⟩))
    have rt2 : SmallReach s0 t2 := SmallReach.step _ rt1
      (SmallStep.reorgRollback t1 200 false true (some (201, 2, 260000)) 1 rfl (by decide) (by decide))
    have rt3 : SmallReach s0 t3 := SmallReach.step _ rt2 (SmallStep.mineEmptyBlock t2 200 false true none rfl)
    have rt4 : SmallReach s0 t4 := SmallReach.step _ rt3 (SmallStep.mineEmptyBlock t3 200 false true none rfl)
    have rt5 : SmallReach s0 t5 := SmallReach.step _ rt4 (SmallStep.mineEmptyBlock t4 200 false true none rfl)
    have rt6 : SmallReach s0 t6 := SmallReach.step _ rt5 (SmallStep.mineEmptyBlock t5 200 false true none rfl)
    have rt7 : SmallReach s0 t7 := SmallReach.step _ rt6 (SmallStep.mineEmptyBlock t6 200 false true none rfl)
    have rt8 : SmallReach s0 t8 := SmallReach.step _ rt7 (SmallStep.mineEmptyBlock t7 200 false true none rfl)
    have hmatT8 : 200 + t8.policy.disputeWindowBlocks ≤ t8.chainHeight := by
      change 200 + 6 ≤ 206; omega
    have rt9 : SmallReach s0 t9 := SmallReach.step _ rt8
      (SmallStep.confirmCsvSweep t8 200 false true 999 260000 rfl hmatT8)
    refine ⟨t9, txAdv, rt9, rfl, rfl, rfl, ?_⟩
    unfold divertedPrincipal; simp [txAdv, mkCsvSweepTx, regtestCensorshipPolicy]

/-!
## Concurrent Multi-Claim Ledger & Policy Isolation
-/

/-- A ledger of concurrent synthetic claims indexed by `claimId : Nat`. -/
abbrev MultiState := Nat → Option ClaimState

/-- Update a single claim slot while leaving every other claim untouched. -/
def updateClaim (sys : MultiState) (cid : Nat) (st : ClaimState) : MultiState :=
  fun k => if k = cid then some st else sys k

/-- Single interleaved step on claim `cid` in a concurrent multi-claim ledger. -/
inductive MultiStep : MultiState → Nat → StepEvent → MultiState → Prop where
  | stepClaim (sys : MultiState) (cid : Nat) (ev : StepEvent) (s₁ s₂ : ClaimState)
      (hlook : sys cid = some s₁)
      (hst : SmallStep s₁ ev s₂) :
      MultiStep sys cid ev (updateClaim sys cid s₂)

/-- Arbitrary concurrent interleaving of multiple claims. -/
inductive MultiReach : MultiState → MultiState → Prop where
  | refl (sys : MultiState) : MultiReach sys sys
  | step {sys₁ sys₂ sys₃ : MultiState} (cid : Nat) (ev : StepEvent) :
      MultiReach sys₁ sys₂ → MultiStep sys₂ cid ev sys₃ → MultiReach sys₁ sys₃

/-- Distinct active claims in a ledger are funded by distinct outpoints (no UTXO aliasing). -/
def DisjointOutpoints (sys : MultiState) : Prop :=
  ∀ c₁ c₂ s₁ s₂, sys c₁ = some s₁ → sys c₂ = some s₂ → c₁ ≠ c₂ →
    s₁.policy.fundedOutpoint ≠ s₂.policy.fundedOutpoint

/-- Single-step isolation: stepping claim `cid` leaves every other claim `cid' ≠ cid` untouched. -/
theorem multi_step_isolates_other_claims
    {sys₁ sys₂ : MultiState} {cid cid' : Nat} {ev : StepEvent}
    (hstep : MultiStep sys₁ cid ev sys₂) (hne : cid' ≠ cid) :
    sys₂ cid' = sys₁ cid' := by
  cases hstep with
  | stepClaim _ _ _ _ =>
    simp [updateClaim, hne]

/-- Multi-step per-claim projection: every claim's trajectory in a concurrent ledger
    is a valid single-claim `SmallReach` preserving its own immutable policy. -/
theorem multi_reach_projects_to_single_claim
    {sys₀ sys : MultiState} (hreach : MultiReach sys₀ sys) :
    ∀ cid s₀, sys₀ cid = some s₀ →
      ∃ s, sys cid = some s ∧ SmallReach s₀ s ∧ s.policy = s₀.policy := by
  induction hreach with
  | refl =>
    intro cid s₀ h0
    exact ⟨s₀, h0, SmallReach.refl s₀, rfl⟩
  | step cidStep ev _ hms ih =>
    intro cid s₀ h0
    rcases ih cid s₀ h0 with ⟨sMid, hMid, hSr, hPol⟩
    by_cases heq : cid = cidStep
    · subst heq
      cases hms with
      | stepClaim s₁ s₂ hlook hst =>
        rw [hMid] at hlook
        have hs1 : sMid = s₁ := Option.some.inj hlook
        subst hs1
        refine ⟨s₂, ?_, SmallReach.step ev hSr hst, ?_⟩
        · simp [updateClaim]
        · exact (smallstep_preserves_policy hst).1.trans hPol
    · refine ⟨sMid, ?_, hSr, hPol⟩
      rw [multi_step_isolates_other_claims hms heq]
      exact hMid

/-- Outpoint disjointness is an invariant across arbitrary concurrent multi-claim interleavings. -/
theorem multi_reach_preserves_disjoint_outpoints
    {sys₀ sys : MultiState}
    (hdisj : DisjointOutpoints sys₀)
    (hreach : MultiReach sys₀ sys) :
    DisjointOutpoints sys := by
  intro c₁ c₂ s₁ s₂ h1 h2 hne
  induction hreach generalizing c₁ c₂ s₁ s₂ with
  | refl => exact hdisj c₁ c₂ s₁ s₂ h1 h2 hne
  | step cidStep ev hpre hms ih =>
    rename_i sysMid _
    cases hms with
    | stepClaim sa sb hlook hst =>
      have hpol := (smallstep_preserves_policy hst).1
      by_cases hc1 : c₁ = cidStep
      · subst hc1
        simp [updateClaim] at h1
        subst h1
        have h2' : sysMid c₂ = some s₂ := by
          simp [updateClaim, Ne.symm hne] at h2
          exact h2
        rw [hpol]
        exact ih c₁ c₂ sa s₂ hlook h2' hne
      · have h1' : sysMid c₁ = some s₁ := by
          simp [updateClaim, hc1] at h1
          exact h1
        by_cases hc2 : c₂ = cidStep
        · subst hc2
          simp [updateClaim] at h2
          subst h2
          rw [hpol]
          exact ih c₁ c₂ s₁ sa h1' hlook hne
        · have h2' : sysMid c₂ = some s₂ := by
            simp [updateClaim, hc2] at h2
            exact h2
          exact ih c₁ c₂ s₁ s₂ h1' h2' hne

/-- Lifting single-claim reachability into a concurrent ledger slot `cid`. -/
private theorem lift_single_reach_to_multi
    (sys : MultiState) (cid : Nat) {s₀ s₁ : ClaimState}
    (hr : SmallReach s₀ s₁)
    (hlook : sys cid = some s₀) :
    MultiReach sys (updateClaim sys cid s₁) := by
  induction hr with
  | refl =>
    have heq : updateClaim sys cid s₀ = sys := by
      funext k
      by_cases hk : k = cid
      · subst hk; simp [updateClaim, hlook]
      · simp [updateClaim, hk]
    rw [heq]
    exact MultiReach.refl sys
  | step ev hpre hst ih =>
    rename_i sMid sNext
    have hms : MultiStep (updateClaim sys cid sMid) cid ev
        (updateClaim (updateClaim sys cid sMid) cid sNext) :=
      MultiStep.stepClaim (updateClaim sys cid sMid) cid ev sMid sNext
        (by simp [updateClaim]) hst
    have hupd : updateClaim (updateClaim sys cid sMid) cid sNext = updateClaim sys cid sNext := by
      funext k
      by_cases hk : k = cid
      · subst hk; simp [updateClaim]
      · simp [updateClaim, hk]
    rw [hupd] at hms
    exact MultiReach.step cid ev ih hms

private theorem multi_reach_trans {a b c : MultiState}
    (h1 : MultiReach a b) (h2 : MultiReach b c) : MultiReach a c := by
  induction h2 with
  | refl => exact h1
  | step cid ev _ hms ih => exact MultiReach.step cid ev ih hms

def secondConcurrentPolicy : SettlementPolicy :=
  { policyId := 11
    fundedOutpoint := 99
    fundedAmount := 500000
    honestBeneficiary := 10
    recoveryBeneficiary := 20
    honestPayout := 460000
    recoveryPayout := 460000
    maxFee := 40000
    disputeWindowBlocks := 6 }

/-- Constructive concurrent multi-claim isolation theorem:
    On a two-claim ledger with disjoint outpoints (`42 ≠ 99`), Claim 0 suffers the exact
    6-block `260,000 sat` censorship diversion while concurrent Claim 1 completes bound
    recovery safely with `divertedPrincipal = 0` and exact policy conformance. -/
theorem multi_claim_isolation_censored_a_safe_b :
    let initA := initialClaimState regtestCensorshipPolicy 199 true
    let initB := initialClaimState secondConcurrentPolicy 199 true
    let sys0 : MultiState := fun k => if k = 0 then some initA else if k = 1 then some initB else none
    DisjointOutpoints sys0 ∧
    ∃ sysEnd sA sB txA txB,
      MultiReach sys0 sysEnd ∧
      DisjointOutpoints sysEnd ∧
      sysEnd 0 = some sA ∧
      sysEnd 1 = some sB ∧
      sA.phase = .finalized 200 txA 206 true ∧
      divertedPrincipal regtestCensorshipPolicy txA = 260000 ∧
      sB.phase = .finalized 200 txB 201 false ∧
      conformsToPolicy secondConcurrentPolicy txB ∧
      divertedPrincipal secondConcurrentPolicy txB = 0 := by
  intro initA initB sys0
  have hdisj0 : DisjointOutpoints sys0 := by
    intro c₁ c₂ s₁ s₂ h1 h2 hne
    by_cases h01 : c₁ = 0
    · subst h01
      simp [sys0] at h1; subst h1
      by_cases h02 : c₂ = 0
      · exact absurd h02.symm hne
      · by_cases h12 : c₂ = 1
        · subst h12; simp [sys0] at h2; subst h2
          simp [initA, initB, initialClaimState, regtestCensorshipPolicy, secondConcurrentPolicy]
        · simp [sys0, h02, h12] at h2
    · by_cases h11 : c₁ = 1
      · subst h11
        simp [sys0] at h1; subst h1
        by_cases h02 : c₂ = 0
        · subst h02; simp [sys0] at h2; subst h2
          simp [initA, initB, initialClaimState, regtestCensorshipPolicy, secondConcurrentPolicy]
        · by_cases h12 : c₂ = 1
          · exact absurd h12.symm hne
          · simp [sys0, h02, h12] at h2
      · simp [sys0, h01, h11] at h1
  refine ⟨hdisj0, ?_⟩
  rcases smallstep_regtest_260000_sat_censorship_trace with ⟨sA, txA, hrA, hphA, _, _, _, hdivA⟩
  -- Construct safe recovery trace for Claim 1 (secondConcurrentPolicy)
  let b1 := { initB with chainHeight := 200, phase := .asserted 200 false false none }
  let b2 := { b1 with phase := .asserted 200 false true none }
  let b3 := { b2 with chainHeight := 201, phase := .asserted 200 false true (some (201, 20, 460000)) }
  let txB : SettlementTx :=
    { spentOutpoint := 99, beneficiary := 20, payoutAmount := 460000, csvDelayBlocks := 1, isHonestRoute := false }
  let sB := { b3 with phase := .finalized 200 txB 201 false }
  have hrB : SmallReach initB sB :=
    SmallReach.step _
      (SmallReach.step _
        (SmallReach.step _
          (SmallReach.step _ (SmallReach.refl initB) (SmallStep.confirmAssertion initB false rfl))
          (SmallStep.submitRecovery b1 200 false none rfl rfl))
        (SmallStep.confirmRecoveryTentative b2 200 false 20 460000 rfl (fun _ => ⟨rfl, rfl⟩)))
      (SmallStep.finalizeRecovery b3 200 201 20 460000 false rfl)
  let sys1 := updateClaim sys0 0 sA
  let sys2 := updateClaim sys1 1 sB
  have mr1 : MultiReach sys0 sys1 := lift_single_reach_to_multi sys0 0 hrA (by simp [sys0, initA])
  have mr2 : MultiReach sys1 sys2 := lift_single_reach_to_multi sys1 1 hrB (by simp [sys1, updateClaim, sys0, initB])
  have mrAll : MultiReach sys0 sys2 := multi_reach_trans mr1 mr2
  have hsafeB := smallstep_conditional_settlement_safety secondConcurrentPolicy 199 sB 200 201 txB hrB rfl
  refine ⟨sys2, sA, sB, txA, txB, mrAll, multi_reach_preserves_disjoint_outpoints hdisj0 mrAll, ?_, ?_, hphA, hdivA, rfl, hsafeB.2.1, hsafeB.2.2⟩
  · simp [sys2, sys1, updateClaim]
  · simp [sys2, updateClaim]

end EspressoVM
