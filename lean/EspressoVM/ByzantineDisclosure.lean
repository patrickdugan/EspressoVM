import EspressoVM.ReplicatedDisclosure

/-!
EspressoVM-13 Workstream B: Byzantine-Fault-Tolerant Quorum Intersection,
Availability, Equivocation Resistance, and Epoch-Reconfiguration Safety.

Extends `ReplicatedDisclosure.lean` (`2Q > N` CFT) to explicit Byzantine fault
thresholds `f` where up to `f` replicas may equivocate arbitrarily (signing
conflicting spends to different quorums) or stop responding:
  - **BFT Quorum Intersection:** `N + f < 2 * Q` (equivalently `2 * Q > N + f`).
    Any two valid quorums of size `≥ Q` share at least one **HONEST** replica `r ∉ byz`.
  - **BFT Service Availability:** `Q ≤ N - f`.
    With at most `f` faulty/offline replicas, the remaining `≥ N - f` honest replicas
    still form a valid quorum of size `≥ Q`.
  - **Explicit Scope Separation:** Quorum arithmetic + honest monotonic persistence
    establish abstract safety ONLY under the explicitly stated assumptions that
    `byz.length ≤ f`, honest replicas never roll back durable storage (requiring
    hardware monotonic counters / HSM / TPM in adversarial storage environments),
    and authenticated replica signatures cannot be forged. Quorum arithmetic alone
    does NOT constitute a complete Byzantine distributed-protocol security proof!

Instantiates and verifies:
  - `N = 4, Q = 3, f = 1` (`2*3 = 6 > 5 = 4+1`, `3 ≤ 4-1`)
  - `N = 7, Q = 5, f = 2` (`2*5 = 10 > 9 = 7+2`, `5 ≤ 7-2`)
  - Negative controls: CFT `N = 3, Q = 2` broken by `f = 1` equivocating replica;
    BFT `N = 4, Q = 3` broken by `2 > f = 1` equivocating replicas;
    membership reconfiguration epoch continuity (`bft_reconfiguration_epoch_safety`).
-/
namespace EspressoVM

private theorem nodup_subset_length_le :
    ∀ (xs ys : List Nat), xs.Nodup → (∀ x ∈ xs, x ∈ ys) → xs.length ≤ ys.length := by
  intro xs
  induction xs with
  | nil => intro ys _ _; exact Nat.zero_le _
  | cons a rest ih =>
    intro ys hnd hsub
    have ha_not_in : a ∉ rest := (List.nodup_cons.mp hnd).1
    have hnd_rest : rest.Nodup := (List.nodup_cons.mp hnd).2
    have ha_in_ys : a ∈ ys := hsub a List.mem_cons_self
    let ys' := ys.erase a
    have hsub' : ∀ x ∈ rest, x ∈ ys' := by
      intro x hx
      have hne : x ≠ a := fun h => ha_not_in (h ▸ hx)
      exact (List.mem_erase_of_ne hne).mpr (hsub x (List.mem_cons_of_mem a hx))
    have hle := ih ys' hnd_rest hsub'
    have hlen_erase : (ys.erase a).length = ys.length - 1 := List.length_erase_of_mem ha_in_ys
    have hpos : 0 < ys.length := List.length_pos_of_mem ha_in_ys
    simp only [List.length_cons]
    dsimp only [ys'] at hle
    omega

private theorem filter_not_mem_length_ge :
    ∀ (xs bad : List Nat), xs.Nodup →
      xs.length ≤ (xs.filter (fun x => !bad.contains x)).length + bad.length := by
  intro xs bad hnd
  have hpart :
      xs.length = (xs.filter (fun x => !bad.contains x)).length +
                  (xs.filter (fun x => bad.contains x)).length := by
    induction xs with
    | nil => simp
    | cons a rest ih =>
      have hnd' := (List.nodup_cons.mp hnd).2
      have h := ih hnd'
      by_cases hb : bad.contains a = true
      · simp only [List.filter_cons, hb, Bool.not_true, Bool.false_eq_true, ↓reduceIte, List.length_cons]
        omega
      · have hbf : bad.contains a = false := Bool.eq_false_iff.mpr hb
        simp only [List.filter_cons, hbf, Bool.not_false, Bool.false_eq_true, ↓reduceIte, List.length_cons]
        omega
  have hsub : ∀ x ∈ xs.filter (fun x => bad.contains x), x ∈ bad := by
    intro x hx
    have h := (List.mem_filter.mp hx).2
    exact List.contains_iff_mem.mp h
  have hnd_bad : (xs.filter (fun x => bad.contains x)).Nodup :=
    List.Pairwise.filter _ hnd
  have hle := nodup_subset_length_le (xs.filter (fun x => bad.contains x)) bad hnd_bad hsub
  omega

/-- Pure pigeonhole BFT quorum intersection (zero Mathlib):
    Under `N + f < 2 * Q` and at most `f` Byzantine replicas (`byz.length ≤ f`),
    ANY two valid quorums `q₁, q₂` of size `≥ Q` over `{0, ..., N - 1}` share at least
    one **HONEST** replica `r ∉ byz`. -/
theorem bft_quorum_intersection_honest
    (N Q f : Nat) (q₁ q₂ byz : List Nat)
    (hq₁ : ValidQuorum N Q q₁)
    (hq₂ : ValidQuorum N Q q₂)
    (hbyz : byz.length ≤ f)
    (hbft : N + f < 2 * Q) :
    ∃ r, r ∈ q₁ ∧ r ∈ q₂ ∧ r ∉ byz := by
  apply Classical.byContradiction
  intro hno
  let hq₁_hon := q₁.filter (fun x => !byz.contains x)
  have hnd_hon : hq₁_hon.Nodup := List.Pairwise.filter _ hq₁.1
  have hnd_app : (hq₁_hon ++ q₂).Nodup := by
    unfold List.Nodup
    rw [List.pairwise_append]
    refine ⟨hnd_hon, hq₂.1, ?_⟩
    intro a ha b hb heq
    subst heq
    have ha_parts := List.mem_filter.mp ha
    have ha_not_byz : a ∉ byz := by
      intro hab
      have h2 := ha_parts.2
      simp [List.contains_iff_mem.mpr hab] at h2
      exact h2 hab
    exact hno ⟨a, ha_parts.1, hb, ha_not_byz⟩
  have hsub : ∀ x ∈ hq₁_hon ++ q₂, x ∈ List.range N := by
    intro x hx
    rw [List.mem_range]
    rcases List.mem_append.mp hx with h₁ | h₂
    · exact hq₁.2.1 x (List.mem_filter.mp h₁).1
    · exact hq₂.2.1 x h₂
  have hle_N := nodup_subset_length_le (hq₁_hon ++ q₂) (List.range N) hnd_app hsub
  rw [List.length_append, List.length_range] at hle_N
  have hfilt := filter_not_mem_length_ge q₁ byz hq₁.1
  have h1 := hq₁.2.2
  have h2 := hq₂.2.2
  dsimp only [hq₁_hon] at hle_N
  omega

/-- Honest replicas satisfy rollback-free monotonic signing: once an honest replica signs
    a reservation `s` on a domain, it never signs a conflicting `s' ≠ s`. Byzantine replicas
    (`r ∈ byz`) have NO restriction and may sign arbitrary conflicting spends simultaneously! -/
def HonestMonotonicSigning (byz : List Nat) (signed : Nat → Nat → ExactSpend → Prop) : Prop :=
  ∀ r t₁ t₂ s₁ s₂, r ∉ byz → signed t₁ r s₁ → signed t₂ r s₂ → s₁ = s₂

/-- A BFT quorum certificate at logical time `t` on quorum `q` for exact spend `s`. -/
def BftQuorumCert (N Q : Nat) (signed : Nat → Nat → ExactSpend → Prop)
    (t : Nat) (q : List Nat) (s : ExactSpend) : Prop :=
  ValidQuorum N Q q ∧ ∀ r ∈ q, signed t r s

/-- Theorem B2 (Abstract BFT Consistency Under Byzantine Equivocation):
    Under `N + f < 2 * Q`, at most `f` Byzantine replicas, and `HonestMonotonicSigning`
    (no rollback on honest replicas), ANY two BFT quorum certificates `(t₁, q₁, s₁)` and
    `(t₂, q₂, s₂)` MUST commit identical exact spend digest and raw bytes (`s₁ = s₂`),
    even when all `f` Byzantine replicas equivocate arbitrarily! -/
theorem bft_quorum_safety_under_equivocation
    (N Q f : Nat) (byz : List Nat) (signed : Nat → Nat → ExactSpend → Prop)
    (hbyz : byz.length ≤ f)
    (hbft : N + f < 2 * Q)
    (hhon : HonestMonotonicSigning byz signed)
    (t₁ t₂ : Nat) (q₁ q₂ : List Nat) (s₁ s₂ : ExactSpend)
    (hc₁ : BftQuorumCert N Q signed t₁ q₁ s₁)
    (hc₂ : BftQuorumCert N Q signed t₂ q₂ s₂) :
    s₁ = s₂ := by
  rcases bft_quorum_intersection_honest N Q f q₁ q₂ byz hc₁.1 hc₂.1 hbyz hbft with
    ⟨r, hr₁, hr₂, hr_hon⟩
  exact hhon r t₁ t₂ s₁ s₂ hr_hon (hc₁.2 r hr₁) (hc₂.2 r hr₂)

/-- Theorem B3 (BFT Service Availability Under Up To `f` Faulty/Offline Replicas):
    When `Q ≤ N - f` and at most `f` replicas are offline/faulty (`faulty.length ≤ f`),
    the surviving honest online replicas form a valid quorum `q` of size `≥ Q`. -/
theorem bft_availability_under_f_faults
    (N Q f : Nat) (faulty : List Nat)
    (hfault : faulty.length ≤ f)
    (havail : Q ≤ N - f) :
    ∃ q, ValidQuorum N Q q ∧ ∀ r ∈ q, r ∉ faulty := by
  let surv := (List.range N).filter (fun r => !faulty.contains r)
  have hnd_range : (List.range N).Nodup := List.nodup_range
  have hnd_surv : surv.Nodup := List.Pairwise.filter _ hnd_range
  have hfilt := filter_not_mem_length_ge (List.range N) faulty hnd_range
  rw [List.length_range] at hfilt
  refine ⟨surv, ⟨hnd_surv, ?_, ?_⟩, ?_⟩
  · intro r hr
    exact List.mem_range.mp (List.mem_filter.mp hr).1
  · dsimp only [surv] at hfilt ⊢
    omega
  · intro r hr hbad
    have hmem := (List.mem_filter.mp hr).2
    simp [List.contains_iff_mem.mpr hbad] at hmem
    exact hmem hbad

/-- Theorem B4: Exact verification of target BFT configurations (`N=4, Q=3, f=1` and `N=7, Q=5, f=2`)
    and CFT non-BFT boundary (`N=3, Q=2, f=1` fails `2*Q > N+f`). -/
theorem bft_configurations_n4_q3_and_n7_q5 :
    (4 + 1 < 2 * 3 ∧ 3 ≤ 4 - 1) ∧
    (7 + 2 < 2 * 5 ∧ 5 ≤ 7 - 2) ∧
    ¬ (3 + 1 < 2 * 2) := by
  decide

/-- Theorem B5 (Negative Control — `N=3, Q=2` CFT Breaks Under `f = 1` Byzantine Equivocation):
    Even when honest replicas `0` and `2` are strictly monotonic (zero storage rollback!),
    a single Byzantine replica `1` equivocating between `[0, 1]` and `[1, 2]` yields two
    conflicting `Q = 2` certificates `s₁ ≠ s₂`. -/
theorem bft_cft_n3_q2_broken_by_one_equivocator :
    ∃ (byz : List Nat) (signed : Nat → Nat → ExactSpend → Prop) (q₁ q₂ : List Nat) (s₁ s₂ : ExactSpend),
      byz.length = 1 ∧
      HonestMonotonicSigning byz signed ∧
      BftQuorumCert 3 2 signed 0 q₁ s₁ ∧
      BftQuorumCert 3 2 signed 0 q₂ s₂ ∧
      s₁ ≠ s₂ := by
  let s₁ : ExactSpend := ⟨1001, 5001⟩
  let s₂ : ExactSpend := ⟨2002, 6002⟩
  let byz : List Nat := [1]
  -- Replica 0 signs only s₁, replica 2 signs only s₂, Byzantine replica 1 equivocates and signs BOTH!
  let signed : Nat → Nat → ExactSpend → Prop := fun _ r s =>
    (r = 0 ∧ s = s₁) ∨ (r = 2 ∧ s = s₂) ∨ (r = 1 ∧ (s = s₁ ∨ s = s₂))
  refine ⟨byz, signed, [0, 1], [1, 2], s₁, s₂, rfl, ?_, ?_, ?_, ?_⟩
  · intro r _ _ sa sb hnot h1 h2
    have hr1 : r ≠ 1 := fun h => hnot (by simp [byz, h])
    rcases h1 with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, _⟩
    · rcases h2 with ⟨_, rfl⟩ | ⟨h02, _⟩ | ⟨h01, _⟩
      · rfl
      · cases h02
      · cases h01
    · rcases h2 with ⟨h20, _⟩ | ⟨_, rfl⟩ | ⟨h21, _⟩
      · cases h20
      · rfl
      · cases h21
    · exact absurd rfl hr1
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl <;> simp [signed]
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl <;> simp [signed]
  · intro heq; simp [s₁, s₂] at heq

/-- Theorem B6 (Negative Control — Exceeding `f = 1` Breaks `N = 4, Q = 3`):
    If `2 > f = 1` replicas (`[1, 2]`) equivocate or suffer silent rollback, `N = 4, Q = 3`
    permits conflicting certificates on `[0, 1, 2]` vs `[1, 2, 3]`. -/
theorem bft_n4_q3_broken_by_two_equivocators :
    ∃ (byz : List Nat) (signed : Nat → Nat → ExactSpend → Prop) (q₁ q₂ : List Nat) (s₁ s₂ : ExactSpend),
      byz.length = 2 ∧
      HonestMonotonicSigning byz signed ∧
      BftQuorumCert 4 3 signed 0 q₁ s₁ ∧
      BftQuorumCert 4 3 signed 0 q₂ s₂ ∧
      s₁ ≠ s₂ := by
  let s₁ : ExactSpend := ⟨3001, 7001⟩
  let s₂ : ExactSpend := ⟨4002, 8002⟩
  let byz : List Nat := [1, 2]
  let signed : Nat → Nat → ExactSpend → Prop := fun _ r s =>
    (r = 0 ∧ s = s₁) ∨ (r = 3 ∧ s = s₂) ∨ ((r = 1 ∨ r = 2) ∧ (s = s₁ ∨ s = s₂))
  refine ⟨byz, signed, [0, 1, 2], [1, 2, 3], s₁, s₂, rfl, ?_, ?_, ?_, ?_⟩
  · intro r _ _ sa sb hnot h1 h2
    have hr1 : r ≠ 1 := fun h => hnot (by simp [byz, h])
    have hr2 : r ≠ 2 := fun h => hnot (by simp [byz, h])
    rcases h1 with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨h12, _⟩
    · rcases h2 with ⟨_, rfl⟩ | ⟨h03, _⟩ | ⟨h012, _⟩
      · rfl
      · cases h03
      · rcases h012 with h | h <;> cases h
    · rcases h2 with ⟨h30, _⟩ | ⟨_, rfl⟩ | ⟨h312, _⟩
      · cases h30
      · rfl
      · rcases h312 with h | h <;> cases h
    · rcases h12 with rfl | rfl
      · exact absurd rfl hr1
      · exact absurd rfl hr2
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl | rfl <;> simp [signed]
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl | rfl <;> simp [signed]
  · intro heq; simp [s₁, s₂] at heq

/-- Theorem B7 (Membership Reconfiguration / Epoch Handover Safety):
    When an authority reconfigures from `(N₁, Q₁, f₁)` to `(N₂, Q₂, f₂)` (e.g., `N=4, Q=3` ->
    `N=7, Q=5`), if a handover certificate carries an old-epoch BFT quorum certificate for `s_hand`
    and every honest new-epoch replica accepts only spends matching the certified handover state,
    then ANY new-epoch BFT certificate `s₂` MUST agree with every old-epoch BFT certificate `s₁`
    (`s₁ = s_hand = s₂`), preserving exact-byte continuity across membership changes! -/
theorem bft_reconfiguration_epoch_safety
    (N₁ Q₁ f₁ N₂ Q₂ f₂ : Nat)
    (byz₁ byz₂ : List Nat)
    (signed₁ signed₂ : Nat → Nat → ExactSpend → Prop)
    (hbyz₁ : byz₁.length ≤ f₁) (hbft₁ : N₁ + f₁ < 2 * Q₁) (hhon₁ : HonestMonotonicSigning byz₁ signed₁)
    (hbyz₂ : byz₂.length ≤ f₂) (hbft₂ : N₂ + f₂ < 2 * Q₂)
    (s_hand : ExactSpend) (t_h : Nat) (q_h : List Nat)
    (hhandCert : BftQuorumCert N₁ Q₁ signed₁ t_h q_h s_hand)
    (hnewFollowsHandover : ∀ r t s, r ∉ byz₂ → signed₂ t r s → s = s_hand)
    (t₁ t₂ : Nat) (q₁ q₂ : List Nat) (s₁ s₂ : ExactSpend)
    (hc₁ : BftQuorumCert N₁ Q₁ signed₁ t₁ q₁ s₁)
    (hc₂ : BftQuorumCert N₂ Q₂ signed₂ t₂ q₂ s₂) :
    s₁ = s_hand ∧ s₂ = s_hand ∧ s₁ = s₂ := by
  have h1 : s₁ = s_hand :=
    bft_quorum_safety_under_equivocation N₁ Q₁ f₁ byz₁ signed₁ hbyz₁ hbft₁ hhon₁ t₁ t_h q₁ q_h s₁ s_hand hc₁ hhandCert
  -- New-epoch quorum q₂ contains at least one honest replica r₂ ∉ byz₂ (since N₂ + f₂ < 2*Q₂ implies Q₂ > f₂)
  rcases bft_quorum_intersection_honest N₂ Q₂ f₂ q₂ q₂ byz₂ hc₂.1 hc₂.1 hbyz₂ hbft₂ with
    ⟨r₂, hr₂, _, hr₂_hon⟩
  have h2 : s₂ = s_hand := hnewFollowsHandover r₂ t₂ s₂ hr₂_hon (hc₂.2 r₂ hr₂)
  exact ⟨h1, h2, h1.trans h2.symm⟩

end EspressoVM
