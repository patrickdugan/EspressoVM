/-!
EspressoVM-11: Abstract Replicated Disclosure Authority Model.

Models a replicated one-time PQSB reservation service across `N` replicas with
quorum threshold `Q`, explicitly separating:
  1. **Global authorization consistency (safety):** no two quorum-committed
     reservations on the same commitment domain ever disagree on spend digest
     or exact serialized transaction bytes.
  2. **Service availability (liveness):** whether at least `Q` non-crashed
     replicas remain mutually reachable in the current partition view.

Main results:
- `quorum_intersection`: strict majority / intersecting quorums (`N < 2 * Q`)
  share at least one replica.
- `replicated_quorum_consistency`: under quorum intersection (`N < 2 * Q`) and
  monotonic crash-safe persistence (no storage rollback), any two quorum commits
  on the same domain across arbitrary crashes, restarts, and partitions agree on
  exact spend digest and exact raw bytes (`d₁ = d₂ ∧ b₁ = b₂`).
- `exact_byte_recovery_unique`: after crashes and restarts, any surviving read
  quorum uniquely recovers the committed exact bytes without admitting a second
  conflicting spend.
- `partition_unavailability_preserves_consistency`: constructive separation of
  consistency from availability — under a minority partition (`reachable < Q`),
  service availability fails (`¬ quorumAvailable`) while global consistency holds.
- `rollback_violates_replicated_consistency`: constructive negative control on
  `N = 3, Q = 2` where silent storage rollback on 1 intersecting replica permits
  conflicting quorum commits `d₁ ≠ d₂`.
- `split_brain_nonintersecting_violates_consistency`: constructive negative
  control on `N = 4, Q = 2` (`2 * Q ≤ N`) where partitioned non-intersecting
  quorums commit conflicting spends `d₁ ≠ d₂` even with zero rollbacks.
-/
namespace EspressoVM

/-- A persisted reservation payload binding both spend digest and exact raw tx bytes identifier. -/
structure ExactSpend where
  digest : Nat
  rawBytesId : Nat
  deriving DecidableEq, Repr

/-- State of one replica in a replicated reservation authority. -/
structure ReplicaState where
  persisted : Option ExactSpend
  online : Bool
  deriving DecidableEq, Repr

/-- Valid quorum `q` of distinct replica IDs in `{0, ..., N - 1}` of size `≥ Q`. -/
def ValidQuorum (N Q : Nat) (q : List Nat) : Prop :=
  q.Nodup ∧ (∀ r ∈ q, r < N) ∧ Q ≤ q.length

private theorem nodup_subset_range_length_le :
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
      have hx_in_ys : x ∈ ys := hsub x (List.mem_cons_of_mem a hx)
      exact (List.mem_erase_of_ne hne).mpr hx_in_ys
    have hle := ih ys' hnd_rest hsub'
    have hlen_erase : (ys.erase a).length = ys.length - 1 := List.length_erase_of_mem ha_in_ys
    have hpos : 0 < ys.length := List.length_pos_of_mem ha_in_ys
    simp only [List.length_cons]
    dsimp only [ys'] at hle
    omega

/-- Pure pigeonhole quorum intersection theorem (zero Mathlib):
    Any two valid quorums of size `≥ Q` over `N` replicas with `N < 2 * Q` share
    at least one replica `r`. -/
theorem quorum_intersection
    (N Q : Nat) (q₁ q₂ : List Nat)
    (hq₁ : ValidQuorum N Q q₁)
    (hq₂ : ValidQuorum N Q q₂)
    (hmaj : N < 2 * Q) :
    ∃ r, r ∈ q₁ ∧ r ∈ q₂ := by
  apply Classical.byContradiction
  intro hdisj
  have hnd_app : (q₁ ++ q₂).Nodup := by
    unfold List.Nodup
    rw [List.pairwise_append]
    refine ⟨hq₁.1, hq₂.1, ?_⟩
    intro a ha b hb heq
    subst heq
    exact hdisj ⟨a, ha, hb⟩
  have hsub : ∀ x ∈ q₁ ++ q₂, x ∈ List.range N := by
    intro x hx
    rw [List.mem_range]
    rcases List.mem_append.mp hx with h₁ | h₂
    · exact hq₁.2.1 x h₁
    · exact hq₂.2.1 x h₂
  have hle := nodup_subset_range_length_le (q₁ ++ q₂) (List.range N) hnd_app hsub
  rw [List.length_append, List.length_range] at hle
  have h1 := hq₁.2.2
  have h2 := hq₂.2.2
  omega

/-- A write-ahead persistent replica history where no committed reservation is ever
    overwritten or rolled back (crashes, restarts, and partitions only affect `online`,
    never erasing or mutating `persisted`). -/
def monotonicCluster (hist : Nat → Nat → ReplicaState) : Prop :=
  ∀ t₁ t₂ r s, t₁ ≤ t₂ → (hist t₁ r).persisted = some s → (hist t₂ r).persisted = some s

/-- A spend `s` is quorum-committed at logical time `t` on quorum `q` when every
    replica in `q` persists `some s` at time `t`. -/
def QuorumCommitted (N Q : Nat) (hist : Nat → Nat → ReplicaState) (t : Nat) (q : List Nat) (s : ExactSpend) : Prop :=
  ValidQuorum N Q q ∧ ∀ r ∈ q, (hist t r).persisted = some s

/-- Global consistency theorem:
    Under intersecting quorums (`N < 2 * Q`) and rollback-free monotonic persistence,
    any two quorum-committed reservations `(t₁, q₁, s₁)` and `(t₂, q₂, s₂)` on the
    same commitment domain — across arbitrary crashes, restarts, and partitions —
    must commit the exact same spend digest and exact raw bytes (`s₁ = s₂`). -/
theorem replicated_quorum_consistency
    (N Q : Nat) (hist : Nat → Nat → ReplicaState)
    (hmaj : N < 2 * Q)
    (hmono : monotonicCluster hist)
    (t₁ t₂ : Nat) (q₁ q₂ : List Nat) (s₁ s₂ : ExactSpend)
    (hc₁ : QuorumCommitted N Q hist t₁ q₁ s₁)
    (hc₂ : QuorumCommitted N Q hist t₂ q₂ s₂) :
    s₁ = s₂ := by
  rcases quorum_intersection N Q q₁ q₂ hc₁.1 hc₂.1 hmaj with ⟨r, hr₁, hr₂⟩
  have hp₁ : (hist t₁ r).persisted = some s₁ := hc₁.2 r hr₁
  have hp₂ : (hist t₂ r).persisted = some s₂ := hc₂.2 r hr₂
  cases Nat.le_total t₁ t₂ with
  | inl hle =>
    have hsame := hmono t₁ t₂ r s₁ hle hp₁
    exact Option.some.inj (hsame.symm.trans hp₂)
  | inr hle =>
    have hsame := hmono t₂ t₁ r s₂ hle hp₂
    exact Option.some.inj (hp₁.symm.trans hsame)

/-- Exact-byte recovery theorem:
    After crashes and restarts, if `s` was quorum-committed at time `t₁`, then any
    surviving read quorum `q_read` at time `t₂ ≥ t₁` contains at least one replica
    holding exact persisted payload `some s`, and no replica in `q_read` can hold a
    conflicting quorum-committed payload `s' ≠ s`. -/
theorem exact_byte_recovery_unique
    (N Q : Nat) (hist : Nat → Nat → ReplicaState)
    (hmaj : N < 2 * Q)
    (hmono : monotonicCluster hist)
    (t₁ t₂ : Nat) (hle : t₁ ≤ t₂)
    (q_write q_read : List Nat) (s : ExactSpend)
    (hc : QuorumCommitted N Q hist t₁ q_write s)
    (hqr : ValidQuorum N Q q_read) :
    (∃ r ∈ q_read, (hist t₂ r).persisted = some s) ∧
    (∀ s' q', QuorumCommitted N Q hist t₂ q' s' → s' = s) := by
  constructor
  · rcases quorum_intersection N Q q_write q_read hc.1 hqr hmaj with ⟨r, hrw, hrr⟩
    exact ⟨r, hrr, hmono t₁ t₂ r s hle (hc.2 r hrw)⟩
  · intro s' q' hc'
    exact (replicated_quorum_consistency N Q hist hmaj hmono t₁ t₂ q_write q' s s' hc hc').symm

/-- Service availability predicate at time `t`: there exists a valid quorum whose
    replicas are all currently online/reachable. -/
def QuorumAvailable (N Q : Nat) (hist : Nat → Nat → ReplicaState) (t : Nat) : Prop :=
  ∃ q, ValidQuorum N Q q ∧ ∀ r ∈ q, (hist t r).online = true

/-- Consistency-vs-availability separation theorem:
    Under a network partition or crash leaving only 1 of 3 replicas online (`N=3, Q=2`),
    service availability fails (`¬ QuorumAvailable 3 2 hist 1`), yet global
    consistency (`replicated_quorum_consistency`) continues to hold strictly! -/
theorem partition_unavailability_preserves_consistency :
    ∃ (hist : Nat → Nat → ReplicaState),
      monotonicCluster hist ∧
      ¬ QuorumAvailable 3 2 hist 1 ∧
      (∀ t₁ t₂ q₁ q₂ s₁ s₂,
        QuorumCommitted 3 2 hist t₁ q₁ s₁ →
        QuorumCommitted 3 2 hist t₂ q₂ s₂ →
        s₁ = s₂) := by
  let s0 : ExactSpend := ⟨101, 202⟩
  -- At t=0: all online, quorum [0, 1] commits s0. At t=1: replicas 1 and 2 are partitioned/offline!
  let hist : Nat → Nat → ReplicaState := fun t r =>
    if t = 0 then
      { persisted := if r < 2 then some s0 else none, online := true }
    else
      { persisted := if r < 2 then some s0 else none, online := (r = 0) }
  have hmono : monotonicCluster hist := by
    intro t₁ t₂ r s _ hp
    by_cases h1 : t₁ = 0 <;> by_cases h2 : t₂ = 0 <;> simp [hist, h1, h2] at hp ⊢ <;> exact hp
  refine ⟨hist, hmono, ?_, ?_⟩
  · intro ⟨q, hqv, hon⟩
    have hsub : ∀ r ∈ q, r ∈ [0] := by
      intro r hr
      have ho := hon r hr
      simp [hist] at ho
      simp [ho]
    have hle := nodup_subset_range_length_le q [0] hqv.1 hsub
    have hq2 := hqv.2.2
    simp at hle
    omega
  · intro t₁ t₂ q₁ q₂ s₁ s₂ hc₁ hc₂
    exact replicated_quorum_consistency 3 2 hist (by omega) hmono t₁ t₂ q₁ q₂ s₁ s₂ hc₁ hc₂

/-- Negative control 1 (Silent Storage Rollback):
    On an intersecting `N = 3, Q = 2` cluster, if replica `1` suffers silent storage
    rollback (violating `monotonicCluster`), quorum `[0, 1]` at `t = 0` and quorum
    `[1, 2]` at `t = 1` commit conflicting spends `s₁ ≠ s₂` on the same domain! -/
theorem rollback_violates_replicated_consistency :
    ∃ (hist : Nat → Nat → ReplicaState) (q₁ q₂ : List Nat) (s₁ s₂ : ExactSpend),
      QuorumCommitted 3 2 hist 0 q₁ s₁ ∧
      QuorumCommitted 3 2 hist 1 q₂ s₂ ∧
      s₁ ≠ s₂ ∧
      ¬ monotonicCluster hist := by
  let s₁ : ExactSpend := ⟨111, 1001⟩
  let s₂ : ExactSpend := ⟨222, 2002⟩
  -- At t=0: quorum [0, 1] persists s₁. Replica 1 rolls back and at t=1 quorum [1, 2] persists s₂!
  let hist : Nat → Nat → ReplicaState := fun t r =>
    if t = 0 then
      { persisted := if r = 0 ∨ r = 1 then some s₁ else none, online := true }
    else
      { persisted := if r = 0 then some s₁ else some s₂, online := true }
  refine ⟨hist, [0, 1], [1, 2], s₁, s₂, ?_, ?_, ?_, ?_⟩
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl <;> simp [hist]
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl <;> simp [hist]
  · intro heq; simp [s₁, s₂] at heq
  · intro hmono
    have h := hmono 0 1 1 s₁ (by omega) (by simp [hist])
    simp [hist, s₁, s₂] at h

/-- Negative control 2 (Non-Intersecting Split-Brain Quorums, `2 * Q ≤ N`):
    With `N = 4, Q = 2`, even under strict rollback-free `monotonicCluster`, two
    partitioned quorums `[0, 1]` and `[2, 3]` commit conflicting spends `s₁ ≠ s₂`! -/
theorem split_brain_nonintersecting_violates_consistency :
    ∃ (hist : Nat → Nat → ReplicaState) (q₁ q₂ : List Nat) (s₁ s₂ : ExactSpend),
      monotonicCluster hist ∧
      QuorumCommitted 4 2 hist 0 q₁ s₁ ∧
      QuorumCommitted 4 2 hist 0 q₂ s₂ ∧
      s₁ ≠ s₂ := by
  let s₁ : ExactSpend := ⟨333, 3003⟩
  let s₂ : ExactSpend := ⟨444, 4004⟩
  let hist : Nat → Nat → ReplicaState := fun _ r =>
    { persisted := if r < 2 then some s₁ else some s₂, online := true }
  refine ⟨hist, [0, 1], [2, 3], s₁, s₂, ?_, ?_, ?_, ?_⟩
  · intro _ _ r s _ hp; exact hp
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl <;> simp [hist]
  · refine ⟨⟨by decide, ?_, by decide⟩, ?_⟩
    · intro r hr; simp at hr; omega
    · intro r hr; simp at hr; rcases hr with rfl | rfl <;> simp [hist]
  · intro heq; simp [s₁, s₂] at heq

end EspressoVM
