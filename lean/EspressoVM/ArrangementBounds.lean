import EspressoVM.Assumptions

/-!
Machine-checked arrangement-bound obligations for the two eight-position
reduced grouped-tag candidates (`reduced_422_n74` and `reduced_224_n74`).

Formalizes, in pure Lean 4.19.0 core (zero `sorry`, zero custom axioms):
1. Pool-removal semantics (`takeEntry`, `takeAtIdx`) and their exact
   bijective correspondence on duplicate-free pools.
2. Both eight-position reduced schedules (`AllBlCllllf` / joins `422` at
   `N = 74, cap = 1` and `AlBllCllllf` / joins `224` at `N = 74, cap = 2`):
   - Check rule (`tagPoolRun422`, `tagPoolRun224`) vs. script depth rule
     (`tagPoolRunDepth422`, `tagPoolRunDepth224`) bijective equivalence.
   - Pairwise distinctness of the 8 openings, pairwise distinctness of the
     3 tags, strict disjointness between openings and tags, and exact
     surviving pool size `N - 11` (`63` for `N = 74`).
   - Witness number upper bound `w_l <= N` (hence `<= 74 < 128`: 1-byte
     `CScriptNum` encoding for every reduced `N = 74` position).
3. Arrangement-bound obligations:
   - Forward-hashing opened entries (`G ∪ Tg`) creates ZERO extra valid
     arrangements (`forward_tag_hash_no_extra_422`, `_224`).
   - Distinct valid opening orderings are bounded by valid `(order, aim)`
     arrangements (`distinct_orders_le_arrangements`).
   - Conditional classical union-bound theorem (`conditional_arrangement_union_bound`)
     explicitly parameterized by `CryptoAssumptions` so unresolved
     cryptographic and quantum claims remain strictly conditional.
4. Kernel-verified concrete disclosures at `N = 74` for both `422` and `224`.
-/
namespace EspressoVM

/-! ### Generic pool-removal primitives -/

def takeAtNat : List α → Nat → Option (α × List α)
  | [], _ => none
  | x :: xs, 0 => some (x, xs)
  | x :: xs, n + 1 =>
    (takeAtNat xs n).map fun (y, rest) => (y, x :: rest)

def takeAtIdx (pool : List α) (idx : Int) : Option (α × List α) :=
  if idx < 0 then none else takeAtNat pool idx.toNat

def takeEntry [DecidableEq α] : List α → α → Option (Nat × List α)
  | [], _ => none
  | x :: xs, e =>
    if x = e then some (0, xs)
    else (takeEntry xs e).map fun (j, rest) => (j + 1, x :: rest)

theorem takeAtNat_of_takeEntry [DecidableEq α] {pool : List α} {e : α} {j : Nat} {rest : List α}
    (h : takeEntry pool e = some (j, rest)) :
    takeAtNat pool j = some (e, rest) := by
  induction pool generalizing j rest with
  | nil => simp [takeEntry] at h
  | cons x xs ih =>
    unfold takeEntry at h
    split at h
    · rename_i hxe
      subst hxe
      cases h
      rfl
    · cases hrec : takeEntry xs e with
      | none => simp [hrec] at h
      | some p =>
        rcases p with ⟨j', r'⟩
        simp [hrec] at h
        rcases h with ⟨rfl, rfl⟩
        simp [takeAtNat, ih hrec]

theorem takeAtIdx_of_takeEntry [DecidableEq α] {pool : List α} {e : α} {j : Nat} {rest : List α}
    (h : takeEntry pool e = some (j, rest)) :
    takeAtIdx pool (j : Int) = some (e, rest) := by
  unfold takeAtIdx
  have hnn : ¬ ((j : Int) < 0) := by omega
  simp [hnn, takeAtNat_of_takeEntry h]

theorem takeAtNat_mem {pool : List α} {j : Nat} {e : α} {rest : List α}
    (h : takeAtNat pool j = some (e, rest)) : e ∈ pool := by
  induction pool generalizing j rest with
  | nil => simp [takeAtNat] at h
  | cons x xs ih =>
    cases j with
    | zero =>
      simp [takeAtNat] at h
      rcases h with ⟨rfl, _⟩
      exact List.mem_cons_self
    | succ j' =>
      cases hrec : takeAtNat xs j' with
      | none => simp [takeAtNat, hrec] at h
      | some p =>
        rcases p with ⟨y, r'⟩
        simp [takeAtNat, hrec] at h
        rcases h with ⟨rfl, rfl⟩
        exact List.mem_cons_of_mem x (ih hrec)

theorem takeAtNat_mem_rest {pool : List α} {j : Nat} {e y : α} {rest : List α}
    (h : takeAtNat pool j = some (e, rest)) (hy : y ∈ rest) : y ∈ pool := by
  induction pool generalizing j rest with
  | nil => simp [takeAtNat] at h
  | cons x xs ih =>
    cases j with
    | zero =>
      simp [takeAtNat] at h
      rcases h with ⟨rfl, rfl⟩
      exact List.mem_cons_of_mem x hy
    | succ j' =>
      cases hrec : takeAtNat xs j' with
      | none => simp [takeAtNat, hrec] at h
      | some p =>
        rcases p with ⟨z, r'⟩
        simp [takeAtNat, hrec] at h
        rcases h with ⟨rfl, rfl⟩
        rcases List.mem_cons.mp hy with rfl | hy'
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem x (ih hrec hy')

theorem takeAtNat_nodup {pool : List α} (hnd : pool.Nodup) {j : Nat} {e : α} {rest : List α}
    (h : takeAtNat pool j = some (e, rest)) : rest.Nodup ∧ e ∉ rest := by
  induction pool generalizing j rest with
  | nil => simp [takeAtNat] at h
  | cons x xs ih =>
    rw [List.nodup_cons] at hnd
    cases j with
    | zero =>
      simp [takeAtNat] at h
      rcases h with ⟨rfl, rfl⟩
      exact ⟨hnd.2, hnd.1⟩
    | succ j' =>
      cases hrec : takeAtNat xs j' with
      | none => simp [takeAtNat, hrec] at h
      | some p =>
        rcases p with ⟨y, r'⟩
        simp [takeAtNat, hrec] at h
        rcases h with ⟨rfl, rfl⟩
        obtain ⟨hrnd, hynot⟩ := ih hnd.2 hrec
        have hxnot : x ∉ r' := fun hxm => hnd.1 (takeAtNat_mem_rest hrec hxm)
        have hyx : y ≠ x := fun hyx => hnd.1 (hyx ▸ takeAtNat_mem hrec)
        exact ⟨List.nodup_cons.mpr ⟨hxnot, hrnd⟩, by simp [hyx, hynot]⟩

theorem takeEntry_of_takeAtNat [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {j : Nat} {e : α} {rest : List α}
    (h : takeAtNat pool j = some (e, rest)) :
    takeEntry pool e = some (j, rest) ∧ rest.Nodup := by
  induction pool generalizing j rest with
  | nil => simp [takeAtNat] at h
  | cons x xs ih =>
    rw [List.nodup_cons] at hnd
    cases j with
    | zero =>
      simp [takeAtNat] at h
      rcases h with ⟨rfl, rfl⟩
      exact ⟨by simp [takeEntry], hnd.2⟩
    | succ j' =>
      cases hrec : takeAtNat xs j' with
      | none => simp [takeAtNat, hrec] at h
      | some p =>
        rcases p with ⟨y, r'⟩
        simp [takeAtNat, hrec] at h
        rcases h with ⟨rfl, rfl⟩
        have hxy : x ≠ y := fun hxy => hnd.1 (hxy ▸ takeAtNat_mem hrec)
        obtain ⟨heq, hrnd⟩ := ih hnd.2 hrec
        have hxnot : x ∉ r' := fun hxm => hnd.1 (takeAtNat_mem_rest hrec hxm)
        exact ⟨by simp [takeEntry, hxy, heq], List.nodup_cons.mpr ⟨hxnot, hrnd⟩⟩

theorem takeEntry_of_takeAtIdx [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {idx : Int} {e : α} {rest : List α}
    (h : takeAtIdx pool idx = some (e, rest)) :
    0 ≤ idx ∧ takeEntry pool e = some (idx.toNat, rest) ∧ rest.Nodup := by
  unfold takeAtIdx at h
  split at h
  · simp at h
  · rename_i hge
    have hnn : 0 ≤ idx := by omega
    obtain ⟨heq, hrnd⟩ := takeEntry_of_takeAtNat hnd h
    exact ⟨hnn, heq, hrnd⟩

theorem takeEntry_length_and_bound [DecidableEq α] {pool : List α} {e : α} {j : Nat} {rest : List α}
    (h : takeEntry pool e = some (j, rest)) :
    j < pool.length ∧ rest.length + 1 = pool.length := by
  induction pool generalizing j rest with
  | nil => simp [takeEntry] at h
  | cons x xs ih =>
    unfold takeEntry at h
    split at h
    · cases h
      simp
    · cases hrec : takeEntry xs e with
      | none => simp [hrec] at h
      | some p =>
        rcases p with ⟨j', r'⟩
        simp [hrec] at h
        rcases h with ⟨rfl, rfl⟩
        obtain ⟨hlt, hlen⟩ := ih hrec
        simp
        omega

theorem takeEntry_mem_and_subset [DecidableEq α] {pool : List α} {e : α} {j : Nat} {rest : List α}
    (h : takeEntry pool e = some (j, rest)) :
    e ∈ pool ∧ ∀ y ∈ rest, y ∈ pool := by
  have hn := takeAtNat_of_takeEntry h
  exact ⟨takeAtNat_mem hn, fun y hy => takeAtNat_mem_rest hn hy⟩

theorem takeEntry_nodup [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {e : α} {j : Nat} {rest : List α}
    (h : takeEntry pool e = some (j, rest)) :
    rest.Nodup ∧ e ∉ rest := by
  exact takeAtNat_nodup hnd (takeAtNat_of_takeEntry h)

/-- Fast O(1) extractor: from a `Nodup` list `L` and a map `idx : Fin m → Fin L.length`
    with `L[idx i] = f i`, distinct indices imply distinct values. -/
private theorem nodup_getElem_inj {L : List α} (hnd : L.Nodup)
    {p q : Nat} (hp : p < L.length) (hq : q < L.length)
    (heq : L[p] = L[q]) : p = q := by
  induction L generalizing p q with
  | nil => simp at hp
  | cons x xs ih =>
    rw [List.nodup_cons] at hnd
    cases p with
    | zero =>
      cases q with
      | zero => rfl
      | succ q' =>
        simp only [List.getElem_cons_zero, List.getElem_cons_succ] at heq
        exact False.elim (hnd.1 (heq ▸ List.getElem_mem (by simpa using hq)))
    | succ p' =>
      cases q with
      | zero =>
        simp only [List.getElem_cons_zero, List.getElem_cons_succ] at heq
        exact False.elim (hnd.1 (heq.symm ▸ List.getElem_mem (by simpa using hp)))
      | succ q' =>
        simp only [List.getElem_cons_succ] at heq
        exact congrArg Nat.succ (ih hnd.2 (by simpa using hp) (by simpa using hq) heq)

def bindOpt (o : Option α) (f : α → Option β) : Option β :=
  match o with
  | none => none
  | some x => f x

def mapOpt (o : Option α) (f : α → β) : Option β :=
  match o with
  | none => none
  | some x => some (f x)

private theorem opt_bind_some {o : Option α} {f : α → Option β} {y : β}
    (h : bindOpt o f = some y) : ∃ x, o = some x ∧ f x = some y := by
  cases o with
  | none => cases h
  | some x => exact ⟨x, rfl, h⟩

private theorem opt_map_some {o : Option α} {f : α → β} {y : β}
    (h : mapOpt o f = some y) : ∃ x, o = some x ∧ f x = y := by
  cases o with
  | none => cases h
  | some x => cases h; exact ⟨x, rfl, rfl⟩

@[simp] private theorem bindOpt_some (x : α) (f : α → Option β) : bindOpt (some x) f = f x := rfl
@[simp] private theorem mapOpt_some (x : α) (f : α → β) : mapOpt (some x) f = some (f x) := rfl

/-- Sequential `takeEntry` over a list of targets produces a `Nodup` target list
    and exact length reduction. -/
def takeSeq [DecidableEq α] : List α → List α → Option (List Nat × List α)
  | pool, [] => some ([], pool)
  | pool, x :: xs =>
    bindOpt (takeEntry pool x) fun (j, p1) =>
    mapOpt (takeSeq p1 xs) fun (js, rest) => (j :: js, rest)

theorem takeSeq_mem_pool [DecidableEq α] {pool xs rest : List α} {js : List Nat}
    (h : takeSeq pool xs = some (js, rest)) : ∀ y ∈ xs, y ∈ pool := by
  induction xs generalizing pool js rest with
  | nil => intro y hy; cases hy
  | cons x tl ih =>
    unfold takeSeq at h
    obtain ⟨⟨j, p1⟩, h1, h⟩ := opt_bind_some h
    obtain ⟨⟨js', r'⟩, h2, hmk⟩ := opt_map_some h
    cases hmk
    intro y hy
    rcases List.mem_cons.mp hy with rfl | hyt
    · exact (takeEntry_mem_and_subset h1).1
    · exact (takeEntry_mem_and_subset h1).2 y (ih h2 y hyt)

theorem takeSeq_nodup [DecidableEq α] {pool xs rest : List α} {js : List Nat}
    (hnd : pool.Nodup) (h : takeSeq pool xs = some (js, rest)) :
    xs.Nodup ∧ rest.length + xs.length = pool.length := by
  induction xs generalizing pool js rest with
  | nil =>
    cases h; exact ⟨List.nodup_nil, by simp⟩
  | cons x tl ih =>
    unfold takeSeq at h
    obtain ⟨⟨j, p1⟩, h1, h⟩ := opt_bind_some h
    obtain ⟨⟨js', r'⟩, h2, hmk⟩ := opt_map_some h
    cases hmk
    obtain ⟨dp1, hxnot⟩ := takeEntry_nodup hnd h1
    have hlen1 := (takeEntry_length_and_bound h1).2
    obtain ⟨dtl, hlen2⟩ := ih dp1 h2
    have hxnot_tl : x ∉ tl := fun hxm => hxnot (takeSeq_mem_pool h2 x hxm)
    exact ⟨List.nodup_cons.mpr ⟨hxnot_tl, dtl⟩, by simp; omega⟩

/-! ### Vector helpers -/

def vec8 (v0 v1 v2 v3 v4 v5 v6 v7 : α) : Fin 8 → α
  | ⟨0, _⟩ => v0 | ⟨1, _⟩ => v1 | ⟨2, _⟩ => v2 | ⟨3, _⟩ => v3
  | ⟨4, _⟩ => v4 | ⟨5, _⟩ => v5 | ⟨6, _⟩ => v6 | ⟨7, _⟩ => v7

def vec9 (v0 v1 v2 v3 v4 v5 v6 v7 v8 : α) : Fin 9 → α
  | ⟨0, _⟩ => v0 | ⟨1, _⟩ => v1 | ⟨2, _⟩ => v2 | ⟨3, _⟩ => v3
  | ⟨4, _⟩ => v4 | ⟨5, _⟩ => v5 | ⟨6, _⟩ => v6 | ⟨7, _⟩ => v7
  | ⟨8, _⟩ => v8

def vec3 (v0 v1 v2 : α) : Fin 3 → α
  | ⟨0, _⟩ => v0 | ⟨1, _⟩ => v1 | ⟨2, _⟩ => v2

private theorem vec8_eta (f : Fin 8 → α) :
    vec8 (f 0) (f 1) (f 2) (f 3) (f 4) (f 5) (f 6) (f 7) = f := by
  funext ⟨i, hi⟩
  match i, hi with
  | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _ | 6, _ | 7, _ => rfl

private theorem vec9_eta (f : Fin 9 → α) :
    vec9 (f 0) (f 1) (f 2) (f 3) (f 4) (f 5) (f 6) (f 7) (f 8) = f := by
  funext ⟨i, hi⟩
  match i, hi with
  | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _ | 6, _ | 7, _ | 8, _ => rfl

private theorem vec3_eta (f : Fin 3 → α) :
    vec3 (f 0) (f 1) (f 2) = f := by
  funext ⟨i, hi⟩
  match i, hi with
  | 0, _ | 1, _ | 2, _ => rfl

/-! ### Geometry 1: Eight-position `422` (`AllBlCllllf`, `N = 74`, `cap = 1`) -/

def above422 : Fin 8 → Nat
  | ⟨0, _⟩ => 2 | ⟨1, _⟩ => 1 | ⟨2, _⟩ => 2 | ⟨3, _⟩ => 3
  | ⟨4, _⟩ => 2 | ⟨5, _⟩ => 1 | ⟨6, _⟩ => 0 | ⟨7, _⟩ => 0

def depth422 (w : Fin 8 → Nat) (l : Fin 8) : Int := (w l : Int) - (above422 l : Int)
def numbers422 (j : Fin 8 → Nat) (l : Fin 8) : Nat := j l + above422 l

def join422_0 (w : Fin 8 → Nat) : Int := ((w 6 : Int) - (w 1 : Int) + (w 0 : Int)) - 3
def join422_1 (w : Fin 8 → Nat) : Int := ((((w 5 : Int) - (w 2 : Int)).natAbs : Nat) : Int) - 3
def join422_2 (w : Fin 8 → Nat) : Int := ((((w 4 : Int) - (w 3 : Int)).natAbs : Nat) : Int) - 4

def tagPoolRun422 [DecidableEq α] (pool : List α) (es : Fin 8 → α) (ts : Fin 3 → α) :
    Option ((Fin 8 → Nat) × List α) :=
  bindOpt (takeEntry pool (ts 0)) fun (rt0, p1) =>
  bindOpt (takeEntry p1 (es 0)) fun (j0, p2) =>
  bindOpt (takeEntry p2 (es 1)) fun (j1, p3) =>
  bindOpt (takeEntry p3 (ts 1)) fun (rt1, p4) =>
  bindOpt (takeEntry p4 (es 2)) fun (j2, p5) =>
  bindOpt (takeEntry p5 (ts 2)) fun (rt2, p6) =>
  bindOpt (takeEntry p6 (es 3)) fun (j3, p7) =>
  bindOpt (takeEntry p7 (es 4)) fun (j4, p8) =>
  bindOpt (takeEntry p8 (es 5)) fun (j5, p9) =>
  bindOpt (takeEntry p9 (es 6)) fun (j6, p10) =>
  bindOpt (takeEntry p10 (es 7)) fun (j7, rest) =>
  let w := numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)
  if (rt0 : Int) = join422_0 w ∧ (rt1 : Int) = join422_1 w ∧ (rt2 : Int) = join422_2 w then
    some (w, rest)
  else none

def tagPoolRunDepth422 (pool : List α) (w : Fin 8 → Nat) :
    Option ((Fin 8 → α) × (Fin 3 → α) × List α) :=
  bindOpt (takeAtIdx pool (join422_0 w)) fun (t0, p1) =>
  bindOpt (takeAtIdx p1 (depth422 w 0)) fun (e0, p2) =>
  bindOpt (takeAtIdx p2 (depth422 w 1)) fun (e1, p3) =>
  bindOpt (takeAtIdx p3 (join422_1 w)) fun (t1, p4) =>
  bindOpt (takeAtIdx p4 (depth422 w 2)) fun (e2, p5) =>
  bindOpt (takeAtIdx p5 (join422_2 w)) fun (t2, p6) =>
  bindOpt (takeAtIdx p6 (depth422 w 3)) fun (e3, p7) =>
  bindOpt (takeAtIdx p7 (depth422 w 4)) fun (e4, p8) =>
  bindOpt (takeAtIdx p8 (depth422 w 5)) fun (e5, p9) =>
  bindOpt (takeAtIdx p9 (depth422 w 6)) fun (e6, p10) =>
  mapOpt (takeAtIdx p10 (depth422 w 7)) fun (e7, rest) =>
  (vec8 e0 e1 e2 e3 e4 e5 e6 e7, vec3 t0 t1 t2, rest)

theorem tagPoolRun422_of_depth [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {w : Fin 8 → Nat} {es : Fin 8 → α} {ts : Fin 3 → α} {rest : List α}
    (h : tagPoolRunDepth422 pool w = some (es, ts, rest)) :
    tagPoolRun422 pool es ts = some (w, rest) := by
  unfold tagPoolRunDepth422 at h
  obtain ⟨⟨t0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨e0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨e1, p3⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨t1, p4⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨e2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨t2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨e3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨e4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨e5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨e6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨e7, r⟩, h7, hmk⟩ := opt_map_some h
  cases hmk
  obtain ⟨nt0, kt0, d1⟩ := takeEntry_of_takeAtIdx hnd ht0
  obtain ⟨n0, k0, d2⟩ := takeEntry_of_takeAtIdx d1 h0
  obtain ⟨n1, k1, d3⟩ := takeEntry_of_takeAtIdx d2 h1
  obtain ⟨nt1, kt1, d4⟩ := takeEntry_of_takeAtIdx d3 ht1
  obtain ⟨n2, k2, d5⟩ := takeEntry_of_takeAtIdx d4 h2
  obtain ⟨nt2, kt2, d6⟩ := takeEntry_of_takeAtIdx d5 ht2
  obtain ⟨n3, k3, d7⟩ := takeEntry_of_takeAtIdx d6 h3
  obtain ⟨n4, k4, d8⟩ := takeEntry_of_takeAtIdx d7 h4
  obtain ⟨n5, k5, d9⟩ := takeEntry_of_takeAtIdx d8 h5
  obtain ⟨n6, k6, d10⟩ := takeEntry_of_takeAtIdx d9 h6
  obtain ⟨n7, k7, _⟩ := takeEntry_of_takeAtIdx d10 h7
  have hstep : ∀ {wval ab : Nat}, 0 ≤ (wval : Int) - (ab : Int) → ((wval : Int) - (ab : Int)).toNat + ab = wval := by
    intro wval ab hge; omega
  have hw : numbers422 (vec8 (depth422 w 0).toNat (depth422 w 1).toNat (depth422 w 2).toNat
      (depth422 w 3).toNat (depth422 w 4).toNat (depth422 w 5).toNat (depth422 w 6).toNat
      (depth422 w 7).toNat) = w := by
    funext ⟨i, hi⟩
    match i, hi with
    | 0, _ => exact hstep n0
    | 1, _ => exact hstep n1
    | 2, _ => exact hstep n2
    | 3, _ => exact hstep n3
    | 4, _ => exact hstep n4
    | 5, _ => exact hstep n5
    | 6, _ => exact hstep n6
    | 7, _ => exact hstep n7
  unfold tagPoolRun422
  dsimp only [vec3, vec8]
  rw [kt0, bindOpt_some, k0, bindOpt_some, k1, bindOpt_some, kt1, bindOpt_some,
    k2, bindOpt_some, kt2, bindOpt_some, k3, bindOpt_some, k4, bindOpt_some,
    k5, bindOpt_some, k6, bindOpt_some, k7, bindOpt_some]
  dsimp only
  rw [hw]
  have c0 : ((join422_0 w).toNat : Int) = join422_0 w := Int.toNat_of_nonneg nt0
  have c1 : ((join422_1 w).toNat : Int) = join422_1 w := Int.toNat_of_nonneg nt1
  have c2 : ((join422_2 w).toNat : Int) = join422_2 w := Int.toNat_of_nonneg nt2
  simp [c0, c1, c2]

theorem tagPoolRunDepth422_of_run [DecidableEq α] {pool : List α} {es : Fin 8 → α}
    {ts : Fin 3 → α} {w : Fin 8 → Nat} {rest : List α}
    (h : tagPoolRun422 pool es ts = some (w, rest)) :
    tagPoolRunDepth422 pool w = some (es, ts, rest) := by
  unfold tagPoolRun422 at h
  obtain ⟨⟨rt0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨j0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨j1, p3⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨rt1, p4⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨j2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨rt2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨j3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨j4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨j5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨j6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨j7, r⟩, h7, hc⟩ := opt_bind_some h
  dsimp only at hc
  split at hc
  · rename_i hck
    cases hc
    rcases hck with ⟨c0, c1, c2⟩
    have hd : ∀ (l : Fin 8), depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) l =
        ((vec8 j0 j1 j2 j3 j4 j5 j6 j7 l : Nat) : Int) := by
      intro l; unfold depth422 numbers422; omega
    have hd0 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 0 = (j0 : Int) := hd 0
    have hd1 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 1 = (j1 : Int) := hd 1
    have hd2 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 2 = (j2 : Int) := hd 2
    have hd3 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 3 = (j3 : Int) := hd 3
    have hd4 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 4 = (j4 : Int) := hd 4
    have hd5 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 5 = (j5 : Int) := hd 5
    have hd6 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 6 = (j6 : Int) := hd 6
    have hd7 : depth422 (numbers422 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 7 = (j7 : Int) := hd 7
    unfold tagPoolRunDepth422
    rw [← c0, takeAtIdx_of_takeEntry ht0, bindOpt_some]; dsimp only
    rw [hd0, takeAtIdx_of_takeEntry h0, bindOpt_some]; dsimp only
    rw [hd1, takeAtIdx_of_takeEntry h1, bindOpt_some]; dsimp only
    rw [← c1, takeAtIdx_of_takeEntry ht1, bindOpt_some]; dsimp only
    rw [hd2, takeAtIdx_of_takeEntry h2, bindOpt_some]; dsimp only
    rw [← c2, takeAtIdx_of_takeEntry ht2, bindOpt_some]; dsimp only
    rw [hd3, takeAtIdx_of_takeEntry h3, bindOpt_some]; dsimp only
    rw [hd4, takeAtIdx_of_takeEntry h4, bindOpt_some]; dsimp only
    rw [hd5, takeAtIdx_of_takeEntry h5, bindOpt_some]; dsimp only
    rw [hd6, takeAtIdx_of_takeEntry h6, bindOpt_some]; dsimp only
    rw [hd7, takeAtIdx_of_takeEntry h7, mapOpt_some]; dsimp only
    rw [vec8_eta, vec3_eta]
  · simp at hc

private def posIdx422 : Fin 8 → Nat
  | ⟨0, _⟩ => 1 | ⟨1, _⟩ => 2 | ⟨2, _⟩ => 4 | ⟨3, _⟩ => 6
  | ⟨4, _⟩ => 7 | ⟨5, _⟩ => 8 | ⟨6, _⟩ => 9 | ⟨7, _⟩ => 10

private def tagIdx422 : Fin 3 → Nat
  | ⟨0, _⟩ => 0 | ⟨1, _⟩ => 3 | ⟨2, _⟩ => 5

private theorem posIdx422_inj : ∀ i j : Fin 8, posIdx422 i = posIdx422 j → i = j := by decide
private theorem tagIdx422_inj : ∀ a b : Fin 3, tagIdx422 a = tagIdx422 b → a = b := by decide
private theorem posIdx422_ne_tagIdx422 : ∀ (i : Fin 8) (k : Fin 3), posIdx422 i ≠ tagIdx422 k := by decide

theorem tagPoolRun422_properties [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {es : Fin 8 → α} {ts : Fin 3 → α} {w : Fin 8 → Nat} {rest : List α}
    (h : tagPoolRun422 pool es ts = some (w, rest)) :
    rest.length + 11 = pool.length ∧
    (∀ l : Fin 8, w l ≤ pool.length) ∧
    (∀ i j : Fin 8, es i = es j → i = j) ∧
    (∀ a b : Fin 3, ts a = ts b → a = b) ∧
    (∀ (i : Fin 8) (k : Fin 3), es i ≠ ts k) := by
  unfold tagPoolRun422 at h
  obtain ⟨⟨rt0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨j0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨j1, p3⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨rt1, p4⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨j2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨rt2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨j3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨j4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨j5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨j6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨j7, r⟩, h7, hc⟩ := opt_bind_some h
  dsimp only at hc
  split at hc
  · cases hc
    let L := [ts 0, es 0, es 1, ts 1, es 2, ts 2, es 3, es 4, es 5, es 6, es 7]
    have hSeq : takeSeq pool L = some ([rt0, j0, j1, rt1, j2, rt2, j3, j4, j5, j6, j7], rest) := by
      simp [L, takeSeq, ht0, h0, h1, ht1, h2, ht2, h3, h4, h5, h6, h7]
    obtain ⟨hLnd, hLen⟩ := takeSeq_nodup hnd hSeq
    have l0 := takeEntry_length_and_bound ht0; have l1 := takeEntry_length_and_bound h0
    have l2 := takeEntry_length_and_bound h1; have l3 := takeEntry_length_and_bound ht1
    have l4 := takeEntry_length_and_bound h2; have l5 := takeEntry_length_and_bound ht2
    have l6 := takeEntry_length_and_bound h3; have l7 := takeEntry_length_and_bound h4
    have l8 := takeEntry_length_and_bound h5; have l9 := takeEntry_length_and_bound h6
    have l10 := takeEntry_length_and_bound h7
    have hPosGet : ∀ i : Fin 8, ∃ hp : posIdx422 i < L.length, L[posIdx422 i]'hp = es i := by
      intro ⟨i, hi⟩; match i, hi with | 0,_ | 1,_ | 2,_ | 3,_ | 4,_ | 5,_ | 6,_ | 7,_ => exact ⟨by simp [L, posIdx422], rfl⟩
    have hTagGet : ∀ k : Fin 3, ∃ hk : tagIdx422 k < L.length, L[tagIdx422 k]'hk = ts k := by
      intro ⟨k, hk⟩; match k, hk with | 0,_ | 1,_ | 2,_ => exact ⟨by simp [L, tagIdx422], rfl⟩
    refine ⟨by simpa [L] using hLen, ?_, ?_, ?_, ?_⟩
    · intro ⟨i, hi⟩
      match i, hi with
      | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _ | 6, _ | 7, _ =>
        simp only [numbers422, vec8, above422]; omega
    · intro i j heq
      obtain ⟨hp, hpe⟩ := hPosGet i; obtain ⟨hq, hqe⟩ := hPosGet j
      exact posIdx422_inj i j (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
    · intro a b heq
      obtain ⟨hp, hpe⟩ := hTagGet a; obtain ⟨hq, hqe⟩ := hTagGet b
      exact tagIdx422_inj a b (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
    · intro i k heq
      obtain ⟨hp, hpe⟩ := hPosGet i; obtain ⟨hq, hqe⟩ := hTagGet k
      exact posIdx422_ne_tagIdx422 i k (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
  · simp at hc

/-! ### Geometry 2: Eight-position `224` (`AlBllCllllf`, `N = 74`, `cap = 2`) -/

def above224 : Fin 8 → Nat
  | ⟨0, _⟩ => 1 | ⟨1, _⟩ => 2 | ⟨2, _⟩ => 1 | ⟨3, _⟩ => 3
  | ⟨4, _⟩ => 2 | ⟨5, _⟩ => 1 | ⟨6, _⟩ => 0 | ⟨7, _⟩ => 0

def depth224 (w : Fin 8 → Nat) (l : Fin 8) : Int := (w l : Int) - (above224 l : Int)
def numbers224 (j : Fin 8 → Nat) (l : Fin 8) : Nat := j l + above224 l

def join224_0 (w : Fin 8 → Nat) : Int := ((((w 6 : Int) - (w 0 : Int)).natAbs : Nat) : Int) - 2
def join224_1 (w : Fin 8 → Nat) : Int := ((((w 2 : Int) - (w 1 : Int)).natAbs : Nat) : Int) - 3
def join224_2 (w : Fin 8 → Nat) : Int := ((w 5 : Int) - (w 4 : Int) + (w 3 : Int)) - 4

def tagPoolRun224 [DecidableEq α] (pool : List α) (es : Fin 8 → α) (ts : Fin 3 → α) :
    Option ((Fin 8 → Nat) × List α) :=
  bindOpt (takeEntry pool (ts 0)) fun (rt0, p1) =>
  bindOpt (takeEntry p1 (es 0)) fun (j0, p2) =>
  bindOpt (takeEntry p2 (ts 1)) fun (rt1, p3) =>
  bindOpt (takeEntry p3 (es 1)) fun (j1, p4) =>
  bindOpt (takeEntry p4 (es 2)) fun (j2, p5) =>
  bindOpt (takeEntry p5 (ts 2)) fun (rt2, p6) =>
  bindOpt (takeEntry p6 (es 3)) fun (j3, p7) =>
  bindOpt (takeEntry p7 (es 4)) fun (j4, p8) =>
  bindOpt (takeEntry p8 (es 5)) fun (j5, p9) =>
  bindOpt (takeEntry p9 (es 6)) fun (j6, p10) =>
  bindOpt (takeEntry p10 (es 7)) fun (j7, rest) =>
  let w := numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)
  if (rt0 : Int) = join224_0 w ∧ (rt1 : Int) = join224_1 w ∧ (rt2 : Int) = join224_2 w then
    some (w, rest)
  else none

def tagPoolRunDepth224 (pool : List α) (w : Fin 8 → Nat) :
    Option ((Fin 8 → α) × (Fin 3 → α) × List α) :=
  bindOpt (takeAtIdx pool (join224_0 w)) fun (t0, p1) =>
  bindOpt (takeAtIdx p1 (depth224 w 0)) fun (e0, p2) =>
  bindOpt (takeAtIdx p2 (join224_1 w)) fun (t1, p3) =>
  bindOpt (takeAtIdx p3 (depth224 w 1)) fun (e1, p4) =>
  bindOpt (takeAtIdx p4 (depth224 w 2)) fun (e2, p5) =>
  bindOpt (takeAtIdx p5 (join224_2 w)) fun (t2, p6) =>
  bindOpt (takeAtIdx p6 (depth224 w 3)) fun (e3, p7) =>
  bindOpt (takeAtIdx p7 (depth224 w 4)) fun (e4, p8) =>
  bindOpt (takeAtIdx p8 (depth224 w 5)) fun (e5, p9) =>
  bindOpt (takeAtIdx p9 (depth224 w 6)) fun (e6, p10) =>
  mapOpt (takeAtIdx p10 (depth224 w 7)) fun (e7, rest) =>
  (vec8 e0 e1 e2 e3 e4 e5 e6 e7, vec3 t0 t1 t2, rest)

theorem tagPoolRun224_of_depth [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {w : Fin 8 → Nat} {es : Fin 8 → α} {ts : Fin 3 → α} {rest : List α}
    (h : tagPoolRunDepth224 pool w = some (es, ts, rest)) :
    tagPoolRun224 pool es ts = some (w, rest) := by
  unfold tagPoolRunDepth224 at h
  obtain ⟨⟨t0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨e0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨t1, p3⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨e1, p4⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨e2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨t2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨e3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨e4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨e5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨e6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨e7, r⟩, h7, hmk⟩ := opt_map_some h
  cases hmk
  obtain ⟨nt0, kt0, d1⟩ := takeEntry_of_takeAtIdx hnd ht0
  obtain ⟨n0, k0, d2⟩ := takeEntry_of_takeAtIdx d1 h0
  obtain ⟨nt1, kt1, d3⟩ := takeEntry_of_takeAtIdx d2 ht1
  obtain ⟨n1, k1, d4⟩ := takeEntry_of_takeAtIdx d3 h1
  obtain ⟨n2, k2, d5⟩ := takeEntry_of_takeAtIdx d4 h2
  obtain ⟨nt2, kt2, d6⟩ := takeEntry_of_takeAtIdx d5 ht2
  obtain ⟨n3, k3, d7⟩ := takeEntry_of_takeAtIdx d6 h3
  obtain ⟨n4, k4, d8⟩ := takeEntry_of_takeAtIdx d7 h4
  obtain ⟨n5, k5, d9⟩ := takeEntry_of_takeAtIdx d8 h5
  obtain ⟨n6, k6, d10⟩ := takeEntry_of_takeAtIdx d9 h6
  obtain ⟨n7, k7, _⟩ := takeEntry_of_takeAtIdx d10 h7
  have hstep : ∀ {wval ab : Nat}, 0 ≤ (wval : Int) - (ab : Int) → ((wval : Int) - (ab : Int)).toNat + ab = wval := by
    intro wval ab hge; omega
  have hw : numbers224 (vec8 (depth224 w 0).toNat (depth224 w 1).toNat (depth224 w 2).toNat
      (depth224 w 3).toNat (depth224 w 4).toNat (depth224 w 5).toNat (depth224 w 6).toNat
      (depth224 w 7).toNat) = w := by
    funext ⟨i, hi⟩
    match i, hi with
    | 0, _ => exact hstep n0
    | 1, _ => exact hstep n1
    | 2, _ => exact hstep n2
    | 3, _ => exact hstep n3
    | 4, _ => exact hstep n4
    | 5, _ => exact hstep n5
    | 6, _ => exact hstep n6
    | 7, _ => exact hstep n7
  unfold tagPoolRun224
  dsimp only [vec3, vec8]
  rw [kt0, bindOpt_some, k0, bindOpt_some, kt1, bindOpt_some, k1, bindOpt_some,
    k2, bindOpt_some, kt2, bindOpt_some, k3, bindOpt_some, k4, bindOpt_some,
    k5, bindOpt_some, k6, bindOpt_some, k7, bindOpt_some]
  dsimp only
  rw [hw]
  have c0 : ((join224_0 w).toNat : Int) = join224_0 w := Int.toNat_of_nonneg nt0
  have c1 : ((join224_1 w).toNat : Int) = join224_1 w := Int.toNat_of_nonneg nt1
  have c2 : ((join224_2 w).toNat : Int) = join224_2 w := Int.toNat_of_nonneg nt2
  simp [c0, c1, c2]

theorem tagPoolRunDepth224_of_run [DecidableEq α] {pool : List α} {es : Fin 8 → α}
    {ts : Fin 3 → α} {w : Fin 8 → Nat} {rest : List α}
    (h : tagPoolRun224 pool es ts = some (w, rest)) :
    tagPoolRunDepth224 pool w = some (es, ts, rest) := by
  unfold tagPoolRun224 at h
  obtain ⟨⟨rt0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨j0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨rt1, p3⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨j1, p4⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨j2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨rt2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨j3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨j4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨j5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨j6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨j7, r⟩, h7, hc⟩ := opt_bind_some h
  dsimp only at hc
  split at hc
  · rename_i hck
    cases hc
    rcases hck with ⟨c0, c1, c2⟩
    have hd : ∀ (l : Fin 8), depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) l =
        ((vec8 j0 j1 j2 j3 j4 j5 j6 j7 l : Nat) : Int) := by
      intro l; unfold depth224 numbers224; omega
    have hd0 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 0 = (j0 : Int) := hd 0
    have hd1 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 1 = (j1 : Int) := hd 1
    have hd2 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 2 = (j2 : Int) := hd 2
    have hd3 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 3 = (j3 : Int) := hd 3
    have hd4 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 4 = (j4 : Int) := hd 4
    have hd5 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 5 = (j5 : Int) := hd 5
    have hd6 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 6 = (j6 : Int) := hd 6
    have hd7 : depth224 (numbers224 (vec8 j0 j1 j2 j3 j4 j5 j6 j7)) 7 = (j7 : Int) := hd 7
    unfold tagPoolRunDepth224
    rw [← c0, takeAtIdx_of_takeEntry ht0, bindOpt_some]; dsimp only
    rw [hd0, takeAtIdx_of_takeEntry h0, bindOpt_some]; dsimp only
    rw [← c1, takeAtIdx_of_takeEntry ht1, bindOpt_some]; dsimp only
    rw [hd1, takeAtIdx_of_takeEntry h1, bindOpt_some]; dsimp only
    rw [hd2, takeAtIdx_of_takeEntry h2, bindOpt_some]; dsimp only
    rw [← c2, takeAtIdx_of_takeEntry ht2, bindOpt_some]; dsimp only
    rw [hd3, takeAtIdx_of_takeEntry h3, bindOpt_some]; dsimp only
    rw [hd4, takeAtIdx_of_takeEntry h4, bindOpt_some]; dsimp only
    rw [hd5, takeAtIdx_of_takeEntry h5, bindOpt_some]; dsimp only
    rw [hd6, takeAtIdx_of_takeEntry h6, bindOpt_some]; dsimp only
    rw [hd7, takeAtIdx_of_takeEntry h7, mapOpt_some]; dsimp only
    rw [vec8_eta, vec3_eta]
  · simp at hc

private def posIdx224 : Fin 8 → Nat
  | ⟨0, _⟩ => 1 | ⟨1, _⟩ => 3 | ⟨2, _⟩ => 4 | ⟨3, _⟩ => 6
  | ⟨4, _⟩ => 7 | ⟨5, _⟩ => 8 | ⟨6, _⟩ => 9 | ⟨7, _⟩ => 10

private def tagIdx224 : Fin 3 → Nat
  | ⟨0, _⟩ => 0 | ⟨1, _⟩ => 2 | ⟨2, _⟩ => 5

private theorem posIdx224_inj : ∀ i j : Fin 8, posIdx224 i = posIdx224 j → i = j := by decide
private theorem tagIdx224_inj : ∀ a b : Fin 3, tagIdx224 a = tagIdx224 b → a = b := by decide
private theorem posIdx224_ne_tagIdx224 : ∀ (i : Fin 8) (k : Fin 3), posIdx224 i ≠ tagIdx224 k := by decide

theorem tagPoolRun224_properties [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {es : Fin 8 → α} {ts : Fin 3 → α} {w : Fin 8 → Nat} {rest : List α}
    (h : tagPoolRun224 pool es ts = some (w, rest)) :
    rest.length + 11 = pool.length ∧
    (∀ l : Fin 8, w l ≤ pool.length) ∧
    (∀ i j : Fin 8, es i = es j → i = j) ∧
    (∀ a b : Fin 3, ts a = ts b → a = b) ∧
    (∀ (i : Fin 8) (k : Fin 3), es i ≠ ts k) := by
  unfold tagPoolRun224 at h
  obtain ⟨⟨rt0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨j0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨rt1, p3⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨j1, p4⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨j2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨rt2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨j3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨j4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨j5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨j6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨j7, r⟩, h7, hc⟩ := opt_bind_some h
  dsimp only at hc
  split at hc
  · cases hc
    let L := [ts 0, es 0, ts 1, es 1, es 2, ts 2, es 3, es 4, es 5, es 6, es 7]
    have hSeq : takeSeq pool L = some ([rt0, j0, rt1, j1, j2, rt2, j3, j4, j5, j6, j7], rest) := by
      simp [L, takeSeq, ht0, h0, ht1, h1, h2, ht2, h3, h4, h5, h6, h7]
    obtain ⟨hLnd, hLen⟩ := takeSeq_nodup hnd hSeq
    have l0 := takeEntry_length_and_bound ht0; have l1 := takeEntry_length_and_bound h0
    have l2 := takeEntry_length_and_bound ht1; have l3 := takeEntry_length_and_bound h1
    have l4 := takeEntry_length_and_bound h2; have l5 := takeEntry_length_and_bound ht2
    have l6 := takeEntry_length_and_bound h3; have l7 := takeEntry_length_and_bound h4
    have l8 := takeEntry_length_and_bound h5; have l9 := takeEntry_length_and_bound h6
    have l10 := takeEntry_length_and_bound h7
    have hPosGet : ∀ i : Fin 8, ∃ hp : posIdx224 i < L.length, L[posIdx224 i]'hp = es i := by
      intro ⟨i, hi⟩; match i, hi with | 0,_ | 1,_ | 2,_ | 3,_ | 4,_ | 5,_ | 6,_ | 7,_ => exact ⟨by simp [L, posIdx224], rfl⟩
    have hTagGet : ∀ k : Fin 3, ∃ hk : tagIdx224 k < L.length, L[tagIdx224 k]'hk = ts k := by
      intro ⟨k, hk⟩; match k, hk with | 0,_ | 1,_ | 2,_ => exact ⟨by simp [L, tagIdx224], rfl⟩
    refine ⟨by simpa [L] using hLen, ?_, ?_, ?_, ?_⟩
    · intro ⟨i, hi⟩
      match i, hi with
      | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _ | 6, _ | 7, _ =>
        simp only [numbers224, vec8, above224]; omega
    · intro i j heq
      obtain ⟨hp, hpe⟩ := hPosGet i; obtain ⟨hq, hqe⟩ := hPosGet j
      exact posIdx224_inj i j (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
    · intro a b heq
      obtain ⟨hp, hpe⟩ := hTagGet a; obtain ⟨hq, hqe⟩ := hTagGet b
      exact tagIdx224_inj a b (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
    · intro i k heq
      obtain ⟨hp, hpe⟩ := hPosGet i; obtain ⟨hq, hqe⟩ := hTagGet k
      exact posIdx224_ne_tagIdx224 i k (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
  · simp at hc

/-! ### Arrangement-bound & conditional union-bound obligations -/

def IsScheduleArrangement (runner : List Nat → (Fin 8 → Nat) → (Fin 3 → Nat) → Option ((Fin 8 → Nat) × List Nat))
    (N : Nat) (G Tg : List Nat) (f : Fin 8 → Nat) (g : Fin 3 → Nat) : Prop :=
  (∀ i, f i ∈ G) ∧ (∀ x ∈ G, ∃ i, f i = x) ∧
  (∀ k, g k ∈ Tg) ∧
  (runner (List.range N) f g).isSome = true

theorem forward_tag_hash_no_extra_422 (N : Nat) (G Tg : List Nat)
    (f : Fin 8 → Nat) (g : Fin 3 → Nat) :
    IsScheduleArrangement tagPoolRun422 N G Tg f g ↔
      (∀ i, f i ∈ G) ∧ (∀ x ∈ G, ∃ i, f i = x) ∧
      (∀ k, g k ∈ G ++ Tg) ∧
      (tagPoolRun422 (List.range N) f g).isSome = true := by
  constructor
  · rintro ⟨hf, hsurj, hTg, hrun⟩
    exact ⟨hf, hsurj, fun k => List.mem_append_right G (hTg k), hrun⟩
  · rintro ⟨hf, hsurj, hU, hrun⟩
    refine ⟨hf, hsurj, fun k => ?_, hrun⟩
    rcases List.mem_append.mp (hU k) with hG | hT
    · obtain ⟨i, hi⟩ := hsurj (g k) hG
      obtain ⟨⟨w, rest⟩, hw⟩ := Option.isSome_iff_exists.mp hrun
      have hprops := tagPoolRun422_properties List.nodup_range hw
      exact False.elim (hprops.2.2.2.2 i k hi)
    · exact hT

theorem forward_tag_hash_no_extra_224 (N : Nat) (G Tg : List Nat)
    (f : Fin 8 → Nat) (g : Fin 3 → Nat) :
    IsScheduleArrangement tagPoolRun224 N G Tg f g ↔
      (∀ i, f i ∈ G) ∧ (∀ x ∈ G, ∃ i, f i = x) ∧
      (∀ k, g k ∈ G ++ Tg) ∧
      (tagPoolRun224 (List.range N) f g).isSome = true := by
  constructor
  · rintro ⟨hf, hsurj, hTg, hrun⟩
    exact ⟨hf, hsurj, fun k => List.mem_append_right G (hTg k), hrun⟩
  · rintro ⟨hf, hsurj, hU, hrun⟩
    refine ⟨hf, hsurj, fun k => ?_, hrun⟩
    rcases List.mem_append.mp (hU k) with hG | hT
    · obtain ⟨i, hi⟩ := hsurj (g k) hG
      obtain ⟨⟨w, rest⟩, hw⟩ := Option.isSome_iff_exists.mp hrun
      have hprops := tagPoolRun224_properties List.nodup_range hw
      exact False.elim (hprops.2.2.2.2 i k hi)
    · exact hT

private theorem takeEntry_exists_of_mem [DecidableEq α] {ys : List α} {a : α} (ha : a ∈ ys) :
    ∃ j ys', takeEntry ys a = some (j, ys') := by
  induction ys with
  | nil => simp at ha
  | cons y tl ih =>
    by_cases hy : y = a
    · subst hy; exact ⟨0, tl, by simp [takeEntry]⟩
    · have ha' : a ∈ tl := (List.mem_cons.mp ha).resolve_left (Ne.symm hy)
      obtain ⟨j', r', hr'⟩ := ih ha'
      exact ⟨j' + 1, y :: r', by simp [takeEntry, hy, hr']⟩

private theorem takeEntry_mem_ne [DecidableEq α] {ys ys' : List α} {a x : α} {j : Nat}
    (htake : takeEntry ys a = some (j, ys')) (hxy : x ∈ ys) (hne : x ≠ a) : x ∈ ys' := by
  induction ys generalizing j ys' with
  | nil => simp [takeEntry] at htake
  | cons y tl ih =>
    unfold takeEntry at htake
    split at htake
    · rename_i hya
      cases htake
      rcases List.mem_cons.mp hxy with rfl | hxt
      · exact False.elim (hne hya)
      · exact hxt
    · cases hrec : takeEntry tl a with
      | none => simp [hrec] at htake
      | some p =>
        rcases p with ⟨j', r'⟩
        simp [hrec] at htake
        rcases htake with ⟨rfl, rfl⟩
        rcases List.mem_cons.mp hxy with rfl | hxt
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem y (ih hrec hxt)

theorem nodup_length_le_of_subset [DecidableEq α] {xs ys : List α}
    (hnd : xs.Nodup) (hsub : ∀ x ∈ xs, x ∈ ys) :
    xs.length ≤ ys.length := by
  induction xs generalizing ys with
  | nil => simp
  | cons a rest ih =>
    rw [List.nodup_cons] at hnd
    have ha : a ∈ ys := hsub a List.mem_cons_self
    obtain ⟨j, ys', htake⟩ := takeEntry_exists_of_mem ha
    have hlen := (takeEntry_length_and_bound htake).2
    have hsub' : ∀ x ∈ rest, x ∈ ys' := fun x hx =>
      takeEntry_mem_ne htake (hsub x (List.mem_cons_of_mem a hx)) (fun hxa => hnd.1 (hxa ▸ hx))
    have hrec := ih hnd.2 hsub'
    simp only [List.length_cons]
    omega

theorem distinct_orders_le_arrangements [DecidableEq Order]
    (orders : List Order) (arrangements : List (Order × Aim))
    (hnd : orders.Nodup)
    (hcov : ∀ f ∈ orders, ∃ g, (f, g) ∈ arrangements) :
    orders.length ≤ arrangements.length := by
  have hsub : ∀ f ∈ orders, f ∈ arrangements.map Prod.fst := by
    intro f hf
    obtain ⟨g, hg⟩ := hcov f hf
    exact List.mem_map.mpr ⟨(f, g), hg, rfl⟩
  have hle := nodup_length_le_of_subset hnd hsub
  simpa [List.length_map] using hle

def sumList : List Nat → Nat
  | [] => 0
  | x :: xs => x + sumList xs

theorem sumList_le_mul (xs : List Nat) (bound : Nat) (h : ∀ x ∈ xs, x ≤ bound) :
    sumList xs ≤ xs.length * bound := by
  induction xs with
  | nil => simp [sumList]
  | cons x rest ih =>
    have hx : x ≤ bound := h x List.mem_cons_self
    have hr : sumList rest ≤ rest.length * bound :=
      ih (fun y hy => h y (List.mem_cons_of_mem x hy))
    simp only [sumList, List.length_cons, Nat.succ_mul]
    omega

theorem conditional_arrangement_union_bound [DecidableEq Order]
    (crypto : CryptoAssumptions)
    (_hDigest : crypto.bip143DigestIndependence)
    (_hHash160 : crypto.hash160PreimageResistant)
    (orders : List Order) (arrangements : List (Order × Aim)) (cap : Nat)
    (orderWeight : Order → Nat) (perOrderMax : Nat)
    (hnd : orders.Nodup)
    (hcov : ∀ f ∈ orders, ∃ g, (f, g) ∈ arrangements)
    (hcap : arrangements.length ≤ cap)
    (hper : ∀ f ∈ orders, orderWeight f ≤ perOrderMax) :
    sumList (orders.map orderWeight) ≤ cap * perOrderMax := by
  have h1 : sumList (orders.map orderWeight) ≤ (orders.map orderWeight).length * perOrderMax := by
    apply sumList_le_mul
    intro w hw
    obtain ⟨f, hf, rfl⟩ := List.mem_map.mp hw
    exact hper f hf
  rw [List.length_map] at h1
  have h2 : orders.length ≤ arrangements.length := distinct_orders_le_arrangements orders arrangements hnd hcov
  have h3 : orders.length ≤ cap := Nat.le_trans h2 hcap
  have h4 : orders.length * perOrderMax ≤ cap * perOrderMax := Nat.mul_le_mul_right perOrderMax h3
  exact Nat.le_trans h1 h4

/-! ### Kernel-verified concrete witnesses at `N = 74` -/

theorem witness_422_n74_accepted :
    (tagPoolRun422 (List.range 74)
      (vec8 36 13 46 69 16 21 57 7)
      (vec3 71 23 50)).isSome = true := by
  decide

theorem witness_224_n74_accepted :
    (tagPoolRun224 (List.range 74)
      (vec8 57 2 31 18 29 17 63 14)
      (vec3 1 24 5)).isSome = true := by
  decide

theorem witness_n74_one_byte_bound :
    74 < 128 ∧ 74 - 11 = 63 := by
  decide

/-! ### Geometry 3: Nine-position `424` (`AllBlClllllf`, `N = 56` reserve & `N = 48` assertion, `cap = 4`)

Completes machine-checked arrangement-bound coverage across ALL SIX reduced wrapper
configurations (`reserve_reduced_422_n74`, `assertion_reduced_422_n74`,
`reserve_reduced_224_n74`, `assertion_reduced_224_n74`,
`reserve_reduced_424_n56`, and `assertion_reduced_424_n48`). -/

def above424 : Fin 9 → Nat
  | ⟨0, _⟩ => 2 | ⟨1, _⟩ => 1 | ⟨2, _⟩ => 2 | ⟨3, _⟩ => 4
  | ⟨4, _⟩ => 3 | ⟨5, _⟩ => 2 | ⟨6, _⟩ => 1 | ⟨7, _⟩ => 0
  | ⟨8, _⟩ => 0

def depth424 (w : Fin 9 → Nat) (l : Fin 9) : Int := (w l : Int) - (above424 l : Int)
def numbers424 (j : Fin 9 → Nat) (l : Fin 9) : Nat := j l + above424 l

def join424_0 (w : Fin 9 → Nat) : Int := ((w 7 : Int) - (w 1 : Int) + (w 0 : Int)) - 3
def join424_1 (w : Fin 9 → Nat) : Int := ((((w 6 : Int) - (w 2 : Int)).natAbs : Nat) : Int) - 3
def join424_2 (w : Fin 9 → Nat) : Int := ((w 5 : Int) - (w 4 : Int) + (w 3 : Int)) - 5

def tagPoolRun424 [DecidableEq α] (pool : List α) (es : Fin 9 → α) (ts : Fin 3 → α) :
    Option ((Fin 9 → Nat) × List α) :=
  bindOpt (takeEntry pool (ts 0)) fun (rt0, p1) =>
  bindOpt (takeEntry p1 (es 0)) fun (j0, p2) =>
  bindOpt (takeEntry p2 (es 1)) fun (j1, p3) =>
  bindOpt (takeEntry p3 (ts 1)) fun (rt1, p4) =>
  bindOpt (takeEntry p4 (es 2)) fun (j2, p5) =>
  bindOpt (takeEntry p5 (ts 2)) fun (rt2, p6) =>
  bindOpt (takeEntry p6 (es 3)) fun (j3, p7) =>
  bindOpt (takeEntry p7 (es 4)) fun (j4, p8) =>
  bindOpt (takeEntry p8 (es 5)) fun (j5, p9) =>
  bindOpt (takeEntry p9 (es 6)) fun (j6, p10) =>
  bindOpt (takeEntry p10 (es 7)) fun (j7, p11) =>
  bindOpt (takeEntry p11 (es 8)) fun (j8, rest) =>
  let w := numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)
  if (rt0 : Int) = join424_0 w ∧ (rt1 : Int) = join424_1 w ∧ (rt2 : Int) = join424_2 w then
    some (w, rest)
  else none

def tagPoolRunDepth424 (pool : List α) (w : Fin 9 → Nat) :
    Option ((Fin 9 → α) × (Fin 3 → α) × List α) :=
  bindOpt (takeAtIdx pool (join424_0 w)) fun (t0, p1) =>
  bindOpt (takeAtIdx p1 (depth424 w 0)) fun (e0, p2) =>
  bindOpt (takeAtIdx p2 (depth424 w 1)) fun (e1, p3) =>
  bindOpt (takeAtIdx p3 (join424_1 w)) fun (t1, p4) =>
  bindOpt (takeAtIdx p4 (depth424 w 2)) fun (e2, p5) =>
  bindOpt (takeAtIdx p5 (join424_2 w)) fun (t2, p6) =>
  bindOpt (takeAtIdx p6 (depth424 w 3)) fun (e3, p7) =>
  bindOpt (takeAtIdx p7 (depth424 w 4)) fun (e4, p8) =>
  bindOpt (takeAtIdx p8 (depth424 w 5)) fun (e5, p9) =>
  bindOpt (takeAtIdx p9 (depth424 w 6)) fun (e6, p10) =>
  bindOpt (takeAtIdx p10 (depth424 w 7)) fun (e7, p11) =>
  mapOpt (takeAtIdx p11 (depth424 w 8)) fun (e8, rest) =>
  (vec9 e0 e1 e2 e3 e4 e5 e6 e7 e8, vec3 t0 t1 t2, rest)

theorem tagPoolRun424_of_depth [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {w : Fin 9 → Nat} {es : Fin 9 → α} {ts : Fin 3 → α} {rest : List α}
    (h : tagPoolRunDepth424 pool w = some (es, ts, rest)) :
    tagPoolRun424 pool es ts = some (w, rest) := by
  unfold tagPoolRunDepth424 at h
  obtain ⟨⟨t0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨e0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨e1, p3⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨t1, p4⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨e2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨t2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨e3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨e4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨e5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨e6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨e7, p11⟩, h7, h⟩ := opt_bind_some h
  obtain ⟨⟨e8, r⟩, h8, hmk⟩ := opt_map_some h
  cases hmk
  obtain ⟨nt0, kt0, d1⟩ := takeEntry_of_takeAtIdx hnd ht0
  obtain ⟨n0, k0, d2⟩ := takeEntry_of_takeAtIdx d1 h0
  obtain ⟨n1, k1, d3⟩ := takeEntry_of_takeAtIdx d2 h1
  obtain ⟨nt1, kt1, d4⟩ := takeEntry_of_takeAtIdx d3 ht1
  obtain ⟨n2, k2, d5⟩ := takeEntry_of_takeAtIdx d4 h2
  obtain ⟨nt2, kt2, d6⟩ := takeEntry_of_takeAtIdx d5 ht2
  obtain ⟨n3, k3, d7⟩ := takeEntry_of_takeAtIdx d6 h3
  obtain ⟨n4, k4, d8⟩ := takeEntry_of_takeAtIdx d7 h4
  obtain ⟨n5, k5, d9⟩ := takeEntry_of_takeAtIdx d8 h5
  obtain ⟨n6, k6, d10⟩ := takeEntry_of_takeAtIdx d9 h6
  obtain ⟨n7, k7, d11⟩ := takeEntry_of_takeAtIdx d10 h7
  obtain ⟨n8, k8, _⟩ := takeEntry_of_takeAtIdx d11 h8
  have hstep : ∀ {wval ab : Nat}, 0 ≤ (wval : Int) - (ab : Int) → ((wval : Int) - (ab : Int)).toNat + ab = wval := by
    intro wval ab hge; omega
  have hw : numbers424 (vec9 (depth424 w 0).toNat (depth424 w 1).toNat (depth424 w 2).toNat
      (depth424 w 3).toNat (depth424 w 4).toNat (depth424 w 5).toNat (depth424 w 6).toNat
      (depth424 w 7).toNat (depth424 w 8).toNat) = w := by
    funext ⟨i, hi⟩
    match i, hi with
    | 0, _ => exact hstep n0
    | 1, _ => exact hstep n1
    | 2, _ => exact hstep n2
    | 3, _ => exact hstep n3
    | 4, _ => exact hstep n4
    | 5, _ => exact hstep n5
    | 6, _ => exact hstep n6
    | 7, _ => exact hstep n7
    | 8, _ => exact hstep n8
  unfold tagPoolRun424
  dsimp only [vec3, vec9]
  rw [kt0, bindOpt_some, k0, bindOpt_some, k1, bindOpt_some, kt1, bindOpt_some,
    k2, bindOpt_some, kt2, bindOpt_some, k3, bindOpt_some, k4, bindOpt_some,
    k5, bindOpt_some, k6, bindOpt_some, k7, bindOpt_some, k8, bindOpt_some]
  dsimp only
  rw [hw]
  have c0 : ((join424_0 w).toNat : Int) = join424_0 w := Int.toNat_of_nonneg nt0
  have c1 : ((join424_1 w).toNat : Int) = join424_1 w := Int.toNat_of_nonneg nt1
  have c2 : ((join424_2 w).toNat : Int) = join424_2 w := Int.toNat_of_nonneg nt2
  simp [c0, c1, c2]

theorem tagPoolRunDepth424_of_run [DecidableEq α] {pool : List α} {es : Fin 9 → α}
    {ts : Fin 3 → α} {w : Fin 9 → Nat} {rest : List α}
    (h : tagPoolRun424 pool es ts = some (w, rest)) :
    tagPoolRunDepth424 pool w = some (es, ts, rest) := by
  unfold tagPoolRun424 at h
  obtain ⟨⟨rt0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨j0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨j1, p3⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨rt1, p4⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨j2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨rt2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨j3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨j4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨j5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨j6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨j7, p11⟩, h7, h⟩ := opt_bind_some h
  obtain ⟨⟨j8, r⟩, h8, hc⟩ := opt_bind_some h
  dsimp only at hc
  split at hc
  · rename_i hck
    cases hc
    rcases hck with ⟨c0, c1, c2⟩
    have hd : ∀ (l : Fin 9), depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) l =
        ((vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8 l : Nat) : Int) := by
      intro l; unfold depth424 numbers424; omega
    have hd0 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 0 = (j0 : Int) := hd 0
    have hd1 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 1 = (j1 : Int) := hd 1
    have hd2 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 2 = (j2 : Int) := hd 2
    have hd3 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 3 = (j3 : Int) := hd 3
    have hd4 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 4 = (j4 : Int) := hd 4
    have hd5 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 5 = (j5 : Int) := hd 5
    have hd6 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 6 = (j6 : Int) := hd 6
    have hd7 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 7 = (j7 : Int) := hd 7
    have hd8 : depth424 (numbers424 (vec9 j0 j1 j2 j3 j4 j5 j6 j7 j8)) 8 = (j8 : Int) := hd 8
    unfold tagPoolRunDepth424
    rw [← c0, takeAtIdx_of_takeEntry ht0, bindOpt_some]; dsimp only
    rw [hd0, takeAtIdx_of_takeEntry h0, bindOpt_some]; dsimp only
    rw [hd1, takeAtIdx_of_takeEntry h1, bindOpt_some]; dsimp only
    rw [← c1, takeAtIdx_of_takeEntry ht1, bindOpt_some]; dsimp only
    rw [hd2, takeAtIdx_of_takeEntry h2, bindOpt_some]; dsimp only
    rw [← c2, takeAtIdx_of_takeEntry ht2, bindOpt_some]; dsimp only
    rw [hd3, takeAtIdx_of_takeEntry h3, bindOpt_some]; dsimp only
    rw [hd4, takeAtIdx_of_takeEntry h4, bindOpt_some]; dsimp only
    rw [hd5, takeAtIdx_of_takeEntry h5, bindOpt_some]; dsimp only
    rw [hd6, takeAtIdx_of_takeEntry h6, bindOpt_some]; dsimp only
    rw [hd7, takeAtIdx_of_takeEntry h7, bindOpt_some]; dsimp only
    rw [hd8, takeAtIdx_of_takeEntry h8, mapOpt_some]; dsimp only
    rw [vec9_eta, vec3_eta]
  · simp at hc

private def posIdx424 : Fin 9 → Nat
  | ⟨0, _⟩ => 1 | ⟨1, _⟩ => 2 | ⟨2, _⟩ => 4 | ⟨3, _⟩ => 6
  | ⟨4, _⟩ => 7 | ⟨5, _⟩ => 8 | ⟨6, _⟩ => 9 | ⟨7, _⟩ => 10
  | ⟨8, _⟩ => 11

private def tagIdx424 : Fin 3 → Nat
  | ⟨0, _⟩ => 0 | ⟨1, _⟩ => 3 | ⟨2, _⟩ => 5

private theorem posIdx424_inj : ∀ i j : Fin 9, posIdx424 i = posIdx424 j → i = j := by decide
private theorem tagIdx424_inj : ∀ a b : Fin 3, tagIdx424 a = tagIdx424 b → a = b := by decide
private theorem posIdx424_ne_tagIdx424 : ∀ (i : Fin 9) (k : Fin 3), posIdx424 i ≠ tagIdx424 k := by decide

theorem tagPoolRun424_properties [DecidableEq α] {pool : List α} (hnd : pool.Nodup)
    {es : Fin 9 → α} {ts : Fin 3 → α} {w : Fin 9 → Nat} {rest : List α}
    (h : tagPoolRun424 pool es ts = some (w, rest)) :
    rest.length + 12 = pool.length ∧
    (∀ l : Fin 9, w l ≤ pool.length) ∧
    (∀ i j : Fin 9, es i = es j → i = j) ∧
    (∀ a b : Fin 3, ts a = ts b → a = b) ∧
    (∀ (i : Fin 9) (k : Fin 3), es i ≠ ts k) := by
  unfold tagPoolRun424 at h
  obtain ⟨⟨rt0, p1⟩, ht0, h⟩ := opt_bind_some h
  obtain ⟨⟨j0, p2⟩, h0, h⟩ := opt_bind_some h
  obtain ⟨⟨j1, p3⟩, h1, h⟩ := opt_bind_some h
  obtain ⟨⟨rt1, p4⟩, ht1, h⟩ := opt_bind_some h
  obtain ⟨⟨j2, p5⟩, h2, h⟩ := opt_bind_some h
  obtain ⟨⟨rt2, p6⟩, ht2, h⟩ := opt_bind_some h
  obtain ⟨⟨j3, p7⟩, h3, h⟩ := opt_bind_some h
  obtain ⟨⟨j4, p8⟩, h4, h⟩ := opt_bind_some h
  obtain ⟨⟨j5, p9⟩, h5, h⟩ := opt_bind_some h
  obtain ⟨⟨j6, p10⟩, h6, h⟩ := opt_bind_some h
  obtain ⟨⟨j7, p11⟩, h7, h⟩ := opt_bind_some h
  obtain ⟨⟨j8, r⟩, h8, hc⟩ := opt_bind_some h
  dsimp only at hc
  split at hc
  · cases hc
    let L := [ts 0, es 0, es 1, ts 1, es 2, ts 2, es 3, es 4, es 5, es 6, es 7, es 8]
    have hSeq : takeSeq pool L = some ([rt0, j0, j1, rt1, j2, rt2, j3, j4, j5, j6, j7, j8], rest) := by
      simp [L, takeSeq, ht0, h0, h1, ht1, h2, ht2, h3, h4, h5, h6, h7, h8]
    obtain ⟨hLnd, hLen⟩ := takeSeq_nodup hnd hSeq
    have l0 := takeEntry_length_and_bound ht0; have l1 := takeEntry_length_and_bound h0
    have l2 := takeEntry_length_and_bound h1; have l3 := takeEntry_length_and_bound ht1
    have l4 := takeEntry_length_and_bound h2; have l5 := takeEntry_length_and_bound ht2
    have l6 := takeEntry_length_and_bound h3; have l7 := takeEntry_length_and_bound h4
    have l8 := takeEntry_length_and_bound h5; have l9 := takeEntry_length_and_bound h6
    have l10 := takeEntry_length_and_bound h7; have l11 := takeEntry_length_and_bound h8
    have hPosGet : ∀ i : Fin 9, ∃ hp : posIdx424 i < L.length, L[posIdx424 i]'hp = es i := by
      intro ⟨i, hi⟩; match i, hi with
      | 0,_ | 1,_ | 2,_ | 3,_ | 4,_ | 5,_ | 6,_ | 7,_ | 8,_ => exact ⟨by simp [L, posIdx424], rfl⟩
    have hTagGet : ∀ k : Fin 3, ∃ hk : tagIdx424 k < L.length, L[tagIdx424 k]'hk = ts k := by
      intro ⟨k, hk⟩; match k, hk with | 0,_ | 1,_ | 2,_ => exact ⟨by simp [L, tagIdx424], rfl⟩
    refine ⟨by simpa [L] using hLen, ?_, ?_, ?_, ?_⟩
    · intro ⟨i, hi⟩
      match i, hi with
      | 0, _ | 1, _ | 2, _ | 3, _ | 4, _ | 5, _ | 6, _ | 7, _ | 8, _ =>
        simp only [numbers424, vec9, above424]; omega
    · intro i j heq
      obtain ⟨hp, hpe⟩ := hPosGet i; obtain ⟨hq, hqe⟩ := hPosGet j
      exact posIdx424_inj i j (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
    · intro a b heq
      obtain ⟨hp, hpe⟩ := hTagGet a; obtain ⟨hq, hqe⟩ := hTagGet b
      exact tagIdx424_inj a b (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
    · intro i k heq
      obtain ⟨hp, hpe⟩ := hPosGet i; obtain ⟨hq, hqe⟩ := hTagGet k
      exact posIdx424_ne_tagIdx424 i k (nodup_getElem_inj hLnd hp hq (hpe.trans (heq.trans hqe.symm)))
  · simp at hc

def IsScheduleArrangement9 (runner : List Nat → (Fin 9 → Nat) → (Fin 3 → Nat) → Option ((Fin 9 → Nat) × List Nat))
    (N : Nat) (G Tg : List Nat) (f : Fin 9 → Nat) (g : Fin 3 → Nat) : Prop :=
  (∀ i, f i ∈ G) ∧ (∀ x ∈ G, ∃ i, f i = x) ∧
  (∀ k, g k ∈ Tg) ∧
  (runner (List.range N) f g).isSome = true

theorem forward_tag_hash_no_extra_424 (N : Nat) (G Tg : List Nat)
    (f : Fin 9 → Nat) (g : Fin 3 → Nat) :
    IsScheduleArrangement9 tagPoolRun424 N G Tg f g ↔
      (∀ i, f i ∈ G) ∧ (∀ x ∈ G, ∃ i, f i = x) ∧
      (∀ k, g k ∈ G ++ Tg) ∧
      (tagPoolRun424 (List.range N) f g).isSome = true := by
  constructor
  · rintro ⟨hf, hsurj, hTg, hrun⟩
    exact ⟨hf, hsurj, fun k => List.mem_append_right G (hTg k), hrun⟩
  · rintro ⟨hf, hsurj, hU, hrun⟩
    refine ⟨hf, hsurj, fun k => ?_, hrun⟩
    rcases List.mem_append.mp (hU k) with hG | hT
    · obtain ⟨i, hi⟩ := hsurj (g k) hG
      obtain ⟨⟨w, rest⟩, hw⟩ := Option.isSome_iff_exists.mp hrun
      have hprops := tagPoolRun424_properties List.nodup_range hw
      exact False.elim (hprops.2.2.2.2 i k hi)
    · exact hT

theorem witness_424_n56_accepted :
    (tagPoolRun424 (List.range 56)
      (vec9 55 39 44 36 47 29 32 49 37)
      (vec3 54 11 18)).isSome = true := by
  decide

theorem witness_424_n48_accepted :
    (tagPoolRun424 (List.range 48)
      (vec9 44 37 20 38 7 15 16 36 21)
      (vec3 35 4 43)).isSome = true := by
  decide

theorem witness_424_one_byte_bounds :
    56 < 128 ∧ 48 < 128 ∧ 56 - 12 = 44 ∧ 48 - 12 = 36 := by
  decide

end EspressoVM
