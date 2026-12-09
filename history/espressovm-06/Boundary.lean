import Lean

/-! Conditional stack partition and removal lemmas. A concrete accepting
    Script execution must establish both exclusion premises independently. -/
namespace EspressoVM06

def pick : List α → Nat → Option α
  | [], _ => none
  | x :: _, 0 => some x
  | _ :: xs, n + 1 => pick xs n

theorem pick_mem (xs : List α) (n : Nat) (v : α)
    (h : pick xs n = some v) : v ∈ xs := by
  induction xs generalizing n with
  | nil => simp [pick] at h
  | cons x xs ih =>
    cases n with
    | zero =>
      have e : x = v := Option.some.inj h
      simp [← e]
    | succ n =>
      exact List.mem_cons_of_mem x (ih n h)

theorem pick_offset (above rest : List α) (n : Nat) :
    pick (above ++ rest) (above.length + n) = pick rest n := by
  induction above with
  | nil => simp
  | cons x xs ih =>
    simpa [List.length_cons, Nat.succ_add, pick] using ih

theorem pick_inside (pool below : List α) (n : Nat)
    (h : n < pool.length) :
    pick (pool ++ below) n = pick pool n := by
  induction pool generalizing n with
  | nil => simp at h
  | cons x xs ih =>
    cases n with
    | zero => rfl
    | succ n =>
      have hn : n < xs.length := by simpa using h
      simpa [pick] using ih n hn

theorem matched_value_inside (above pool below : List α) (i : Nat) (v : α)
    (h : pick (above ++ (pool ++ below)) i = some v)
    (ha : v ∉ above) (hb : v ∉ below) :
    above.length ≤ i ∧ i < above.length + pool.length := by
  by_cases hl : i < above.length
  · have hm : pick above i = some v := by
      rw [← pick_inside above (pool ++ below) i hl]
      exact h
    exact False.elim (ha (pick_mem above i v hm))
  · have hlo : above.length ≤ i := by omega
    let r := i - above.length
    have he : i = above.length + r := by dsimp [r]; omega
    have hm : pick (pool ++ below) r = some v := by
      rw [he, pick_offset] at h
      exact h
    by_cases hr : r < pool.length
    · exact ⟨hlo, by omega⟩
    · have he2 : r = pool.length + (r - pool.length) := by omega
      rw [he2, pick_offset] at hm
      exact False.elim (hb (pick_mem below (r - pool.length) v hm))

def removeAt : List α → Nat → List α
  | [], _ => []
  | _ :: xs, 0 => xs
  | x :: xs, n + 1 => x :: removeAt xs n

theorem remove_offset (above rest : List α) (n : Nat) :
    removeAt (above ++ rest) (above.length + n) = above ++ removeAt rest n := by
  induction above with
  | nil => simp
  | cons x xs ih =>
    simp [List.length_cons, Nat.succ_add, removeAt, ih]

theorem remove_inside (pool below : List α) (n : Nat)
    (h : n < pool.length) :
    removeAt (pool ++ below) n = removeAt pool n ++ below := by
  induction pool generalizing n with
  | nil => simp at h
  | cons x xs ih =>
    cases n with
    | zero => rfl
    | succ n =>
      have hn : n < xs.length := by simpa using h
      simp [removeAt, ih n hn]

theorem matched_removal_preserves_partition
    (above pool below : List α) (i : Nat) (v : α)
    (h : pick (above ++ (pool ++ below)) i = some v)
    (ha : v ∉ above) (hb : v ∉ below) :
    removeAt (above ++ (pool ++ below)) i =
      above ++ (removeAt pool (i - above.length) ++ below) := by
  have bounds := matched_value_inside above pool below i v h ha hb
  have hr : i - above.length < pool.length := by omega
  have he : i = above.length + (i - above.length) := by omega
  calc
    removeAt (above ++ (pool ++ below)) i =
        removeAt (above ++ (pool ++ below)) (above.length + (i - above.length)) := congrArg (removeAt (above ++ (pool ++ below))) he
    _ = above ++ removeAt (pool ++ below) (i - above.length) := remove_offset above (pool ++ below) _
    _ = above ++ (removeAt pool (i - above.length) ++ below) := by rw [remove_inside pool below _ hr]

#print axioms matched_value_inside
#print axioms matched_removal_preserves_partition
end EspressoVM06
