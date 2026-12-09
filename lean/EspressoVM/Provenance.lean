/-!
Compositional commitment provenance and cleanup conservation theorems.

Unifies EspressoVM-05 (`Selection.lean`), EspressoVM-06 (`Boundary.lean`), and
EspressoVM-07 (`Conservation.lean`) into one reusable module over arbitrary
stack elements, parameterized by explicit width functions.
-/
namespace EspressoVM

def pickAt : List α → Nat → Option α
  | [], _ => none
  | x :: _, 0 => some x
  | _ :: xs, n + 1 => pickAt xs n

def removeAt : List α → Nat → List α
  | [], _ => []
  | _ :: xs, 0 => xs
  | x :: xs, n + 1 => x :: removeAt xs n

theorem pickAt_mem (xs : List α) (n : Nat) (v : α)
    (h : pickAt xs n = some v) : v ∈ xs := by
  induction xs generalizing n with
  | nil => simp [pickAt] at h
  | cons x xs ih =>
    cases n with
    | zero =>
      have e : x = v := Option.some.inj h
      simp [← e]
    | succ n =>
      exact List.mem_cons_of_mem x (ih n h)

theorem pickAt_offset (above rest : List α) (n : Nat) :
    pickAt (above ++ rest) (above.length + n) = pickAt rest n := by
  induction above with
  | nil => simp
  | cons x xs ih =>
    simpa [List.length_cons, Nat.succ_add, pickAt] using ih

theorem pickAt_within (pool below : List α) (n : Nat) (h : n < pool.length) :
    pickAt (pool ++ below) n = pickAt pool n := by
  induction pool generalizing n with
  | nil => simp at h
  | cons x xs ih =>
    cases n with
    | zero => rfl
    | succ n =>
      have hn : n < xs.length := by simpa using h
      simpa [pickAt] using ih n hn

theorem stack_pool_selection (above pool below : List α) (rank : Nat)
    (h : rank < pool.length) :
    pickAt (above ++ (pool ++ below)) (above.length + rank) = pickAt pool rank := by
  rw [pickAt_offset]
  exact pickAt_within pool below rank h

theorem remove_offset (front rest : List α) (d : Nat) :
    removeAt (front ++ rest) (front.length + d) = front ++ removeAt rest d := by
  induction front with
  | nil => simp
  | cons x xs ih =>
    simp [List.length_cons, Nat.succ_add, removeAt, ih]

theorem remove_within (pool below : List α) (n : Nat) (h : n < pool.length) :
    removeAt (pool ++ below) n = removeAt pool n ++ below := by
  induction pool generalizing n with
  | nil => simp at h
  | cons x xs ih =>
    cases n with
    | zero => rfl
    | succ n =>
      have hn : n < xs.length := by simpa using h
      simp [removeAt, ih n hn]

theorem matched_value_inside (above pool below : List α) (i : Nat) (v : α)
    (h : pickAt (above ++ (pool ++ below)) i = some v)
    (ha : v ∉ above) (hb : v ∉ below) :
    above.length ≤ i ∧ i < above.length + pool.length := by
  by_cases hl : i < above.length
  · have hm : pickAt above i = some v := by
      rw [← pickAt_within above (pool ++ below) i hl]
      exact h
    exact False.elim (ha (pickAt_mem above i v hm))
  · have hlo : above.length ≤ i := by omega
    let r := i - above.length
    have he : i = above.length + r := by dsimp [r]; omega
    have hm : pickAt (pool ++ below) r = some v := by
      rw [he, pickAt_offset] at h
      exact h
    by_cases hr : r < pool.length
    · exact ⟨hlo, by omega⟩
    · have he2 : r = pool.length + (r - pool.length) := by omega
      rw [he2, pickAt_offset] at hm
      exact False.elim (hb (pickAt_mem below (r - pool.length) v hm))

theorem matched_removal_preserves_partition
    (above pool below : List α) (i : Nat) (v : α)
    (h : pickAt (above ++ (pool ++ below)) i = some v)
    (ha : v ∉ above) (hb : v ∉ below) :
    removeAt (above ++ (pool ++ below)) i =
      above ++ (removeAt pool (i - above.length) ++ below) := by
  have bounds := matched_value_inside above pool below i v h ha hb
  have hr : i - above.length < pool.length := by omega
  have he : i = above.length + (i - above.length) := by omega
  calc
    removeAt (above ++ (pool ++ below)) i =
        removeAt (above ++ (pool ++ below)) (above.length + (i - above.length)) :=
          congrArg (removeAt (above ++ (pool ++ below))) he
    _ = above ++ removeAt (pool ++ below) (i - above.length) :=
          remove_offset above (pool ++ below) _
    _ = above ++ (removeAt pool (i - above.length) ++ below) := by
          rw [remove_within pool below _ hr]

theorem fixed_roll_preserves_original_region
    (above originals below : List α) (n d : Nat)
    (hpool : originals.length ≤ n)
    (hdepth : n + above.length ≤ d) :
    removeAt (above ++ (originals ++ below)) d =
      above ++ (originals ++ removeAt below (d - above.length - originals.length)) := by
  have he : d = (above ++ originals).length + (d - above.length - originals.length) := by
    simp only [List.length_append]
    omega
  calc
    removeAt (above ++ (originals ++ below)) d =
        removeAt ((above ++ originals) ++ below)
          ((above ++ originals).length + (d - above.length - originals.length)) := by
            rw [← List.append_assoc]
            exact congrArg (removeAt ((above ++ originals) ++ below)) he
    _ = (above ++ originals) ++ removeAt below (d - above.length - originals.length) :=
          remove_offset (above ++ originals) below _
    _ = above ++ (originals ++ removeAt below (d - above.length - originals.length)) := by
          rw [List.append_assoc]

theorem short_number_ne_digest (width : α → Nat) (number digest : α)
    (hn : width number ≤ 4) (hd : width digest = 20) :
    number ≠ digest := by
  intro he
  subst digest
  omega

def UsableTopKey (width : α → Nat) (stack : List α) : Prop :=
  ∃ key rest, stack = key :: rest ∧ (width key = 33 ∨ width key = 65)

theorem drop_before_end_has_original_head
    (width : α → Nat) (originals below : List α) (d : Nat)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hd : d < originals.length) :
    ∃ x rest, (originals ++ below).drop d = x :: rest ∧ width x = 20 := by
  induction originals generalizing d with
  | nil => simp at hd
  | cons x xs ih =>
    cases d with
    | zero => exact ⟨x, xs ++ below, rfl, hwidth x (by simp)⟩
    | succ d =>
      have ht : ∀ y ∈ xs, width y = 20 := fun y hy => hwidth y (List.mem_cons_of_mem x hy)
      have hd' : d < xs.length := by simpa using hd
      simpa using ih d ht hd'

theorem key_gate_excludes_original_surplus
    (width : α → Nat) (originals below : List α) (d : Nat)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hkey : UsableTopKey width ((originals ++ below).drop d)) :
    originals.length ≤ d := by
  by_cases hnot : originals.length ≤ d
  · exact hnot
  · have hd : d < originals.length := by omega
    obtain ⟨x, _, he, hx⟩ := drop_before_end_has_original_head width originals below d hwidth hd
    obtain ⟨key, _, hk, hw⟩ := hkey
    have hsame : x = key := (List.cons.inj (he.symm.trans hk)).1
    rw [← hsame] at hw
    rcases hw with hw | hw <;> omega

theorem accepted_gate_forces_every_selection_original
    (width : α → Nat) (originals below : List α) (n E k : Nat)
    (hbudget : E ≤ n) (hselected : k ≤ E)
    (hlen : originals.length = n - k)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hkey : UsableTopKey width ((originals ++ below).drop (n - E))) :
    k = E := by
  have hclear := key_gate_excludes_original_surplus width originals below (n - E) hwidth hkey
  omega

def originalCount : List Bool → Nat
  | [] => 0
  | true :: xs => 1 + originalCount xs
  | false :: xs => originalCount xs

theorem originalCount_le_length (selections : List Bool) :
    originalCount selections ≤ selections.length := by
  induction selections with
  | nil => simp [originalCount]
  | cons b rest ih => cases b <;> simp [originalCount] <;> omega

theorem count_eq_length_forces_each_original (selections : List Bool)
    (heq : originalCount selections = selections.length) :
    ∀ b ∈ selections, b = true := by
  induction selections with
  | nil => simp
  | cons b rest ih =>
    have hle := originalCount_le_length rest
    cases b with
    | false => simp [originalCount] at heq; omega
    | true =>
      have hrest : originalCount rest = rest.length := by
        simp only [originalCount, List.length_cons] at heq
        omega
      intro x hx
      rcases List.mem_cons.mp hx with hx | hx
      · exact hx
      · exact ih hrest x hx

theorem accepted_gate_forces_all_event_flags
    (width : α → Nat) (originals below : List α) (n : Nat) (selections : List Bool)
    (hbudget : selections.length ≤ n)
    (hlen : originals.length = n - originalCount selections)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hkey : UsableTopKey width ((originals ++ below).drop (n - selections.length))) :
    ∀ b ∈ selections, b = true := by
  have hcount := accepted_gate_forces_every_selection_original
    width originals below n selections.length (originalCount selections)
    hbudget (originalCount_le_length selections) hlen hwidth hkey
  exact count_eq_length_forces_each_original selections hcount

theorem clean_stack_forces_witness_count (w h g final : Nat)
    (heffect : w = final + 5 * h + g) (hclean : final = 1) :
    w = 5 * h + g + 1 := by
  omega

theorem reduced_candidate_witness_counts :
    74 - (8 + 3) = 63 ∧ 5 * 8 + 3 + 1 = 44 ∧
    56 - (9 + 3) = 44 ∧ 5 * 9 + 3 + 1 = 49 ∧
    48 - (9 + 3) = 36 := by
  decide

end EspressoVM
