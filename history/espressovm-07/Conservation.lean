import Lean

/-!
Provenance and cleanup lemmas for the EspressoVM-07 audit.

`originals` denotes the surviving *script-pushed entries*, tracked by their
positions in a contiguous stack region. Witness entries may equal originals
as byte strings. No exclusion or injectivity hypothesis is used.

These lemmas do not define the Bitcoin Script interpreter. The executable
certificate establishes the fixed-depth and fixed-effect facts for the
pinned compiler output. The prose argument connects successful signature
checks to the necessary public-key-width condition used below.
-/
namespace EspressoVM07

def removeAt : List α → Nat → List α
  | [], _ => []
  | _ :: xs, 0 => xs
  | x :: xs, n + 1 => x :: removeAt xs n

theorem remove_offset (front rest : List α) (d : Nat) :
    removeAt (front ++ rest) (front.length + d) =
      front ++ removeAt rest d := by
  induction front with
  | nil => simp
  | cons x xs ih =>
    simp [List.length_cons, Nat.succ_add, removeAt, ih]

/-- A fixed ROLL's removal reaches below every surviving original whenever
    its depth clears the *initial* pool size plus the actual upper region.
    The selected item will then be pushed on top by ROLL. This theorem proves
    the part that could otherwise steal an original from the middle. -/
theorem fixed_roll_preserves_original_region
    (above originals below : List α) (n d : Nat)
    (hpool : originals.length ≤ n)
    (hdepth : n + above.length ≤ d) :
    removeAt (above ++ (originals ++ below)) d =
      above ++ (originals ++
        removeAt below (d - above.length - originals.length)) := by
  have he : d = (above ++ originals).length +
      (d - above.length - originals.length) := by
    simp only [List.length_append]
    omega
  calc
    removeAt (above ++ (originals ++ below)) d =
        removeAt ((above ++ originals) ++ below)
          ((above ++ originals).length +
            (d - above.length - originals.length)) := by
              rw [← List.append_assoc]
              exact congrArg (removeAt ((above ++ originals) ++ below)) he
    _ = (above ++ originals) ++
        removeAt below (d - above.length - originals.length) :=
          remove_offset (above ++ originals) below _
    _ = above ++ (originals ++
        removeAt below (d - above.length - originals.length)) := by
          rw [List.append_assoc]

/-- Bitcoin's four-byte numeric-operand bound and a successful equality with
    a HASH160/RIPEMD160 result exclude a pending number as the selected item.
    Width is abstract here; callers instantiate it with byte length. -/
theorem short_number_ne_digest (width : α → Nat) (number digest : α)
    (hn : width number ≤ 4) (hd : width digest = 20) :
    number ≠ digest := by
  intro he
  subst digest
  omega

def UsableTopKey (width : α → Nat) (stack : List α) : Prop :=
  ∃ key rest, stack = key :: rest ∧
    (width key = 33 ∨ width key = 65)

theorem drop_before_end_has_original_head
    (width : α → Nat) (originals below : List α) (d : Nat)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hd : d < originals.length) :
    ∃ x rest, (originals ++ below).drop d = x :: rest ∧ width x = 20 := by
  induction originals generalizing d with
  | nil => simp at hd
  | cons x xs ih =>
    cases d with
    | zero =>
      exact ⟨x, xs ++ below, rfl, hwidth x (by simp)⟩
    | succ d =>
      have ht : ∀ y ∈ xs, width y = 20 := by
        intro y hy
        exact hwidth y (List.mem_cons_of_mem x hy)
      have hd' : d < xs.length := by simpa using hd
      simpa using ih d ht hd'

/-- A cleanup that leaves an original on top cannot supply the public key
    used by the second CHECKSIGVERIFY in the first ECDSA gate. -/
theorem key_gate_excludes_original_surplus
    (width : α → Nat) (originals below : List α) (d : Nat)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hkey : UsableTopKey width ((originals ++ below).drop d)) :
    originals.length ≤ d := by
  by_cases hnot : originals.length ≤ d
  · exact hnot
  · have hd : d < originals.length := by omega
    obtain ⟨x, rest, he, hx⟩ :=
      drop_before_end_has_original_head width originals below d hwidth hd
    obtain ⟨key, tail, hk, hw⟩ := hkey
    have hsame : x = key := (List.cons.inj (he.symm.trans hk)).1
    rw [← hsame] at hw
    rcases hw with hw | hw <;> omega

/-- Each of E variable selections removes at most one original. If exactly k
    did so, cleanup removes n-E entries, and the succeeding gate can use its
    top item as a public key, then every selection removed an original. -/
theorem accepted_gate_forces_every_selection_original
    (width : α → Nat) (originals below : List α) (n E k : Nat)
    (hbudget : E ≤ n) (hselected : k ≤ E)
    (hlen : originals.length = n - k)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hkey : UsableTopKey width ((originals ++ below).drop (n - E))) :
    k = E := by
  have hclear := key_gate_excludes_original_surplus
    width originals below (n - E) hwidth hkey
  omega

def originalCount : List Bool → Nat
  | [] => 0
  | true :: xs => 1 + originalCount xs
  | false :: xs => originalCount xs

theorem originalCount_le_length (selections : List Bool) :
    originalCount selections ≤ selections.length := by
  induction selections with
  | nil => simp [originalCount]
  | cons selected rest ih =>
    cases selected <;> simp [originalCount] <;> omega

theorem count_eq_length_forces_each_original (selections : List Bool)
    (heq : originalCount selections = selections.length) :
    ∀ selected ∈ selections, selected = true := by
  induction selections with
  | nil => simp
  | cons selected rest ih =>
    have hle := originalCount_le_length rest
    cases selected with
    | false => simp [originalCount] at heq; omega
    | true =>
      have hrest : originalCount rest = rest.length := by
        simp only [originalCount, List.length_cons] at heq
        omega
      intro b hb
      rcases List.mem_cons.mp hb with hb | hb
      · exact hb
      · exact ih hrest b hb

/-- Event flags track provenance, independently of all byte-value aliases.
    This corollary turns the cleanup count into the claim for every event. -/
theorem accepted_gate_forces_all_event_flags
    (width : α → Nat) (originals below : List α)
    (n : Nat) (selections : List Bool)
    (hbudget : selections.length ≤ n)
    (hlen : originals.length = n - originalCount selections)
    (hwidth : ∀ x ∈ originals, width x = 20)
    (hkey : UsableTopKey width
      ((originals ++ below).drop (n - selections.length))) :
    ∀ selected ∈ selections, selected = true := by
  have hcount := accepted_gate_forces_every_selection_original
    width originals below n selections.length (originalCount selections)
    hbudget (originalCount_le_length selections) hlen hwidth hkey
  exact count_eq_length_forces_each_original selections hcount

/-- The original surplus after cleanup counts the missed selections exactly. -/
theorem surviving_originals_equal_missed_selections
    (originals : List α) (n E k : Nat)
    (hbudget : E ≤ n) (hselected : k ≤ E)
    (hlen : originals.length = n - k) :
    (originals.drop (n - E)).length = E - k := by
  simp only [List.length_drop, hlen]
  omega

/-- Deterministic stack effects give this equation before witness cleanstack
    is imposed. No typed witness-field premise appears in the arithmetic. -/
theorem clean_stack_forces_witness_count
    (w h g final : Nat)
    (heffect : w = final + 5 * h + g)
    (hclean : final = 1) :
    w = 5 * h + g + 1 := by
  omega

/-- Concrete cleanup and ordinary-witness counts for the audited geometries. -/
theorem candidate_counts :
    74 - (8 + 3) = 63 ∧ 5 * 8 + 3 + 1 = 44 ∧
    48 - (9 + 3) = 36 ∧ 5 * 9 + 3 + 1 = 49 ∧
    56 - (9 + 3) = 44 := by
  decide

#print axioms fixed_roll_preserves_original_region
#print axioms short_number_ne_digest
#print axioms key_gate_excludes_original_surplus
#print axioms accepted_gate_forces_every_selection_original
#print axioms accepted_gate_forces_all_event_flags
#print axioms surviving_originals_equal_missed_selections
#print axioms clean_stack_forces_witness_count
#print axioms candidate_counts
end EspressoVM07
