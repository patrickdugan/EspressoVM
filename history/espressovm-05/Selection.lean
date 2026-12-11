import Lean

/-! Top-first abstract stack selection. This theorem only relates a
    known in-bounds pool rank to the whole-stack offset. Establishing that
    actual bytecode enforces the rank premise is a separate obligation. -/
namespace EspressoVM

def atIndex : List α → Nat → Option α
  | [], _ => none
  | x :: _, 0 => some x
  | _ :: xs, n + 1 => atIndex xs n

theorem atIndex_offset (above rest : List α) (n : Nat) :
    atIndex (above ++ rest) (above.length + n) = atIndex rest n := by
  induction above with
  | nil => simp
  | cons x xs ih =>
    simpa [List.length_cons, Nat.succ_add, atIndex] using ih

theorem atIndex_within (pool below : List α) (n : Nat)
    (h : n < pool.length) :
    atIndex (pool ++ below) n = atIndex pool n := by
  induction pool generalizing n with
  | nil => simp at h
  | cons x xs ih =>
    cases n with
    | zero => rfl
    | succ n =>
      have h' : n < xs.length := by simpa using h
      simpa [atIndex] using ih n h'

theorem stack_pool_selection (above pool below : List α) (rank : Nat)
    (h : rank < pool.length) :
    atIndex (above ++ (pool ++ below)) (above.length + rank) =
      atIndex pool rank := by
  rw [atIndex_offset]
  exact atIndex_within pool below rank h

#print axioms atIndex_offset
#print axioms atIndex_within
#print axioms stack_pool_selection
end EspressoVM
