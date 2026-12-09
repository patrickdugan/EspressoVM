import Lean

/-! Abstract branch interface for a body that cannot access the altstack.
No signature, hash, bytecode or consensus semantics are axiomatized here. -/
namespace EspressoVM08

structure Frame (α : Type) where
  main : List α
  alt : List α
  deriving Repr

def enter (key : α) (pool witness : List α) : Frame α :=
  ⟨key :: (pool ++ witness), []⟩

def park (f : Frame α) : Option (Frame α) :=
  match f.main with
  | [] => none
  | k :: rest => some ⟨rest, k :: f.alt⟩

def restore (f : Frame α) : Option (Frame α) :=
  match f.alt with
  | [] => none
  | k :: rest => some ⟨k :: f.main, rest⟩

def liftBody (body : List α → List α → Prop) (a b : Frame α) : Prop :=
  body a.main b.main ∧ a.alt = b.alt

theorem branch_park (key : α) (pool witness : List α) :
    park (enter key pool witness) = some ⟨pool ++ witness, [key]⟩ := by
  rfl

theorem branch_key_survives (body : List α → List α → Prop)
    (key : α) (pool witness : List α) (out : Frame α)
    (h : liftBody body ⟨pool ++ witness, [key]⟩ out) :
    out.alt = [key] := by
  exact h.2.symm

theorem restore_selected_key (body : List α → List α → Prop)
    (key sig : α) (pool witness : List α) (out : Frame α)
    (h : liftBody body ⟨pool ++ witness, [key]⟩ out)
    (hs : out.main = [sig]) :
    restore out = some ⟨[key, sig], []⟩ := by
  have ha := branch_key_survives body key pool witness out h
  simp [restore, hs, ha]

theorem wrapper_count (w body extra : Nat)
    (hprefix : w = body + extra) (hbody : body = 44 ∨ body = 49) :
    w = 44 + extra ∨ w = 49 + extra := by
  rcases hbody with h | h <;> simp [hprefix, h]

#print axioms branch_park
#print axioms branch_key_survives
#print axioms restore_selected_key
#print axioms wrapper_count
end EspressoVM08
