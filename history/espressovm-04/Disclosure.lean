import Lean

/-! Abstract one-reservation invariant. The authoritative log, fingerprint
    identity, completeness of egress mediation and guard soundness are assumptions.
    No Bitcoin Script or cryptographic theorem is claimed. -/
namespace EspressoVM

inductive Event where
  | reserve (digest : Nat)
  | chainEvent
  | restart
  | observation
  deriving Repr

def step : Option Nat → Event → Option Nat
  | none, .reserve d => some d
  | s, _ => s

def replay : Option Nat → List Event → Option Nat
  | s, [] => s
  | s, e :: es => replay (step s e) es

theorem reservation_sticky (d : Nat) (e : Event) :
    step (some d) e = some d := by
  cases e <;> rfl

theorem replay_sticky (d : Nat) (es : List Event) :
    replay (some d) es = some d := by
  induction es with
  | nil => rfl
  | cons e es ih =>
    simp only [replay, reservation_sticky]
    exact ih

def permitted (s : Option Nat) (fresh quarantined : Bool) (d : Nat) : Prop :=
  s = some d ∧ fresh = true ∧ quarantined = false

/-- Any two permitted releases across an extension of the same authoritative
    history bind the same abstract fingerprint. No availability conclusion. -/
theorem permits_agree (s : Option Nat) (es : List Event)
    (d₁ d₂ : Nat) (f₁ q₁ f₂ q₂ : Bool)
    (h₁ : permitted s f₁ q₁ d₁)
    (h₂ : permitted (replay s es) f₂ q₂ d₂) : d₁ = d₂ := by
  have hs : s = some d₁ := h₁.1
  have ht : replay s es = some d₂ := h₂.1
  rw [hs, replay_sticky] at ht
  exact Option.some.inj ht

#print axioms reservation_sticky
#print axioms replay_sticky
#print axioms permits_agree
end EspressoVM
