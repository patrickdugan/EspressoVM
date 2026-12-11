/-!
Authorization-history and disclosure-lifecycle invariants.

Extends EspressoVM-04's one-reservation stickiness proof with quarantine
monotonicity, confirmation tracking, reorg resilience, and multi-domain
isolation. Global linearizability and complete egress mediation remain
external assumptions (`Assumptions.lean`).
-/
namespace EspressoVM

structure DomainRecord where
  reserved : Option Nat
  quarantined : Bool
  confirmed : Bool
  deriving DecidableEq, Repr

inductive DisclosureEvent where
  | reserve (digest : Nat)
  | confirm (digest : Nat)
  | reorg
  | restart
  | unmediatedObserve (digest : Nat)
  deriving DecidableEq, Repr

def stepDomain (r : DomainRecord) (e : DisclosureEvent) : DomainRecord :=
  match e with
  | .reserve d =>
    if r.quarantined then r
    else
      match r.reserved with
      | none => { r with reserved := some d }
      | some _ => r
  | .confirm d =>
    if r.quarantined then r
    else if r.reserved = some d then { r with confirmed := true }
    else { r with quarantined := true }
  | .reorg =>
    { r with confirmed := false }
  | .restart =>
    r
  | .unmediatedObserve d =>
    if r.reserved = some d then r
    else { r with quarantined := true }

def replayDomain : DomainRecord → List DisclosureEvent → DomainRecord
  | r, [] => r
  | r, e :: es => replayDomain (stepDomain r e) es

/-- Once a domain has reserved a spend fingerprint `d`, no event ever alters it. -/
theorem reservation_sticky (r : DomainRecord) (d : Nat) (e : DisclosureEvent)
    (hr : r.reserved = some d) :
    (stepDomain r e).reserved = some d := by
  cases e with
  | reserve d' =>
    simp [stepDomain]
    split
    · exact hr
    · simp [hr]
  | confirm d' =>
    simp [stepDomain]
    split
    · exact hr
    · split <;> exact hr
  | reorg =>
    simp [stepDomain, hr]
  | restart =>
    simp [stepDomain, hr]
  | unmediatedObserve d' =>
    simp [stepDomain]
    split <;> exact hr

theorem replay_reservation_sticky (r : DomainRecord) (d : Nat) (es : List DisclosureEvent)
    (hr : r.reserved = some d) :
    (replayDomain r es).reserved = some d := by
  induction es generalizing r with
  | nil => exact hr
  | cons e es ih =>
    exact ih (stepDomain r e) (reservation_sticky r d e hr)

/-- Once a domain enters quarantine, no event can clear quarantine. -/
theorem quarantine_sticky (r : DomainRecord) (e : DisclosureEvent)
    (hq : r.quarantined = true) :
    (stepDomain r e).quarantined = true := by
  cases e with
  | reserve d' => simp [stepDomain, hq]
  | confirm d' => simp [stepDomain, hq]
  | reorg => simp [stepDomain, hq]
  | restart => simp [stepDomain, hq]
  | unmediatedObserve d' =>
    simp [stepDomain]
    split
    · exact hq
    · rfl

theorem replay_quarantine_sticky (r : DomainRecord) (es : List DisclosureEvent)
    (hq : r.quarantined = true) :
    (replayDomain r es).quarantined = true := by
  induction es generalizing r with
  | nil => exact hq
  | cons e es ih =>
    exact ih (stepDomain r e) (quarantine_sticky r e hq)

def permittedRelease (r : DomainRecord) (fresh : Bool) (d : Nat) : Prop :=
  r.reserved = some d ∧ fresh = true ∧ r.quarantined = false

/-- Any two permitted releases across any extension of the same authoritative
    domain history must bind the exact same spend digest `d₁ = d₂`. -/
theorem permits_agree_across_extension
    (r : DomainRecord) (es : List DisclosureEvent)
    (d₁ d₂ : Nat) (f₁ f₂ : Bool)
    (h₁ : permittedRelease r f₁ d₁)
    (h₂ : permittedRelease (replayDomain r es) f₂ d₂) :
    d₁ = d₂ := by
  have hs : (replayDomain r es).reserved = some d₁ :=
    replay_reservation_sticky r d₁ es h₁.1
  have heq : some d₁ = some d₂ := hs.symm.trans h₂.1
  exact Option.some.inj heq

/-- Multi-domain ledger update on domain `i` leaves every distinct domain `j ≠ i` unchanged. -/
def updateLedger (L : Nat → DomainRecord) (i : Nat) (e : DisclosureEvent) : Nat → DomainRecord :=
  fun j => if j = i then stepDomain (L i) e else L j

theorem domain_isolation (L : Nat → DomainRecord) (i j : Nat) (e : DisclosureEvent)
    (hne : j ≠ i) :
    updateLedger L i e j = L j := by
  simp [updateLedger, hne]

end EspressoVM
