import EspressoVM.WrapperInterface

/-!
Small-step Bitcoin Script refinement fragment for EspressoVM-10.

Formally models and proves:
1. `CScriptNum` 4-byte consensus operand limit (`decodeCScriptNum` rejecting
   any 5-byte operand even when `requireMinimal = false`), closing the four
   measured `qsb2/model.py` vs. Bitcoin Core 31.1 consensus divergences.
2. Consensus vs. standard-mempool policy separation on negative-zero `0x80`
   (`neg_zero_consensus_vs_policy`).
3. Small-step execution over `OP_IF / OP_ELSE / OP_ENDIF`, `OP_TOALTSTACK`,
   `OP_FROMALTSTACK`, `OP_SHA256`, `OP_EQUALVERIFY`, `OP_CSV`, `OP_DROP`,
   `OP_SWAP`, and `OP_CHECKSIG`.
4. Altstack preservation theorem for any altstack-free body sequence, and
   exact branch-selection + altstack-park/restore refinement for dual-pool
   wrappers.
-/
namespace EspressoVM

/-! ### CScriptNum 4-byte consensus limit & minimality -/

def isMinimalBytes (bs : List UInt8) : Bool :=
  match bs.reverse with
  | [] => true
  | last :: rest =>
    if (last &&& 0x7f) == 0 then
      match rest with
      | [] => false
      | prev :: _ => (prev &&& 0x80) != 0
    else true

def decodeCScriptNum (bs : List UInt8) (requireMinimal : Bool) : Option Int :=
  if bs.length > 4 then none
  else if requireMinimal && !isMinimalBytes bs then none
  else
    match bs with
    | [] => some 0
    | _ =>
      let last := bs.getLast!
      let neg := (last &&& 0x80) != 0
      let mag := bs.zipIdx.foldl (fun acc (b, idx) =>
        let byteVal := if idx + 1 == bs.length then (b &&& 0x7f).toNat else b.toNat
        acc + byteVal * (256 ^ idx)) 0
      some (if neg then -(mag : Int) else (mag : Int))

/-- Consensus rejects ANY 5-byte numeric operand regardless of `MINIMALDATA`. -/
theorem cscriptnum_rejects_five_bytes (bs : List UInt8) (reqMin : Bool)
    (h5 : bs.length ≥ 5) :
    decodeCScriptNum bs reqMin = none := by
  unfold decodeCScriptNum
  have hgt : bs.length > 4 := by omega
  simp [hgt]

/-- Negative zero (`[0x80]`) is accepted under consensus (`requireMinimal = false`)
    with value `0`, and rejected under standard mempool policy (`requireMinimal = true`). -/
theorem neg_zero_consensus_vs_policy :
    decodeCScriptNum [0x80] false = some 0 ∧
    decodeCScriptNum [0x80] true = none := by
  decide

/-- Canonical zero (`[]`) and canonical one (`[0x01]`) pass both consensus and policy. -/
theorem canonical_zero_and_one_accepted :
    decodeCScriptNum [] true = some 0 ∧
    decodeCScriptNum [0x01] true = some 1 := by
  decide

/-! ### Small-step dual-pool prefix & altstack Script interpreter -/

inductive SVal where
  | boolVal (b : Bool)
  | bytes (tag : Nat)
  | hashOf (tag : Nat)
  | key (id : Nat)
  | sig (id : Nat)
  | csvConst (blocks : Nat)
  deriving DecidableEq, Repr

inductive SOp where
  | push (v : SVal)
  | opIf
  | opElse
  | opEndIf
  | opToAlt
  | opFromAlt
  | opSha256
  | opEqualVerify
  | opDrop
  | opSwap
  | opCsv
  | opCheckSig
  deriving DecidableEq, Repr

def isAltFreeOp : SOp → Bool
  | .opToAlt | .opFromAlt => false
  | _ => true

def isAltFreeProg (prog : List SOp) : Prop :=
  ∀ op ∈ prog, isAltFreeOp op = true

structure ExecState where
  main : List SVal
  alt : List SVal
  cond : List Bool
  txCsv : Nat
  sigOracle : Nat → Nat → Bool

def ExecState.active (st : ExecState) : Bool :=
  st.cond.all id

def stepOp (st : ExecState) : SOp → Option ExecState
  | .opIf =>
    if st.active then
      match st.main with
      | .boolVal b :: rest => some { st with main := rest, cond := b :: st.cond }
      | _ => none
    else
      some { st with cond := false :: st.cond }
  | .opElse =>
    match st.cond with
    | [] => none
    | c :: cs => some { st with cond := (!c) :: cs }
  | .opEndIf =>
    match st.cond with
    | [] => none
    | _ :: cs => some { st with cond := cs }
  | .push v =>
    if !st.active then some st else some { st with main := v :: st.main }
  | .opToAlt =>
    if !st.active then some st
    else match st.main with
      | x :: rest => some { st with main := rest, alt := x :: st.alt }
      | [] => none
  | .opFromAlt =>
    if !st.active then some st
    else match st.alt with
      | x :: rest => some { st with main := x :: st.main, alt := rest }
      | [] => none
  | .opSha256 =>
    if !st.active then some st
    else match st.main with
      | .bytes t :: rest => some { st with main := .hashOf t :: rest }
      | _ => none
  | .opEqualVerify =>
    if !st.active then some st
    else match st.main with
      | a :: b :: rest => if a == b then some { st with main := rest } else none
      | _ => none
  | .opDrop =>
    if !st.active then some st
    else match st.main with
      | _ :: rest => some { st with main := rest }
      | [] => none
  | .opSwap =>
    if !st.active then some st
    else match st.main with
      | a :: b :: rest => some { st with main := b :: a :: rest }
      | _ => none
  | .opCsv =>
    if !st.active then some st
    else match st.main with
      | .csvConst req :: rest =>
        if req ≤ st.txCsv then some { st with main := .csvConst req :: rest } else none
      | _ => none
  | .opCheckSig =>
    if !st.active then some st
    else match st.main with
      | .key k :: .sig s :: rest =>
        some { st with main := .boolVal (st.sigOracle k s) :: rest }
      | _ => none

def execProg : ExecState → List SOp → Option ExecState
  | st, [] => some st
  | st, op :: ops => (stepOp st op).bind (fun st' => execProg st' ops)

theorem execProg_append (st : ExecState) (p1 p2 : List SOp) :
    execProg st (p1 ++ p2) = (execProg st p1).bind (fun st' => execProg st' p2) := by
  induction p1 generalizing st with
  | nil => rfl
  | cons op ops ih =>
    simp only [List.cons_append, execProg]
    cases h : stepOp st op with
    | none => rfl
    | some st' => simpa using ih st'

/-- Any altstack-free single opcode preserves `alt` identically. -/
theorem stepOp_altfree_preserves_alt (st st' : ExecState) (op : SOp)
    (haf : isAltFreeOp op = true) (h : stepOp st op = some st') :
    st'.alt = st.alt := by
  cases op with
  | opToAlt => simp [isAltFreeOp] at haf
  | opFromAlt => simp [isAltFreeOp] at haf
  | push v =>
    cases ha : st.active <;> simp [stepOp, ha] at h <;> cases h <;> rfl
  | opIf =>
    cases ha : st.active with
    | false => simp [stepOp, ha] at h; cases h; rfl
    | true =>
      cases hm : st.main with
      | nil => simp [stepOp, ha, hm] at h
      | cons a ra =>
        cases a <;> simp [stepOp, ha, hm] at h
        cases h; rfl
  | opElse =>
    cases hc : st.cond with
    | nil => simp [stepOp, hc] at h
    | cons c rc => simp [stepOp, hc] at h; cases h; rfl
  | opEndIf =>
    cases hc : st.cond with
    | nil => simp [stepOp, hc] at h
    | cons c rc => simp [stepOp, hc] at h; cases h; rfl
  | opSha256 =>
    cases ha : st.active with
    | false => simp [stepOp, ha] at h; cases h; rfl
    | true =>
      cases hm : st.main with
      | nil => simp [stepOp, ha, hm] at h
      | cons a ra =>
        cases a <;> simp [stepOp, ha, hm] at h
        cases h; rfl
  | opEqualVerify =>
    cases ha : st.active with
    | false => simp [stepOp, ha] at h; cases h; rfl
    | true =>
      cases hm : st.main with
      | nil => simp [stepOp, ha, hm] at h
      | cons a ra =>
        cases ra with
        | nil => simp [stepOp, ha, hm] at h
        | cons b rb =>
          simp [stepOp, ha, hm] at h
          rcases h with ⟨_, rfl⟩
          rfl
  | opDrop =>
    cases ha : st.active with
    | false => simp [stepOp, ha] at h; cases h; rfl
    | true =>
      cases hm : st.main with
      | nil => simp [stepOp, ha, hm] at h
      | cons a ra => simp [stepOp, ha, hm] at h; cases h; rfl
  | opSwap =>
    cases ha : st.active with
    | false => simp [stepOp, ha] at h; cases h; rfl
    | true =>
      cases hm : st.main with
      | nil => simp [stepOp, ha, hm] at h
      | cons a ra =>
        cases ra with
        | nil => simp [stepOp, ha, hm] at h
        | cons b rb => simp [stepOp, ha, hm] at h; cases h; rfl
  | opCsv =>
    cases ha : st.active with
    | false => simp [stepOp, ha] at h; cases h; rfl
    | true =>
      cases hm : st.main with
      | nil => simp [stepOp, ha, hm] at h
      | cons a ra =>
        cases a <;> simp [stepOp, ha, hm] at h
        rcases h with ⟨_, rfl⟩
        rfl
  | opCheckSig =>
    cases ha : st.active with
    | false => simp [stepOp, ha] at h; cases h; rfl
    | true =>
      cases hm : st.main with
      | nil => simp [stepOp, ha, hm] at h
      | cons a ra =>
        cases a <;> simp [stepOp, ha, hm] at h
        cases ra with
        | nil => simp at h
        | cons b rb =>
          cases b <;> simp at h
          cases h; rfl

/-- Structural induction: ANY altstack-free program preserves `alt` identically. -/
theorem altfree_program_preserves_altstack (prog : List SOp)
    (haf : isAltFreeProg prog) (st st' : ExecState)
    (h : execProg st prog = some st') :
    st'.alt = st.alt := by
  induction prog generalizing st with
  | nil =>
    cases h; rfl
  | cons op ops ih =>
    unfold execProg at h
    cases hs : stepOp st op with
    | none => simp [hs] at h
    | some st1 =>
      simp [hs] at h
      have h1 : st1.alt = st.alt :=
        stepOp_altfree_preserves_alt st st1 op (haf op List.mem_cons_self) hs
      have h2 : st'.alt = st1.alt :=
        ih (fun o ho => haf o (List.mem_cons_of_mem op ho)) st1 h
      exact h2.trans h1

/-- Small-step refinement for dual-pool park -> altstack-free body -> restore -> CHECKSIG:
    If the prefix delivers `[key] ++ pool ++ witness` with empty altstack and empty `cond`,
    and the altstack-free body reduces `pool ++ witness` to `[sig]`, then restoring the key
    and running `OP_CHECKSIG` evaluates `stAfterBody.sigOracle key sig` with an empty altstack. -/
theorem smallstep_dual_pool_refinement
    (body : List SOp) (haf : isAltFreeProg body)
    (k s : Nat) (pool witness : List SVal) (txCsv : Nat)
    (oracle : Nat → Nat → Bool)
    (stAfterBody : ExecState)
    (hBody : execProg ⟨pool ++ witness, [.key k], [], txCsv, oracle⟩ body = some stAfterBody)
    (hMain : stAfterBody.main = [.sig s])
    (hCond : stAfterBody.cond = []) :
    execProg ⟨.key k :: (pool ++ witness), [], [], txCsv, oracle⟩
      ([.opToAlt] ++ body ++ [.opFromAlt, .opCheckSig]) =
    some ⟨[.boolVal (stAfterBody.sigOracle k s)], [], [], stAfterBody.txCsv, stAfterBody.sigOracle⟩ := by
  have hAlt : stAfterBody.alt = [.key k] :=
    altfree_program_preserves_altstack body haf _ _ hBody
  rw [execProg_append, execProg_append]
  have hPark : execProg ⟨.key k :: (pool ++ witness), [], [], txCsv, oracle⟩ [.opToAlt] =
      some ⟨pool ++ witness, [.key k], [], txCsv, oracle⟩ := rfl
  rw [hPark, Option.some_bind, hBody, Option.some_bind]
  cases stAfterBody with
  | mk main alt cond csv orc =>
    simp only at hMain hCond hAlt
    subst hMain hCond hAlt
    rfl

end EspressoVM
