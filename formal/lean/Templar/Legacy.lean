import Templar.Soundness

/-! Authorization projections for the two historical designs. Neither is a V4 Tx. -/
namespace Templar.Legacy

/-- Controller identifiers on the authenticated input/output legs in CTRL_TRANSITION_V1.
The signature verifier is the return value of the external controller contract. -/
structure CoSign where
  controllers : List Nat
  controller : Nat
  deadline : Nat
  nonce : Nat
  transition : Digest
  r : Nat
  s : Nat

def CoSign.accepts (x : CoSign) (block computed : Nat) (verify : Nat → Digest → Nat → Nat → Prop) : Prop :=
  (∀ c ∈ x.controllers, c = x.controller) ∧
  if x.controller = 0 then x.deadline = 0 ∧ x.nonce = 0 ∧ x.transition = 0 ∧ x.r = 0 ∧ x.s = 0
  else x.deadline ≠ 0 ∧ x.nonce ≠ 0 ∧ x.transition ≠ 0 ∧ x.transition = computed ∧
    block ≤ x.deadline ∧ verify x.controller x.transition x.r x.s

theorem controlled_leg_needs_cosign {x : CoSign} {c block computed : Nat} {verify}
    (ok : x.accepts block computed verify) (leg : c ∈ x.controllers) (controlled : c ≠ 0) :
    x.controller = c ∧ block ≤ x.deadline ∧ verify c computed x.r x.s := by
  have eq := ok.1 _ leg
  have nz : x.controller ≠ 0 := eq ▸ controlled
  have gate := ok.2
  simp [nz] at gate
  obtain ⟨_, _, _, digestEq, timely, signed⟩ := gate
  exact ⟨eq.symm, timely, by simpa [eq, digestEq] using signed⟩

/-- Private terms of a P1 outcome. payload represents the other committed receiver, rho,
recipient and delivery fields. -/
structure Outcome where
  fixed : Bool
  notBefore : Nat
  firstActive : Bool
  firstAmount : Nat
  secondAmount : Nat
  withdrawal : Nat
  payload : Nat
  deriving DecidableEq

structure Header where
  controller : Nat
  classHash : Nat
  handle : Nat
  deadline : Nat
  salt : Nat
  deriving DecidableEq

/-- none denotes refund slot 0. some k denotes slot 1+k. -/
abbrev Index := Option (Fin 3)
abbrev OtherSlots := Fin 3 → Digest
abbrev PolicyArgs := Header × Digest × Digest

structure PolicyHashes where
  outcome : Outcome → Digest
  rest : OtherSlots → Digest
  policy : PolicyArgs → Digest
  pnk : Nat → Digest
  receiver : Digest → Digest → Digest
  inner : Digest → Nat → Digest

/-- Issuance description used to state a claim about a creator's intended policy. -/
structure Issued where
  cap : Nat
  rho : Nat
  header : Header
  menu : Index → Option Outcome

def Issued.slot (o : Issued) (h : PolicyHashes) (j : Index) :=
  ((o.menu j).map h.outcome).getD 0

def Issued.args (o : Issued) (h : PolicyHashes) : PolicyArgs :=
  (o.header, o.slot h none, h.rest (fun k => o.slot h (some k)))

/-- The selected preimage is known. All other slots and the refund's rest are opaque digests. -/
structure Witness where
  cap : Nat
  rho : Nat
  header : Header
  slot : Index → Digest
  refundRest : Digest

structure Selection where
  index : Index
  outcome : Outcome
  splitAmount : Nat
  /-- Remaining PUBLIC authorization fields and application data. -/
  callFields : List Nat

def Witness.slotAt (w : Witness) (h : PolicyHashes) (x : Selection) (j : Index) :=
  if j = x.index then h.outcome x.outcome else w.slot j

def Witness.args (w : Witness) (h : PolicyHashes) (x : Selection) : PolicyArgs :=
  (w.header, w.slotAt h x none, match x.index with
    | none => w.refundRest
    | some _ => h.rest (fun k => w.slotAt h x (some k)))

def receiverArgs (h : PolicyHashes) (cap : Nat) (args : PolicyArgs) := (h.pnk cap, h.policy args)
def innerArgs (h : PolicyHashes) (cap rho : Nat) (args : PolicyArgs) :=
  (Function.uncurry h.receiver (receiverArgs h cap args), rho)
def policyInner (h : PolicyHashes) (cap rho : Nat) (args : PolicyArgs) :=
  Function.uncurry h.inner (innerArgs h cap rho args)

/-- Actual controller input projection. The selected private outcome preimage stays in P1. -/
structure PublicCall where
  index : Index
  fixed : Bool
  notBefore : Nat
  deadline : Nat
  handle : Nat
  splitAmount : Nat
  withdrawal : Nat
  fields : List Nat

def Selection.publicCall (x : Selection) (hdr : Header) : PublicCall :=
  ⟨x.index, x.outcome.fixed, x.outcome.notBefore, hdr.deadline, hdr.handle, x.splitAmount,
    x.outcome.withdrawal, x.callFields⟩

def Selection.amountsOK (x : Selection) (principal : Nat) : Prop :=
  if x.outcome.fixed then x.splitAmount = 0 ∧
    x.outcome.firstAmount + x.outcome.secondAmount + x.outcome.withdrawal = principal
  else 0 < x.splitAmount ∧ x.splitAmount ≤ principal ∧ x.outcome.firstAmount = 0 ∧
    x.outcome.secondAmount = 0 ∧ x.outcome.withdrawal = 0

/-- Conditions after P1 membership authenticates the funded principal and inner. -/
structure SettlementOK (h : PolicyHashes) (principal storedInner : Nat) (w : Witness)
    (x : Selection) (block pool : Nat) (classAt : Nat → Nat) (approve : Nat → PublicCall → Prop) : Prop where
  opening : w.cap ≠ 0 ∧ w.rho ≠ 0 ∧ 0 < principal ∧
    storedInner = policyInner h w.cap w.rho (w.args h x)
  amounts : x.amountsOK principal
  ready : x.outcome.notBefore ≤ block
  refund : x.index = none → x.outcome.fixed = true ∧ x.outcome.notBefore = 0 ∧
    x.outcome.firstActive = true ∧ x.outcome.withdrawal = 0
  window : if block ≤ w.header.deadline then
    w.header.controller ≠ 0 ∧ w.header.controller ≠ pool ∧ w.header.classHash ≠ 0 ∧
    classAt w.header.controller = w.header.classHash ∧ approve w.header.controller (x.publicCall w.header)
    else x.index = none

/-- Pairwise assumptions at the two descriptions being compared. Refunds do not open OREST.
An unused selected slot is the zero sentinel and must resist an OUTCOME preimage. -/
structure PolicyBinding (h : PolicyHashes) (issued : Issued) (w : Witness) (x : Selection) : Prop where
  inner : BindsPair (Function.uncurry h.inner) (innerArgs h issued.cap issued.rho (issued.args h))
    (innerArgs h w.cap w.rho (w.args h x))
  receiver : BindsPair (Function.uncurry h.receiver) (receiverArgs h issued.cap (issued.args h))
    (receiverArgs h w.cap (w.args h x))
  policy : BindsPair h.policy (issued.args h) (w.args h x)
  rest : x.index ≠ none → BindsPair h.rest (fun k => issued.slot h (some k))
    (fun k => w.slotAt h x (some k))
  selected : ∀ o, issued.menu x.index = some o → BindsPair h.outcome o x.outcome
  unused : issued.menu x.index = none → h.outcome x.outcome ≠ 0

theorem policy_binding {h : PolicyHashes} {issued : Issued} {w : Witness} {x : Selection}
    (bind : PolicyBinding h issued w x)
    (same : policyInner h issued.cap issued.rho (issued.args h) = policyInner h w.cap w.rho (w.args h x)) :
    issued.header = w.header ∧ issued.menu x.index = some x.outcome := by
  have args := bind.policy (congrArg Prod.snd (bind.receiver (congrArg Prod.fst (bind.inner same))))
  refine ⟨congrArg Prod.fst args, ?_⟩
  have slot : issued.slot h x.index = h.outcome x.outcome := by
    cases idx : x.index with
    | none =>
      simpa [Issued.args, Witness.args, Witness.slotAt, idx] using
        congrArg (fun t : PolicyArgs => t.2.1) args
    | some k =>
      have roots := congrArg (fun t : PolicyArgs => t.2.2) args
      simp only [Issued.args, Witness.args, idx] at roots
      have eq := congrFun (bind.rest (by simp [idx]) roots) k
      simpa [Witness.slotAt, idx] using eq
  cases ho : issued.menu x.index with
  | none => exact False.elim (bind.unused ho (by simpa [Issued.slot, ho] using slot.symm))
  | some o =>
    exact congrArg some (bind.selected _ ho (by simpa [Issued.slot, ho] using slot))

/-- The inclusive deadline uses the issued controller, pinned class and public call.
After it, only the issued fixed, private refund can pass. -/
theorem issued_policy_authorization {h : PolicyHashes} {issued : Issued} {w : Witness}
    {x : Selection} {principal block pool} {classAt approve}
    (ok : SettlementOK h principal (policyInner h issued.cap issued.rho (issued.args h))
      w x block pool classAt approve)
    (bind : PolicyBinding h issued w x) :
    issued.menu x.index = some x.outcome ∧
    (block ≤ issued.header.deadline → classAt issued.header.controller = issued.header.classHash ∧
      approve issued.header.controller (x.publicCall issued.header)) ∧
    (issued.header.deadline < block → x.index = none ∧ x.outcome.fixed = true ∧
      x.splitAmount = 0 ∧ x.outcome.firstActive = true ∧ x.outcome.withdrawal = 0) := by
  obtain ⟨header, selected⟩ := policy_binding bind ok.opening.2.2.2
  rw [header]
  have window := ok.window
  refine ⟨selected, ?_, ?_⟩
  · intro early
    simp [early] at window
    exact window.2.2.2
  · intro late
    simp [Nat.not_le_of_lt late] at window
    obtain ⟨fixed, _, active, noPay⟩ := ok.refund window
    have amounts := ok.amounts
    simp [Selection.amountsOK, fixed] at amounts
    exact ⟨window, fixed, amounts.1, active, noPay⟩

end Templar.Legacy
