import Templar.F1

/-! Executable F2 witness and a per-grant settlement model. The pool projection
    assumes an authentic caller, the current block, a verified statement bound to
    this call and an accepted note root. It does not model the OS or Outis. -/
namespace Templar.F2
open F1

structure Witness where
  pool : Nat
  token : Nat
  grant : Nat
  key : Nat
  recovery : Nat
  expiry : Nat
  debit : Nat
  remaining : Nat
  secret : Nat
  rho : Nat
  amount : Nat
  position : Nat
  siblings : List Nat
  payee : Nat
  outRho : Nat
  delivery : Nat
  changeDelivery : Nat

open Wire in
def reader := Witness.mk <$> word <*> word <*> word <*> word <*> word 2 <*>
  word (2^64) <*> word (2^128) <*> word (2^128) <*> digest <*> digest <*> word (2^128) <*>
  word (2^32) <*> path <*> digest <*> digest <*> word <*> word

theorem length_of_decode {raw w} (h : Wire.finish reader raw = some w) : raw.length = 84 :=
  Wire.exact_width h

def keyId (ark : Array Nat) (secret : Nat) :=
  Hash.poseidon ark (0x544d4632505f4b4559 :: halves (Hash.auth secret))

def budget (ark : Array Nat) (secret amount : Nat) :=
  Hash.poseidon ark ([0x544d4632505f425544474554] ++ halves secret ++ [amount])

def Witness.prior (w : Witness) (ark : Array Nat) :=
  if w.recovery = 1 then 0 else budget ark w.secret w.remaining

def Witness.nextBudget (w : Witness) (ark : Array Nat) :=
  if w.recovery = 1 then 0 else budget ark w.secret (w.remaining - w.debit)

def Witness.mask (w : Witness) (ark : Array Nat) (nf change : Nat) :=
  Hash.poseidon ark ([0x544d4632505f52454345495054] ++ halves w.secret ++
    [w.grant, w.recovery] ++ halves nf ++ halves change)

def maskDebit (mask debit : Nat) := (mask + debit) % Hash.prime
def openReceipt (mask receipt : Nat) := (receipt + Hash.prime - mask) % Hash.prime

theorem receipt_roundtrip {mask debit : Nat} (hm : mask < Hash.prime) (hd : debit < 2^128) :
    openReceipt mask (maskDebit mask debit) = debit := by
  have small : debit < Hash.prime := Nat.lt_trans hd (by decide)
  unfold openReceipt maskDebit
  by_cases h : mask + debit < Hash.prime
  · rw [Nat.mod_eq_of_lt h, show mask + debit + Hash.prime - mask = debit + Hash.prime by omega,
        Nat.add_mod_right, Nat.mod_eq_of_lt small]
  · rw [Nat.mod_eq_sub_mod (Nat.le_of_not_gt h), Nat.mod_eq_of_lt (show mask + debit - Hash.prime < Hash.prime by omega),
        show mask + debit - Hash.prime + Hash.prime - mask = debit by omega,
        Nat.mod_eq_of_lt small]

def Witness.owner (w : Witness) :=
  Hash.receiver (Hash.node 102 (Hash.auth w.secret) w.grant) (Hash.nk w.secret)

/-- The same F1 commitment with two canonical empty slots. -/
def Witness.note (w : Witness) (chain receiver rho amount : Nat) :=
  let empty : Wire.Slot := ⟨0, 0, 0⟩
  let v : Wire.Value := ⟨amount, empty, empty⟩
  v.cm chain ⟨w.pool, w.token, 0, 0, 0, 0, 0⟩ receiver rho

def Witness.cm (w : Witness) (chain : Nat) := w.note chain w.owner w.rho w.amount
def Witness.nf (w : Witness) (chain : Nat) := Hash.nullifier w.secret (w.cm chain) w.position
def Witness.changeRho (w : Witness) (chain : Nat) := Hash.node 103 w.secret (w.nf chain)

theorem same_nullifier (w : Witness) (chain mode : Nat) :
    ({w with recovery := mode} : Witness).nf chain = w.nf chain := rfl

def Witness.valid (w : Witness) (ark : Array Nat) (chain : Nat) : Prop :=
  0 < w.debit ∧ w.debit ≤ w.amount ∧ w.key = keyId ark w.secret ∧ w.payee ≠ w.owner ∧
  (if w.recovery = 1 then w.remaining = 0 else
    w.debit ≤ w.remaining ∧ w.prior ark ≠ 0 ∧ w.nextBudget ark ≠ 0 ∧
    w.prior ark ≠ w.nextBudget ark) ∧
  [chain, w.pool, w.token, w.grant, w.key, w.expiry, w.secret, w.rho, w.payee,
   w.outRho, w.delivery, w.changeDelivery, w.cm chain, w.changeRho chain, w.owner].all (· != 0)

instance (w : Witness) (ark : Array Nat) (chain : Nat) : Decidable (w.valid ark chain) := by
  unfold Witness.valid
  infer_instance

theorem value_conserved {w : Witness} {ark chain} (h : w.valid ark chain) :
    w.debit > 0 ∧ w.debit + (w.amount - w.debit) = w.amount :=
  ⟨h.1, Nat.add_sub_of_le h.2.1⟩

def evaluate (ark : Array Nat) (address cls chain : Nat) (raw : List Nat) :
    Option (Nat × Nat) := do
  let w ← Wire.finish reader raw
  guard (w.valid ark chain)
  let root := Merkle.path Hash.node 0 w.position (w.cm chain) w.siblings
  let nf := w.nf chain
  let pay := w.note chain w.payee w.outRho w.debit
  let change := w.note chain w.owner (w.changeRho chain) (w.amount - w.debit)
  guard ([root, nf, pay, change].all (· != 0))
  let receipt := maskDebit (w.mask ark nf change) w.debit
  let words := [0x544d4632505f42494e445f423253, chain, w.pool, w.token, w.grant, w.key,
    w.recovery, w.expiry, w.prior ark, w.nextBudget ark, receipt] ++ halves root ++ halves nf ++ halves pay ++
    [w.delivery] ++ halves change ++ [w.changeDelivery]
  let b := Hash.poseidon ark words
  return (b, Hash.poseidon ark [address, 0, 5, cls, 0x544d505a4632505f4449524543545f423253,
    chain, w.pool, b])

/-- The approved initial opening is a ghost variable. Only the key ID, grant
    ID, terms and current opaque commitment are needed during settlement. -/
structure Grant where
  ark : Array Nat
  id : Nat
  agent : Nat
  controller : Nat
  secret : Nat
  limit : Nat
  expires : Nat

structure State where
  commitment : Nat
  revoked : Bool
  spent : List Nat

def initial (g : Grant) : State := ⟨budget g.ark g.secret g.limit, false, []⟩
def revoke (s : State) : State := {s with revoked := true}

/-- Successful calls under a fixed grant. Proof authentication, root and
    expiry-grid checks are external premises. No public amount field exists. -/
inductive Step (g : Grant) (s : State) : Nat → Nat → Witness → Nat → State → Prop where
  | pay {w : Witness} {now chain : Nat}
      (id : w.grant = g.id) (key : w.key = keyId g.ark g.secret) (mode : w.recovery = 0)
      (live : s.revoked = false) (time : now < g.expires) (valid : w.valid g.ark chain)
      (current : w.prior g.ark = s.commitment) (fresh : w.nf chain ∉ s.spent) :
      Step g s g.agent now w chain
        ⟨w.nextBudget g.ark, s.revoked, w.nf chain :: s.spent⟩
  | recover {w : Witness} {now chain : Nat}
      (id : w.grant = g.id) (key : w.key = keyId g.ark g.secret) (mode : w.recovery = 1)
      (valid : w.valid g.ark chain) (fresh : w.nf chain ∉ s.spent) :
      Step g s g.controller now w chain
        ⟨s.commitment, s.revoked, w.nf chain :: s.spent⟩

variable {g : Grant} {s s' t : State} {caller now chain : Nat} {w : Witness}

theorem agent_authorized (h : Step g s caller now w chain t) (mode : w.recovery = 0) :
    caller = g.agent ∧ s.revoked = false ∧ now < g.expires ∧
    w.prior g.ark = s.commitment ∧ w.debit ≤ w.remaining ∧ t.commitment ≠ s.commitment := by
  cases h with
  | pay _ _ _ live time valid current _ =>
    have guard := valid.2.2.2.2.1
    rw [ite_eq_right (by omega)] at guard
    exact ⟨rfl, live, time, current, guard.1, by rw [← current]; exact Ne.symm guard.2.2.2⟩
  | recover _ _ recovery _ _ => omega

theorem prepared_payment_blocked (mode : w.recovery = 0) :
    ¬ Step g (revoke s) caller now w chain t := by
  intro h
  exact Bool.noConfusion (agent_authorized h mode).2.1

/-- Two independently prepared payments can use different notes but cannot
    settle consecutively against the same budget commitment. -/
theorem competing_payment_blocked (h : Step g s caller now w chain t) (mode : w.recovery = 0)
    {x : Witness} (pay : x.recovery = 0) (old : x.prior g.ark = s.commitment)
    {caller' now' : Nat} : ¬ Step g t caller' now' x chain s' := by
  intro again
  have eq := (agent_authorized again pay).2.2.2.1
  exact (agent_authorized h mode).2.2.2.2.2 (eq.symm.trans old)

theorem no_replay (h : Step g s caller now w chain t) {x : Witness}
    (same : x.nf chain = w.nf chain) {caller' now' : Nat} :
    ¬ Step g t caller' now' x chain s' := by
  have used : x.nf chain ∈ t.spent := by cases h <;> simp [same]
  intro again
  cases again with
  | pay _ _ _ _ _ _ _ fresh => exact fresh used
  | recover _ _ _ _ fresh => exact fresh used

/-- A local binding premise for just the two openings compared at this step.
    No global injectivity claim about Poseidon. -/
def BindingAt (g : Grant) (paid : Nat) (w : Witness) : Prop :=
  w.recovery = 0 → budget g.ark w.secret w.remaining = budget g.ark g.secret (g.limit - paid) →
    w.secret = g.secret ∧ w.remaining = g.limit - paid

inductive History (g : Grant) : State → Nat → Prop where
  | issued : History g (initial g) 0
  | cancel {s n} (prev : History g s n) : History g (revoke s) n
  | settle {s t n who atTime chain w} (prev : History g s n)
      (ok : Step g s who atTime w chain t) (bound : BindingAt g n w) :
      History g t (n + if w.recovery = 0 then w.debit else 0)

theorem lifetime {n} (h : History g s n) :
    n ≤ g.limit ∧ s.commitment = budget g.ark g.secret (g.limit - n) := by
  induction h with
  | issued => simp [initial]
  | cancel _ ih => exact ih
  | @settle s t n who now chain w _ ok bound ih =>
    cases ok with
    | pay _ _ mode _ _ valid current _ =>
      have guard := valid.2.2.2.2.1
      rw [ite_eq_right (by omega)] at guard
      have debit := guard.1
      have opened : budget g.ark w.secret w.remaining = budget g.ark g.secret (g.limit - n) := by
        simpa [Witness.prior, mode] using current.trans ih.2
      obtain ⟨secret, remaining⟩ := bound mode opened
      simp only [mode, ↓reduceIte]
      refine ⟨by omega, ?_⟩
      simp [Witness.nextBudget, mode, secret, remaining, Nat.sub_sub]
    | recover _ _ mode _ _ => simpa [mode] using ih

theorem unique_spends {n} (h : History g s n) : s.spent.Nodup := by
  induction h with
  | issued => simp [initial]
  | cancel _ ih => exact ih
  | settle _ ok _ ih =>
    cases ok with
    | pay _ _ _ _ _ _ _ fresh => exact List.nodup_cons.mpr ⟨fresh, ih⟩
    | recover _ _ _ _ fresh => exact List.nodup_cons.mpr ⟨fresh, ih⟩

theorem revocation_persists (closed : s.revoked = true)
    (ok : Step g s caller now w chain t) :
    t.revoked = true ∧ t.commitment = s.commitment ∧ caller = g.controller := by
  cases ok with
  | pay _ _ _ live _ _ _ _ => simp [closed] at live
  | recover => exact ⟨closed, rfl, rfl⟩

end Templar.F2
