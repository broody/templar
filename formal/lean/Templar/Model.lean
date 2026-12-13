import Std

/-! Value and authorization projection of one initialized Pool V4 on one chain.
Natural numbers represent canonical decoded values. A note stores the funded inner digest,
even when nobody knows its preimage. Ghost data is for specification, never a public input. -/
namespace Templar

abbrev Asset := Nat
abbrev Digest := Nat

structure Note where
  asset : Asset
  amount : Nat
  inner : Digest
  deriving Inhabited, DecidableEq, Repr

structure Hashes where
  /-- NOTE with chain and pool fixed for this machine. -/
  note : Note → Digest
  auth : Nat → Digest
  nk : Nat → Digest
  owner : Digest → Digest → Digest
  inner : Digest → Nat → Digest
  nf : Digest → Digest → Nat → Digest

structure Opening where
  sk : Nat
  rho : Nat
  deriving Inhabited, DecidableEq, Repr

def Opening.receiver (o : Opening) (h : Hashes) := h.owner (h.auth o.sk) (h.nk o.sk)
def Opening.inner (o : Opening) (h : Hashes) := h.inner (o.receiver h) o.rho

structure Input where
  pos : Nat
  amount : Nat
  opening : Opening
  deriving Inhabited, Repr

def Input.note (i : Input) (h : Hashes) (a : Asset) : Note := ⟨a, i.amount, i.opening.inner h⟩
def Input.nf (i : Input) (h : Hashes) (a : Asset) :=
  h.nf (h.nk i.opening.sk) (h.note (i.note h a)) i.pos

structure Output where
  receiver : Digest
  rho : Nat
  amount : Nat

def Output.note (o : Output) (h : Hashes) (a : Asset) : Note :=
  ⟨a, o.amount, h.inner o.receiver o.rho⟩

structure Slot where
  note : Note
  /-- Ghost of the last real redemption of this position. -/
  redeemed : Option Opening := none
  deriving Inhabited, DecidableEq, Repr

structure Book where
  slots : List Slot
  used : List Digest
  deriving Inhabited, Repr

def Book.slot (b : Book) (pos : Nat) := b.slots[pos]?.getD default

/-- The used-NF check applies even to the dummy. Only a real input needs membership. -/
structure InputOK (h : Hashes) (b : Book) (a : Asset) (root : Nat) (i : Input)
    (dummy : Bool) : Prop where
  encoding : i.opening.sk ≠ 0 ∧ i.opening.rho ≠ 0 ∧ i.amount < 2^128 ∧ i.pos < 2^32
  nonzero : i.nf h a ≠ 0
  fresh : i.nf h a ∉ b.used
  path : if dummy then i.amount = 0 else
    i.pos < root ∧ i.pos < b.slots.length ∧ h.note (b.slot i.pos).note = h.note (i.note h a)

/-- Collision exclusions at the compared position only. These are hypotheses of theorems,
outside InputOK. In particular two distinct positions may carry identical commitments. -/
structure BindingAt (h : Hashes) (b : Book) (a : Asset) (i : Input) : Prop where
  note : h.note (b.slot i.pos).note = h.note (i.note h a) → (b.slot i.pos).note = i.note h a
  nullifierKey : ∀ old, (b.slot i.pos).redeemed = some old →
    old.inner h = i.opening.inner h → h.nk old.sk = h.nk i.opening.sk

def consume (h : Hashes) (b : Book) (a : Asset) (i : Input) (dummy : Bool) : Book :=
  { slots := if dummy then b.slots else b.slots.set i.pos { b.slot i.pos with redeemed := some i.opening }
    used := i.nf h a :: b.used }

/-- Successful ordered ERC20 return, projected to the signed destination and amount pulled. -/
structure Funded where
  asset : Asset
  inner : Digest
  minimum : Nat
  received : Nat

def Funded.note (r : Funded) : Note := ⟨r.asset, r.received, r.inner⟩

structure Spend where
  asset : Asset
  root : Nat  -- length of the snapshot identified by the accepted root
  first : Input
  second : Input
  dummy : Bool
  out₀ : Output
  out₁ : Output
  withdrawal : Nat
  returns : List Funded  -- empty for plain spends, one or two for invokes

def Spend.outputs (x : Spend) (h : Hashes) : List Note :=
  [x.out₀.note h x.asset, x.out₁.note h x.asset] ++ x.returns.map Funded.note

def value (asset : Asset) (n : Note) := if n.asset = asset then n.amount else 0
def total (asset : Asset) (ns : List Note) := (ns.map (value asset)).sum
def credit (asset : Asset) (a amount : Nat) := if a = asset then amount else 0

def Slot.value (s : Slot) (a : Asset) := if s.redeemed.isNone then Templar.value a s.note else 0
def Book.outstanding (b : Book) (a : Asset) := (b.slots.map (Slot.value · a)).sum

def Book.publish (b : Book) (ns : List Note) : Book :=
  { b with slots := b.slots ++ ns.map (fun n => ⟨n, none⟩) }

structure State where
  book : Book
  roots : List Nat
  held : Asset → Nat
  /-- Observed external balances projected to each registered asset ID. -/
  custody : Asset → Nat

def genesis (initialCustody : Asset → Nat) : State :=
  ⟨⟨[], []⟩, [0], fun _ => 0, initialCustody⟩

inductive Receipt where
  | erc20
  | erc721
  | erc1155 (observed : Nat)

inductive Tx where
  | deposit (via : Receipt) (note : Note)
  | spend (x : Spend)

def Spend.afterFirst (x : Spend) (h : Hashes) (b : Book) := consume h b x.asset x.first false
def Spend.afterInputs (x : Spend) (h : Hashes) (b : Book) :=
  consume h (x.afterFirst h b) x.asset x.second x.dummy

def Output.OK (o : Output) (h : Hashes) (a : Asset) : Prop :=
  o.receiver ≠ 0 ∧ o.rho ≠ 0 ∧ o.amount < 2^128 ∧ h.note (o.note h a) ≠ 0

def Funded.OK (r : Funded) (h : Hashes) : Prop :=
  r.asset ≠ 0 ∧ r.inner ≠ 0 ∧ 0 < r.minimum ∧ r.minimum ≤ r.received ∧
  r.received < 2^128 ∧ h.note r.note ≠ 0

structure SpendOK (h : Hashes) (s : State) (x : Spend) : Prop where
  asset : x.asset ≠ 0 ∧ x.asset < 2^251
  known : x.root ∈ s.roots
  first : InputOK h s.book x.asset x.root x.first false
  positive : 0 < x.first.amount
  second : InputOK h (x.afterFirst h s.book) x.asset x.root x.second x.dummy
  outputs : x.out₀.OK h x.asset ∧ x.out₁.OK h x.asset
  balanced : x.first.amount + x.second.amount = x.out₀.amount + x.out₁.amount + x.withdrawal
  payoutRange : x.withdrawal < 2^128
  affordable : x.withdrawal ≤ s.held x.asset
  funding : x.returns.length ≤ 2 ∧ ∀ r ∈ x.returns, r.OK h
  capacity : s.book.slots.length + 2 + x.returns.length ≤ 2^32

def Enabled (h : Hashes) (s : State) : Tx → Prop
  | .deposit via n =>
    n.asset ≠ 0 ∧ 0 < n.amount ∧ n.amount < 2^128 ∧ n.inner ≠ 0 ∧ h.note n ≠ 0 ∧
    s.book.slots.length < 2^32 ∧
    match via with
    | .erc20 => True
    | .erc721 => n.amount = 1 ∧ s.held n.asset = 0  -- owner_of(pool) observed, one unit
    | .erc1155 observed => s.held n.asset + n.amount ≤ observed
  | .spend x => SpendOK h s x

def Bindings (h : Hashes) (s : State) : Tx → Prop
  | .deposit .. => True
  | .spend x => BindingAt h s.book x.asset x.first ∧
    (x.dummy = false → BindingAt h (x.afterFirst h s.book) x.asset x.second)

/-- State effects of a successful atomic call. For a spend the budget leaves before any
funded returns enter. Neither truncating subtraction is relied on for conservation. -/
def applyTx (h : Hashes) (s : State) : Tx → State
  | .deposit via n =>
    { book := s.book.publish [n]
      roots := (s.book.slots.length + 1) :: s.roots
      held := fun a => s.held a + value a n
      custody := fun a => if n.asset = a then
        match via with
        | .erc20 => s.custody a + n.amount
        | .erc721 => 1
        | .erc1155 observed => observed
        else s.custody a }
  | .spend x =>
    let k := s.book.slots.length + 2
    let returned := x.returns.map Funded.note
    let settle := fun (balance : Asset → Nat) a =>
      balance a - credit a x.asset x.withdrawal + total a returned
    { book := (x.afterInputs h s.book).publish (x.outputs h)
      roots := if x.returns.isEmpty then k :: s.roots else (k + returned.length) :: k :: s.roots
      held := settle s.held
      custody := settle s.custody }

def run (h : Hashes) (s : State) : List Tx → State
  | [] => s
  | tx :: txs => run h (applyTx h s tx) txs

/-- Evaluate a predicate against the actual pre-state of each transaction in order. -/
def Throughout (h : Hashes) (p : State → Tx → Prop) (s : State) : List Tx → Prop
  | [] => True
  | tx :: txs => p s tx ∧ Throughout h p (applyTx h s tx) txs

abbrev Reachable (h : Hashes) (initialCustody : Asset → Nat) (txs : List Tx) :=
  Throughout h (Enabled h) (genesis initialCustody) txs

end Templar
