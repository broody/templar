import Templar.F1Hash

/-! Structural F1 wire format. The parser accepts canonical natural-number
representatives of felts. Each successful reader consumes its stated width,
including paths whose evidence is skipped. Semantic guards live in F1.lean. -/
namespace Templar.F1

def tag : Nat := 0x544d46315f42494e445f423253
def message : Nat := 0x544d505a46315f4449524543545f423253

structure Context where
  pool : Nat
  token : Nat
  decisions : Nat
  through : Nat
  expiry : Nat
  recipient : Nat
  withdrawal : Nat

namespace Wire

structure Slot where
  amount : Nat
  origin : Nat
  cutoff : Nat

structure Value where
  total : Nat
  first : Slot
  second : Slot

structure Evidence where
  code : Nat
  siblings : List Nat

structure Source where
  sk : Nat
  rho : Nat
  value : Value
  position : Nat
  siblings : List Nat
  first : Evidence
  second : Evidence

structure Destination where
  receiver : Nat
  rho : Nat
  value : Value
  delivery : Nat

structure Witness where
  ctx : Context
  dummy : Nat
  first : Source
  second : Source
  x : Destination
  y : Destination
  z : Destination

structure Reader (α : Type) where
  width : Nat
  run : List Nat → Option (α × List Nat)
  consumes : ∀ {raw x rest}, run raw = some (x, rest) → raw.length = width + rest.length

def word (bound : Nat := Hash.prime) : Reader Nat where
  width := 1
  run
    | [] => none
    | x :: xs => if x < bound then some (x, xs) else none
  consumes := by
    intro raw x rest h
    cases raw with
    | nil => contradiction
    | cons a xs =>
      simp at h
      rcases h with ⟨_, _, rfl⟩
      simp [Nat.add_comm]

instance : Functor Reader where
  map f r := {
    width := r.width
    run := fun raw => (r.run raw).map fun (x, rest) => (f x, rest)
    consumes := by
      intro raw x rest h
      simp at h
      obtain ⟨a, ha, _, rfl⟩ := h
      exact r.consumes ha
  }

instance : Seq Reader where
  seq f g := {
    width := f.width + (g ()).width
    run := fun raw => do
      let (fn, mid) ← f.run raw
      let (a, rest) ← (g ()).run mid
      return (fn a, rest)
    consumes := by
      intro raw x rest h
      simp [Option.bind_eq_some_iff] at h
      obtain ⟨fn, mid, hf, a, hg, _, rfl⟩ := h
      rw [f.consumes hf, (g ()).consumes hg, Nat.add_assoc]
  }

def many (r : Reader α) : Nat → Reader (List α)
  | 0 => ⟨0, fun raw => some ([], raw), by intro raw x rest h; simp at h; simp [h.2]⟩
  | n + 1 => List.cons <$> r <*> many r n

def finish (r : Reader α) (raw : List Nat) : Option α := do
  let (x, rest) ← r.run raw
  guard rest.isEmpty
  return x

theorem exact_width {r : Reader α} {raw x} (h : finish r raw = some x) :
    raw.length = r.width := by
  simp [finish, guard, Option.bind_eq_some_iff] at h
  obtain ⟨_, _, hr, rfl, rfl⟩ := h
  simpa using r.consumes hr

def digest := (fun lo hi => lo + 2^128 * hi) <$> word (2^128) <*> word (2^128)
def path := many digest 32
def context := Context.mk <$> word <*> word <*> digest <*> word (2^64) <*> word (2^64)
    <*> word <*> word (2^128)
def slot := Slot.mk <$> word (2^128) <*> word (2^32) <*> word (2^64)
def value := Value.mk <$> word (2^128) <*> slot <*> slot
def evidence := Evidence.mk <$> word 4 <*> path
def source := Source.mk <$> digest <*> digest <*> value <*> word (2^32) <*> path
    <*> evidence <*> evidence
def destination := Destination.mk <$> digest <*> digest <*> value <*> word
def witness := Witness.mk <$> context <*> word 2 <*> source <*> source
    <*> destination <*> destination <*> destination

def decode := finish witness

theorem decoded_length {raw w} (h : decode raw = some w) : raw.length = 457 :=
  exact_width h

end Wire

structure Published where
  cm : Nat
  delivery : Nat

structure Public where
  chain : Nat
  ctx : Context
  root : Nat
  nf0 : Nat
  nf1 : Nat
  x : Published
  y : Published
  z : Published

def halves (v : Nat) := [v % 2^128, v / 2^128]

def Public.words (p : Public) : List Nat :=
  let c := p.ctx
  [tag, p.chain, c.pool, c.token] ++ halves c.decisions ++
    [c.through, c.expiry, c.recipient, c.withdrawal] ++ halves p.root ++ halves p.nf0 ++
    halves p.nf1 ++ [p.x, p.y, p.z].flatMap (fun o => halves o.cm ++ [o.delivery])

def Public.payload (p : Public) (cls binding : Nat) :=
  [cls, message, p.chain, p.ctx.pool, binding]

/-- The outer sender and length framing are supplied by the virtual OS. -/
def Public.output (p : Public) (ark : Array Nat) (address cls : Nat) : Nat × Nat :=
  let binding := Hash.poseidon ark p.words
  let body := p.payload cls binding
  (binding, Hash.poseidon ark ([address, 0, body.length] ++ body))

end Templar.F1
