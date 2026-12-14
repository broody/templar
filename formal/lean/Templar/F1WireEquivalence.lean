import Templar.F1SierraWire
import Templar.F1Equivalence

/-! The reader on the private data span and the public serializers are
    extracted separately from the accounting gate. Cryptographic functions,
    omitted semantic guards and the syscall environment remain boundaries. -/
namespace Templar.F1
namespace Wire

def encodeContext (c : Context) :=
  [c.pool, c.token] ++ halves c.decisions ++ [c.through, c.expiry, c.recipient, c.withdrawal]

def Slot.encode (s : Slot) := [s.amount, s.origin, s.cutoff]
def Value.encode (v : Value) := [v.total] ++ v.first.encode ++ v.second.encode
def Evidence.encode (e : Evidence) := [e.code] ++ e.siblings.flatMap halves
def Source.encode (s : Source) :=
  halves s.sk ++ halves s.rho ++ s.value.encode ++ [s.position] ++ s.siblings.flatMap halves ++
    s.first.encode ++ s.second.encode
def Destination.encode (d : Destination) :=
  halves d.receiver ++ halves d.rho ++ d.value.encode ++ [d.delivery]
def Witness.encode (w : Witness) :=
  encodeContext w.ctx ++ [w.dummy] ++ w.first.encode ++ w.second.encode ++
    w.x.encode ++ w.y.encode ++ w.z.encode

/-- A partially applied reader has already consumed the prefix of its encoding.
    The remaining constructor arguments account for the suffix. -/
private def Enc (r : Reader α) (write : α → List Nat) (suffix : List Nat := []) : Prop :=
  ∀ {raw x rest}, r.run raw = some (x, rest) →
    ∃ chunk, raw = chunk ++ rest ∧ write x = chunk ++ suffix

private theorem seq {r : Reader (α → β)} {s : Reader α} {emit : α → List Nat}
    {write : β → List Nat} {tail : List Nat}
    (hs : Enc s emit) (hr : ∀ x, Enc r (fun fn => write (fn x)) (emit x ++ tail)) :
    Enc (r <*> s) write tail := by
  intro raw x rest h
  simp [Seq.seq, Option.bind_eq_some_iff] at h
  obtain ⟨fn, mid, hf, a, ha, rfl, rfl⟩ := h
  obtain ⟨l, hl, el⟩ := hr a hf
  obtain ⟨m, hm, em⟩ := hs ha
  exact ⟨l ++ m, by simp [hl, hm], by simpa [em] using el⟩

private theorem first {r : Reader α} {f : α → β} {emit : α → List Nat}
    {write : β → List Nat} {tail : List Nat}
    (hr : Enc r emit) (eq : ∀ x, write (f x) = emit x ++ tail) :
    Enc (f <$> r) write tail := by
  intro raw x rest h
  simp [Functor.map] at h
  obtain ⟨a, ha, rfl, rfl⟩ := h
  obtain ⟨l, hl, el⟩ := hr ha
  exact ⟨l, hl, by simp [eq, el]⟩

private theorem single {bound} : Enc (word bound) (fun x => [x]) := by
  intro raw x rest h
  cases raw with
  | nil => contradiction
  | cons a xs =>
    simp [word] at h
    rcases h with ⟨_, rfl, rfl⟩
    exact ⟨[a], rfl, rfl⟩

private theorem pair : Enc digest halves := by
  intro raw x rest h
  rcases raw with _ | ⟨lo, _ | ⟨hi, xs⟩⟩
  · contradiction
  · by_cases l : lo < 2^128 <;> simp [digest, Seq.seq, Functor.map, word, l] at h
  by_cases l : lo < 2^128
  · by_cases u : hi < 2^128
    · simp [digest, Seq.seq, Functor.map, word, l, u] at h
      obtain ⟨rfl, rfl⟩ := h
      refine ⟨[lo, hi], rfl, ?_⟩
      simp [halves]
      omega
    · simp [digest, Seq.seq, Functor.map, word, l, u] at h
  · simp [digest, Seq.seq, Functor.map, word, l] at h

theorem digest_roundtrip {raw x} (ok : finish digest raw = some x) : halves x = raw := by
  simp [finish, Option.bind_eq_some_iff, guard] at ok
  obtain ⟨_, _, hr, rfl, rfl⟩ := ok
  obtain ⟨_, hl, el⟩ := pair hr
  exact el.trans hl.symm

private theorem siblings (n : Nat) : Enc (many digest n) (fun xs => xs.flatMap halves) := by
  induction n with
  | zero =>
    intro raw x rest h
    simp [many] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨[], rfl, rfl⟩
  | succ n ih =>
    rw [many]
    apply seq ih
    intro xs
    apply first pair
    simp

private theorem encCtx : Enc context encodeContext := by
  unfold context
  apply seq single; intro
  apply seq single; intro
  apply seq single; intro
  apply seq single; intro
  apply seq pair; intro
  apply seq single; intro
  apply first single
  simp [encodeContext]

private theorem encSlot : Enc slot Slot.encode := by
  unfold slot
  apply seq single; intro
  apply seq single; intro
  apply first single
  simp [Slot.encode]

private theorem encValue : Enc value Value.encode := by
  unfold value
  apply seq encSlot; intro
  apply seq encSlot; intro
  apply first single
  simp [Value.encode]

private theorem encEvidence : Enc evidence Evidence.encode := by
  unfold evidence path
  apply seq (siblings 32); intro
  apply first single
  simp [Evidence.encode]

private theorem encSource : Enc source Source.encode := by
  unfold source path
  apply seq encEvidence; intro
  apply seq encEvidence; intro
  apply seq (siblings 32); intro
  apply seq single; intro
  apply seq encValue; intro
  apply seq pair; intro
  apply first pair
  simp [Source.encode]

private theorem encDest : Enc destination Destination.encode := by
  unfold destination
  apply seq single; intro
  apply seq encValue; intro
  apply seq pair; intro
  apply first pair
  simp [Destination.encode]

private theorem encWitness : Enc witness Witness.encode := by
  unfold witness
  apply seq encDest; intro
  apply seq encDest; intro
  apply seq encDest; intro
  apply seq encSource; intro
  apply seq encSource; intro
  apply seq single; intro
  apply first encCtx
  simp [Witness.encode]

theorem roundtrip {raw w} (h : decode raw = some w) : w.encode = raw := by
  simp [decode, finish, Option.bind_eq_some_iff, guard] at h
  obtain ⟨_, _, hr, rfl, rfl⟩ := h
  obtain ⟨l, hl, el⟩ := encWitness hr
  exact el.trans hl.symm

end Wire

namespace Sierra.WitnessIO

/-- Equality before finishing includes the unconsumed suffix and all siblings. -/
theorem read_eq (raw : List Nat) : reader.run raw = Wire.witness.run raw := by rfl

theorem decode_eq (raw : List Nat) : decode raw = Wire.decode raw := by rfl

theorem exact_wire {raw w} (ok : decode raw = some w) :
    raw.length = 457 ∧ w.encode = raw := by
  rw [decode_eq] at ok
  exact ⟨Wire.decoded_length ok, Wire.roundtrip ok⟩

theorem preimage_eq (p : Public) : preimage p = p.words := by rfl

private theorem limbs_eq {a b : Nat}
    (l : a % 2^128 = b % 2^128) (h : a / 2^128 = b / 2^128) : a = b := by omega

/-- Equality of preimages identifies all public fields, including the dummy
    nullifier and each delivery. Equality of hash outputs alone needs binding. -/
theorem preimage_injective {p q : Public} (eq : preimage p = preimage q) : p = q := by
  rcases p with ⟨_, ⟨_, _, _, _, _, _, _⟩, _, _, _, ⟨_, _⟩, ⟨_, _⟩, ⟨_, _⟩⟩
  rcases q with ⟨_, ⟨_, _, _, _, _, _, _⟩, _, _, _, ⟨_, _⟩, ⟨_, _⟩, ⟨_, _⟩⟩
  simp [preimage] at eq
  rcases eq with ⟨rfl, rfl, rfl, dl, dh, rfl, rfl, rfl, rfl, rl, rh, al, ah, bl, bh,
    xl, xh, rfl, yl, yh, rfl, zl, zh, rfl⟩
  cases limbs_eq dl dh
  cases limbs_eq rl rh
  cases limbs_eq al ah
  cases limbs_eq bl bh
  cases limbs_eq xl xh
  cases limbs_eq yl yh
  cases limbs_eq zl zh
  rfl

theorem payload_eq (p : Public) (cls binding : Nat) :
    destination = 0 ∧ payload p cls binding = p.payload cls binding := by
  exact ⟨rfl, rfl⟩

theorem lengths (p : Public) (cls binding : Nat) :
    (preimage p).length = 25 ∧ (payload p cls binding).length = 5 := by
  exact ⟨rfl, rfl⟩

/-- Use an arbitrary common hash implementation. No collision-resistance or
    cryptographic correctness assumption is needed for the input equalities. -/
def output (hash : List Nat → Nat) (address cls : Nat) (p : Public) : Nat × Nat :=
  let binding := hash (preimage p)
  let body := payload p cls binding
  (binding, hash ([address, destination, body.length] ++ body))

theorem output_eq (p : Public) (ark : Array Nat) (address cls : Nat) :
    output (Hash.poseidon ark) address cls p = p.output ark address cls := by
  rw [output, preimage_eq]
  rfl

/-- Only substitute the extracted reader and serializers. Semantic validation
    and the executable accounting predicate are shared with the Lean model. -/
def evaluate (ark : Array Nat) (address cls chain : Nat) (raw : List Nat) : Option (Nat × Nat) :=
  ((decode raw).bind (validate chain) |>.filter check).map fun c =>
    output (Hash.poseidon ark) address cls c.publicData

theorem evaluate_eq (ark : Array Nat) (address cls chain : Nat) (raw : List Nat) :
    evaluate ark address cls chain raw =
      (run chain raw).map (fun c => c.publicData.output ark address cls) := by
  simp only [evaluate, decode_eq, output_eq, run, F1.decode]

/-- Tie the actual candidate used in the executable to the original words.
    Rebuild its root, both nullifiers and the three commitments from openings. -/
theorem run_public {chain raw c} (ok : run chain raw = some c) :
    ∃ w, decode raw = some w ∧ w.encode = raw ∧ raw.length = 457 ∧
      c.publicData = w.publicData chain ∧ c.words = preimage (w.publicData chain) := by
  simp [run, F1.decode, Option.bind_eq_some_iff] at ok
  obtain ⟨⟨w, hw, hv⟩, _⟩ := ok
  have eq := validate_public hv
  refine ⟨w, by rwa [decode_eq], Wire.roundtrip hw, Wire.decoded_length hw, eq, ?_⟩
  rw [Candidate.words, eq, preimage_eq]

end Sierra.WitnessIO
end Templar.F1
