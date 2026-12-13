import Templar.F1SierraSlots
import Templar.F1WireEquivalence

/-! Recover the bounds needed by the compiled guards from successful reads.
    No assumption of validity or authentication is made at the reader boundary. -/
namespace Templar.F1
namespace Wire

def Slot.Bounded (s : Slot) : Prop :=
  s.amount < 2^128 ∧ s.origin < 2^32 ∧ s.cutoff < 2^64

def Value.Bounded (v : Value) : Prop :=
  v.total < 2^128 ∧ v.first.Bounded ∧ v.second.Bounded

def Evidence.Bounded (e : Evidence) : Prop := e.code < 4 ∧ e.siblings.length = 32

structure Source.Bounded (s : Source) : Prop where
  sk : s.sk < 2^256
  rho : s.rho < 2^256
  value : s.value.Bounded
  position : s.position < 2^32
  depth : s.siblings.length = 32
  first : s.first.Bounded
  second : s.second.Bounded

structure Destination.Bounded (d : Destination) : Prop where
  receiver : d.receiver < 2^256
  rho : d.rho < 2^256
  value : d.value.Bounded

def Witness.Bounded (w : Witness) : Prop :=
  w.ctx.withdrawal < 2^128 ∧ w.dummy < 2 ∧ w.first.Bounded ∧ w.second.Bounded ∧
    w.x.Bounded ∧ w.y.Bounded ∧ w.z.Bounded

private structure Ensures (r : Reader α) (P : α → Prop) : Prop where
  holds : ∀ {raw x rest}, r.run raw = some (x, rest) → P x

private theorem seq {r : Reader (α → β)} {s : Reader α} {p : α → Prop} {q : β → Prop}
    (hs : Ensures s p) (hr : Ensures r (fun f => ∀ x, p x → q (f x))) :
    Ensures (r <*> s) q := by
  constructor
  intro raw x rest h
  simp [Seq.seq, Option.bind_eq_some_iff] at h
  obtain ⟨fn, mid, hf, a, ha, rfl, rfl⟩ := h
  exact hr.holds hf a (hs.holds ha)

private theorem first {r : Reader α} {f : α → β} {p : α → Prop} {q : β → Prop}
    (hr : Ensures r p) (eq : ∀ x, p x → q (f x)) : Ensures (f <$> r) q := by
  constructor
  intro raw x rest h
  simp [Functor.map] at h
  obtain ⟨a, ha, rfl, rfl⟩ := h
  exact eq a (hr.holds ha)

private theorem one {n} : Ensures (word n) (· < n) := by
  constructor
  intro raw x rest h
  cases raw with
  | nil => contradiction
  | cons a xs =>
    simp [word] at h
    obtain ⟨lt, rfl, rfl⟩ := h
    exact lt

private theorem pair : Ensures digest (· < 2^256) := by
  unfold digest
  refine seq one ?_
  refine first one ?_
  intro lo l hi h
  dsimp
  omega

private theorem depth (n : Nat) : Ensures (many digest n) (fun xs => xs.length = n) := by
  induction n with
  | zero =>
    constructor
    intro raw x rest h
    simp [many] at h
    rw [h.1]; rfl
  | succ n ih =>
    rw [many]
    refine seq ih ?_
    refine first pair ?_
    simp

private theorem ctx : Ensures context (fun c => c.withdrawal < 2^128) := by
  unfold context
  refine seq one ?_
  refine seq one ?_
  refine seq one ?_
  refine seq one ?_
  refine seq pair ?_
  refine seq one ?_
  refine first one ?_
  simp

private theorem slotOK : Ensures slot Slot.Bounded := by
  unfold slot
  refine seq one ?_
  refine seq one ?_
  refine first one ?_
  simp [Slot.Bounded] <;> grind

private theorem valueOK : Ensures value Value.Bounded := by
  unfold value
  refine seq slotOK ?_
  refine seq slotOK ?_
  refine first one ?_
  simp [Value.Bounded] <;> grind

private theorem proofOK : Ensures evidence Evidence.Bounded := by
  unfold evidence path
  refine seq (depth 32) ?_
  refine first one ?_
  simp [Evidence.Bounded] <;> grind

private theorem src : Ensures source Source.Bounded := by
  unfold source path
  refine seq proofOK ?_
  refine seq proofOK ?_
  refine seq (depth 32) ?_
  refine seq one ?_
  refine seq valueOK ?_
  refine seq pair ?_
  refine first pair ?_
  intro _ sk _ rho _ value _ pos _ depth _ first _ second
  exact ⟨sk, rho, value, pos, depth, first, second⟩

private theorem dst : Ensures destination Destination.Bounded := by
  unfold destination
  refine seq one ?_
  refine seq valueOK ?_
  refine seq pair ?_
  refine first pair ?_
  intro _ receiver _ rho _ value _ _
  exact ⟨receiver, rho, value⟩

theorem bounded {raw w} (h : decode raw = some w) : w.Bounded := by
  have all : Ensures witness Witness.Bounded := by
    unfold witness
    refine seq dst ?_
    refine seq dst ?_
    refine seq dst ?_
    refine seq src ?_
    refine seq src ?_
    refine seq one ?_
    refine first ctx ?_
    simp [Witness.Bounded] <;> grind
  simp [decode, finish, guard, Option.bind_eq_some_iff] at h
  obtain ⟨_, _, hr, rfl, rfl⟩ := h
  exact all.holds hr

end Wire
namespace Sierra.Slots
open Provisional

theorem pack_eq {s : Wire.Slot} (h : s.Bounded) :
    pack s = Provisional.word ⟨s.origin, s.cutoff⟩ s.amount := by
  have limit : 4294967296 * s.cutoff < 2^128 := by have := h.2.2; omega
  rw [pack, Nat.mod_eq_of_lt limit]
  rfl

theorem encodable_eq {s : Wire.Slot} (h : s.Bounded) :
    encodable s = s.valid := by
  obtain ⟨_, hi, ht⟩ := h
  have limit : 4294967296 * s.cutoff < 2^128 := by omega
  have sum : s.origin + 4294967296 * s.cutoff < 2^128 := by omega
  rw [encodable, Wire.Slot.valid, Nat.div_eq_of_lt limit, Nat.mod_eq_of_lt limit]
  split <;> simp_all

theorem valid_eq {v : Wire.Value} (h : v.Bounded) : valid v = v.valid := by
  rw [valid, encodable_eq h.2.1, encodable_eq h.2.2, Wire.Value.valid]
  apply Bool.eq_iff_iff.mpr
  by_cases z : v.second.amount = 0 <;> simp [z] <;> grind

theorem commitment_eq {v : Wire.Value} (h : v.Bounded) (chain c owner rho) :
    commitment chain c owner rho v = v.cm chain c owner rho := by
  simp only [commitment, pack_eq h.2.1, pack_eq h.2.2, Wire.Value.cm]

theorem path_eq (level pos leaf : Nat) (xs : List Nat) :
    path level pos leaf xs = Merkle.path Hash.node level pos leaf xs := by
  induction xs generalizing level pos leaf with
  | nil => rfl
  | cons sib xs ih =>
    rw [path, Merkle.path, Merkle.ordered]
    split <;> simp only [ih, Function.uncurry_apply_pair]

theorem auth_iff (k a d root : Nat) :
    auth k a d root = true ↔ k = 3 ∨ (a ≠ 0 ∧ d ≠ 0 ∧ root = d) := by
  unfold auth
  split
  · simp_all
  · split <;> simp <;> omega

theorem evidence_eq (c : Context) (a : Entry) :
    evidence c a = a.auth c := by
  apply Bool.eq_iff_iff.mpr
  rw [evidence, auth_iff, path_eq, Entry.auth]
  split <;> simp_all

private theorem join_limb {a b i : Nat} (digit : limb a i = limb b i)
    (hi : a / 2^(32*(i+1)) = b / 2^(32*(i+1))) :
    a / 2^(32*i) = b / 2^(32*i) := by
  rw [Nat.mul_add, Nat.mul_one, Nat.pow_add, ← Nat.div_div_eq_div_mul,
    ← Nat.div_div_eq_div_mul] at hi
  unfold limb at digit
  omega

theorem change_iff {owner receiver : Nat} (ownerBound : owner < 2^256)
    (receiverBound : receiver < 2^256) :
    change owner receiver = true ↔ owner = receiver := by
  simp only [change, Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨h0, h1, h2, h3, h4, h5, h6, h7⟩
    have last : owner / 2^256 = receiver / 2^256 := by
      rw [Nat.div_eq_of_lt ownerBound, Nat.div_eq_of_lt receiverBound]
    simpa using join_limb h0 (join_limb h1 (join_limb h2 (join_limb h3
      (join_limb h4 (join_limb h5 (join_limb h6 (join_limb h7 last)))))))
  · intro eq
    simp [eq]

theorem destinations_eq {d : Wire.Destination} (h : d.Bounded) (sk : Nat) :
    destinations (Hash.owner sk) d = d.lots := by
  have collapse : (if change (Hash.owner sk) d.receiver then Hash.owner sk else d.receiver) =
      d.receiver := by
    split
    · rename_i eq
      exact (change_iff (Hash.owner_bound sk) h.receiver).mp eq
    · rfl
  simp only [destinations, collapse, Wire.Destination.lots, Wire.Slot.lot]

theorem entries_eq (w : Wire.Witness) : entries w = w.entries := by rfl

def notes (w : Wire.Witness) :=
  valid w.first.value && valid w.second.value &&
    valid w.x.value && valid w.y.value && valid w.z.value

theorem notes_eq {w : Wire.Witness} (b : w.Bounded) : notes w = w.notesOK := by
  obtain ⟨_, _, a, b, x, y, z⟩ := b
  rw [notes, valid_eq a.value, valid_eq b.value, valid_eq x.value, valid_eq y.value, valid_eq z.value]
  rfl

def proofs (w : Wire.Witness) := (entries w).all (evidence w.ctx)

theorem proofs_eq (w : Wire.Witness) : proofs w = w.evidenceOK := by
  rw [proofs, entries_eq, Wire.Witness.evidenceOK, funext (evidence_eq w.ctx)]

/-- A current decision tree plus the settlement root gate. The local
    binding hypothesis is needed only for paths that supplied evidence. -/
structure Current (w : Wire.Witness) (current : Nat → Status) : Prop where
  gate : w.ctx.decisions = 0 ∨
    w.ctx.decisions = Merkle.root Hash.node 0 (fun i => code (current i)) 32
  binds : ∀ a ∈ w.entries, a.witnessed = true →
    Merkle.BindsPath Hash.node 0 (fun i => code (current i)) a.slot.origin
      a.proof.code a.proof.siblings

private theorem entry_bounds {w : Wire.Witness} (b : w.Bounded) {a : Entry} (ha : a ∈ w.entries) :
    a.slot.Bounded ∧ a.proof.Bounded := by
  obtain ⟨_, _, l, r, _⟩ := b
  simp only [Wire.Witness.entries, Wire.Source.entries, List.mem_append,
    List.mem_cons, List.not_mem_nil, or_false] at ha
  rcases ha with (rfl | rfl) | (rfl | rfl)
  · exact ⟨l.value.2.1, l.first⟩
  · exact ⟨l.value.2.2, l.second⟩
  · exact ⟨r.value.2.1, r.first⟩
  · exact ⟨r.value.2.2, r.second⟩

private theorem entry_code (a : Entry) (bound : a.proof.code < 4) (used : a.witnessed = true) :
    code a.status = a.proof.code := by
  simp [Entry.witnessed] at used
  unfold Entry.status
  split <;> try split
  all_goals simp only [code]; omega

theorem decision_current {w : Wire.Witness} {current : Nat → Status}
    (b : w.Bounded) (reg : Current w current) (ok : proofs w = true)
    (a : Entry) (ha : a ∈ w.entries) (used : a.witnessed = true) :
    a.status = current a.slot.origin := by
  obtain ⟨slotBound, codeBound, depth⟩ := entry_bounds b ha
  have hc := entry_code a codeBound used
  have valid := List.all_eq_true.mp ok a ((entries_eq w).symm ▸ ha)
  rw [evidence, auth_iff, path_eq] at valid
  have noncarry : a.proof.code ≠ 3 := by simpa [Entry.witnessed] using used
  obtain ⟨_, nz, pathOk⟩ := valid.resolve_left noncarry
  apply decision_binds slotBound.2.1 depth rfl reg.gate nz
  · rw [hc]; exact pathOk
  · rw [hc]; exact reg.binds a ha used

/-- Link the code actually returned for each slot to the registry used by
    the extracted accounting loops. CARRY needs no claim about the leaf. -/
theorem state_eq {w : Wire.Witness} {current : Nat → Status}
    (b : w.Bounded) (reg : Current w current) (ok : proofs w = true)
    (a : Entry) (ha : a ∈ w.entries) :
    stateOf ⟨current, w.ctx.through⟩ (source a) =
      statusBranch a.proof.code w.ctx.through a.slot.cutoff := by
  cases ev : a.witnessed with
  | true =>
    have codeEq := entry_code a (entry_bounds b ha).2.1 ev
    rw [decision_current b reg ok a ha ev] at codeEq
    simp [stateOf, source, ← show a.witnessed = (a.proof.code != 3) from rfl, ev, codeEq]
  | false =>
    simp [Entry.witnessed] at ev
    simp [stateOf, source, ev]


theorem authenticated {w : Wire.Witness} {current : Nat → Status} (chain : Nat)
    (b : w.Bounded) (reg : Current w current) (ok : proofs w = true) :
    Authenticated (w.candidate chain) current := by
  intro k used
  let p := fun a : Entry => a.slot.origin == k.origin && a.witnessed
  change w.positive.any p = true at used
  change ((w.positive.find? p).map Entry.status).getD .pending = current k.origin
  have present : (w.positive.find? p).isSome = true :=
    List.find?_isSome.mpr (List.any_eq_true.mp used)
  cases hx : w.positive.find? p with
  | none => simp [hx] at present
  | some x =>
    have mem : x ∈ w.entries := (List.mem_filter.mp (List.mem_of_find?_eq_some hx)).1
    have found := List.find?_some hx
    simp only [p, Bool.and_eq_true, beq_iff_eq] at found
    obtain ⟨origin, wit⟩ := found
    exact (decision_current b reg ok x mem wit).trans (congrArg current origin)

end Sierra.Slots
end Templar.F1
