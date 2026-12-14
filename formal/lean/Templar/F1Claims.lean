import Templar.F1Routing

/-! Private accounting for a fixed F1 pool. Claims are indexed by *position*.
    An opaque deposit need not have an opening. Its ghost receiver is arbitrary
    until constrained by a real opening, and is never inferred from the funder. -/
namespace Templar.F1.Lifetime
open Provisional Settlement
attribute [local irreducible] Hash.owner Hash.inner Hash.note Hash.node Hash.nullifier Hash.nk

structure Claim where
  inner : Nat
  receiver : Nat
  value : Wire.Value

def Claim.cm (q : Claim) (cfg : Config) :=
  let pack (s : Wire.Slot) := word ⟨s.origin, s.cutoff⟩ s.amount
  let labels := Hash.node 101 (pack q.value.first) (pack q.value.second)
  Hash.note cfg.chain cfg.pool cfg.token q.value.total (Hash.node 100 q.inner labels)

def Claim.lots (q : Claim) : List Lot :=
  [q.value.first.lot q.receiver, q.value.second.lot q.receiver].filter (·.amount != 0)

def source (n : Wire.Source) : Claim :=
  ⟨Hash.inner (Hash.owner n.sk) n.rho, Hash.owner n.sk, n.value⟩

def dest (n : Wire.Destination) : Claim :=
  ⟨Hash.inner n.receiver n.rho, n.receiver, n.value⟩

def deposit (inner receiver amount : Nat) (k : Label) : Claim :=
  ⟨inner, receiver, ⟨amount, ⟨amount,k.origin,k.cutoff⟩, ⟨0,0,0⟩⟩⟩

theorem deposit_lots {amount} (pos : 0 < amount) (inner receiver k) :
    (deposit inner receiver amount k).lots = [⟨k,receiver,amount⟩] := by
  simp [Claim.lots, deposit, Wire.Slot.lot, Nat.ne_of_gt pos]

inductive Cell where
  | live (note : Claim)
  | consumed (sk : Nat)

abbrev Book := List Cell

def matchesCell (cfg : Config) (used : List Nat) (i cm : Nat) : Cell → Prop
  | .live q => q.cm cfg = cm
  | .consumed sk => Hash.nullifier sk cm i ∈ used

structure Covers (cfg : Config) (b : Book) (notes used : List Nat) : Prop where
  size : b.length = notes.length
  atPos : ∀ i cm, notes[i]? = some cm → ∃ c, b[i]? = some c ∧ matchesCell cfg used i cm c

variable {cfg : Config} {b : Book} {notes used : List Nat}

theorem Covers.extend (h : Covers cfg b notes used) (q : Claim) :
    Covers cfg (b ++ [.live q]) (notes ++ [q.cm cfg]) used := by
  refine ⟨by simp [h.size], ?_⟩
  intro i cm hi
  by_cases lt : i < notes.length
  · rw [List.getElem?_append_left lt] at hi
    rw [List.getElem?_append_left (h.size ▸ lt : i < b.length)]
    exact h.atPos i cm hi
  · have bound := (List.getElem?_eq_some_iff.mp hi).1
    simp at bound
    have eq : i = notes.length := by omega
    subst i
    simp at hi
    exact ⟨.live q, by rw [← h.size]; simp, hi⟩

theorem Covers.more (h : Covers cfg b notes used) (nf : Nat) :
    Covers cfg b notes (nf :: used) := by
  refine ⟨h.size, ?_⟩
  intro i cm hi
  obtain ⟨c, atCell, ok⟩ := h.atPos i cm hi
  refine ⟨c, atCell, ?_⟩
  cases c with
  | live => exact ok
  | consumed => exact List.mem_cons_of_mem _ ok

def debit (b : Book) (n : Wire.Source) := b.set n.position (.consumed n.sk)

theorem Covers.debit (h : Covers cfg b notes used) {n : Wire.Source} {cm}
    (mem : notes[n.position]? = some cm) (marked : Hash.nullifier n.sk cm n.position ∈ used) :
    Covers cfg (Lifetime.debit b n) notes used := by
  refine ⟨by simp [Lifetime.debit, h.size], ?_⟩
  intro i x hi
  by_cases eq : n.position = i
  · subst i
    have lt := (List.getElem?_eq_some_iff.mp mem).1
    have same := Option.some.inj (mem.symm.trans hi)
    subst x
    exact ⟨.consumed n.sk, by simp [Lifetime.debit, h.size, lt], marked⟩
  · simpa [Lifetime.debit, List.getElem?_set, eq] using h.atPos i x hi

/-- Only compared openings of an actual commitment at the supplied position.
    A consumed position binds the nullifier key to its earlier redemption.
    The second input may be compared with the first in the same transaction. -/
def Opening (cfg : Config) (b : Book) (n : Wire.Source) : Prop :=
  ∀ c, b[n.position]? = some c → match c with
    | .live q => q.cm cfg = (source n).cm cfg →
        q.inner = (source n).inner ∧ q.value = n.value ∧ q.receiver = Hash.owner n.sk
    | .consumed sk => Hash.nk sk = Hash.nk n.sk

theorem Covers.unspent (h : Covers cfg b notes used) {n : Wire.Source}
    (mem : notes[n.position]? = some ((source n).cm cfg))
    (fresh : Hash.nullifier n.sk ((source n).cm cfg) n.position ∉ used)
    (bind : Opening cfg b n) : b[n.position]? = some (.live (source n)) := by
  obtain ⟨c, atCell, ok⟩ := h.atPos _ _ mem
  have key := bind c atCell
  cases c with
  | live q =>
    obtain ⟨inner, value, receiver⟩ := key ok
    have eq : q = source n := by cases q; simp_all [source]
    exact eq ▸ atCell
  | consumed sk =>
    change Hash.nullifier sk ((source n).cm cfg) n.position ∈ used at ok
    rw [Hash.same_nullifier key] at ok
    exact False.elim (fresh ok)

def afterInputs (b : Book) (w : Wire.Witness) :=
  let first := debit b w.first
  if w.dummy = 1 then first else debit first w.second

def publish (b : Book) (w : Wire.Witness) : Book :=
  afterInputs b w ++ [.live (dest w.x), .live (dest w.y), .live (dest w.z)]

structure Binds (cfg : Config) (b : Book) (w : Wire.Witness) : Prop where
  first : Opening cfg b w.first
  second : w.dummy ≠ 1 → Opening cfg b w.second
  pair : w.dummy ≠ 1 → (source w.first).cm cfg = (source w.second).cm cfg →
    Hash.nk w.first.sk = Hash.nk w.second.sk

structure Inputs (b : Book) (w : Wire.Witness) : Prop where
  first : b[w.first.position]? = some (.live (source w.first))
  second : w.dummy ≠ 1 →
    (debit b w.first)[w.second.position]? = some (.live (source w.second))
  dummy : w.dummy = 1 → w.second.value.total = 0 ∧ (source w.second).lots = []

theorem dummy_empty {w : Wire.Witness} {chain raw}
    (ok : run chain raw = some (w.candidate chain)) (dec : Wire.decode raw = some w)
    (dum : w.dummy = 1) : w.second.value.total = 0 ∧ (source w.second).lots = [] := by
  simp only [run, decode, dec, Option.bind_some, validate] at ok
  split at ok
  · rename_i good
    simp only [Wire.Witness.notesOK, Wire.Witness.openings, Wire.Value.valid, dum,
      ite_true, Bool.and_eq_true, decide_eq_true_eq] at good
    have zero : w.second.value.total = 0 := by grind
    have a : w.second.value.first.amount = 0 := by omega
    have b : w.second.value.second.amount = 0 := by omega
    exact ⟨zero, by simp [source, Claim.lots, Wire.Slot.lot, a, b]⟩
  · contradiction


theorem Covers.spend {s : Settlement.State} {t p raw w}
    (h : Covers cfg b s.tree.notes s.used) (ok : Settled s t p raw w)
    (ctx : p.chain = cfg.chain ∧ p.ctx.pool = cfg.pool ∧ p.ctx.token = cfg.token)
    (bind : Binds cfg b w) :
    Inputs b w ∧ Covers cfg (publish b w) (commit s t p).tree.notes (commit s t p).used := by
  have context : w.ctx = p.ctx := congrArg Public.ctx ok.public_eq
  have cm (n : Wire.Source) : n.cm p.chain w.ctx = (source n).cm cfg := by
    simp only [Wire.Source.cm, Wire.Value.cm, ctx.1, context, ctx.2.1, ctx.2.2, Claim.cm, source]
  have first := ok.member (.inl rfl)
  rw [cm] at first
  have nf0 : Hash.nullifier w.first.sk ((source w.first).cm cfg) w.first.position = p.nf0 := by
    rw [← cm]; exact congrArg Public.nf0 ok.public_eq
  have nf1 : Hash.nullifier w.second.sk ((source w.second).cm cfg) w.second.position = p.nf1 := by
    rw [← cm]; exact congrArg Public.nf1 ok.public_eq
  have second (real : w.dummy ≠ 1) := ok.member (.inr ⟨real, rfl⟩)
  have both : Inputs b w := by
    refine ⟨h.unspent first (by rw [nf0]; exact ok.fresh.2.2.2.1) bind.first, ?_, ?_⟩
    · intro real
      have diff := ok.distinct_positions real (by rw [cm, cm]; exact bind.pair real)
      have found := second real
      rw [cm] at found
      rw [Lifetime.debit, List.getElem?_set_ne diff]
      exact h.unspent found (by rw [nf1]; exact ok.fresh.2.2.2.2) (bind.second real)
    · apply dummy_empty ok.run
      rw [← Sierra.WitnessIO.decode_eq]
      exact ok.decoded
  have hs : Covers cfg (afterInputs b w) s.tree.notes (commit s t p).used := by
    have one := ((h.more p.nf0).more p.nf1).debit (n := w.first) first (by simp [nf0])
    unfold afterInputs
    split
    · exact one
    · rename_i real
      exact one.debit (cm := (source w.second).cm cfg) (by rw [← cm]; exact second real) (by simp [nf1])
  have pubs : [p.x.cm, p.y.cm, p.z.cm] =
      [(dest w.x).cm cfg, (dest w.y).cm cfg, (dest w.z).cm cfg] := by
    have eq (d : Wire.Destination) :
        d.value.cm p.chain w.ctx d.receiver d.rho = (dest d).cm cfg := by
      simp only [Wire.Value.cm, context, ctx.1, ctx.2.1, ctx.2.2, Claim.cm, dest]
    rw [← congrArg Public.x ok.public_eq, ← congrArg Public.y ok.public_eq,
        ← congrArg Public.z ok.public_eq]
    simp only [Wire.Witness.publicData, eq]
  refine ⟨both, ?_⟩
  have tree : (commit s t p).tree.notes = s.tree.notes ++ [p.x.cm, p.y.cm, p.z.cm] :=
    (publish_stamps _ _ _).1
  rw [tree, pubs]
  simpa only [publish, List.append_assoc, List.cons_append, List.nil_append] using
    (((hs.extend (dest w.x)).extend (dest w.y)).extend (dest w.z))

def cellCost (f : Claim → Nat) : Cell → Nat
  | .live q => f q
  | .consumed _ => 0

def tally (f : Claim → Nat) (b : Book) := (b.map (cellCost f)).sum

def amount (q : Claim) := q.value.total

theorem tally_add (f : Claim → Nat) (b : Book) (q : Claim) :
    tally f (b ++ [.live q]) = tally f b + f q := by simp [tally, cellCost]

private theorem remove_cost (f : Claim → Nat) (sk : Nat) {i : Nat} {q}
    (hit : b[i]? = some (.live q)) :
    tally f (b.set i (.consumed sk)) + f q = tally f b := by
  induction b generalizing i with
  | nil => simp at hit
  | cons c cs ih =>
    cases i with
    | zero =>
      simp at hit
      subst c
      simp [tally, cellCost, Nat.add_comm]
    | succ i =>
      have sub := ih (i := i) (by simpa using hit)
      simpa [tally, Nat.add_assoc] using congrArg (cellCost f c + ·) sub

theorem Inputs.balance {w : Wire.Witness} (ok : Inputs b w) (f : Claim → Nat)
    (zero : w.dummy = 1 → f (source w.second) = 0) :
    tally f (publish b w) + (f (source w.first) + f (source w.second)) =
      tally f b + (f (dest w.x) + f (dest w.y) + f (dest w.z)) := by
  have one : tally f (debit b w.first) + f (source w.first) = tally f b :=
    remove_cost f _ ok.first
  have rest : tally f (afterInputs b w) + f (source w.second) = tally f (debit b w.first) := by
    unfold afterInputs
    split
    · rename_i dum; simp [zero dum]
    · rename_i real; exact remove_cost f _ (ok.second real)
  have add : tally f (publish b w) = tally f (afterInputs b w) +
      (f (dest w.x) + f (dest w.y) + f (dest w.z)) := by simp [publish, tally, cellCost, Nat.add_assoc]
  omega

theorem Inputs.lots {w : Wire.Witness} (ok : Inputs b w) (chain)
    (m : List Lot → Nat) (zero : m [] = 0) (add : ∀ a b, m (a ++ b) = m a + m b) :
    let d := (w.candidate chain).spend
    tally (m ∘ Claim.lots) (publish b w) + m d.inputs =
      tally (m ∘ Claim.lots) b + m d.outputs := by
  have h := ok.balance (m ∘ Claim.lots) (fun dum => by simp [(ok.dummy dum).2, zero])
  have inp : (w.candidate chain).spend.inputs =
      (source w.first).lots ++ (source w.second).lots := by
    simp only [Wire.Witness.candidate, Wire.Witness.positive, Wire.Witness.entries,
      List.filter_append, List.map_append]
    have eq (a : Wire.Source) :
        (a.entries.filter (·.slot.amount != 0)).map Entry.lot = (source a).lots := by
      simp only [Wire.Source.entries, source, Claim.lots, List.filter_cons, List.filter_nil,
        Wire.Slot.lot]
      split <;> split <;> rfl
    rw [eq, eq]
  have out : (w.candidate chain).spend.outputs =
      (dest w.x).lots ++ (dest w.y).lots ++ (dest w.z).lots := by
    simp only [Wire.Witness.candidate, List.filter_append, Claim.lots, dest, Wire.Destination.lots]
  dsimp only
  rw [inp, out, add, add, add]
  exact h

end Templar.F1.Lifetime
