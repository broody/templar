import Templar.F1Sierra

/-! F1 conservation after slot construction. The extracted equations use full
    spans including zero padding. The economic model contains positive lots only.
    This assumes sufficient gas, a common input owner, correct destination change
    bits, and authenticated statuses whenever evidence is used. -/
namespace Templar.F1.Sierra
open Provisional

def live (xs : List Lot) := xs.filter (·.amount != 0)
def sources (xs : List Source) := xs.filter (·.amount != 0)
def lots (xs : List Source) := (sources xs).map Source.toLot

/-- Use a decision for the origin if any positive occurrence supplied evidence. -/
def snapshot (r : Registry) (xs : List Source) : Snapshot :=
  ⟨r.status, fun k => (sources xs).any fun x => x.label.origin == k.origin && x.witnessed,
   r.through⟩

def UniqueCutoff (xs : List Source) : Prop :=
  ∀ x ∈ sources xs, ∀ y ∈ sources xs, y.label.origin = x.label.origin → y.label = x.label

def Agree (r : Registry) (xs : List Source) : Prop :=
  ∀ x ∈ sources xs, ∀ y ∈ sources xs, y.label.origin = x.label.origin → stateOf r y = stateOf r x

def number : Class → Nat
  | .active => 0
  | .retire => 2
  | .held => 3

theorem classification (r : Registry) (x : Source) :
    stateOf r x = number (classify x.label r.through
      (if x.witnessed then some (r.status x.label.origin) else none)) := by
  cases ev : x.witnessed <;> cases hs : r.status x.label.origin <;>
    simp [stateOf, statusBranch, code, classify, ev, hs, number]
  split <;> rfl

private theorem projected {r : Registry} {xs : List Source} (u : UniqueCutoff xs)
    (a : Agree r xs) (x : Source) (hx : x ∈ sources xs) :
    stateOf r x = number ((snapshot r xs).kind x.label) := by
  cases ev : (snapshot r xs).evidence x.label with
  | true =>
    have present := ev
    simp [snapshot, List.any_eq_true] at present
    obtain ⟨y, hy, origin, wit⟩ := present
    rw [← a x hx y hy origin, classification, u x hx y hy origin]
    rw [Snapshot.kind, ev, wit]
    rfl
  | false =>
    have miss : x.witnessed = false := by
      cases h : x.witnessed with
      | false => rfl
      | true =>
        have someEv : (snapshot r xs).evidence x.label = true := by
          simp [snapshot, List.any_eq_true]
          exact ⟨x, hx, rfl, h⟩
        simp [someEv] at ev
    rw [classification, Snapshot.kind, ev, miss]
    rfl

private def Fits (r : Registry) (x : Source) (xs : List Source) : Prop :=
  ∀ y ∈ sources xs, y.label.origin = x.label.origin →
    y.label = x.label ∧ stateOf r y = stateOf r x

private def Compatible (k : Label) (xs : List Lot) : Prop :=
  ∀ x ∈ live xs, x.label.origin = k.origin → x.label = k

private theorem src_pos {x : Source} (h : x.amount ≠ 0) (xs : List Source) :
    sources (x :: xs) = x :: sources xs := by simp [sources, h]

private theorem src_pad {x : Source} (h : x.amount = 0) (xs : List Source) :
    sources (x :: xs) = sources xs := by simp [sources, h]

private def Retained (owner state : Nat) (k : Label) (xs : List Lot) : Prop :=
  ∀ x ∈ live xs, x.label.origin = k.origin → state = 3 → x.owner = owner

private theorem same_label {a b : Label} (i : a.origin = b.origin) (t : a.cutoff = b.cutoff) :
    a = b := by cases a; cases b; simp_all

private theorem positive {x : Lot} (h : x.amount ≠ 0) (xs : List Lot) :
    live (x :: xs) = x :: live xs := by simp [live, h]

private theorem padding {x : Lot} (h : x.amount = 0) (xs : List Lot) :
    live (x :: xs) = live xs := by simp [live, h]

private theorem qty_cons (k : Label) (x : Lot) (xs : List Lot) :
    qty k (x :: xs) = (if x.label = k then x.amount else 0) + qty k xs := by simp [qty]

private theorem principal_cons (x : Lot) (xs : List Lot) :
    principal (x :: xs) = x.amount + principal xs := by simp [principal]

private theorem scanIn_spec (r : Registry) (xs : List Source) (acc : Nat) (z : Source) (n : Nat)
    (bd : acc + principal (lots xs) < Hash.prime) :
    scanIn r xs acc z.label.origin z.label.cutoff (stateOf r z) = some n ↔
      Fits r z xs ∧ acc + qty z.label (lots xs) = n := by
  induction xs generalizing acc with
  | nil => simp [scanIn, Fits, lots, sources, qty]
  | cons x xs ih =>
    by_cases h : x.amount = 0
    · have pad : lots (x :: xs) = lots xs := by simp [lots, src_pad h]
      rw [pad] at bd
      simp [scanIn, h, ih acc bd, Fits, pad, src_pad h]
    have pos : lots (x :: xs) = x.toLot :: lots xs := by simp [lots, src_pos h]
    rw [pos, principal_cons] at bd
    by_cases ho : x.label.origin = z.label.origin
    · by_cases ht : x.label.cutoff = z.label.cutoff
      · have eq := same_label ho ht
        have small : acc + x.amount < Hash.prime := by omega
        by_cases agree : stateOf r x = stateOf r z
        · simp [scanIn, h, eq, agree, Nat.mod_eq_of_lt small, ih (acc + x.amount) (by omega),
            Fits, pos, src_pos h, qty_cons, Nat.add_assoc]
        · simp [scanIn, h, eq, agree, Fits, src_pos h]
      · have ne : x.label ≠ z.label := fun e => ht (congrArg Label.cutoff e)
        simp [scanIn, h, ho, ht, Fits, src_pos h, ne]
    · have ne : x.label ≠ z.label := fun e => ho (congrArg Label.origin e)
      simp [scanIn, h, ho, ih acc (by omega), Fits, pos, src_pos h, qty_cons, ne]

private theorem scanOut_spec (owner : Nat) (xs : List Lot) (acc : Nat) (k : Label) (state n : Nat)
    (bd : acc + principal (live xs) < Hash.prime) :
    scanOut owner xs acc k.origin k.cutoff state = some n ↔
      Compatible k xs ∧ Retained owner state k xs ∧ acc + qty k (live xs) = n := by
  induction xs generalizing acc with
  | nil => simp [scanOut, Compatible, Retained, live, qty]
  | cons x xs ih =>
    by_cases h : x.amount = 0
    · rw [padding h] at bd
      simp [scanOut, h, ih acc bd, Compatible, Retained, padding h]
    rw [positive h, principal_cons] at bd
    by_cases ho : x.label.origin = k.origin
    · by_cases ht : x.label.cutoff = k.cutoff
      · have eq := same_label ho ht
        have small : acc + x.amount < Hash.prime := by omega
        have rest := ih (acc + x.amount) (by omega)
        by_cases held : state = 3
        · subst state
          by_cases own : x.owner = owner <;>
            simp [scanOut, h, eq, own, Nat.mod_eq_of_lt small, rest,
              Compatible, Retained, positive h, qty_cons, Nat.add_assoc]
        · simp [scanOut, h, eq, held, Nat.mod_eq_of_lt small, rest,
            Compatible, Retained, positive h, qty_cons, Nat.add_assoc]
      · have ne : x.label ≠ k := fun e => ht (congrArg Label.cutoff e)
        simp [scanOut, h, ho, ht, Compatible, positive h, ne]
    · have ne : x.label ≠ k := fun e => ho (congrArg Label.origin e)
      simp [scanOut, h, ho, ih acc (by omega), Compatible, Retained, positive h, qty_cons, ne]

private theorem findOrigin_spec (xs : List Source) (found : Bool) (origin : Nat) :
    findOrigin xs found origin = some true ↔
      found = true ∨ ∃ x ∈ sources xs, x.label.origin = origin := by
  induction xs generalizing found with
  | nil => simp [findOrigin, sources]
  | cons x xs ih =>
    by_cases h : x.amount = 0
    · simp [findOrigin, h, src_pad h, ih]
    by_cases ho : x.label.origin = origin <;> simp [findOrigin, h, ho, src_pos h, ih]

private theorem outputs_spec (xs : List Lot) (src : List Source) :
    checkOutputs xs src = true ↔
      ∀ y ∈ live xs, ∃ x ∈ sources src, x.label.origin = y.label.origin := by
  induction xs with
  | nil => simp [checkOutputs, live]
  | cons y xs ih =>
    by_cases h : y.amount = 0
    · simp [checkOutputs, h, padding h, ih]
    have step (a : Option Bool) (b : Bool) :
        (match a with
          | none => false
          | some p => if p then b else false) = true ↔ a = some true ∧ b = true := by
      cases a with
      | none => simp
      | some p => cases p <;> simp
    rw [checkOutputs, ite_eq_right h]
    refine (step (findOrigin src false y.label.origin) (checkOutputs xs src)).trans ?_
    rw [findOrigin_spec, ih, positive h]
    simp

private def Rule (r : Registry) (owner : Nat) (src : List Source) (dst : List Lot)
    (x : Source) : Prop :=
  Fits r x src ∧ Compatible x.label dst ∧ Retained owner (stateOf r x) x.label dst ∧
    qty x.label (live dst) = if stateOf r x = 2 then 0 else qty x.label (lots src)

private theorem step_iff (a b : Option Nat) (state : Nat) (rest : Bool) :
    (match a with
    | none => false
    | some prior =>
      match b with
      | none => false
      | some post =>
        if state = 2 then
          if post = 0 then rest else false
        else
          if prior = post then rest else false) = true ↔
    (∃ i j, a = some i ∧ b = some j ∧ j = if state = 2 then 0 else i) ∧ rest = true := by
  cases a <;> cases b <;> simp
  split <;> simp [eq_comm]

private theorem inputs_spec (r : Registry) (owner : Nat) (xs src : List Source) (dst : List Lot)
    (hi : principal (lots src) < Hash.prime) (ho : principal (live dst) < Hash.prime) :
    checkInputs r owner xs src dst = true ↔ ∀ x ∈ sources xs, Rule r owner src dst x := by
  induction xs with
  | nil => simp [checkInputs, sources]
  | cons x xs ih =>
    by_cases h : x.amount = 0
    · simp [checkInputs, h, src_pad h, ih]
    have hin := fun n => scanIn_spec r src 0 x n (by omega)
    have hout := fun n => scanOut_spec owner dst 0 x.label (stateOf r x) n (by omega)
    rw [checkInputs, ite_eq_right h]
    refine (step_iff (scanIn r src 0 x.label.origin x.label.cutoff (stateOf r x))
      (scanOut owner dst 0 x.label.origin x.label.cutoff (stateOf r x))
      (stateOf r x) (checkInputs r owner xs src dst)).trans ?_
    rw [ih, src_pos h, List.forall_mem_cons]
    simp only [hin, hout, Nat.zero_add]
    apply and_congr_left'
    constructor
    · rintro ⟨i, j, ⟨u, rfl⟩, ⟨v, w, rfl⟩, eq⟩
      exact ⟨u, v, w, eq⟩
    · rintro ⟨u, v, w, eq⟩
      exact ⟨_, _, ⟨u, rfl⟩, ⟨v, w, rfl⟩, eq⟩

private theorem qty_pos (k : Label) (xs : List Lot) :
    0 < qty k (live xs) ↔ ∃ x ∈ live xs, x.label = k := by
  induction xs with
  | nil => simp [live, qty]
  | cons x xs ih =>
    by_cases h : x.amount = 0
    · rwa [padding h]
    by_cases eq : x.label = k
    · simp [positive h, qty_cons, eq]
      omega
    · simp [positive h, qty_cons, eq, ih]

/-- Inputs at the boundary of the compiled balance check. The first two
    totals are per note. Produced sums the three output totals. -/
structure Frame where
  owner : Nat
  src : List Source
  dst : List Lot
  left : Nat
  right : Nat
  produced : Nat
  withdrawal : Nat

def Frame.spend (f : Frame) : Provisional.Spend :=
  ⟨f.owner, lots f.src, live f.dst, f.left + f.right - principal (lots f.src),
   f.produced - principal (live f.dst), f.withdrawal⟩

def Frame.passes (f : Frame) (r : Registry) :=
  gate r f.owner f.src f.dst f.left f.right (f.produced + f.withdrawal)

/-- Obligations on the projection before the compiled gate. No conservation,
    uniqueness, or decision condition is assumed here. -/
structure Valid (f : Frame) : Prop where
  same : ∀ x ∈ lots f.src, x.owner = f.owner
  coverIn : principal (lots f.src) ≤ f.left + f.right
  coverOut : principal (live f.dst) ≤ f.produced
  boundIn : f.left + f.right < Hash.prime
  boundOut : f.produced + f.withdrawal < Hash.prime

theorem valid_of_widths {f : Frame}
    (same : ∀ x ∈ lots f.src, x.owner = f.owner)
    (hi : principal (lots f.src) ≤ f.left + f.right)
    (ho : principal (live f.dst) ≤ f.produced)
    (l : f.left < 2^128) (r : f.right < 2^128)
    (outs : f.produced ≤ 3 * (2^128 - 1)) (w : f.withdrawal < 2^128) : Valid f := by
  have := sums_exact
  exact ⟨same, hi, ho, by omega, by omega⟩

private theorem lots_eq (xs : List Source) : lots xs = live (xs.map Source.toLot) := by
  simp [lots, sources, live, List.filter_map, Function.comp_def]

private theorem supported {f : Frame} {r : Snapshot} (ok : Accepted r f.spend)
    (y : Lot) (hy : y ∈ live f.dst) : ∃ x ∈ lots f.src, x.label = y.label := by
  have pos := (qty_pos y.label f.dst).mpr ⟨y, hy, rfl⟩
  have eq := ok.labels y.label
  simp only [Frame.spend] at eq
  rw [eq] at pos
  split at pos
  · omega
  · rw [lots_eq] at pos ⊢
    exact (qty_pos y.label _).mp pos

private theorem sealed {r : Registry} {xs : List Source} (u : UniqueCutoff xs)
    (a : Agree r xs) (x : Source) (hx : x ∈ sources xs) :
    stateOf r x = 2 ↔ (snapshot r xs).kind x.label = .retire := by
  rw [projected u a x hx]
  cases (snapshot r xs).kind x.label <;> decide

private theorem carry {r : Registry} {xs : List Source} (u : UniqueCutoff xs)
    (a : Agree r xs) (x : Source) (hx : x ∈ sources xs) :
    stateOf r x = 3 ↔ (snapshot r xs).kind x.label = .held := by
  rw [projected u a x hx]
  cases (snapshot r xs).kind x.label <;> decide

/-- Both per-origin checks on the model side are consequences of success.
    Different evidence codes may agree on the effective state. -/
theorem gate_iff {f : Frame} (r : Registry) (v : Valid f) :
    f.passes r = true ↔
      Accepted (snapshot r f.src) f.spend ∧ UniqueCutoff f.src ∧ Agree r f.src := by
  have hi := v.coverIn
  have ho := v.coverOut
  have bi := v.boundIn
  have bo := v.boundOut
  have spec : f.passes r = true ↔ f.produced + f.withdrawal = f.left + f.right ∧
      (∀ x ∈ sources f.src, Rule r f.owner f.src f.dst x) ∧
      ∀ y ∈ live f.dst, ∃ x ∈ sources f.src, x.label.origin = y.label.origin := by
    simp [Frame.passes, gate, Nat.mod_eq_of_lt bi, Nat.mod_eq_of_lt bo,
      inputs_spec r f.owner f.src f.src f.dst (by omega) (by omega), outputs_spec]
  rw [spec]
  constructor
  · rintro ⟨balance, ins, outs⟩
    have u : UniqueCutoff f.src := fun x hx y hy eq => ((ins x hx).1 y hy eq).1
    have a : Agree r f.src := fun x hx y hy eq => ((ins x hx).1 y hy eq).2
    have noNew (y) (hy : y ∈ live f.dst) : ∃ x ∈ sources f.src, x.label = y.label := by
      obtain ⟨x, hx, origin⟩ := outs y hy
      exact ⟨x, hx, ((ins x hx).2.1 y hy origin.symm).symm⟩
    refine ⟨⟨v.same, all_labels ?_ ?_, ?_, ?_⟩, u, a⟩
    · intro z hz
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hz
      have eq := (ins x hx).2.2.2
      simpa only [sealed u a x hx, Frame.spend] using eq
    · intro y hy
      obtain ⟨x, hx, eq⟩ := noNew y hy
      exact ⟨x.toLot, List.mem_map.mpr ⟨x, hx, rfl⟩, eq⟩
    · intro y hy held
      obtain ⟨x, hx, eq⟩ := noNew y hy
      exact (ins x hx).2.2.1 y hy (by rw [eq]) ((carry u a x hx).mpr (eq.symm ▸ held))
    · simp only [Frame.spend]
      omega
  · rintro ⟨ok, u, a⟩
    refine ⟨?_, ?_, ?_⟩
    · have total := ok.total
      simp only [Frame.spend] at total
      omega
    · intro x hx
      have out : Compatible x.label f.dst := by
        intro y hy origin
        obtain ⟨z, hz, eq⟩ := supported ok y hy
        obtain ⟨w, hw, rfl⟩ := List.mem_map.mp hz
        exact eq.symm.trans (u x hx w hw (by rw [eq, origin]))
      refine ⟨fun y hy e => ⟨u x hx y hy e, a x hx y hy e⟩, out, ?_, ?_⟩
      · intro y hy origin held
        exact ok.held y hy (by rw [out y hy origin]; exact (carry u a x hx).mp held)
      · simpa only [sealed u a x hx, Frame.spend] using ok.labels x.label
    · intro y hy
      obtain ⟨z, hz, eq⟩ := supported ok y hy
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hz
      exact ⟨x, hx, congrArg Label.origin eq⟩

/-- The executable model has already checked uniqueness and agreement during decoding.
    The public binding words do not participate in its accounting predicate. -/
theorem gate_iff_check {f : Frame} (r : Registry) (v : Valid f) (pub : Public) :
    f.passes r = true ↔
      check ⟨pub, snapshot r f.src, f.spend, f.left + f.right, f.produced⟩ = true ∧
      UniqueCutoff f.src ∧ Agree r f.src := by
  rw [gate_iff r v]
  apply and_congr_left'
  constructor
  · intro ok
    have total := ok.total
    have hi := v.coverIn
    have ho := v.coverOut
    simp only [Frame.spend] at total
    simp [check, List.all_eq_true, List.any_eq_true]
    refine ⟨⟨?_, fun x hx => ⟨ok.sameOwner x hx, ok.labels x.label⟩⟩, ?_⟩
    · simp [Frame.spend, hi, ho, Nat.sub_add_cancel hi, Nat.sub_add_cancel ho] at total ⊢
      exact total
    · intro y hy
      refine ⟨supported ok y hy, ?_⟩
      by_cases h : (snapshot r f.src).kind y.label = .held
      · exact Or.inr (ok.held y hy h)
      · exact Or.inl h
  · exact fun h => checked h

theorem gate_exit {r : Registry} {f : Frame} (v : Valid f) (h : f.passes r = true) :
    f.withdrawal ≤ f.spend.finalIn + principal (retired (snapshot r f.src) (lots f.src)) :=
  final_only_exit ((gate_iff r v).mp h).1

theorem gate_retains_flag {r : Registry} {f : Frame} {k : Label}
    (v : Valid f) (h : f.passes r = true) (flag : r.status k.origin = .flagged) (who : Nat) :
    owned k who (live f.dst) = owned k who (lots f.src) :=
  held_owner ((gate_iff r v).mp h).1 (flagged_held (r := snapshot r f.src) flag) who

end Templar.F1.Sierra
