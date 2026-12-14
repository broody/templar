import Templar.F1Settlement

/-! Row semantics of tree.cairo and the F1 decision map. A memory is a
    sequence of levels, starting at the current loop level. A two-path
    insertion carries adjacent indices until they merge. -/
namespace Templar.F1.Storage
open Merkle Settlement Sierra
attribute [local irreducible] Hash.node

structure Cell where
  nodes : Row
  frontier : Nat

abbrev Memory := Nat → Cell
def rest (m : Memory) : Memory := fun i => m (i+1)
def cons (c : Cell) (m : Memory) : Memory
  | 0 => c
  | i+1 => m i

def blank : Memory := fun _ => ⟨fun _ => 0, 0⟩

def zero : Nat → Nat
  | 0 => 0
  | l+1 => let z := zero l; Hash.node l z z

def read (l : Nat) (c : Cell) (i : Nat) : Nat :=
  if c.nodes i = 0 then zero l else c.nodes i

def Cell.Fits (c : Cell) (all : Bool) (l a : Nat) (row : Row) : Prop :=
  if all then ∀ i, read l c i = row i
  else a % 2 = 1 → c.frontier = row (a-1)

def Fits (all : Bool) (n : Nat) : Nat → Nat → Nat → Row → Memory → Prop
  | 0, l, span, row, m => all = true → (m 0).Fits true l (n/span) row
  | h+1, l, span, row, m => (m 0).Fits all l (n/span) row ∧
      Fits all n h (l+1) (span*2) (parents Hash.node l row) (rest m)

theorem blank_fits (all h l span) :
    Fits all 0 h l span (fun _ => zero l) blank := by
  induction h generalizing l span with
  | zero => simp [Fits, Cell.Fits, read, blank]
  | succ h ih =>
    refine ⟨?_, ih (l+1) (span*2)⟩
    cases all <;> simp [Cell.Fits, blank, read]

/-- Two identical endpoints denote a single path. -/
structure Patch where
  a : Nat
  b : Nat
  x : Nat
  y : Nat

def Patch.write (p : Patch) (c : Cell) : Cell :=
  { c with nodes := fun i => if i = p.a then p.x else if i = p.b then p.y else c.nodes i }

def complete (i span count : Nat) := decide ((i+1)*span ≤ count)

def Patch.update (p : Patch) (all : Bool) (span count : Nat) (c : Cell) : Cell :=
  if all then p.write c else
  if p.a % 2 = 0 then
    if complete p.a span count then {c with frontier := p.x} else c
  else if p.a ≠ p.b ∧ complete p.b span count then {c with frontier := p.y} else c

/-- Only full-node storage interprets a zero word as an empty subtree.
    This diagnostic is a premise for note storage, not an extra Cairo guard. -/
def Patch.readable (p : Patch) (all : Bool) (l : Nat) : Bool :=
  !all || ((p.x != 0 || zero l == 0) && (p.y != 0 || zero l == 0))

structure Changes (old new : Row) (p : Patch) : Prop where
  x : new p.a = p.x
  y : new p.b = p.y
  other : ∀ i, i ≠ p.a → i ≠ p.b → old i = new i

theorem write_fits {c l a old new p} (before : Cell.Fits c true l a old)
    (delta : Changes old new p) (ok : p.readable true l = true) (b) :
    (p.write c).Fits true l b new := by
  simp only [Cell.Fits, ite_true] at before ⊢
  simp [Patch.readable] at ok
  intro i
  by_cases left : i = p.a
  · subst i
    simp [read, Patch.write, delta.x]
    grind
  by_cases right : i = p.b
  · subst i
    simp [read, Patch.write, delta.y, left]
    grind
  rw [← delta.other i left right, ← before i]
  simp [read, Patch.write, left, right]

theorem update_fits {c l n span count old new p all}
    (before : Cell.Fits c all l (n/span) old)
    (delta : Changes old new p) (ok : p.readable all l = true)
    (sp : 0 < span) (a : p.a = n/span) (ab : p.a ≤ p.b) (adj : p.b ≤ p.a+1)
    (lo : p.b ≤ count/span) (hi : count/span ≤ p.b+1) :
    (p.update all span count c).Fits all l (count/span) new := by
  cases all
  case true => exact write_fits before delta ok _
  case false =>
    have full (i) : complete i span count = true ↔ i+1 ≤ count/span := by
      simp only [complete, decide_eq_true_eq, Nat.le_div_iff_mul_le sp]
    simp only [Cell.Fits, Bool.false_eq_true, ite_false] at before ⊢
    intro odd
    have same : count/span = p.a ∨ count/span = p.a + 1 ∨ count/span = p.a + 2 := by omega
    rcases same with eq | eq | eq
    · have prev := before (by omega)
      have h := delta.other (count/span - 1) (by omega) (by omega)
      simp only [Patch.update, Bool.false_eq_true, ite_false, full]
      have ha : ¬ (p.a+1 ≤ count/span) := by omega
      have hb : ¬ (p.b+1 ≤ count/span) := by omega
      rw [← h]
      simp only [ha, hb, and_false, ite_false, ite_self]
      rw [eq, a, prev]
    · have even : p.a % 2 = 0 := by omega
      have hit : complete p.a span count = true := (full _).mpr (by omega)
      simp [Patch.update, even, hit, eq, delta.x]
    · have right : p.a % 2 ≠ 0 := by omega
      have hit : complete p.b span count = true := (full _).mpr (by omega)
      have ne : p.a ≠ p.b := by omega
      have index : count/span - 1 = p.b := by omega
      simp [Patch.update, right, ne, hit, index, delta.y]

def Patch.rise (p : Patch) (all : Bool) (l : Nat) (c : Cell) : Patch :=
  let left := if all then read l c (p.a-1) else c.frontier
  let x := if p.a % 2 = 0 then
      Hash.node l p.x (if p.a = p.b then zero l else p.y)
    else Hash.node l left p.x
  let y := if p.a / 2 = p.b / 2 then x else Hash.node l p.y (zero l)
  ⟨p.a/2, p.b/2, x, y⟩

theorem parent_other {old new p} (d : Changes old new p) (l i : Nat)
    (a : i ≠ p.a/2) (b : i ≠ p.b/2) :
    parents Hash.node l old i = parents Hash.node l new i := by
  simp only [parents, children, d.other (2*i) (by omega) (by omega),
    d.other (2*i+1) (by omega) (by omega)]

theorem rise_changes {old new p all l c} (d : Changes old new p)
    (ab : p.a ≤ p.b) (adj : p.b ≤ p.a+1) (pad : ∀ i, p.b < i → new i = zero l)
    (before : Cell.Fits c all l p.a old) :
    Changes (parents Hash.node l old) (parents Hash.node l new) (p.rise all l c) := by
  have left : parents Hash.node l new (p.a/2) = (p.rise all l c).x := by
    by_cases even : p.a % 2 = 0
    · have index : 2*(p.a/2) = p.a := by omega
      simp only [parents, children, index, Patch.rise, even, ite_true, Function.uncurry, d.x]
      by_cases same : p.a = p.b
      · rw [ite_eq_left same, pad _ (by omega)]
      · rw [ite_eq_right same, show p.a+1 = p.b by omega, d.y]
    · have index : 2*(p.a/2) = p.a-1 := by omega
      have right : p.a-1+1 = p.a := by omega
      simp only [parents, children, right, index, Function.uncurry, Patch.rise, even,
        ite_false, d.x, ← d.other (p.a-1) (by omega) (by omega)]
      cases all
      · simp only [Bool.false_eq_true, ite_false, before (by omega)]
      · simp only [ite_true, before (p.a-1)]
  refine ⟨left, ?_, fun i => parent_other d l i⟩
  change parents Hash.node l new (p.b/2) = _
  by_cases eq : p.a/2 = p.b/2
  · rw [← eq, left]
    simp [Patch.rise, eq]
  · have index : 2*(p.b/2) = p.b := by omega
    simp only [parents, children, index, Function.uncurry, d.y, pad (p.b+1) (by omega),
      Patch.rise, eq, ite_false]

structure Result where
  mem : Memory
  value : Nat
  ok : Bool

def climb (all : Bool) (count : Nat) : Nat → Nat → Nat → Memory → Patch → Result
  | 0, l, _, m, p =>
    ⟨cons (if all then p.write (m 0) else m 0) (rest m), p.x, p.readable all l⟩
  | h+1, l, span, m, p =>
    let next := climb all count h (l+1) (span*2) (rest m) (p.rise all l (m 0))
    ⟨cons (p.update all span count (m 0)) next.mem, next.value, p.readable all l && next.ok⟩

theorem climb_refines {all n count h l span old new m p}
    (before : Fits all n h l span old m)
    (d : Changes old new p) (pad : ∀ i, p.b < i → new i = zero l)
    (sp : 0 < span) (a : p.a = n/span) (ab : p.a ≤ p.b) (adj : p.b ≤ p.a+1)
    (lo : p.b ≤ count/span) (hi : count/span ≤ p.b+1) (bound : p.b < 2^h)
    (ok : (climb all count h l span m p).ok = true) :
    let r := climb all count h l span m p
    Fits all count h l span new r.mem ∧ r.value = Merkle.root Hash.node l new h := by
  induction h generalizing l span old new p m with
  | zero =>
    have index : p.a = 0 := by simp at bound; omega
    refine ⟨?_, ?_⟩
    · simp only [Fits] at before ⊢
      intro mode
      subst all
      exact write_fits (before rfl) d ok _
    · change p.x = new 0
      exact d.x.symm.trans (congrArg new index)
  | succ h ih =>
    obtain ⟨head, tail⟩ := before
    simp only [climb, Bool.and_eq_true] at ok
    have head' := update_fits head d ok.1 sp a ab adj lo hi
    rw [← a] at head
    have step := rise_changes d ab adj pad head
    have nextpad : ∀ i, p.b/2 < i → parents Hash.node l new i = zero (l+1) := by
      intro i lt
      simp only [parents, children, Function.uncurry, pad (2*i) (by omega),
        pad (2*i+1) (by omega), zero]
    have below : p.b/2 < 2^h := by rw [Nat.pow_succ] at bound; omega
    have ans := ih tail step nextpad (by omega)
      (by change p.a/2 = n/(span*2); rw [a, Nat.div_div_eq_div_mul])
      (show p.a/2 ≤ p.b/2 by omega) (show p.b/2 ≤ p.a/2+1 by omega)
      (show p.b/2 ≤ count/(span*2) by rw [← Nat.div_div_eq_div_mul]; omega)
      (show count/(span*2) ≤ p.b/2+1 by rw [← Nat.div_div_eq_div_mul]; omega)
      below ok.2
    exact ⟨⟨head', ans.1⟩, ans.2⟩

theorem frontier_readable (count h l span m p) :
    (climb false count h l span m p).ok = true := by
  induction h generalizing l span m p with
  | zero => simp [climb, Patch.readable]
  | succ h ih => simp [climb, Patch.readable, ih]

theorem zero_root (l h) :
    Merkle.root Hash.node l (fun _ => zero l) h = zero (l+h) := by
  induction h generalizing l with
  | zero => rfl
  | succ h ih =>
    rw [show l + h.succ = (l+1)+h by omega]
    exact ih (l+1)

theorem node_key_injective {l i l' i' : Nat} (a : i < 2^64) (b : i' < 2^64)
    (same : l*2^64+i = l'*2^64+i') : l = l' ∧ i = i' := by omega

end Templar.F1.Storage
