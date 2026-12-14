import Templar.F1Storage

/-! Tree storage at the boundaries of insert_leaf, insert_two and append_notes. -/
namespace Templar.F1.Storage
open Settlement Sierra
attribute [local irreducible] Hash.node climb

structure Notes where
  all : Bool
  mem : Memory
  count : Nat
  current : Nat
  stamp : Nat → Nat

def Notes.empty (all : Bool) : Notes :=
  ⟨all, blank, 0, zero 32, fun _ => 0⟩

structure Notes.Models (r : Notes) (t : Tree) : Prop where
  count : r.count = t.notes.length
  current : r.current = root t.notes
  stamp : r.stamp = t.stamp
  fits : Fits r.all r.count 32 0 1 (Slots.noteRow t.notes) r.mem

theorem empty_notes (all) : (Notes.empty all).Models Tree.empty :=
  ⟨rfl, (zero_root 0 32).symm, rfl, blank_fits all 32 0 1⟩

def Notes.record (r : Notes) (block count : Nat) (res : Result) : Notes :=
  ⟨r.all, res.mem, count, res.value, fun k => if k = r.current then block+1 else r.stamp k⟩

def Notes.single (r : Notes) (block x : Nat) : Notes × Bool :=
  let result := climb r.all (r.count+1) 32 0 1 r.mem ⟨r.count,r.count,x,x⟩
  (r.record block (r.count+1) result, result.ok)

def Notes.pair (r : Notes) (block x y : Nat) : Notes × Bool :=
  let result := climb r.all (r.count+2) 32 0 1 r.mem ⟨r.count,r.count+1,x,y⟩
  (r.record block (r.count+2) result, result.ok)

private theorem append_other (xs tail : List Nat) (i : Nat)
    (outside : i < xs.length ∨ xs.length + tail.length ≤ i) :
    Slots.noteRow xs i = Slots.noteRow (xs ++ tail) i := by
  rcases outside with before | after
  · simp [Slots.noteRow, List.getElem?_append_left before]
  · simp [Slots.noteRow, List.getElem?_eq_none (show xs.length ≤ i by omega),
      List.getElem?_eq_none (show (xs ++ tail).length ≤ i by simpa using after)]

private theorem record_refines {r : Notes} {t block xs patch}
    (before : r.Models t)
    (d : Changes (Slots.noteRow t.notes) (Slots.noteRow (t.notes ++ xs)) patch)
    (at_count : patch.a = r.count) (range' : patch.a ≤ patch.b ∧ patch.b ≤ patch.a + 1)
    (end_at : patch.b + 1 = r.count + xs.length)
    (room : r.count + xs.length ≤ 2^32)
    (ok : (climb r.all (r.count+xs.length) 32 0 1 r.mem patch).ok = true) :
    (r.record block (r.count+xs.length)
      (climb r.all (r.count+xs.length) 32 0 1 r.mem patch)).Models (t.push block xs) := by
  have pad (i) (hi : patch.b < i) : Slots.noteRow (t.notes ++ xs) i = zero 0 := by
    have bound : (t.notes ++ xs).length ≤ i := by
      rw [List.length_append, ← before.count]; omega
    simp [Slots.noteRow, List.getElem?_eq_none bound, zero]
  obtain ⟨fit, eq⟩ := climb_refines before.fits d pad Nat.zero_lt_one
    (by simpa using at_count) range'.1 range'.2 (by simp; omega) (by simp; omega) (by omega) ok
  refine ⟨?_, eq, ?_, fit⟩
  · simp [Notes.record, Tree.push, before.count]
  · simp [Notes.record, Tree.push, before.current, before.stamp]

theorem single_refines {r : Notes} {t block x} (before : r.Models t)
    (room : r.count + 1 ≤ 2^32) (ok : (r.single block x).2 = true) :
    (r.single block x).1.Models (t.push block [x]) := by
  refine record_refines (block := block) (xs := [x]) (patch := ⟨r.count,r.count,x,x⟩) before ?_ rfl
    ⟨Nat.le_refl _, Nat.le_succ _⟩ rfl room ok
  have hit : Slots.noteRow (t.notes ++ [x]) r.count = x := by
    simp [Slots.noteRow, before.count]
  refine ⟨hit, hit, ?_⟩
  intro i a _
  change i ≠ r.count at a
  apply append_other
  rw [← before.count]; simp; omega

theorem pair_refines {r : Notes} {t block x y} (before : r.Models t)
    (room : r.count + 2 ≤ 2^32) (ok : (r.pair block x y).2 = true) :
    (r.pair block x y).1.Models (t.push block [x,y]) := by
  refine record_refines (block := block) (xs := [x,y]) (patch := ⟨r.count,r.count+1,x,y⟩) before ?_ rfl
    ⟨Nat.le_succ _, Nat.le_refl _⟩ rfl room ok
  refine ⟨?_, ?_, ?_⟩
  · simp [Slots.noteRow, before.count]
  · simp [Slots.noteRow, before.count]
  · intro i a b
    change i ≠ r.count at a
    change i ≠ r.count+1 at b
    apply append_other
    rw [← before.count]; simp; omega

def Notes.publish (r : Notes) (block : Nat) (p : Public) : Notes × Bool :=
  let first := r.pair block p.x.cm p.y.cm
  let last := first.1.single block p.z.cm
  (last.1, first.2 && last.2)

theorem publish_refines {r : Notes} {t block p} (before : r.Models t)
    (room : r.count + 3 ≤ 2^32) (ok : (r.publish block p).2 = true) :
    (r.publish block p).1.Models (t.publish block p) := by
  obtain ⟨first, last⟩ := Bool.and_eq_true_iff.mp ok
  exact single_refines (pair_refines before (by omega) first) room last

theorem frontier_publish {r : Notes} (mode : r.all = false) (block p) :
    (r.publish block p).2 = true := by
  simp [Notes.publish, Notes.pair, Notes.single, Notes.record, mode, frontier_readable]

end Templar.F1.Storage
