import Templar.F1Authority

/-! Field-level projection of a configured F1 instance. No ledger or pending
    list in the Cairo state. Each review slot is keyed by its grant serial.
    The two Window values stand for distinct bucket width prefixes. -/
namespace Templar.F1.Cairo
open Admission Spigot Lifetime

structure Slots where
  store : Storage.Store
  grants : Grants
  rings : Window → Ring
  tight : Bool
  unresolved : Nat
  reviews : Nat → Option (Nat × Nat)
  origins : Nat → Nat

def reviews (p : Policy) (xs : List Spigot.Entry) (id : Nat) :=
  (xs.find? (fun a => a.serial == id)).map fun a => (a.amount,a.time + p.reviewSeconds)

def project (c : Rules) (s : Lifetime.System) : Slots :=
  let g := s.reg.gate
  ⟨s.store, s.reg.grants, fun w => replay w g.history, g.latched, g.unresolved,
    reviews c.policy g.pending, s.reg.origin⟩

def replaceAt (xs : Nat → α) (id : Nat) (v : α) : Nat → α :=
  fun i => if i = id then v else xs i

theorem select_review (p xs id) :
    reviews p xs id = (Lifetime.select id xs).map
      (fun (_,a,_) => (a.amount, a.time + p.reviewSeconds)) := by
  induction xs with
  | nil => rfl
  | cons a xs ih =>
    by_cases h : a.serial = id
    · simp [reviews, Lifetime.select, h]
    · simp [reviews, Lifetime.select, h, Function.comp_def, ← ih] at *

theorem review_add (p xs a) :
    reviews p (a :: xs) =
      replaceAt (reviews p xs) a.serial (some (a.amount, a.time + p.reviewSeconds)) := by
  funext i
  by_cases h : a.serial = i
  · simp [replaceAt, reviews, h]
  · simp [replaceAt, reviews, h, Ne.symm h]

theorem review_clear (p l a u)
    (unique : ((l ++ a :: u).map Spigot.Entry.serial).Nodup) :
    reviews p (l ++ u) = replaceAt (reviews p (l ++ a :: u)) a.serial none := by
  funext i
  simp only [replaceAt, reviews, List.find?_append, List.find?_cons]
  split
  · subst i
    simp only [List.map_append, List.map_cons, List.nodup_append, List.nodup_cons] at unique
    have left : l.find? (fun b => b.serial == a.serial) = none := by
      apply List.find?_eq_none.mpr
      intro b hb h
      exact unique.2.2 _ (List.mem_map.mpr ⟨b,hb,beq_iff_eq.mp h⟩) a.serial (by simp) rfl
    have right : u.find? (fun b => b.serial == a.serial) = none := by
      apply List.find?_eq_none.mpr
      intro b hb h
      exact unique.2.1.1 (List.mem_map.mpr ⟨b,hb,beq_iff_eq.mp h⟩)
    simp [left, right]
  · rename_i h
    rw [show (a.serial == i) = false from beq_eq_false_iff_ne.mpr (Ne.symm h)]

/-- The scan starts at offset zero. Stop at the slot bound or before
    subtracting past epoch zero, whichever happens first. -/
def countdown (top slots : Nat) :=
  (List.range (min slots (top+1))).map (fun i => top - i)

theorem countdown_eq (w t) :
    countdown (epoch w t) (slots w) = (epochs w t).reverse := by
  apply List.ext_getElem
  · simp [countdown, epochs]; omega
  · intro i h k
    simp only [countdown, List.length_map, List.length_range] at h
    simp [countdown, epochs, List.getElem_reverse]
    omega

end Templar.F1.Cairo
