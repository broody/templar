import Templar.Provisional

/-! Admission capacity over an F1 interval. A serial stands for one deposit.
    Assume an authenticated, injective correspondence between admission serials
    and note origins, and a fixed policy. Only the cutoff is inspected by
    decideAt. A public flag leaves the admission charge in place. -/
namespace Templar.ReviewCapacity

open Spigot
open Provisional (decideAt Status Label)

abbrev Flags := Nat → Bool

structure State where
  gate : Ledger
  flags : Flags
  clock : Nat

def ValidState (p : Policy) (s : State) : Prop :=
  Valid p s.gate ∧ s.gate.last ≤ s.clock ∧
  ∀ i, s.flags i = true → i ∈ s.gate.pending.map Entry.serial

def mark (f : Flags) (serial : Nat) : Flags :=
  fun i => if i = serial then true else f i

def status (f : Flags) (a : Entry) : Status :=
  if f a.serial then .flagged else .pending

def label (p : Policy) (a : Entry) : Label :=
  ⟨a.serial, a.time + p.reviewSeconds⟩

def reserved (f : Flags) (xs : List Entry) :=
  ((xs.filter fun x => f x.serial).map Entry.amount).sum

def flagged (s : State) := reserved s.flags s.gate.pending

/-- Only successful funding and review actions change this projection.
    Time, failed attempts, transfers and exits can advance the observation clock.
    The two indices count admitted and positively resolved units. -/
inductive Interval (p : Policy) (start : State) : State → Nat → Nat → Prop where
  | begin : Interval p start start 0 0
  | tick {s n r now} (prev : Interval p start s n r) (later : s.clock ≤ now) :
      Interval p start { s with clock := now } n r
  | fund {s n r a m} (prev : Interval p start s n r)
      (later : s.clock ≤ a.time) (fresh : ∀ b ∈ s.gate.history, b.serial ≠ a.serial)
      (positive : 0 < a.amount) (ok : allow p s.gate m a = true) :
      Interval p start ⟨charge p s.gate a, s.flags, a.time⟩ (n + a.amount) r
  | flag {s n r a now} (prev : Interval p start s n r)
      (later : s.clock ≤ now) (found : a ∈ s.gate.pending)
      (ok : decideAt (label p a) now (status s.flags a) .flag = some .flagged) :
      Interval p start ⟨s.gate, mark s.flags a.serial, now⟩ n r
  | approve {s n r a now left right} (prev : Interval p start s n r)
      (later : s.clock ≤ now) (found : s.gate.pending = left ++ a :: right)
      (ok : decideAt (label p a) now (status s.flags a) .approve = some .sealed) :
      Interval p start ⟨release s.gate a (left ++ right) now, s.flags, now⟩ n (r + a.amount)

private theorem reserved_cons (f : Flags) (a : Entry) (xs : List Entry) :
    reserved f (a :: xs) = (if f a.serial then a.amount else 0) + reserved f xs := by
  cases h : f a.serial <;> simp [reserved, h]

private theorem mark_mono (f : Flags) (serial : Nat) (xs : List Entry) :
    reserved f xs ≤ reserved (mark f serial) xs := by
  induction xs with
  | nil => exact Nat.le_refl 0
  | cons a xs ih =>
    rw [reserved_cons, reserved_cons]
    refine Nat.add_le_add ?_ ih
    by_cases h : a.serial = serial <;> simp [mark, h]
    split <;> omega

private theorem reserve_bound (f : Flags) (xs : List Entry) :
    reserved f xs ≤ principal xs := by
  induction xs with
  | nil => exact Nat.le_refl 0
  | cons a xs ih =>
    cases hf : f a.serial <;> simp [reserved, principal, hf] at * <;> omega

/-- All released units came from open reviews, and no earlier flag was released. -/
theorem accounting {p start s n r} (init : ValidState p start)
    (steps : Interval p start s n r) :
    ValidState p s ∧ s.gate.unresolved + r = start.gate.unresolved + n ∧
    flagged start ≤ flagged s := by
  induction steps with
  | begin => exact ⟨init, rfl, Nat.le_refl _⟩
  | tick _ later ih =>
    exact ⟨⟨ih.1.1, Nat.le_trans ih.1.2.1 later, ih.1.2.2⟩, ih.2⟩
  | @fund s n r a m _ later fresh positive ok ih =>
    obtain ⟨⟨v, h, flags⟩, balance, locked⟩ := ih
    refine ⟨⟨.fund v (Nat.le_trans h later) fresh positive ok, Nat.le_refl _, ?_⟩, ?_, ?_⟩
    · intro i hit
      exact List.mem_cons_of_mem _ (flags i hit)
    · simp only [charge]
      omega
    · apply Nat.le_trans locked
      cases hf : s.flags a.serial <;> simp [flagged, charge, reserved, hf]
  | @flag s n r a now _ later found _ ih =>
    obtain ⟨⟨v, h, flags⟩, balance, locked⟩ := ih
    refine ⟨⟨v, Nat.le_trans h later, ?_⟩, balance, Nat.le_trans locked (mark_mono _ _ _)⟩
    intro i hit
    by_cases eq : i = a.serial
    · exact eq.symm ▸ List.mem_map.mpr ⟨a, found, rfl⟩
    · exact flags i (by simpa [mark, eq] using hit)
  | @approve s n r a now left right _ later found ok ih =>
    obtain ⟨⟨v, h, flags⟩, balance, locked⟩ := ih
    have clear : s.flags a.serial = false := by
      cases hf : s.flags a.serial
      · rfl
      · simp [status, hf, decideAt] at ok
    have late : a.time + p.reviewSeconds < now := by
      apply Decidable.byContradiction
      intro hlate
      simp [status, clear, decideAt, label, hlate] at ok
    have amount := (open_accounting v).1
    rw [found] at amount
    refine ⟨⟨.close v found ⟨Nat.le_trans h later, late⟩, Nat.le_refl _, ?_⟩, ?_, ?_⟩
    · intro i hit
      have mem := flags i hit
      have ne : i ≠ a.serial := by
        intro eq
        subst i
        simp [clear] at hit
      simpa [found, release, ne] using mem
    · simp only [principal, List.map_append, List.map_cons, List.sum_append,
        List.sum_cons] at amount
      simp only [release]
      omega
    · simpa [flagged, reserved, found, clear, release] using locked

/-- Upper bound on new funding during any interval with no positive resolutions. -/
theorem outage {p start s n} (init : ValidState p start)
    (steps : Interval p start s n 0) :
    n ≤ p.outstanding - start.gate.unresolved := by
  obtain ⟨v, balance, _⟩ := accounting init steps
  have cap := (open_accounting v.1).2.1
  omega

/-- Positive approvals can restore headroom, but never the principal already flagged. -/
theorem headroom {p start s n r m a} (init : ValidState p start)
    (steps : Interval p start s n r) (ok : allow p s.gate m a = true) :
    flagged start ≤ flagged s ∧ flagged s + a.amount ≤ p.outstanding := by
  obtain ⟨v, _, locked⟩ := accounting init steps
  have bounded : flagged s ≤ s.gate.unresolved := by
    rw [(open_accounting v.1).1]
    exact reserve_bound _ _
  simp only [allow, Bool.and_eq_true, decide_eq_true_eq] at ok
  exact ⟨locked, Nat.le_trans (Nat.add_le_add_right bounded a.amount) ok.1.2⟩

end Templar.ReviewCapacity
