import Templar.Spigot
import Templar.Provisional

/-! Successful F1 grant and admission calls on typed fields. Storage keys are
    the exact request tuple. A single fixed policy and token cover all callers.
    Authorization serials can be replaced, revoked or consumed out of order. -/
namespace Templar.F1.Admission
open Spigot

structure Roles where
  screener : Nat
  reviewer : Nat
  guardian : Nat
  ttl : Nat

inductive Admin where
  | rotate (version : Nat) (mode : Mode)
  | issue (request : Request) (version expires : Nat)
  | endorse (request : Request) (serial : Nat)
  | revoke (request : Request) (serial : Nat)

def requestOK (r : Request) :=
  decide (0 < r.amount ∧ r.inner ≠ 0 ∧ r.funder ≠ 0 ∧ r.delivery ≠ 0)

def manage (roles : Roles) (g : Grants) (caller now : Nat) : Admin → Option Grants
  | .rotate v m =>
    if caller = roles.guardian ∧ v = g.version ∧ v + 1 < 2^64 then some (rotate g m) else none
  | .issue r v expires =>
    if caller = roles.screener ∧ v = g.version ∧ g.mode ≠ .paused ∧
        now < expires ∧ expires - now ≤ roles.ttl ∧ requestOK r ∧ g.lastSerial + 1 < 2^64 then
      some (issue g r expires) else none
  | .endorse r id =>
    if caller = roles.reviewer then endorse g r now id else none
  | .revoke r id => do
    guard (caller = roles.screener ∨ caller = roles.reviewer)
    let grant ← g.lookup r
    guard (id ≠ 0 ∧ grant.serial = id)
    return put g r none

/-- The order of checked subtractions matches check_capacity. Symbolic tags represent
    success or the corresponding Cairo rejection. -/
inductive Result where
  | ok | paused | flow | outstanding | endorsement
  deriving DecidableEq, Repr

def capacity (p : Policy) (l : Ledger) (mode : Mode) (a : Entry) : Result :=
  let hr := volume .hour l.history a.time
  let day := volume .day l.history a.time
  if mode = .paused then .paused
  else if hr > p.hard .hour ∨ day > p.hard .day ∨
      a.amount > p.hard .hour - hr ∨ a.amount > p.hard .day - day then .flow
  else if l.unresolved > p.outstanding ∨ a.amount > p.outstanding - l.unresolved then .outstanding
  else if a.enhanced || (!latch p l a && mode == .normal) then .ok
  else .endorsement

theorem capacity_eq (p l m a) : capacity p l m a = .ok ↔ allow p l m a = true := by
  simp only [capacity, allow, Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne]
  split <;> simp_all only [ne_eq, reduceCtorEq, false_and, not_true_eq_false, not_false_eq_true,
    true_and]
  split
  · simp only [reduceCtorEq, false_iff]; intro bad; omega
  split
  · simp only [reduceCtorEq, false_iff]; intro bad; omega
  split <;> simp_all <;> omega

/-- A serial belongs to at most one stored grant. Any unconsumed grant
    (including an expired or stale grant) is disjoint from all admissions. -/
structure Safe (g : Grants) (xs : List Entry) : Prop where
  bound : ∀ a ∈ xs, a.serial ≤ g.lastSerial
  pending : ∀ r q, g.lookup r = some q → q.serial ≤ g.lastSerial ∧
    ∀ a ∈ xs, a.serial ≠ q.serial
  single : ∀ r q z u, g.lookup r = some q → g.lookup z = some u →
    q.serial = u.serial → r = z

theorem initial : Safe {} [] := by constructor <;> simp

variable {g g' : Grants} {xs : List Entry} {r : Request} {q : Grant}

theorem Safe.put_back (v : Safe g xs) (r : Request) (slot : Option Grant)
    (old : ∀ u, slot = some u → ∃ q, g.lookup r = some q ∧ q.serial = u.serial) :
    Safe (put g r slot) xs := by
  have prev (z u) (h : (put g r slot).lookup z = some u) :
      ∃ q, g.lookup z = some q ∧ q.serial = u.serial := by
    by_cases hz : z = r
    · subst z; exact old u (by simpa [put] using h)
    · exact ⟨u, by simpa [put, hz] using h, rfl⟩
  refine ⟨v.bound, ?_, ?_⟩
  · intro z u hu
    obtain ⟨a, ha, e⟩ := prev z u hu
    rw [← e]
    exact v.pending z a ha
  · intro z u y w hu hw same
    obtain ⟨a, ha, e⟩ := prev z u hu
    obtain ⟨b, hb, f⟩ := prev y w hw
    exact v.single z a y b ha hb (e.trans (same.trans f.symm))

theorem Safe.issue_new (v : Safe g xs) (r : Request) (expires : Nat) :
    Safe (issue g r expires) xs := by
  have source (z u) (h : (issue g r expires).lookup z = some u) :
      (z = r ∧ u.serial = g.lastSerial + 1) ∨ (g.lookup z = some u ∧ u.serial ≤ g.lastSerial) := by
    by_cases eq : z = r
    · simp [issue, put, eq] at h; exact .inl ⟨eq, by rw [← h]⟩
    · have h' : g.lookup z = some u := by simpa [issue, put, eq] using h
      exact .inr ⟨h', (v.pending z u h').1⟩
  constructor
  · exact fun a ha => Nat.le_succ_of_le (v.bound a ha)
  · intro z u hu
    change u.serial ≤ g.lastSerial + 1 ∧ _
    rcases source z u hu with ⟨_, e⟩ | ⟨old, le⟩
    · exact ⟨by omega, fun a ha => by have := v.bound a ha; omega⟩
    · exact ⟨by omega, (v.pending z u old).2⟩
  · intro z u y w hu hw same
    rcases source z u hu with ⟨rfl, e⟩ | ⟨zu, le⟩ <;>
      rcases source y w hw with ⟨eq, f⟩ | ⟨yw, lt⟩
    · exact eq.symm
    · omega
    · omega
    · exact v.single z u y w zu yw same

theorem live_iff (g r now q) :
    live g r now = some q ↔ g.lookup r = some q ∧
      q.serial ≠ 0 ∧ q.version = g.version ∧ now < q.expires := by
  simp [live, guard, Option.bind_eq_some_iff]

theorem Safe.admin {roles caller now action} (v : Safe g xs)
    (ok : manage roles g caller now action = some g') : Safe g' xs := by
  cases action with
  | rotate ver mode =>
    simp only [manage] at ok
    split at ok
    · cases ok; exact ⟨v.bound, v.pending, v.single⟩
    · contradiction
  | issue r ver expires =>
    simp only [manage] at ok
    split at ok
    · cases ok; exact v.issue_new _ _
    · contradiction
  | endorse r id =>
    simp [manage, endorse, guard, Option.bind_eq_some_iff] at ok
    obtain ⟨_, u, liveU, _, rfl⟩ := ok
    apply v.put_back
    intro w hw
    cases hw
    exact ⟨u, ((live_iff ..).mp liveU).1, rfl⟩
  | revoke r id =>
    simp [manage, guard, Option.bind_eq_some_iff] at ok
    obtain ⟨_, _, _, _, _, rfl⟩ := ok
    exact v.put_back _ _ (by simp)

theorem Safe.consume {a : Entry} (v : Safe g xs) (grant : g.lookup r = some q)
    (id : a.serial = q.serial) : Safe (put g r none) (a :: xs) := by
  have prior := v.put_back r none (by simp)
  constructor
  · intro e he
    rcases List.mem_cons.mp he with rfl | old
    · rw [id]; exact (v.pending r q grant).1
    · exact v.bound e old
  · intro z u hu
    have old := prior.pending z u hu
    refine ⟨old.1, ?_⟩
    intro e he
    rcases List.mem_cons.mp he with rfl | mem
    · intro same
      have ne : z ≠ r := by intro eq; simp [put, eq] at hu
      exact ne (v.single z u r q (by simpa [put, ne] using hu) grant (same.symm.trans id))
    · exact old.2 e mem
  · exact prior.single

end Templar.F1.Admission
