import Templar.F1Cairo

/-! Compare the independent logical maps with the history representation.
    Equality of options includes refusal. A missing slot is the zero default. -/
namespace Templar.F1.Cairo
open Admission Spigot Lifetime
attribute [local irreducible] Hash.node Hash.note Storage.climb Storage.decidePath
variable {c : Rules} {s : Lifetime.System}

theorem edit_eq (roles g caller now a) :
    edit roles g caller now a = manage roles g caller now a := by
  cases a with
  | rotate v m =>
    by_cases h : v = g.version
    · subst v; rfl
    · simp [edit, manage, h, Ne.symm h]
  | issue r v expires =>
    by_cases h : v = g.version
    · subst v
      simp only [edit, manage, requestOK, decide_eq_true_eq, issue, key]
    · simp [edit, manage, h, Ne.symm h]
  | endorse | revoke => rfl

theorem enabled (h : Lifetime.Reachable c s) : s.reg.grants.version ≠ 0 := by
  obtain ⟨nodes,t,h⟩ := h
  induction h with
  | refl => exact Nat.one_ne_zero
  | next _ step ih =>
    cases step with
    | @admin _ _ a g _ ok =>
      change g.version ≠ 0
      cases a with
      | rotate | issue =>
        simp only [manage] at ok
        split at ok
        · cases ok
          first | exact Nat.succ_ne_zero _ | exact ih
        · contradiction
      | endorse =>
        simp [manage, endorse, guard, Option.bind_eq_some_iff] at ok
        obtain ⟨_,_,_,_,rfl⟩ := ok
        exact ih
      | revoke =>
        simp [manage, guard, Option.bind_eq_some_iff] at ok
        obtain ⟨_,_,_,_,_,rfl⟩ := ok
        exact ih
    | @decide _ _ _ _ _ _ act _ => cases act <;> exact ih
    | fund | spend => exact ih

theorem current_ok (h : Lifetime.Reachable c s) {r now q}
    (ok : current s.reg.grants r now = some q) : requestOK r = true := by
  have found := ((live_iff ..).mp ok).1
  obtain ⟨_,_,_,_,_,_,_,_,call,_⟩ := grant_authority h r q found
  simp only [Lifetime.control, manage] at call
  split at call
  · rename_i hit; exact hit.2.2.2.2.2.1
  · simp at call

def adminCall (c : Rules) (s : Slots) (caller now : Nat) (a : Admin) : Option Slots := do
  guard (ready s.grants false s.store.last now = true)
  let g ← edit c.roles s.grants caller now a
  return {s with grants := g, store := {s.store with last := now}}

theorem admin_eq (h : Lifetime.Reachable c s) (caller now a) :
    adminCall c (project c s) caller now a = (control c s caller now a).map (project c) := by
  simp [adminCall, edit_eq, ready, project, enabled h, Lifetime.control, guard, Lifetime.admin, Function.comp_def]
  <;> split <;> simp

theorem scan_eq (w xs t) : scan w (replay w xs) t = volume w xs t := by
  have ww : widthOf w = width w := by cases w <;> rfl
  have ws : sizeOfRing w = slots w := by cases w <;> rfl
  unfold scan
  rw [ww, ws, ← show epoch w t = t / width w from rfl, countdown_eq, List.map_reverse,
    List.sum_reverse]
  rfl

theorem bucket_eq (w r a) :
    recordBucket w r a.time a.amount = write w r a := by
  have ww : widthOf w = width w := by cases w <;> rfl
  have ws : sizeOfRing w = slots w := by cases w <;> rfl
  funext i
  simp only [recordBucket, ww, ws, write, Spigot.read, epoch]
  split <;> simp_all <;> split <;> simp_all

private theorem option_ext {x y : Option α} (h : ∀ b, x = some b ↔ y = some b) : x = y := by
  cases x <;> cases y <;> simp_all <;> grind

theorem limits_eq (p : Policy) (g : Ledger) (m : Mode) (a : Spigot.Entry) :
    limits p m (volume .hour g.history a.time) (volume .day g.history a.time)
      g.unresolved a.amount g.latched a.enhanced =
    if capacity p g m a = .ok then some (latch p g a) else none := by
  have reset (v soft : Nat) : above v soft = decide (4 * v > 3 * soft) := by
    simp [above, Nat.mul_comm]
  unfold limits
  simp only [reset, ← show stillTight p g a.time =
    (g.latched && (4 * volume .hour g.history a.time > 3 * p.ordinary .hour ||
     4 * volume .day g.history a.time > 3 * p.ordinary .day)) from rfl]
  have lt : decide (stillTight p g a.time = true ∨
      volume .hour g.history a.time + a.amount > p.ordinary .hour ∨
      volume .day g.history a.time + a.amount > p.ordinary .day) = latch p g a := by
    simp [latch, Bool.or_assoc]
  simp only [lt, capacity_eq]
  apply option_ext; intro b
  simp [guard, allow, Option.bind_eq_some_iff]
  grind


theorem review_facts (h : Lifetime.Reachable c s) {id l a u}
    (hit : Lifetime.select id s.reg.gate.pending = some (l,a,u)) :
    a.serial = id ∧ a.amount ≤ s.reg.gate.unresolved ∧
    reviews c.policy (l ++ u) = replaceAt (reviews c.policy s.reg.gate.pending) id none := by
  obtain ⟨eq, serial⟩ := selected hit
  have v := (reachable h).tracks.valid
  have nd := ((serials v).1.sublist ((serials v).2.map Spigot.Entry.serial))
  have amount := (open_accounting v).1
  rw [eq] at amount nd ⊢
  simp only [Spigot.principal, List.map_append, List.map_cons, List.sum_append,
    List.sum_cons] at amount
  exact ⟨serial, by omega, serial ▸ review_clear _ _ _ _ nd⟩

theorem review_eq (h : Lifetime.Reachable c s) (caller id now act) :
    Cairo.decideReview c.roles (project c s) caller id now act =
      (Lifetime.decideReview c s caller id now act).map (project c) := by
  cases hit : Lifetime.select id s.reg.gate.pending with
  | none =>
    simp [Cairo.decideReview, Lifetime.decideReview, project, guard, ready, enabled h,
      select_review, hit]
  | some triple =>
    obtain ⟨l,a,u⟩ := triple
    obtain ⟨serial, enough, clear⟩ := review_facts h hit
    apply option_ext; intro b
    cases act <;> simp [Cairo.decideReview, Lifetime.decideReview, project, ready, enabled h,
      select_review, hit, reviewGuard, Sierra.Pool.flag, Sierra.Pool.approve,
      review, close, release, Storage.Store.review, Storage.outcome, Provisional.code,
      serial, clear, enough, guard, show (failure : Option PUnit) = none from rfl,
      Option.bind_eq_some_iff, Nat.not_lt]
    all_goals grind

private theorem charge_eq (c : Rules) (s : Lifetime.System) (r : Request) (t : Settlement.Time) (q : Grant) :
    {charge c.policy (project c s) r t.now q
        (latch c.policy s.reg.gate (entry r t.now q)) with
      store := s.store.admit t ((Lifetime.credit c s r t).cm c.cfg) r.amount} =
    project c (funding c s r t q) := by
  have wr (w) := bucket_eq w (replay w s.reg.gate.history) (entry r t.now q)
  simp only [entry] at wr
  simp only [project, funding, record, Spigot.charge, Cairo.charge, replay, review_add, entry, wr]
  rfl

theorem deposit_eq (h : Lifetime.Reachable c s) (asset : c.cfg.token ≠ 0)
    (window : 0 < c.policy.reviewSeconds)
    (token r t) : deposit c (project c s) token r t =
      (admit c s r.funder token r t).map (project c) := by
  have keyEq : current (project c s).grants r t.now = live s.reg.grants r t.now := rfl
  have leafEq : leaf c.cfg r (project c s).store.notes.count (t.now + c.policy.reviewSeconds) =
      (Lifetime.credit c s r t).cm c.cfg := rfl
  by_cases pause : s.reg.grants.mode = .paused
  · rw [paused pause]
    simp [deposit, project, guard, pause]
  cases hg : live s.reg.grants r t.now with
  | none =>
    simp [deposit, keyEq, admit, guard, hg]
  | some q =>
    have valid := current_ok h hg
    have pos := valid
    simp [requestOK] at pos
    have lim := limits_eq c.policy s.reg.gate s.reg.grants.mode (entry r t.now q)
    dsimp only [entry] at lim
    apply option_ext; intro b
    have change := charge_eq c s r t q
    simp only [project, entry] at change
    by_cases cap : capacity c.policy s.reg.gate s.reg.grants.mode (entry r t.now q) = .ok
    all_goals
      simp only [entry] at cap
      simp only [deposit, keyEq, leafEq, admit]
      simp [project, scan_eq, hg, lim, ready, enabled h, pause, guard, show (failure : Option PUnit) = none from rfl,
        valid, cap, entry, change, Option.bind_eq_some_iff]
    all_goals grind
end Templar.F1.Cairo
