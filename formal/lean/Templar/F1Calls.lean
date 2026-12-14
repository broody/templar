import Templar.F1Lifetime

/-! Executable projections of the configured F1 admission and review calls.
    One register is shared by all callers. Token effects, decoding, VM rollback
    and the nonzero-subtree convention are explicit execution boundaries. -/
namespace Templar.F1.Lifetime
open Provisional Admission
attribute [local irreducible] Hash.node Hash.note Storage.climb Storage.decidePath

def select (id : Nat) : List Spigot.Entry → Option (List Spigot.Entry × Spigot.Entry × List Spigot.Entry)
  | [] => none
  | a :: xs => if a.serial = id then some ([],a,xs) else
    (select id xs).map fun (l,b,r) => (a :: l,b,r)

theorem selected {id xs l a r} (hit : select id xs = some (l,a,r)) :
    xs = l ++ a :: r ∧ a.serial = id := by
  induction xs generalizing l with
  | nil => contradiction
  | cons x xs ih =>
    rw [select] at hit
    split at hit
    · cases hit; exact ⟨rfl, by assumption⟩
    · simp [Option.map_eq_some_iff] at hit
      obtain ⟨ys, b, u, found, rfl, rfl, rfl⟩ := hit
      exact ⟨by simp [(ih found).1], (ih found).2⟩

def control (c : Rules) (s : System) (caller now : Nat) (action : Admin) : Option System := do
  guard (s.store.last ≤ now)
  let g ← manage c.roles s.reg.grants caller now action
  return admin s now g

def admit (c : Rules) (s : System) (caller token : Nat) (req : Spigot.Request)
    (t : Settlement.Time) : Option System := do
  guard (caller = req.funder ∧ token = c.cfg.token ∧ requestOK req = true ∧ s.store.last ≤ t.now)
  let q ← Spigot.live s.reg.grants req t.now
  guard (capacity c.policy s.reg.gate s.reg.grants.mode (entry req t.now q) = .ok)
  guard (t.now + c.policy.reviewSeconds < 2^64 ∧ t.height + 1 < 2^64 ∧ s.store.notes.count + 1 ≤ 2^32)
  let cm := (credit c s req t).cm c.cfg
  guard (cm ≠ 0)
  return funding c s req t q

def decideReview (c : Rules) (s : System) (caller id now : Nat) (act : Action) : Option System := do
  guard (caller = c.roles.reviewer ∧ s.store.last ≤ now)
  let (l, a, u) ← select id s.reg.gate.pending
  let cutoff := a.time + c.policy.reviewSeconds
  let ok := match act with
    | .flag => Sierra.Pool.flag a.amount cutoff now
    | .approve => Sierra.Pool.approve a.amount cutoff now
  guard (ok = true ∧ (s.store.decisions 0).nodes (s.reg.origin id) = 0)
  guard ((Storage.decidePath 32 0 s.store.decisions (s.reg.origin id)
    (code (Storage.outcome act))).ok = true)
  return review s a (l ++ u) now act

variable {c : Rules} {s z : System} {caller now id : Nat}

theorem control_step {action} (ok : control c s caller now action = some z) : Step c s z := by
  simp [control, guard, Option.bind_eq_some_iff] at ok
  obtain ⟨later, g, act, rfl⟩ := ok
  exact .admin later act

theorem admit_iff {token req t} :
    admit c s caller token req t = some z ↔
    ∃ q, caller = req.funder ∧ token = c.cfg.token ∧ requestOK req = true ∧ s.store.last ≤ t.now ∧
      Admit c.policy s.reg req t.now q ∧ t.now + c.policy.reviewSeconds < 2^64 ∧
      t.height + 1 < 2^64 ∧ s.store.notes.count + 1 ≤ 2^32 ∧ (credit c s req t).cm c.cfg ≠ 0 ∧
      z = funding c s req t q := by
  simp [admit, guard, Option.bind_eq_some_iff]
  constructor
  · rintro ⟨⟨sender, asset, request, later⟩, q, grant, cap, ⟨cut, height, room⟩, cm, eq⟩
    have pos := request
    simp [requestOK] at pos
    exact ⟨sender, asset, request, later, q, ⟨grant, pos.1, cap⟩, cut, height, room, cm, eq.symm⟩
  · rintro ⟨sender, asset, request, later, q, grant, cut, height, room, cm, eq⟩
    exact ⟨⟨sender, asset, request, later⟩, q, grant.grant, grant.capacityOK,
      ⟨cut, height, room⟩, cm, eq.symm⟩

theorem admit_step {token req t} (ok : admit c s caller token req t = some z)
    (readable : (s.store.notes.single t.height ((credit c s req t).cm c.cfg)).2 = true) :
    Step c s z := by
  obtain ⟨q, sender, asset, request, later, grant, cut, height, room, cm, rfl⟩ := admit_iff.mp ok
  exact .fund (caller := caller) (token := token)
    ⟨sender, asset, request, later, grant, cut, height, room, cm, readable⟩

theorem decision_call {act} (ok : decideReview c s caller id now act = some z) :
    ∃ a l u, ReviewOK c s caller id now a l u act ∧ z = review s a (l ++ u) now act := by
  simp [decideReview, guard, Option.bind_eq_some_iff] at ok
  obtain ⟨⟨role, later⟩, l, a, u, found, ⟨guard, leaf⟩, path, eq⟩ := ok
  have lookup := selected found
  exact ⟨a, l, u, ⟨role, later, lookup.1, lookup.2, guard, leaf, path⟩, eq.symm⟩

theorem review_step {act} (ok : decideReview c s caller id now act = some z) :
    Step c s z := by
  obtain ⟨_, _, _, call, rfl⟩ := decision_call ok
  exact .decide call

theorem paused {token req t} (pause : s.reg.grants.mode = .paused) :
    admit c s caller token req t = none := by
  cases h : admit c s caller token req t with
  | none => rfl
  | some z =>
    obtain ⟨q, _, _, _, _, grant, _⟩ := admit_iff.mp h
    have allow := (capacity_eq ..).mp grant.capacityOK
    rw [pause, Spigot.paused_denied] at allow
    contradiction


theorem reaches (prior : Reachable c s) (one : Step c s z) : Reachable c z := by
  obtain ⟨mode, time, path⟩ := prior
  exact ⟨mode, time, .next path one⟩

/-- Neither a later grant nor a later deposit can replace a consumed
    serial's mapping. Intervening spends may advance the tree by three. -/
theorem serial_stable (h : Invariant c s) (path : Steps c s z)
    {a : Spigot.Entry} (old : a ∈ s.reg.gate.history) :
    a ∈ z.reg.gate.history ∧ z.reg.origin a.serial = s.reg.origin a.serial := by
  induction path with
  | refl => exact ⟨old, rfl⟩
  | @next y z prev one ih =>
    cases one with
    | admin | spend => exact ih
    | @decide _ _ _ _ _ _ act ok => cases act <;> exact ih
    | @fund _ _ req t q ok =>
      have fresh := (prev.invariant h).tracks.fresh ok.grant a ih.1
      exact ⟨List.mem_cons_of_mem _ ih.1, by simp [funding, record, fresh, ih.2]⟩

theorem serial_consumed (prior : Reachable c s) (path : Steps c s z)
    {a : Spigot.Entry} (old : a ∈ s.reg.gate.history) {req t q}
    (live : Spigot.live z.reg.grants req t = some q) : a.serial ≠ q.serial := by
  have inv := reachable prior
  exact ((path.invariant inv).tracks.grants.pending req q ((live_iff ..).mp live).1).2 a
    (serial_stable inv path old).1

theorem decision_final (prior : Reachable c s) {act now}
    (ok : decideReview c s caller id now act = some z) :
    caller = c.roles.reviewer ∧
    (∀ y, Steps c z y → ∀ other later action, decideReview c y other id later action = none) ∧
    (match act with
     | .flag => z.reg.gate.unresolved = s.reg.gate.unresolved
     | .approve => ∃ a ∈ s.reg.gate.pending, a.serial = id ∧
         z.reg.gate.unresolved + a.amount = s.reg.gate.unresolved) := by
  have post := reachable (reaches prior (review_step ok))
  obtain ⟨a, l, u, call, rfl⟩ := decision_call ok
  have prev := reachable prior
  have found : a ∈ s.reg.gate.history :=
    (Spigot.serials prev.tracks.valid).2.subset (by simp [call.found])
  refine ⟨call.role, ?_, ?_⟩
  · intro y path other later action
    have hist : a ∈ (review s a (l ++ u) now act).reg.gate.history := by
      cases act <;> exact found
    have origin := (serial_stable post path hist).2
    have final : (review s a (l ++ u) now act).pool.status
        ((review s a (l ++ u) now act).reg.origin a.serial) ≠ .pending := by
      cases act <;> simp [review, update, close]
    have same := Settlement.trace_terminal (path.project post) final
    cases decision : decideReview c y other id later action with
    | none => rfl
    | some next =>
      obtain ⟨_, _, _, retry, _⟩ := decision_call decision
      have openLeaf := retry.pending (path.invariant post)
      rw [retry.serial, ← call.serial, origin, same] at openLeaf
      contradiction
  · cases act with
    | flag => rfl
    | approve =>
      refine ⟨a, by simp [call.found], call.serial, ?_⟩
      have openSum := (Spigot.open_accounting prev.tracks.valid).1
      rw [call.found] at openSum
      change s.reg.gate.unresolved - a.amount + a.amount = s.reg.gate.unresolved
      simp only [Spigot.principal, List.map_append, List.map_cons, List.sum_append,
        List.sum_cons] at openSum
      omega

theorem requires_endorsement {req t q} (ok : Admit c.policy s.reg req t q)
    (strict : s.reg.grants.mode = .strict ∨ Spigot.stillTight c.policy s.reg.gate t = true ∨
      ∃ w, Spigot.volume w s.reg.gate.history t + req.amount > c.policy.ordinary w) :
    q.enhanced = true := by
  have allow := (capacity_eq ..).mp ok.capacityOK
  cases h : q.enhanced with
  | true => rfl
  | false =>
    have ordinary := Spigot.ordinary_conditions allow h
    rcases strict with mode | tight | ⟨w, over⟩
    · rw [mode] at ordinary; cases ordinary.1
    · have off : Spigot.stillTight c.policy s.reg.gate t = false := ordinary.2.1
      rw [tight] at off; contradiction
    · exact False.elim (Nat.not_lt.mpr (ordinary.2.2 w) over)

end Templar.F1.Lifetime
