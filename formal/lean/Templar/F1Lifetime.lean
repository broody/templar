import Templar.F1Balances
import Templar.F1Register

/-! A single history for the authorized F1 entry points, the public pool,
    logical tree storage and the private inventory. The configuration is
    fixed after installation. Calls are successful atomic projections.
    Reverted calls leave the projected state unchanged. -/
namespace Templar.F1.Lifetime
open Provisional Admission
attribute [local irreducible] Hash.node Hash.note Hash.owner Hash.inner Storage.climb Storage.decidePath

structure Rules where
  cfg : Settlement.Config
  policy : Spigot.Policy
  roles : Roles
  /-- Ghost owner of a deposited INNER. Only used when reasoning about ownership. -/
  holder : Nat → Nat

structure System where
  pool : Settlement.State
  store : Storage.Store
  reg : Register
  book : Book
  past : List Lot

def start (nodes : Bool) (now : Nat) : System :=
  ⟨{Settlement.initial with last := now}, Storage.Store.install nodes now, {}, [], []⟩

def supply (c : Rules) (s : System) := s.reg.gate.history.map (issued c.policy s.reg)

structure Invariant (c : Rules) (s : System) : Prop where
  pool : s.pool.Valid
  store : Storage.Models s.store s.pool
  tracks : Tracks c.policy s.reg s.pool.tree.notes.length s.pool.last s.pool.status
  book : Balanced c.cfg s.pool s.book s.past (supply c s)
  room : s.pool.tree.notes.length ≤ 2^32

variable {c : Rules} {s z : System}

theorem installed (c nodes now) : Invariant c (start nodes now) := by
  obtain ⟨store, step⟩ := Storage.install_refines c.cfg nodes now
  exact ⟨Settlement.step_valid step Settlement.initial_valid, store, Admission.empty _ _,
    Balanced.empty _ _, Nat.zero_le _⟩

def admin (s : System) (now : Nat) (g : Spigot.Grants) : System :=
  {s with pool := {s.pool with last := now}, store := {s.store with last := now},
          reg := {s.reg with grants := g}}

def credit (c : Rules) (s : System) (req : Spigot.Request) (t : Settlement.Time) :=
  deposit req.inner (c.holder req.inner) req.amount
    ⟨s.store.notes.count, t.now + c.policy.reviewSeconds⟩

def funding (c : Rules) (s : System) (req : Spigot.Request) (t : Settlement.Time) (q : Spigot.Grant) :
    System :=
  let note := credit c s req t
  ⟨fund c.cfg s.pool t note, s.store.admit t (note.cm c.cfg) req.amount,
    record s.reg c.policy s.store.notes.count req t.now q,
    s.book ++ [.live note], s.past⟩

def review (s : System) (a : Spigot.Entry) (rest : List Spigot.Entry) (now : Nat)
    (act : Action) : System :=
  let i := s.reg.origin a.serial
  ⟨{s.pool with last := now, status := update s.pool.status i act}, s.store.review i now act,
    close s.reg a rest now act, s.book, s.past⟩

def payment (s : System) (t : Settlement.Time) (p : Public) (w : Wire.Witness) : System :=
  ⟨Settlement.commit s.pool t p, s.store.applySpend t p, s.reg,
    publish s.book w, converted s.pool w ++ s.past⟩

/-- Domain-specific entry guards. The token model assumes exact successful
    pulls and payouts for the configured token. The amount, inner and delivery
    digest are from the actual request. No grant freshness oracle is supplied. -/
structure FundingOK (c : Rules) (s : System) (caller token : Nat)
    (req : Spigot.Request) (t : Settlement.Time) (q : Spigot.Grant) : Prop where
  sender : caller = req.funder
  asset : token = c.cfg.token
  request : requestOK req = true
  later : s.store.last ≤ t.now
  grant : Admit c.policy s.reg req t.now q
  cutoff : t.now + c.policy.reviewSeconds < 2^64
  height : t.height + 1 < 2^64
  space : s.store.notes.count + 1 ≤ 2^32
  leaf : (credit c s req t).cm c.cfg ≠ 0
  readable : (s.store.notes.single t.height ((credit c s req t).cm c.cfg)).2 = true

/-- The selected entry is the serial lookup in the pending list. Its
    uniqueness and the correspondence of its origin follow from Tracks. -/
structure ReviewOK (c : Rules) (s : System) (caller id now : Nat)
    (a : Spigot.Entry) (l u : List Spigot.Entry) (act : Action) : Prop where
  role : caller = c.roles.reviewer
  later : s.store.last ≤ now
  found : s.reg.gate.pending = l ++ a :: u
  serial : a.serial = id
  guard : (match act with
    | .flag => Sierra.Pool.flag a.amount (label c.policy s.reg a).cutoff now
    | .approve => Sierra.Pool.approve a.amount (label c.policy s.reg a).cutoff now) = true
  openLeaf : (s.store.decisions 0).nodes (s.reg.origin id) = 0
  path : (Storage.decidePath 32 0 s.store.decisions (s.reg.origin id)
    (code (Storage.outcome act))).ok = true

/-- Settled comes from routing. The proof below derives position availability
    and claim equality from membership, local opening binding and the two
    nullifiers. Neither claim equality nor a prior balance is an entry guard. -/
structure PaymentOK (c : Rules) (s : System) (t : Settlement.Time) (p : Public)
    (raw : List Nat) (w : Wire.Witness) (verdict : Nat) : Prop where
  guards : s.store.check c.cfg t p verdict = true
  readable : (s.store.notes.publish t.height p).2 = true
  settled : Settlement.Settled s.pool t p raw w
  bind : Binds c.cfg s.book w

inductive Step (c : Rules) : System → System → Prop where
  | admin {s caller now action g} (later : s.store.last ≤ now)
      (ok : manage c.roles s.reg.grants caller now action = some g) :
      Step c s (Lifetime.admin s now g)
  | fund {s caller token req t q} (ok : FundingOK c s caller token req t q) :
      Step c s (funding c s req t q)
  | decide {s caller id now a l u act} (ok : ReviewOK c s caller id now a l u act) :
      Step c s (review s a (l ++ u) now act)
  | spend {s t p raw w verdict} (ok : PaymentOK c s t p raw w verdict) :
      Step c s (payment s t p w)

inductive Steps (c : Rules) (start : System) : System → Prop where
  | refl : Steps c start start
  | next {s z : System} (prior : Steps c start s) (one : Step c s z) : Steps c start z

def Reachable (c : Rules) (s : System) := ∃ nodes now, Steps c (start nodes now) s

theorem Invariant.funding {caller token req t q} (h : Invariant c s)
    (ok : FundingOK c s caller token req t q) : Invariant c (Lifetime.funding c s req t q) := by
  have later : s.pool.last ≤ t.now := h.store.clock ▸ ok.later
  have space : s.pool.tree.notes.length + 1 ≤ 2^32 := h.store.notes.count ▸ ok.space
  let note := credit c s req t
  have step : Settlement.Step c.cfg s.pool (fund c.cfg s.pool t note) :=
    .fund s.pool t (note.cm c.cfg) req.amount later
  have store : Storage.Models (s.store.admit t (note.cm c.cfg) req.amount)
      (fund c.cfg s.pool t note) :=
    ⟨Storage.single_refines h.store.notes ok.space ok.readable,
      h.store.decisions, h.store.bits, rfl, congrArg (· + req.amount) h.store.held⟩
  refine ⟨Settlement.step_valid step h.pool, store, ?_, ?_, ?_⟩
  · have tracks := h.tracks.admit later ok.grant
    simpa [Lifetime.funding, fund, Settlement.Tree.push, h.store.notes.count] using tracks
  · have change : supply c (Lifetime.funding c s req t q) =
        ⟨⟨s.store.notes.count, t.now + c.policy.reviewSeconds⟩, 0, req.amount⟩ :: supply c s := by
      simp only [supply, Lifetime.funding, h.store.notes.count]
      exact h.tracks.issue_history ok.grant
    rw [change]
    exact h.book.deposit_ok _ _ _ ok.grant.positive _ _
  · simpa [Lifetime.funding, fund, Settlement.Tree.push] using space


theorem ReviewOK.pending {caller id now a l u act} (ok : ReviewOK c s caller id now a l u act)
    (h : Invariant c s) : s.pool.status (s.reg.origin a.serial) = .pending := by
  have raw := ok.openLeaf
  rw [← ok.serial, Storage.leaf_read h.store.decisions] at raw
  cases eq : s.pool.status (s.reg.origin a.serial) <;> simp [eq, code] at raw ⊢

theorem ReviewOK.timing {caller id now a l u act} (ok : ReviewOK c s caller id now a l u act) :
    match act with
    | Action.flag => now ≤ (label c.policy s.reg a).cutoff
    | Action.approve => (label c.policy s.reg a).cutoff < now := by
  have guard := ok.guard
  cases act <;> simp [Sierra.Pool.flag, Sierra.Pool.approve] at guard ⊢ <;> exact guard.2

theorem Invariant.review {caller id now a l u act} (h : Invariant c s)
    (ok : ReviewOK c s caller id now a l u act) :
    Invariant c (Lifetime.review s a (l ++ u) now act) := by
  have later : s.pool.last ≤ now := h.store.clock ▸ ok.later
  have pending := ok.pending h
  have hist := (Spigot.serials h.tracks.valid).2.subset
    (show a ∈ s.reg.gate.pending by simp [ok.found])
  have bound := Nat.lt_of_lt_of_le (h.tracks.below a hist) h.room
  have path := ok.path
  rw [← ok.serial] at path
  have dec := (Storage.decide_writes h.store.decisions bound path).1
  have tracks := h.tracks.review (act := act) later ok.found (by cases act <;> exact ok.timing)
  have keep : ∀ i, s.pool.status i = .sealed →
      update s.pool.status (s.reg.origin a.serial) act i = .sealed := by
    intro i sealed
    have ne : i ≠ s.reg.origin a.serial := by rintro rfl; rw [sealed] at pending; contradiction
    simp [update, ne, sealed]
  have supplyEq : supply c (Lifetime.review s a (l ++ u) now act) = supply c s := by
    cases act <;> rfl
  refine ⟨⟨h.pool.1, h.pool.2.1, h.pool.2.2⟩,
    ⟨h.store.notes, ?_, h.store.bits, rfl, h.store.held⟩, tracks, ?_, h.room⟩
  · cases act <;> exact dec
  · rw [supplyEq]
    exact h.book.decide now _ keep

theorem PaymentOK.context {t p raw w v} (ok : PaymentOK c s t p raw w v) :
    p.chain = c.cfg.chain ∧ p.ctx.pool = c.cfg.pool ∧ p.ctx.token = c.cfg.token := by
  have g := ok.guards
  simp only [Storage.Store.check, Bool.and_eq_true, decide_eq_true_eq] at g
  exact g.1.1.1.1.1.1.1

theorem Invariant.payment {t p raw w v} (h : Invariant c s) (ok : PaymentOK c s t p raw w v) :
    Invariant c (Lifetime.payment s t p w) := by
  obtain ⟨storage, step⟩ := Storage.spend_refines h.store ok.guards ok.readable
  have len : (Lifetime.payment s t p w).pool.tree.notes.length = s.pool.tree.notes.length + 3 := by
    simp [Lifetime.payment, Settlement.commit, (Settlement.publish_stamps _ _ _).1]
  refine ⟨Settlement.step_valid step h.pool, storage, ?_,
    h.book.spend ok.settled ok.context ok.bind, ?_⟩
  · rw [len]
    exact h.tracks.advance ok.settled.clock.1 (by omega)
  · rw [len, ← h.store.notes.count]
    have g := ok.guards
    simp only [Storage.Store.check, Bool.and_eq_true, decide_eq_true_eq] at g
    exact g.2.2.1

theorem Invariant.step (h : Invariant c s) (one : Step c s z) : Invariant c z := by
  cases one with
  | admin later ok =>
    obtain ⟨store, step⟩ := Storage.tick_refines c.cfg _ h.store later
    rw [h.store.clock] at later
    exact ⟨Settlement.step_valid step h.pool, store, h.tracks.admin later ok,
      h.book.clock _, h.room⟩
  | fund ok => exact h.funding ok
  | decide ok => exact h.review ok
  | spend ok => exact h.payment ok

theorem Steps.invariant (steps : Steps c s z) (h : Invariant c s) : Invariant c z := by
  induction steps with
  | refl => exact h
  | next _ one ih => exact ih.step one

theorem reachable (history : Reachable c s) : Invariant c s := by
  obtain ⟨nodes, now, steps⟩ := history
  exact steps.invariant (installed c nodes now)

/-- Supply and withdrawals for every prefix, including restricted or opaque
    claims. Closed is the cumulative value of positive reviews. -/
theorem conservation (history : Reachable c s) :
    tally amount s.book = s.store.held ∧
    tally amount s.book + s.pool.paid = Spigot.principal s.reg.gate.history ∧
    s.pool.funded = s.reg.gate.unresolved + s.reg.gate.closed ∧
    finalValue s.book + s.pool.paid = principal s.past := by
  have inv := reachable history
  have all := inv.book.issued
  have total : Spigot.principal s.reg.gate.history = s.pool.funded := by
    simpa [principal, supply, Spigot.principal, Function.comp_def, issued] using all
  exact ⟨inv.book.held.trans inv.store.held.symm, by rw [inv.book.held, total, inv.pool.2.2],
    total.symm.trans (Spigot.open_accounting inv.tracks.valid).2.2.symm,
    inv.book.final_flow inv.pool⟩

theorem rolling (history : Reachable c s) (w : Spigot.Window) (t : Nat)
    (later : s.pool.last ≤ t) :
    Spigot.rolling w t false s.reg.gate.history ≤ c.policy.hard w ∧
    Spigot.rolling w t true s.reg.gate.history ≤ c.policy.ordinary w := by
  have tr := (reachable history).tracks
  exact Spigot.rolling_caps tr.valid w t fun a ha =>
    Nat.le_trans (Spigot.last_time tr.valid a ha) (Nat.le_trans tr.time later)


private theorem qty_support {xs : List Lot} {k} (positive : 0 < qty k xs) :
    ∃ a ∈ xs, a.label = k := by
  induction xs with
  | nil => exact False.elim (Nat.lt_irrefl _ positive)
  | cons a xs ih =>
    by_cases hit : a.label = k
    · exact ⟨a, by simp, hit⟩
    · have h : 0 < qty k xs := by simpa [qty, hit] using positive
      obtain ⟨b, hb, same⟩ := ih h
      exact ⟨b, List.mem_cons_of_mem _ hb, same⟩

private theorem qty_sub {xs ys : List Lot} (sub : xs.Sublist ys) (k) :
    qty k xs ≤ qty k ys := by
  induction sub with
  | slnil => exact Nat.le_refl _
  | cons _ _ ih => simp only [qty, List.map_cons, List.sum_cons] at *; omega
  | cons_cons _ _ ih => simp only [qty, List.map_cons, List.sum_cons] at *; omega

/-- At every position other than a deposit origin, even a correct-looking
    decision or a new deadline cannot account for positive labeled value. -/
theorem provenance (history : Reachable c s) {k}
    (positive : 0 < qty k (stock s.book) + qty k s.past) :
    ∃ a ∈ s.reg.gate.history, label c.policy s.reg a = k ∧
      ∀ b ∈ s.reg.gate.history, s.reg.origin b.serial = k.origin → b = a := by
  have inv := reachable history
  rw [inv.book.labels] at positive
  obtain ⟨x, hx, same⟩ := qty_support positive
  obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hx
  subst k
  exact ⟨a, ha, rfl, fun b hb eq => inv.tracks.unique b hb a ha eq⟩

theorem per_deposit (history : Reachable c s) {a} (found : a ∈ s.reg.gate.history) :
    let k := label c.policy s.reg a
    qty k (stock s.book) + qty k s.past = a.amount ∧
      (s.pool.status k.origin ≠ .sealed → qty k (stock s.book) = a.amount) := by
  have inv := reachable history
  let k := label c.policy s.reg a
  obtain ⟨l, u, split⟩ := List.append_of_mem found
  have nd := (Spigot.serials inv.tracks.valid).1
  rw [split, List.map_append, List.map_cons, List.nodup_append] at nd
  have disjoint : a.serial ∉ (l ++ u).map Spigot.Entry.serial := by
    simp only [List.map_append, List.mem_append]
    rintro (hl | hu)
    · exact nd.2.2 _ hl _ (by simp) rfl
    · exact (List.nodup_cons.mp nd.2.1).1 hu
  have noOther : qty k ((l ++ u).map (issued c.policy s.reg)) = 0 := by
    apply Nat.eq_zero_of_not_pos
    intro pos
    obtain ⟨x, hx, same⟩ := qty_support pos
    obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hx
    have mem : b ∈ s.reg.gate.history := by
      rw [split]; simp at hb ⊢; grind
    have eq := inv.tracks.unique b mem a found (congrArg Label.origin same)
    exact disjoint (List.mem_map.mpr ⟨b,hb,congrArg Spigot.Entry.serial eq⟩)
  have total : qty k (stock s.book) + qty k s.past = a.amount := by
    rw [inv.book.labels, supply, split, List.map_append, List.map_cons, qty_append]
    rw [List.map_append, qty_append] at noOther
    have item : qty k (issued c.policy s.reg a :: u.map (issued c.policy s.reg)) =
        a.amount + qty k (u.map (issued c.policy s.reg)) := by
      simp [qty, issued, k]
    rw [item]; omega
  refine ⟨total, ?_⟩
  intro unsealed
  have zero : qty k s.past = 0 :=
    Nat.eq_zero_of_not_pos (fun pos => unsealed (inv.book.sealed k pos))
  exact (by simpa [zero] using total)

/-- Every pending or flagged entry is still fully backed by labeled claims.
    A seal can release budget before those labels are retired. -/
theorem budget (history : Reachable c s) :
    s.reg.gate.unresolved ≤ principal (stock s.book) ∧
    finalValue s.book + s.pool.paid ≤ s.reg.gate.closed ∧
    s.reg.gate.unresolved ≤ c.policy.outstanding := by
  have inv := reachable history
  have tr := inv.tracks
  have gate := Spigot.open_accounting tr.valid
  let openLots := s.reg.gate.pending.map (issued c.policy s.reg)
  have sub : openLots.Sublist (supply c s) := (Spigot.serials tr.valid).2.map _
  have bound : principal openLots ≤ principal (stock s.book) := by
    apply principal_le_of_qty
    intro k
    by_cases pos : 0 < qty k openLots
    · obtain ⟨x, hx, same⟩ := qty_support pos
      obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hx
      subst k
      have hist := (Spigot.serials tr.valid).2.subset ha
      have unsealed := (tr.open_iff a hist).mp ha
      have zero : qty (label c.policy s.reg a) s.past = 0 :=
        Nat.eq_zero_of_not_pos fun h => unsealed (inv.book.sealed _ h)
      have le := qty_sub sub (label c.policy s.reg a)
      rw [← inv.book.labels, zero, Nat.add_zero] at le
      exact le
    · omega
  have openEq : principal openLots = s.reg.gate.unresolved := by
    simpa [openLots, principal, Spigot.principal, Function.comp_def, issued] using gate.1.symm
  rw [openEq] at bound
  refine ⟨bound, ?_, gate.2.1⟩
  have total := (conservation history).2.2.1
  have held := inv.book.held
  have backed := inv.book.support.total
  have all := inv.pool.2.2
  unfold finalValue
  omega


theorem Step.poolStep (one : Step c s z) (h : Invariant c s) :
    Settlement.Step c.cfg s.pool z.pool := by
  cases one with
  | admin later _ => exact .tick _ _ (h.store.clock ▸ later)
  | fund ok =>
    exact .fund _ _ _ _ (h.store.clock ▸ ok.later)
  | @decide _ _ now a _ _ act ok =>
    have dec : decideAt (label c.policy s.reg a) now (s.pool.status (s.reg.origin a.serial))
        act = some (Storage.outcome act) := by
      rw [ok.pending h]
      have time := ok.timing
      cases act <;> simp [decideAt, Storage.outcome] at time ⊢ <;> exact time
    cases act <;> exact .review _ _ _ _ _ (h.store.clock ▸ ok.later) dec
  | spend ok => exact (Storage.spend_refines h.store ok.guards ok.readable).2

theorem Steps.project (steps : Steps c s z) (h : Invariant c s) :
    Settlement.Trace c.cfg s.pool z.pool := by
  induction steps with
  | refl => exact .nil
  | next prior one ih => exact .next ih (one.poolStep (prior.invariant h))

def restricted (s : System) (k : Label) :=
  s.pool.status k.origin = .flagged ∨
    (s.pool.status k.origin = .pending ∧ k.cutoff ≤ s.pool.last)

theorem Step.retains {k : Label} (one : Step c s z) (h : Invariant c s)
    (existsAt : k.origin < s.pool.tree.notes.length) (held : restricted s k) (who : Nat) :
    owned k who (stock z.book) = owned k who (stock s.book) := by
  cases one with
  | admin | decide => rfl
  | @fund _ _ req t q ok =>
    have ne : (⟨s.store.notes.count, t.now + c.policy.reviewSeconds⟩ : Label) ≠ k := by
      intro eq
      have pos := congrArg Label.origin eq
      simp only [h.store.notes.count] at pos; omega
    simp [funding, stock, parcels, credit, deposit_lots ok.grant.positive, owned_append]
    simp [owned, List.filter_cons, qty]
    split <;> simp [ne]
  | spend ok =>
    have inputs := (h.book.covers.spend ok.settled ok.context ok.bind).1
    apply inputs.owners ok.settled
    exact held.imp_right (fun ⟨pending, late⟩ => ⟨pending, Nat.le_trans late ok.settled.clock.1⟩)

/-- Even when deposits, decisions and payments interleave, a flagged lot
    stays with each holder. An overdue pending lot is held until its seal. -/
theorem locked (history : Reachable c s) (steps : Steps c s z) (k : Label)
    (existsAt : k.origin < s.pool.tree.notes.length) (held : restricted s k)
    (unsealed : z.pool.status k.origin ≠ .sealed) (who : Nat) :
    owned k who (stock z.book) = owned k who (stock s.book) := by
  have inv := reachable history
  induction steps with
  | refl => rfl
  | @next y z path one ih =>
    have prev := path.invariant inv
    have later := path.project inv
    have single : Settlement.Trace c.cfg y.pool z.pool := .next .nil (one.poolStep prev)
    have openY : y.pool.status k.origin ≠ .sealed := by
      intro sealedY
      exact unsealed ((Settlement.trace_terminal (i := k.origin) single (by rw [sealedY]; decide)).trans sealedY)
    have blocked : restricted y k := by
      rcases held with flag | ⟨_, past⟩
      · exact .inl ((Settlement.trace_terminal (i := k.origin) later (by rw [flag]; decide)).trans flag)
      · cases stat : y.pool.status k.origin with
        | pending => exact .inr ⟨stat, Nat.le_trans past (Settlement.trace_clock later)⟩
        | flagged => exact .inl stat
        | sealed => contradiction
    obtain ⟨tail, ext⟩ := Settlement.trace_append later
    have pos : k.origin < y.pool.tree.notes.length := by rw [ext, List.length_append]; omega
    exact (one.retains prev pos blocked who).trans (ih openY)

theorem flagged_balance (history : Reachable c s) (steps : Steps c s z) {a}
    (found : a ∈ s.reg.gate.history) (flag : s.pool.status (s.reg.origin a.serial) = .flagged)
    (who : Nat) :
    let k := label c.policy s.reg a
    z.pool.status k.origin = .flagged ∧
    owned k who (stock z.book) = owned k who (stock s.book) := by
  have inv := reachable history
  have same := Settlement.trace_terminal (i := s.reg.origin a.serial)
    (steps.project inv) (by rw [flag]; decide)
  have f := same.trans flag
  exact ⟨f, locked history steps _ (inv.tracks.below a found) (.inl flag)
    (fun closed => by cases f.symm.trans closed) who⟩

/-- Composing a genuinely routed spend requires local binding only for
    the recovered call. The new state is itself reachable. -/
theorem payment_from_facts {ark genuine adapter pin t p proof facts}
    (history : Reachable c s)
    (installed : Routing.Installed adapter pin t)
    (os : Routing.attested ark genuine facts)
    (pinned : Routing.Pinned ark genuine pin)
    (outer : Routing.OuterBinding ark genuine p pin facts)
    (guards : s.store.check c.cfg t p (Routing.verdict ark adapter pin p proof facts) = true)
    (readable : (s.store.notes.publish t.height p).2 = true)
    (binding : ∀ run e raw w, genuine run → run.factWords (Hash.poseidon ark) = facts →
      run.emissions = [e] → e.frame.calldata = 457 :: raw →
      Settlement.Execution p.chain raw w → Settlement.Binding ark s.pool p w ∧ Binds c.cfg s.book w) :
    ∃ run e raw w, genuine run ∧ Routing.Recovery ark adapter pin t p proof facts run e raw w ∧
      Settlement.Settled s.pool t p raw w ∧ Step c s (payment s t p w) ∧
      Reachable c (payment s t p w) := by
  have h := reachable history
  obtain ⟨⟨run,e,raw,w,real,recovered,settled⟩, _⟩ :=
    Routing.settle_from_facts installed os pinned outer h.pool h.store guards readable
      (fun r e xs w a b t d exec => (binding r e xs w a b t d exec).1)
  have positive : Routing.verdict ark adapter pin p proof facts ≠ 0 := by
    simp only [Storage.Store.check, Bool.and_eq_true, Sierra.Pool.verified, decide_eq_true_eq] at guards
    exact guards.1.1.2
  have matchInput := (binding run e raw w real recovered.facts_eq recovered.sole
    recovered.calldata (recovered.routed positive).1).2
  obtain ⟨mode, now, steps⟩ := history
  have one : Step c s (payment s t p w) :=
    .spend (raw := raw) (verdict := Routing.verdict ark adapter pin p proof facts)
      ⟨guards, readable, settled, matchInput⟩
  exact ⟨run, e, raw, w, real, recovered, settled, one, mode, now, .next steps one⟩

end Templar.F1.Lifetime
