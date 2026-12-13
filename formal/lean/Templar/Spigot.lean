import Templar.Soundness

/-! Gross admission accounting for initialize_gated. Natural numbers after checked decoding.
    A tick is a second. Histories are newest first. -/
namespace Templar.Spigot

inductive Window where
  | hour
  | day
  deriving DecidableEq, Repr

def width : Window → Nat | .hour => 300 | .day => 3600
def slots : Window → Nat | .hour => 13 | .day => 25
def duration : Window → Nat | .hour => 3600 | .day => 86400
def epoch (w : Window) (t : Nat) := t / width w

structure Entry where
  time : Nat
  amount : Nat
  enhanced : Bool
  serial : Nat
  deriving Repr

def Ordered : List Entry → Prop
  | [] => True
  | a :: xs => (∀ x ∈ xs, x.time ≤ a.time) ∧ Ordered xs

/-- Slot index to full timestamp tag and amount. Empty Cairo slots contain two zeros. -/
abbrev Ring := Nat → Nat × Nat

def read (w : Window) (r : Ring) (k : Nat) : Nat :=
  let b := r (k % slots w)
  if b.1 = k then b.2 else 0

def write (w : Window) (r : Ring) (a : Entry) : Ring :=
  let e := epoch w a.time
  fun i => if i = e % slots w then (e, read w r e + a.amount) else r i

def replay (w : Window) : List Entry → Ring
  | [] => fun _ => (0, 0)
  | a :: xs => write w (replay w xs) a

def epochs (w : Window) (t : Nat) :=
  let top := epoch w t
  let low := top + 1 - slots w
  List.range' low (top + 1 - low)

def volume (w : Window) (xs : List Entry) (t : Nat) :=
  ((epochs w t).map (read w (replay w xs))).sum

private theorem mem_epochs {w : Window} {t k : Nat} :
    k ∈ epochs w t ↔ k ≤ epoch w t ∧ epoch w t < k + slots w := by
  simp only [epochs, List.mem_range', Nat.one_mul]
  constructor
  · rintro ⟨i, hi, hk⟩
    omega
  · intro h
    exact ⟨k - (epoch w t + 1 - slots w), by omega, by omega⟩

private theorem no_alias (w : Window) {k e : Nat}
    (h : k < e) (h' : e < k + slots w) : k % slots w ≠ e % slots w := by
  cases w <;> simp only [slots] at * <;> omega

/-- Within the scanned band, the reused slots contain precisely the full-history totals. -/
theorem ring_exact (w : Window) (xs : List Entry) (t k : Nat)
    (ord : Ordered xs) (past : ∀ a ∈ xs, a.time ≤ t) (active : k ∈ epochs w t) :
    read w (replay w xs) k =
      (xs.map fun a => if epoch w a.time = k then a.amount else 0).sum := by
  induction xs with
  | nil => cases k <;> rfl
  | cons a xs ih =>
    have rest := ord.2
    have old := ih rest (fun x hx => past x (by simp [hx]))
    have before : epoch w a.time ≤ epoch w t :=
      Nat.div_le_div_right (past a (by simp))
    by_cases eq : epoch w a.time = k
    · simp [replay, read, write, eq, Nat.add_comm, show
        (if (replay w xs (k % slots w)).1 = k then (replay w xs (k % slots w)).2 else 0)
          = _ from old]
    · have hwrite : read w (write w (replay w xs) a) k = read w (replay w xs) k := by
        by_cases hit : k % slots w = epoch w a.time % slots w
        · have band := (mem_epochs.mp active).2
          have early : epoch w a.time < k := by
            apply Nat.lt_of_not_ge
            intro h
            exact no_alias w (k := k) (e := epoch w a.time) (by omega) (by omega) hit
          have zero : (xs.map fun x => if epoch w x.time = k then x.amount else 0).sum = 0 := by
            have prev : ∀ x ∈ xs, epoch w x.time < k :=
              fun x hx => Nat.lt_of_le_of_lt (Nat.div_le_div_right (ord.1 x hx)) early
            clear old ih rest ord past
            induction xs with
            | nil => rfl
            | cons x ys ih =>
              have ne := Nat.ne_of_lt (prev x (by simp))
              simp [ne, ih (fun y hy => prev y (by simp [hy]))]
          rw [old, zero]
          simp [read, write, hit, eq]
        · simp [read, write, hit]
      simp [replay, hwrite, old, eq]


private def hist (w : Window) (xs : List Entry) (ks : List Nat) :=
  (ks.map fun k => (xs.map fun a => if epoch w a.time = k then a.amount else 0).sum).sum

private theorem hist_grows (w : Window) (a : Entry) (xs : List Entry) (ks : List Nat) :
    hist w xs ks + (if epoch w a.time ∈ ks then a.amount else 0) ≤ hist w (a :: xs) ks := by
  induction ks with
  | nil => simp [hist]
  | cons k ks ih =>
    simp only [hist, List.map_cons, List.sum_cons, List.mem_cons] at *
    by_cases h : epoch w a.time = k <;> by_cases m : epoch w a.time ∈ ks <;> simp [h, m] at * <;> omega

/-- Exact rolling use. The caller supplies only deposits at or before t. -/
def rolling (w : Window) (t : Nat) (ordinaryOnly : Bool) : List Entry → Nat
  | [] => 0
  | a :: xs => rolling w t ordinaryOnly xs +
      if t < a.time + duration w ∧ (ordinaryOnly = false ∨ a.enhanced = false)
      then a.amount else 0

private theorem within (w : Window) (a t : Nat) (past : a ≤ t) (live : t < a + duration w) :
    epoch w a ∈ epochs w t := by
  rw [mem_epochs]
  cases w <;> simp only [epoch, width, slots, duration] at * <;> omega

private theorem hist_covers (w : Window) (t : Nat) (ordinaryOnly : Bool) (xs : List Entry)
    (past : ∀ a ∈ xs, a.time ≤ t) :
    rolling w t ordinaryOnly xs ≤ hist w xs (epochs w t) := by
  induction xs with
  | nil => exact Nat.zero_le _
  | cons a xs ih =>
    apply Nat.le_trans _ (hist_grows w a xs (epochs w t))
    apply Nat.add_le_add (ih (fun x hx => past x (by simp [hx])))
    split
    · next h => simp [within w a.time t (past a (by simp)) h.1]
    · exact Nat.zero_le _

/-- Ring accounting is conservative even across wraps, sparse funding and same-time calls. -/
theorem conservative (w : Window) (t : Nat) (ordinaryOnly : Bool) (xs : List Entry)
    (ord : Ordered xs) (past : ∀ a ∈ xs, a.time ≤ t) :
    rolling w t ordinaryOnly xs ≤ volume w xs t := by
  have eq : volume w xs t = hist w xs (epochs w t) := by
    unfold volume hist
    exact congrArg List.sum (List.map_congr_left (fun k hk => ring_exact w xs t k ord past hk))
  rw [eq]
  exact hist_covers w t ordinaryOnly xs past

structure Policy where
  ordinary : Window → Nat
  hard : Window → Nat
  outstanding : Nat
  reviewSeconds : Nat

inductive Mode where
  | normal
  | strict
  | paused
  deriving DecidableEq, Repr

structure Ledger where
  history : List Entry := []
  pending : List Entry := []
  unresolved : Nat := 0
  closed : Nat := 0  -- ghost total of review releases
  latched : Bool := false
  last : Nat := 0

def stillTight (p : Policy) (s : Ledger) (t : Nat) : Bool :=
  s.latched && (4 * volume .hour s.history t > 3 * p.ordinary .hour ||
                4 * volume .day s.history t > 3 * p.ordinary .day)

def latch (p : Policy) (s : Ledger) (a : Entry) : Bool :=
  stillTight p s a.time ||
  volume .hour s.history a.time + a.amount > p.ordinary .hour ||
  volume .day s.history a.time + a.amount > p.ordinary .day

/-- Capacity decision after successful baseline authentication. Enhancement describes
    the exact live grant. Authorization and custody are outside this calculation. -/
def allow (p : Policy) (s : Ledger) (m : Mode) (a : Entry) : Bool :=
  m != .paused &&
  volume .hour s.history a.time + a.amount ≤ p.hard .hour &&
  volume .day s.history a.time + a.amount ≤ p.hard .day &&
  s.unresolved + a.amount ≤ p.outstanding &&
  (a.enhanced || (!latch p s a && m == .normal))

def charge (p : Policy) (s : Ledger) (a : Entry) : Ledger :=
  { s with history := a :: s.history, pending := a :: s.pending,
           unresolved := s.unresolved + a.amount, latched := latch p s a, last := a.time }

/-- Removing one map entry is represented by removing its unique pending list item.
    Use subtraction on Nat only after proving the open balance covers the release. -/
def release (s : Ledger) (a : Entry) (rest : List Entry) (now : Nat) : Ledger :=
  { s with pending := rest, unresolved := s.unresolved - a.amount, closed := s.closed + a.amount,
           last := now }

/-- Successful calls. Assumptions are nondecreasing admission times, unique serials,
    positive amounts, live grants and authenticated reviewer decisions. Other activity
    including failed pulls and payouts stutters on this projection. -/
inductive Valid (p : Policy) : Ledger → Prop where
  | empty : Valid p {}
  | fund {s a m} (prev : Valid p s)
      (clock : s.last ≤ a.time)
      (fresh : ∀ b ∈ s.history, b.serial ≠ a.serial)
      (positive : 0 < a.amount) (ok : allow p s m a = true) :
      Valid p (charge p s a)
  | close {s a now left right} (prev : Valid p s)
      (found : s.pending = left ++ a :: right)
      (late : s.last ≤ now ∧ a.time + p.reviewSeconds < now) :
      Valid p (release s a (left ++ right) now)

theorem last_time {p s} (v : Valid p s) : ∀ b ∈ s.history, b.time ≤ s.last := by
  induction v with
  | empty => simp
  | fund _ clock _ _ _ ih =>
    intro b hb
    rcases List.mem_cons.mp hb with rfl | old
    · exact Nat.le_refl _
    · exact Nat.le_trans (ih b old) clock
  | close _ _ late ih => exact fun b hb => Nat.le_trans (ih b hb) late.1

theorem ordering {p s} (v : Valid p s) : Ordered s.history := by
  induction v with
  | empty => trivial
  | fund prev clock _ _ _ ih => exact ⟨fun b hb => Nat.le_trans (last_time prev b hb) clock, ih⟩
  | close _ _ _ ih => exact ih

theorem paused_denied (p s a) : allow p s .paused a = false := by simp [allow]

theorem ordinary_conditions {p s m a} (ok : allow p s m a = true)
    (base : a.enhanced = false) :
    m = .normal ∧ stillTight p s a.time = false ∧
    ∀ w, volume w s.history a.time + a.amount ≤ p.ordinary w := by
  simp [allow, base, latch] at ok
  obtain ⟨_, ⟨⟨⟨reset, hour⟩, day⟩, mode⟩⟩ := ok
  exact ⟨mode, reset, fun w => by cases w; exact hour; exact day⟩

private theorem decays (w : Window) (b : Bool) (xs : List Entry) {t u : Nat} (later : t ≤ u) :
    rolling w u b xs ≤ rolling w t b xs := by
  induction xs with
  | nil => exact Nat.le_refl _
  | cons a xs ih =>
    simp only [rolling]
    apply Nat.add_le_add ih
    split
    · next h => simp [Nat.lt_of_le_of_lt later h.1, h.2]
    · exact Nat.zero_le _

/-- Both ceilings apply to every exact rolling interval ending at or after the last
    admission in any valid prefix. Arbitrary deposits can share the same timestamp. -/
theorem rolling_caps {p s} (v : Valid p s) (w : Window) (t : Nat)
    (past : ∀ a ∈ s.history, a.time ≤ t) :
    rolling w t false s.history ≤ p.hard w ∧
    rolling w t true s.history ≤ p.ordinary w := by
  induction v with
  | empty => exact ⟨Nat.zero_le _, Nat.zero_le _⟩
  | close _ _ _ ih => exact ih past
  | @fund s a m prev clock fresh pos ok ih =>
    have time : ∀ b ∈ s.history, b.time ≤ a.time :=
      fun b hb => Nat.le_trans (last_time prev b hb) clock
    have later : a.time ≤ t := past a (by simp [charge])
    have pre (b) := Nat.le_trans (decays w b s.history later)
      (conservative w a.time b s.history (ordering prev) time)
    have hard : volume w s.history a.time + a.amount ≤ p.hard w := by
      simp only [allow, Bool.and_eq_true, decide_eq_true_eq] at ok
      cases w
      · exact ok.1.1.1.2
      · exact ok.1.1.2
    have old := ih (fun x hx => Nat.le_trans (time x hx) later)
    simp only [charge, rolling]
    constructor
    · have h := pre false
      split <;> omega
    · split
      · next h =>
          have base : a.enhanced = false := by simp at h; exact h.2
          exact Nat.le_trans (Nat.add_le_add_right (pre true) _) ((ordinary_conditions ok base).2.2 w)
      · simpa using old.2

def principal (xs : List Entry) := (xs.map Entry.amount).sum

theorem open_accounting {p s} (v : Valid p s) :
    s.unresolved = principal s.pending ∧
    s.unresolved ≤ p.outstanding ∧
    s.unresolved + s.closed = principal s.history := by
  induction v with
  | empty => exact ⟨rfl, Nat.zero_le _, rfl⟩
  | fund _ _ _ _ ok ih =>
    simp only [allow, Bool.and_eq_true, decide_eq_true_eq] at ok
    simp only [charge, principal, List.map_cons, List.sum_cons] at *
    exact ⟨by omega, ok.1.2, by omega⟩
  | close _ found _ ih =>
    rw [found] at ih
    simp only [release, principal, List.map_append, List.map_cons, List.sum_append,
               List.sum_cons] at *
    exact ⟨by omega, by omega, by omega⟩

theorem serials {p s} (v : Valid p s) :
    (s.history.map Entry.serial).Nodup ∧ s.pending.Sublist s.history := by
  induction v with
  | empty => exact ⟨List.nodup_nil, List.Sublist.refl _⟩
  | @fund s a m _ _ fresh _ _ ih =>
    refine ⟨List.nodup_cons.mpr ⟨?_, ih.1⟩, ih.2.cons_cons a⟩
    intro h
    obtain ⟨b, hb, eq⟩ := List.mem_map.mp h
    exact fresh b hb eq
  | @close s a now left right _ found _ ih =>
    have sub := ih.2
    rw [found] at sub
    exact ⟨ih.1, ((List.sublist_cons_self a right).append_left left).trans sub⟩

theorem release_once {p s a left right} (now : Nat) (v : Valid p s)
    (found : s.pending = left ++ a :: right) :
    a.serial ∉ ((release s a (left ++ right) now).pending.map Entry.serial) := by
  have nd := (serials v).1.sublist ((serials v).2.map Entry.serial)
  rw [found, List.map_append, List.map_cons, List.nodup_append] at nd
  simp only [release, List.map_append, List.mem_append]
  rintro (hl | hr)
  · exact nd.2.2 a.serial hl a.serial (by simp) rfl
  · exact (List.nodup_cons.mp nd.2.1).1 hr

/-- Pair the gate history with the existing V4 transaction model. The history is newest
    first, whereas txs are oldest first. Only direct funding and no-return spends qualify. -/
inductive Matches (token : Asset) : List Entry → List Tx → Prop where
  | nil : Matches token [] []
  | funding {xs txs a n} (prev : Matches token xs txs)
      (asset : n.asset = token) (amount : n.amount = a.amount) :
      Matches token (a :: xs) (txs ++ [.deposit .erc20 n])
  | spend {xs txs x} (prev : Matches token xs txs) (noReturns : x.returns = []) :
      Matches token xs (txs ++ [.spend x])

theorem gross_funding {token xs txs} (matched : Matches token xs txs) :
    (txs.map (Tx.funded token)).sum = principal xs := by
  induction matched with
  | nil => rfl
  | funding _ asset amount ih =>
    simp [principal, Tx.funded, value, asset, amount, Nat.add_comm] at *
    omega
  | spend _ noReturns ih =>
    simp [Tx.funded, total, noReturns, ih]

/-- Releasing the risk budget does not discharge token liabilities. -/
theorem gated_conservation {p s token h cash txs} (v : Valid p s)
    (matched : Matches token s.history txs) (ok : Reachable h cash txs)
    (bind : Throughout h (Bindings h) (genesis cash) txs) :
    (run h (genesis cash) txs).book.outstanding token + (txs.map (Tx.paid token)).sum =
      s.unresolved + s.closed := by
  rw [reachable_conservation ok bind, gross_funding matched, (open_accounting v).2.2]

/-! Admission authorization. The key uses a fixed token and pool. Assume authentic
    role calls and a collision-free storage map for distinct decoded request tuples. -/
structure Request where
  funder : Nat
  amount : Nat
  inner : Nat
  delivery : Nat
  deriving DecidableEq

structure Grant where
  serial : Nat
  version : Nat
  expires : Nat
  enhanced : Bool
  deriving DecidableEq

structure Grants where
  version : Nat := 1
  mode : Mode := .normal
  lastSerial : Nat := 0
  lookup : Request → Option Grant := fun _ => none

def put (g : Grants) (r : Request) (v : Option Grant) : Grants :=
  { g with lookup := fun k => if k = r then v else g.lookup k }

def issue (g : Grants) (r : Request) (expires : Nat) : Grants :=
  { put g r (some ⟨g.lastSerial + 1, g.version, expires, false⟩) with
    lastSerial := g.lastSerial + 1 }

def rotate (g : Grants) (m : Mode) : Grants :=
  { g with mode := m, version := g.version + 1 }

def live (g : Grants) (r : Request) (t : Nat) : Option Grant := do
  let v ← g.lookup r
  guard (v.serial ≠ 0 ∧ v.version = g.version ∧ t < v.expires)
  return v

def endorse (g : Grants) (r : Request) (t serial : Nat) : Option Grants := do
  let v ← live g r t
  guard (v.serial = serial)
  return put g r (some { v with enhanced := true })

def settle (p : Policy) (s : Ledger) (g : Grants) (r : Request) (t : Nat) :
    Option (Ledger × Grants) := do
  let v ← live g r t
  let a : Entry := ⟨t, r.amount, v.enhanced, v.serial⟩
  guard (allow p s g.mode a)
  return (charge p s a, put g r none)

theorem rotated_grant_invalid {g r v} (h : Grants.lookup g r = some v)
    (current : v.version = g.version) (m t) :
    live (rotate g m) r t = none := by
  simp [live, rotate, h, current, guard]

theorem replacement_clears_endorsement (g r expires) :
    (issue g r expires).lookup r = some ⟨g.lastSerial + 1, g.version, expires, false⟩ := by
  simp [issue, put]

theorem wrong_serial_denied {g r t v id} (h : live g r t = some v) (bad : v.serial ≠ id) :
    endorse g r t id = none := by simp [endorse, h, guard, bad]

theorem settlement_requires_live_grant {p s g r t s' g'}
    (ok : settle p s g r t = some (s', g')) :
    ∃ v, g.lookup r = some v ∧ v.serial ≠ 0 ∧ v.version = g.version ∧ t < v.expires ∧
      allow p s g.mode ⟨t, r.amount, v.enhanced, v.serial⟩ = true ∧
      s' = charge p s ⟨t, r.amount, v.enhanced, v.serial⟩ ∧ g' = put g r none := by
  cases h : g.lookup r with
  | none => simp [settle, live, h] at ok
  | some v =>
    by_cases valid : v.serial ≠ 0 ∧ v.version = g.version ∧ t < v.expires
    · by_cases cap : allow p s g.mode ⟨t, r.amount, v.enhanced, v.serial⟩ = true
      · simp [settle, live, h, guard, valid, cap] at ok
        exact ⟨v, rfl, valid.1, valid.2.1, valid.2.2, cap, ok.1.symm, ok.2.symm⟩
      · simp [settle, live, h, guard, valid, cap] at ok; cases ok
    · simp [settle, live, h, guard, valid] at ok; cases ok

theorem consumed_grant_cannot_replay {p s g r t s' g'}
    (ok : settle p s g r t = some (s', g')) (next : Nat) :
    settle p s' g' r next = none := by
  obtain ⟨_, _, _, _, _, _, _, rfl⟩ := settlement_requires_live_grant ok
  simp [settle, live, put]

theorem settlement_preserves {p s g r t s' g'} (v : Valid p s)
    (ok : settle p s g r t = some (s', g')) (clock : s.last ≤ t) (positive : 0 < r.amount)
    (fresh : ∀ q, g.lookup r = some q → ∀ b ∈ s.history, b.serial ≠ q.serial) :
    Valid p s' := by
  obtain ⟨q, h, _, _, _, cap, rfl, _⟩ := settlement_requires_live_grant ok
  exact Valid.fund v clock (fresh q h) positive cap

end Templar.Spigot
