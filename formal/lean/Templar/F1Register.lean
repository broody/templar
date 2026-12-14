import Templar.F1Admission

/-! Relate the gate's serial-indexed reviews to the pool's position-indexed
    decision leaves. Unissued positions have no decision, including position
    zero before the first deposit. A seal removes the pending entry only. -/
namespace Templar.F1.Admission
open Spigot Provisional

structure Register where
  grants : Grants := {}
  gate : Ledger := {}
  origin : Nat → Nat := fun _ => 0

def label (p : Policy) (r : Register) (a : Spigot.Entry) : Label :=
  ⟨r.origin a.serial, a.time + p.reviewSeconds⟩

/-- Only the label and amount matter in this supply projection. -/
def issued (p : Policy) (r : Register) (a : Spigot.Entry) : Lot :=
  ⟨label p r a, 0, a.amount⟩

structure Tracks (p : Policy) (r : Register) (n now : Nat) (status : Nat → Status) : Prop where
  valid : Valid p r.gate
  grants : Safe r.grants r.gate.history
  time : r.gate.last ≤ now
  below : ∀ a ∈ r.gate.history, r.origin a.serial < n
  unique : ∀ a ∈ r.gate.history, ∀ b ∈ r.gate.history, r.origin a.serial = r.origin b.serial → a = b
  available : ∀ i, n ≤ i → status i = .pending
  open_iff : ∀ a ∈ r.gate.history, a ∈ r.gate.pending ↔ status (r.origin a.serial) ≠ .sealed

variable {p : Policy} {r : Register} {n now : Nat} {status : Nat → Status}

theorem empty (p now) : Tracks p {} 0 now (fun _ => .pending) := by
  exact ⟨.empty, initial, Nat.zero_le _, by simp, by simp, by simp, by simp⟩

theorem Tracks.advance (h : Tracks p r n now status) {n' now'}
    (later : now ≤ now') (more : n ≤ n') : Tracks p r n' now' status :=
  ⟨h.valid, h.grants, Nat.le_trans h.time later,
    fun a ha => Nat.lt_of_lt_of_le (h.below a ha) more, h.unique,
    fun i hi => h.available i (Nat.le_trans more hi), h.open_iff⟩

theorem Tracks.admin (h : Tracks p r n now status) {now' roles caller action g}
    (later : now ≤ now') (ok : manage roles r.grants caller now' action = some g) :
    Tracks p {r with grants := g} n now' status :=
  ⟨h.valid, h.grants.admin ok, Nat.le_trans h.time later, h.below, h.unique, h.available, h.open_iff⟩

def entry (req : Request) (t : Nat) (q : Grant) : Spigot.Entry :=
  ⟨t, req.amount, q.enhanced, q.serial⟩

structure Admit (p : Policy) (r : Register) (req : Request) (t : Nat) (q : Grant) : Prop where
  grant : live r.grants req t = some q
  positive : 0 < req.amount
  capacityOK : capacity p r.gate r.grants.mode (entry req t q) = .ok

def record (r : Register) (p : Policy) (n : Nat) (req : Request) (t : Nat) (q : Grant) : Register :=
  ⟨put r.grants req none, charge p r.gate (entry req t q),
    fun id => if id = q.serial then n else r.origin id⟩

variable {req : Request} {t : Nat} {q : Grant}

theorem Tracks.fresh (h : Tracks p r n now status) (ok : Admit p r req t q) :
    ∀ a ∈ r.gate.history, a.serial ≠ q.serial :=
  (h.grants.pending req q ((live_iff ..).mp ok.grant).1).2

theorem Tracks.issue_history (h : Tracks p r n now status) (ok : Admit p r req t q) :
    let next := record r p n req t q
    next.gate.history.map (issued p next) =
      ⟨⟨n,t + p.reviewSeconds⟩,0,req.amount⟩ :: r.gate.history.map (issued p r) := by
  simp [record, charge, issued, label, entry]
  exact fun a ha eq => False.elim (h.fresh ok a ha eq)

theorem Tracks.admit (h : Tracks p r n now status) (later : now ≤ t)
    (ok : Admit p r req t q) :
    Tracks p (record r p n req t q) (n+1) t status := by
  let a := entry req t q
  let next := record r p n req t q
  have fresh := h.fresh ok
  have prior (b) (hb : b ∈ r.gate.history) : next.origin b.serial = r.origin b.serial :=
    ite_eq_right (fresh b hb)
  have here : next.origin a.serial = n := ite_eq_left rfl
  have below (b) (hb : b ∈ r.gate.history) : next.origin b.serial < n :=
    (prior b hb).symm ▸ h.below b hb
  refine ⟨.fund h.valid (Nat.le_trans h.time later) fresh ok.positive
    ((capacity_eq ..).mp ok.capacityOK),
    h.grants.consume ((live_iff ..).mp ok.grant).1 rfl, Nat.le_refl _, ?_, ?_, ?_, ?_⟩
  · change ∀ x ∈ a :: r.gate.history, next.origin x.serial < n+1
    intro x hx
    rcases List.mem_cons.mp hx with rfl | old
    · omega
    · exact Nat.lt_succ_of_lt (below x old)
  · change ∀ x ∈ a :: r.gate.history, ∀ y ∈ a :: r.gate.history,
      next.origin x.serial = next.origin y.serial → x = y
    intro x hx y hy eq
    rcases List.mem_cons.mp hx with rfl | old <;> rcases List.mem_cons.mp hy with rfl | old'
    · rfl
    · have := below y old'; omega
    · have := below x old; omega
    · rw [prior x old, prior y old'] at eq
      exact h.unique x old y old' eq
  · exact fun i hi => h.available i (by omega)
  · change ∀ x ∈ a :: r.gate.history, x ∈ a :: r.gate.pending ↔ status (next.origin x.serial) ≠ .sealed
    intro x hx
    rcases List.mem_cons.mp hx with hx | old
    · simp [hx, here, h.available n (Nat.le_refl _)]
    · have ne : x ≠ a := fun e => fresh x old (congrArg Spigot.Entry.serial e)
      rw [prior x old]
      simp [ne, h.open_iff x old]

def update (s : Nat → Status) (i : Nat) (act : Action) : Nat → Status :=
  fun j => if j = i then (match act with | .flag => .flagged | .approve => .sealed) else s j

def close (r : Register) (a : Spigot.Entry) (rest : List Spigot.Entry)
    (t : Nat) (act : Action) : Register :=
  match act with
  | .flag => r
  | .approve => { r with gate := release r.gate a rest t }

theorem Tracks.review (h : Tracks p r n now status) {a l u act}
    (later : now ≤ t) (found : r.gate.pending = l ++ a :: u)
    (timing : match act with
      | Action.flag => t ≤ (label p r a).cutoff
      | Action.approve => (label p r a).cutoff < t) :
    Tracks p (close r a (l ++ u) t act) n t (update status (r.origin a.serial) act) := by
  have present : a ∈ r.gate.pending := by simp [found]
  have history := (serials h.valid).2.subset present
  have lt := h.below a history
  have outside : ∀ i, n ≤ i → update status (r.origin a.serial) act i = .pending :=
    fun i hi => by simp [update, show i ≠ r.origin a.serial by omega, h.available i hi]
  have other (b) (hb : b ∈ r.gate.history) (ne : b ≠ a) :
      r.origin b.serial ≠ r.origin a.serial := fun same => ne (h.unique b hb a history same)
  cases act with
  | flag =>
    refine ⟨h.valid, h.grants, Nat.le_trans h.time later, h.below, h.unique, outside, ?_⟩
    change ∀ b ∈ r.gate.history, b ∈ r.gate.pending ↔
      update status (r.origin a.serial) .flag (r.origin b.serial) ≠ .sealed
    intro b hb
    by_cases same : b = a
    · simp [same, present, update]
    · simp [update, other b hb same, h.open_iff b hb]
  | approve =>
    refine ⟨.close h.valid found ⟨Nat.le_trans h.time later, timing⟩, h.grants,
      Nat.le_refl _, h.below, h.unique, outside, ?_⟩
    change ∀ b ∈ r.gate.history, b ∈ l ++ u ↔
      update status (r.origin a.serial) .approve (r.origin b.serial) ≠ .sealed
    intro b hb
    by_cases same : b = a
    · have gone : a ∉ l ++ u := fun ha => release_once t h.valid found (List.mem_map_of_mem ha)
      simp [same, gone, update]
    · rw [← show status (r.origin b.serial) = update status (r.origin a.serial) .approve
          (r.origin b.serial) by simp [update, other b hb same]]
      rw [← h.open_iff b hb, found]
      simp [same]

end Templar.F1.Admission
