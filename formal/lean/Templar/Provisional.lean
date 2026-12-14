import Templar.Spigot
import Templar.Merkle

/-! F1 value projection. The authenticated current decision for a deposit is supplied
    by the pool. Assume binding of the note opening, the identity of the common input
    owner and the decision path. Discard zero padding and flatten each output into
    its final balance and its labeled parts, retaining each part's actual receiver. -/
namespace Templar.Provisional

structure Label where
  origin : Nat
  cutoff : Nat
  deriving DecidableEq, Repr

inductive Status where
  | pending
  | flagged
  | sealed
  deriving DecidableEq, Repr

inductive Action where
  | flag
  | approve
  deriving DecidableEq, Repr

/-- The only accepted changes at one occupied position. -/
def decideAt (l : Label) (now : Nat) (s : Status) (a : Action) : Option Status :=
  match s, a with
  | .pending, .flag => if now ≤ l.cutoff then some .flagged else none
  | .pending, .approve => if l.cutoff < now then some .sealed else none
  | _, _ => none

theorem terminal (l t a) :
    decideAt l t .flagged a = none ∧ decideAt l t .sealed a = none := by
  cases a <;> exact ⟨rfl, rfl⟩

theorem inclusive (l : Label) :
    decideAt l l.cutoff .pending .flag = some .flagged ∧
    decideAt l l.cutoff .pending .approve = none := by simp [decideAt]

theorem late_final_only {l t} (late : l.cutoff < t) :
    decideAt l t .pending .flag = none ∧
    decideAt l t .pending .approve = some .sealed := by
  simp [decideAt, late, Nat.not_le_of_lt late]

inductive Class where
  | active
  | held
  | retire
  deriving DecidableEq, Repr

/-- None means voluntary carry without using a decision witness. -/
def classify (l : Label) (through : Nat) : Option Status → Class
  | some .sealed => .retire
  | some .pending => if through < l.cutoff then .active else .held
  | _ => .held

structure Snapshot where
  status : Nat → Status
  evidence : Label → Bool
  through : Nat

def Snapshot.kind (r : Snapshot) (k : Label) :=
  classify k r.through (if r.evidence k then some (r.status k.origin) else none)

theorem active_before_cutoff {r : Snapshot} {k t} (clock : t ≤ r.through)
    (h : r.kind k = .active) :
    r.evidence k = true ∧ r.status k.origin = .pending ∧ t < k.cutoff := by
  cases ev : r.evidence k <;> cases hs : r.status k.origin <;>
    simp [Snapshot.kind, classify, ev, hs] at * <;> omega

theorem retire_only_sealed {r : Snapshot} {k} (h : r.kind k = .retire) :
    r.evidence k = true ∧ r.status k.origin = .sealed := by
  cases ev : r.evidence k <;> cases hs : r.status k.origin <;>
    simp [Snapshot.kind, classify, ev, hs] at * <;> split at h <;> contradiction

theorem flagged_held {r : Snapshot} {k : Label} (h : r.status k.origin = .flagged) :
    r.kind k = .held := by cases ev : r.evidence k <;> simp [Snapshot.kind, classify, h, ev]

theorem missing_seal_held {r : Snapshot} {k : Label} {t}
    (h : r.status k.origin = .pending) (late : k.cutoff ≤ t) (clock : t ≤ r.through) :
    r.kind k = .held := by
  have ht := Nat.not_lt.mpr (Nat.le_trans late clock)
  cases ev : r.evidence k <;> simp [Snapshot.kind, classify, ev, h, ht]

structure Lot where
  label : Label
  owner : Nat
  amount : Nat
  deriving DecidableEq, Repr

def qty (k : Label) (xs : List Lot) :=
  (xs.map fun x => if x.label = k then x.amount else 0).sum

def principal (xs : List Lot) := (xs.map Lot.amount).sum

/-- Enumerate the finite support once, irrespective of repeated labels in different notes. -/
private def keys : List Lot → List Label
  | [] => []
  | x :: xs => if x.label ∈ keys xs then keys xs else x.label :: keys xs

private theorem unique (xs) : (keys xs).Nodup := by
  induction xs with
  | nil => exact List.nodup_nil
  | cons x xs ih =>
    simp only [keys]
    split <;> simp_all

private theorem covered {xs x} (h : x ∈ xs) : x.label ∈ keys xs := by
  induction xs with
  | nil => contradiction
  | cons y ys ih =>
    simp only [keys]
    rcases List.mem_cons.mp h with rfl | h
    · split <;> simp_all
    · have := ih h
      split <;> simp_all

private theorem expand (ks : List Label) (x : Lot) (xs : List Lot) (nd : ks.Nodup) :
    (ks.map (fun k => qty k (x :: xs))).sum =
      (if x.label ∈ ks then x.amount else 0) + (ks.map (fun k => qty k xs)).sum := by
  induction ks with
  | nil => simp
  | cons k ks ih =>
    obtain ⟨absent, rest⟩ := List.nodup_cons.mp nd
    simp only [List.map_cons, List.sum_cons, ih rest, List.mem_cons]
    have eq : qty k (x :: xs) = (if x.label = k then x.amount else 0) + qty k xs := by
      simp [qty]
    rw [eq]
    by_cases same : x.label = k
    · simp [same, absent, Nat.add_assoc]
    · simp [same]; omega

private theorem recombine (ks : List Label) (xs : List Lot) (nd : ks.Nodup)
    (all : ∀ x ∈ xs, x.label ∈ ks) :
    (ks.map (fun k => qty k xs)).sum = principal xs := by
  induction xs with
  | nil =>
    induction ks with
    | nil => rfl
    | cons k ks ih =>
      simp only [List.map_cons, List.sum_cons, show qty k [] = 0 by rfl, Nat.zero_add]
      exact ih (List.nodup_cons.mp nd).2 (by simp)
  | cons x xs ih =>
    rw [expand ks x xs nd, ih (fun y hy => all y (by simp [hy]))]
    simp [all x (by simp), principal]

theorem total_from_labels {xs ys} (eq : ∀ k, qty k xs = qty k ys) :
    principal xs = principal ys := by
  let ks := keys (xs ++ ys)
  have nd : ks.Nodup := unique _
  rw [← recombine ks xs nd (fun x hx => covered (List.mem_append_left _ hx)),
      ← recombine ks ys nd (fun x hx => covered (List.mem_append_right _ hx))]
  simp [eq]

theorem principal_le_of_qty {xs ys} (le : ∀ k, qty k xs ≤ qty k ys) :
    principal xs ≤ principal ys := by
  let ks := keys (xs ++ ys)
  have nd : ks.Nodup := unique _
  rw [← recombine ks xs nd (fun x hx => covered (List.mem_append_left _ hx)),
      ← recombine ks ys nd (fun x hx => covered (List.mem_append_right _ hx))]
  suffices ∀ labels : List Label,
      (labels.map (fun k => qty k xs)).sum ≤ (labels.map (fun k => qty k ys)).sum from this ks
  intro labels
  induction labels with
  | nil => exact Nat.le_refl _
  | cons k ks ih => simpa only [List.map_cons, List.sum_cons] using Nat.add_le_add (le k) ih

structure Spend where
  owner : Nat
  inputs : List Lot
  outputs : List Lot
  finalIn : Nat
  finalOut : Nat
  exitAmount : Nat

/-- The per-label condition includes all keys, including keys absent on either side.
    This represents both loops of conserve and the canonical common classification. -/
structure Accepted (r : Snapshot) (s : Spend) : Prop where
  sameOwner : ∀ x ∈ s.inputs, x.owner = s.owner
  labels : ∀ k, qty k s.outputs = if r.kind k = .retire then 0 else qty k s.inputs
  held : ∀ y ∈ s.outputs, r.kind y.label = .held → y.owner = s.owner
  total : s.finalIn + principal s.inputs = s.finalOut + principal s.outputs + s.exitAmount

/-- Decompose the two direction checks performed by the circuit. A per-input
    equation alone does not rule out labeling previously final balance. -/
theorem all_labels {r : Snapshot} {s : Spend}
    (perInput : ∀ x ∈ s.inputs, qty x.label s.outputs =
      if r.kind x.label = .retire then 0 else qty x.label s.inputs)
    (noNew : ∀ y ∈ s.outputs, ∃ x ∈ s.inputs, x.label = y.label) (k : Label) :
    qty k s.outputs = if r.kind k = .retire then 0 else qty k s.inputs := by
  by_cases present : ∃ x ∈ s.inputs, x.label = k
  · obtain ⟨x, hx, rfl⟩ := present
    exact perInput x hx
  · have absent (xs : List Lot) (none : ¬ ∃ x ∈ xs, x.label = k) : qty k xs = 0 := by
      induction xs with
      | nil => rfl
      | cons x xs ih =>
        have ne : x.label ≠ k := fun e => none ⟨x, by simp, e⟩
        have rest : ¬ ∃ y ∈ xs, y.label = k := by
          rintro ⟨y, hy, eq⟩
          exact none ⟨y, by simp [hy], eq⟩
        simp [qty, ne] at *
        exact ih rest
    have missing : ¬ ∃ y ∈ s.outputs, y.label = k := by
      rintro ⟨y, hy, rfl⟩
      exact present (noNew y hy)
    rw [absent _ present, absent _ missing]
    split <;> rfl

def retired (r : Snapshot) (xs : List Lot) := xs.filter (fun x => r.kind x.label == .retire)

theorem qty_append (k xs ys) : qty k (xs ++ ys) = qty k xs + qty k ys := by simp [qty]

theorem qty_retired (r : Snapshot) (k : Label) (xs : List Lot) :
    qty k (retired r xs) = if r.kind k = .retire then qty k xs else 0 := by
  induction xs with
  | nil => simp [qty, retired]
  | cons a xs ih =>
    have eq : retired r (a :: xs) =
        if r.kind a.label = .retire then a :: retired r xs else retired r xs := by
      simp [retired, List.filter_cons]
    rw [eq]
    by_cases same : a.label = k
    · subst k
      cases h : r.kind a.label <;> simp [h, qty] at * <;> assumption
    · cases h : r.kind a.label <;> simp [h, same, qty] at * <;> assumption

/-- Derive the final bucket equation from aggregate and exact per-origin conservation.
    No separate assumption about the available final balance is needed. -/
theorem final_flow {r s} (ok : Accepted r s) :
    s.finalOut + s.exitAmount = s.finalIn + principal (retired r s.inputs) := by
  have split : principal s.inputs = principal (s.outputs ++ retired r s.inputs) := by
    apply total_from_labels
    intro k
    rw [qty_append, ok.labels, qty_retired]
    split <;> omega
  rw [show principal (s.outputs ++ retired r s.inputs) =
      principal s.outputs + principal (retired r s.inputs) by simp [principal]] at split
  have := ok.total
  omega

theorem final_only_exit {r s} (ok : Accepted r s) :
    s.exitAmount ≤ s.finalIn + principal (retired r s.inputs) := by
  rw [← final_flow ok]
  omega

theorem no_early_exit {r s} (ok : Accepted r s)
    (noneSealed : ∀ x ∈ s.inputs, r.status x.label.origin ≠ .sealed) :
    s.exitAmount ≤ s.finalIn := by
  have empty : retired r s.inputs = [] := by
    apply List.eq_nil_iff_forall_not_mem.mpr
    intro x hx
    obtain ⟨mem, code⟩ := List.mem_filter.mp hx
    exact noneSealed x mem (retire_only_sealed (eq_of_beq code)).2
  simpa [empty, principal] using final_only_exit ok

theorem original_clock {r s k} (ok : Accepted r s) (live : r.kind k ≠ .retire) :
    qty k s.outputs = qty k s.inputs := by simp [ok.labels, live]

def owned (k : Label) (who : Nat) (xs : List Lot) :=
  qty k (xs.filter fun x => x.owner == who)

private theorem owned_qty (xs : List Lot) (k : Label) (owner who : Nat)
    (same : ∀ x ∈ xs, x.label = k → x.owner = owner) :
    owned k who xs = if owner = who then qty k xs else 0 := by
  induction xs with
  | nil => simp [owned, qty]
  | cons x xs ih =>
    have rest := ih (fun y hy => same y (by simp [hy]))
    have h := same x (by simp)
    clear ih same
    simp only [owned, qty, List.filter_cons, beq_iff_eq] at *
    by_cases key : x.label = k
    · by_cases whoEq : owner = who <;> simp [key, h key, whoEq] at * <;> assumption
    · split <;> simp [key, rest]

theorem held_owner {r s k} (ok : Accepted r s) (frozen : r.kind k = .held) (who) :
    owned k who s.outputs = owned k who s.inputs := by
  have same : ∀ x ∈ s.outputs, x.label = k → x.owner = s.owner :=
    fun x hx eq => ok.held x hx (by rw [eq, frozen])
  rw [owned_qty s.outputs k s.owner who same,
      owned_qty s.inputs k s.owner who (fun x hx _ => ok.sameOwner x hx),
      original_clock ok (by simp [frozen])]

/-- A sequence of rewrites after a named deposit has been flagged. Unrelated notes are
    preserved and the holder can still separate other value. Decisions for other
    deposits may change at each step. No further issuance under the same position. -/
inductive AfterFlag (k : Label) : List Lot → List Lot → Prop where
  | refl (xs) : AfterFlag k xs xs
  | reorder {start xs ys} (prev : AfterFlag k start xs) (perm : xs.Perm ys) :
      AfterFlag k start ys
  | step {start rest r s} (prev : AfterFlag k start (s.inputs ++ rest))
      (blocked : r.status k.origin = .flagged) (ok : Accepted r s) :
      AfterFlag k start (s.outputs ++ rest)

theorem frozen_across_spends {k xs ys} (steps : AfterFlag k xs ys) (who) :
    owned k who ys = owned k who xs := by
  have add (a b) : owned k who (a ++ b) = owned k who a + owned k who b := by
    simp [owned, List.filter_append, qty_append]
  induction steps with
  | refl => rfl
  | reorder _ perm ih =>
    rw [← ih]
    unfold owned qty
    have eq {a b : List Nat} (p : a.Perm b) : b.sum = a.sum := by
      induction p with
      | nil => rfl
      | cons _ _ ih => simp [ih]
      | swap => simp only [List.sum_cons]; omega
      | trans _ _ h₁ h₂ => exact h₂.trans h₁
    exact eq ((perm.filter _).map _)
  | step _ blocked ok ih =>
    rw [add, held_owner ok (flagged_held blocked), ← add, ih]

/-- The bit packing used by encode. Use Nat here, prior to the BLAKE2s compression. -/
def word (k : Label) (amount : Nat) :=
  amount + 2^128 * (k.origin + 2^32 * k.cutoff)

theorem word_injective {a b : Label} {m n : Nat}
    (am : m < 2^128) (an : n < 2^128) (ai : a.origin < 2^32) (bi : b.origin < 2^32)
    (eq : word a m = word b n) : a = b ∧ m = n := by
  cases a
  cases b
  simp only [word, Label.mk.injEq] at *
  omega

def code : Status → Nat
  | .pending => 0
  | .flagged => 1
  | .sealed => 2

/-- If evidence was actually used, its nonzero root has to be the current one.
    The hash premise is local to the 32 supplied path levels. -/
theorem decision_binds {node : Merkle.Node} {current : Nat → Status}
    {i liveRoot proofRoot : Nat} {claim : Status} {siblings : List Nat}
    (index : i < 2^32) (depth : siblings.length = 32)
    (root : liveRoot = Merkle.root node 0 (fun j => code (current j)) 32)
    (gate : proofRoot = 0 ∨ proofRoot = liveRoot)
    (used : proofRoot ≠ 0)
    (path : Merkle.path node 0 i (code claim) siblings = proofRoot)
    (binding : Merkle.BindsPath node 0 (fun j => code (current j)) i (code claim) siblings) :
    claim = current i := by
  have eq : code claim = code (current i) :=
    Merkle.path_binds_leaf (by rwa [depth]) (by rw [depth, path, gate.resolve_left used, root]) binding
  cases claim <;> cases h : current i <;> simp [h, code] at *

/-- Retaining without a witness never permits forwarding even if the root is stale. -/
theorem carry_only {r : Snapshot} {s k} (ok : Accepted r s) (skip : r.evidence k = false) (who) :
    owned k who s.outputs = owned k who s.inputs := by
  apply held_owner ok
  simp [Snapshot.kind, skip, classify]

/-! Recipient policy after authenticating and deduplicating the invoice's notes.
    None represents missing decision history. The invoice clock is the time of
    acceptance, independent of the sender's earlier settlement bound. -/
abbrev Decisions := Nat → Option Status

def exposure (d : Decisions) (xs : List Lot) : Nat :=
  principal (xs.filter fun x => d x.label.origin == some .pending)

def eligible (d : Decisions) (now remaining : Nat) (x : Lot) : Prop :=
  d x.label.origin = some .sealed ∨
    (d x.label.origin = some .pending ∧ now < x.label.cutoff ∧ x.label.cutoff ≤ now + remaining)

structure InvoiceAccepted (d : Decisions) (now cap remaining due final : Nat)
    (xs : List Lot) : Prop where
  amount : 0 < due ∧ final + principal xs = due
  checked : ∀ x ∈ xs, 0 < x.amount ∧ eligible d now remaining x
  limit : exposure d xs ≤ cap

theorem invoice_split {d now cap remaining due final xs ys}
    (ok : InvoiceAccepted d now cap remaining due final (xs ++ ys)) :
    exposure d xs + exposure d ys ≤ cap := by
  simpa [exposure, principal, List.filter_append] using ok.limit

theorem invoice_final_only {d now remaining due final xs}
    (ok : InvoiceAccepted d now 0 remaining due final xs) :
    ∀ x ∈ xs, d x.label.origin = some .sealed := by
  intro x hx
  obtain ⟨positive, sealed | ⟨pending, _⟩⟩ := ok.checked x hx
  · exact sealed
  have mem : x ∈ xs.filter (fun y => d y.label.origin == some .pending) :=
    List.mem_filter.mpr ⟨hx, by simp [pending]⟩
  obtain ⟨left, right, eq⟩ := List.append_of_mem mem
  have limit := ok.limit
  simp [exposure, principal, eq] at limit
  omega

end Templar.Provisional
