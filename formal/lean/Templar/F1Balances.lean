import Templar.F1Claims

/-! Lift the accounting of a single authenticated witness to the inventory
    of claims at every position. Retired principal is counted at use, not
    when a reviewer releases the charge against admission capacity. -/
namespace Templar.F1.Lifetime
open Provisional Settlement

def parcels : Cell → List Lot
  | .live q => q.lots
  | .consumed _ => []

def stock (b : Book) := b.flatMap parcels

def supported (b : Book) :=
  ∀ c ∈ b, principal (parcels c) ≤ cellCost amount c

theorem principal_append (xs ys) : principal (xs ++ ys) = principal xs + principal ys := by
  simp [principal]

theorem owned_append (k who xs ys) :
    owned k who (xs ++ ys) = owned k who xs + owned k who ys := by
  simp [owned, List.filter_append, qty_append]

theorem measure (m : List Lot → Nat) (zero : m [] = 0) (add : ∀ a b, m (a ++ b) = m a + m b)
    (b : Book) : m (stock b) = tally (m ∘ Claim.lots) b := by
  induction b with
  | nil => exact zero
  | cons c cs ih =>
    change m (parcels c ++ stock cs) = cellCost (m ∘ Claim.lots) c + tally (m ∘ Claim.lots) cs
    rw [add, ih]
    cases c <;> simp [parcels, cellCost, zero]

theorem supported.total {b} (ok : supported b) : principal (stock b) ≤ tally amount b := by
  induction b with
  | nil => exact Nat.le_refl _
  | cons c cs ih =>
    change principal (parcels c ++ stock cs) ≤ cellCost amount c + tally amount cs
    rw [principal_append]
    exact Nat.add_le_add (ok c (by simp)) (ih fun x hx => ok x (by simp [hx]))

theorem supported.debit_ok {b} (ok : supported b) (n) : supported (debit b n) := by
  intro c hc
  rcases List.mem_or_eq_of_mem_set hc with orig | eq
  · exact ok c orig
  · subst c; exact Nat.le_refl _

theorem supported.add {b} (ok : supported b) {q : Claim} (enough : principal q.lots ≤ amount q) :
    supported (b ++ [.live q]) := by
  intro c hc
  rcases List.mem_append.mp hc with orig | eq
  · exact ok c orig
  · simp only [List.mem_singleton] at eq
    subst c; exact enough

private theorem slot_amount (q : Claim) :
    principal q.lots = q.value.first.amount + q.value.second.amount := by
  by_cases a : q.value.first.amount = 0 <;> by_cases b : q.value.second.amount = 0 <;>
    simp [principal, Claim.lots, Wire.Slot.lot, a, b]

private theorem valid_dest (d : Wire.Destination) (ok : d.value.valid = true) :
    principal (dest d).lots ≤ amount (dest d) := by
  rw [slot_amount]
  simp only [Wire.Value.valid, Bool.and_eq_true, decide_eq_true_eq] at ok
  exact ok.2.1

def converted (s : Settlement.State) (w : Wire.Witness) :=
  retired (atPool s w) (w.positive.map Entry.lot)

variable {cfg : Config} {s : Settlement.State} {b : Book} {t : Time} {p : Public}
  {raw : List Nat} {w : Wire.Witness} {past supply : List Lot}

theorem supported.publish_ok (ok : supported b) (settled : Settled s t p raw w) :
    supported (publish b w) := by
  have dec := settled.decoded
  rw [Sierra.WitnessIO.decode_eq] at dec
  have runOK := settled.run
  simp only [run, decode, dec, Option.bind_some, validate] at runOK
  split at runOK
  · rename_i good
    simp only [Wire.Witness.notesOK, Bool.and_eq_true] at good
    have remain : supported (afterInputs b w) := by
      unfold afterInputs
      split
      · exact ok.debit_ok _
      · exact (ok.debit_ok _).debit_ok _
    obtain ⟨⟨⟨⟨_, x⟩, y⟩, z⟩, _⟩ := good.1.1
    simpa [publish] using (((remain.add (valid_dest _ x)).add (valid_dest _ y)).add (valid_dest _ z))
  · contradiction

/-- Supply is the complete deposit history, with labels obtained from
    the serial-to-origin table. The holder field of supply is immaterial. -/
structure Balanced (cfg : Config) (s : Settlement.State) (b : Book) (past supply : List Lot) : Prop where
  covers : Covers cfg b s.tree.notes s.used
  support : supported b
  held : tally amount b = s.held
  issued : principal supply = s.funded
  labels : ∀ k, qty k (stock b) + qty k past = qty k supply
  sealed : ∀ k, 0 < qty k past → s.status k.origin = .sealed

theorem Balanced.empty (cfg now) : Balanced cfg {initial with last := now} [] [] [] := by
  exact ⟨⟨rfl, by simp [initial, Tree.empty]⟩, by simp [supported], rfl, rfl,
    fun _ => rfl, fun _ h => False.elim (Nat.lt_irrefl _ h)⟩

def fund (cfg : Config) (s : Settlement.State) (t : Time) (q : Claim) : Settlement.State :=
  {s with tree := s.tree.push t.height [q.cm cfg], last := t.now,
          held := s.held + amount q, funded := s.funded + amount q}

theorem Balanced.deposit_ok (h : Balanced cfg s b past supply)
    (inner receiver x : Nat) (pos : 0 < x) (k : Label) (t) :
    let q := deposit inner receiver x k
    Balanced cfg (fund cfg s t q) (b ++ [.live q]) past (⟨k,0,x⟩ :: supply) := by
  let q := deposit inner receiver x k
  have one : q.lots = [⟨k,receiver,x⟩] := deposit_lots pos _ _ _
  refine ⟨h.covers.extend q, h.support.add ?_, (tally_add _ _ _).trans ?_, ?_, ?_, h.sealed⟩
  · rw [one]; exact Nat.le_refl _
  · rw [h.held]; rfl
  · change principal (⟨k,0,x⟩ :: supply) = s.funded + x
    simp [principal, ← h.issued, Nat.add_comm]
  · intro j
    have eq : stock (b ++ [.live q]) = stock b ++ [⟨k,receiver,x⟩] := by
      simp [stock, parcels, one]
    rw [eq, qty_append]
    have := h.labels j
    simp only [qty, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil] at *
    omega


theorem Balanced.clock (h : Balanced cfg s b past supply) (now) :
    Balanced cfg {s with last := now} b past supply :=
  ⟨h.covers, h.support, h.held, h.issued, h.labels, h.sealed⟩

theorem Balanced.decide (h : Balanced cfg s b past supply) (now) (reg : Nat → Status)
    (keep : ∀ i, s.status i = .sealed → reg i = .sealed) :
    Balanced cfg {s with last := now, status := reg} b past supply :=
  ⟨h.covers, h.support, h.held, h.issued, h.labels, fun k hk => keep _ (h.sealed k hk)⟩

theorem Inputs.labels (ok : Inputs b w) (settled : Settled s t p raw w) (k) :
    qty k (stock (publish b w)) + qty k (converted s w) = qty k (stock b) := by
  let d := (w.candidate p.chain).spend
  have move := ok.lots p.chain (qty k) rfl (qty_append k)
  change _ + qty k d.inputs = _ + qty k d.outputs at move
  rw [← measure _ rfl (qty_append k), ← measure _ rfl (qty_append k)] at move
  change _ + qty k (retired (atPool s w) d.inputs) = _
  rw [qty_retired]
  have matchLot : qty k d.outputs = _ := settled.accepted.labels k
  rw [matchLot] at move
  dsimp only [d] at *
  split <;> split at move <;> first | contradiction | omega

theorem Inputs.owners (ok : Inputs b w) (settled : Settled s t p raw w) (k who)
    (held : s.status k.origin = .flagged ∨ (s.status k.origin = .pending ∧ k.cutoff ≤ t.now)) :
    owned k who (stock (publish b w)) = owned k who (stock b) := by
  have move := ok.lots p.chain (owned k who) rfl (owned_append k who)
  dsimp only at move
  rw [← measure _ rfl (owned_append k who), ← measure _ rfl (owned_append k who),
    settled.retained who held] at move
  exact Nat.add_right_cancel move

theorem Balanced.spend (h : Balanced cfg s b past supply)
    (settled : Settled s t p raw w)
    (ctx : p.chain = cfg.chain ∧ p.ctx.pool = cfg.pool ∧ p.ctx.token = cfg.token)
    (bind : Binds cfg b w) :
    Balanced cfg (commit s t p) (publish b w) (converted s w ++ past) supply := by
  obtain ⟨inputs, covers⟩ := h.covers.spend settled ctx bind
  refine ⟨covers, h.support.publish_ok settled, ?_, h.issued, ?_, ?_⟩
  · have move := inputs.balance amount (fun d => (inputs.dummy d).1)
    have result := settled.run
    simp only [run, Option.filter_eq_some_iff] at result
    have chk := result.2
    simp only [check, Bool.and_eq_true, decide_eq_true_eq] at chk
    have total : w.first.value.total + w.second.value.total =
        w.x.value.total + w.y.value.total + w.z.value.total + w.ctx.withdrawal := chk.1.1.2.2.2.2
    have context : w.ctx = p.ctx := congrArg Public.ctx settled.public_eq
    rw [context] at total
    rw [h.held] at move
    change tally amount (publish b w) + (w.first.value.total + w.second.value.total) =
      s.held + (w.x.value.total + w.y.value.total + w.z.value.total) at move
    change tally amount (publish b w) = s.held - p.ctx.withdrawal
    omega
  · intro k
    rw [qty_append, ← Nat.add_assoc, inputs.labels settled, h.labels]
  · intro k hk
    rw [qty_append] at hk
    by_cases earlier : 0 < qty k past
    · exact h.sealed k earlier
    · rw [converted, qty_retired] at hk
      split at hk
      · rename_i retire
        exact (retire_only_sealed retire).2
      · omega

/-- The unlabeled balance of all unspent claims, with no truncation on
    supported books. This does not count sealed lots awaiting retirement. -/
def finalValue (b : Book) := tally amount b - principal (stock b)

theorem Balanced.final_flow (h : Balanced cfg s b past supply) (valid : s.Valid) :
    finalValue b + s.paid = principal past := by
  have add : principal (stock b ++ past) = principal supply :=
    total_from_labels (fun k => by rw [qty_append, h.labels])
  rw [principal_append, h.issued] at add
  have backed := h.support.total
  have held := h.held
  have sum := valid.2.2
  unfold finalValue
  omega

end Templar.F1.Lifetime
