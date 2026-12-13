import Templar.Model

namespace Templar

/-- A ghost redemption must still open the stored inner, and its NF must be in the public map. -/
def Book.Recorded (b : Book) (h : Hashes) : Prop :=
  ∀ pos, pos < b.slots.length → ∀ o, (b.slot pos).redeemed = some o →
    (b.slot pos).note.inner = o.inner h ∧ h.nf (h.nk o.sk) (h.note (b.slot pos).note) pos ∈ b.used

structure Invariant (h : Hashes) (s : State) : Prop where
  recorded : s.book.Recorded h
  unique : s.book.used.Nodup
  accounted : ∀ a, s.book.outstanding a = s.held a
  backed : ∀ a, s.held a ≤ s.custody a
  prefixes : ∀ k ∈ s.roots, k ≤ s.book.slots.length

variable {h : Hashes} {b : Book} {a root : Nat} {i : Input} {d : Bool}

theorem member_authorized (ok : InputOK h b a root i false) (bind : BindingAt h b a i) :
    i.pos < root ∧ ∃ slot, b.slots[i.pos]? = some slot ∧
      slot.note = ⟨a, i.amount, h.inner (h.owner (h.auth i.opening.sk) (h.nk i.opening.sk))
        i.opening.rho⟩ := by
  obtain ⟨hp, hi, hc⟩ := ok.path
  exact ⟨hp, b.slot i.pos, by simp [Book.slot, hi], bind.note hc⟩

/-- Pairwise binding at two concrete calls of a hash domain. -/
def BindsPair {α β : Type} (f : α → β) (x y : α) : Prop := f x = f y → x = y

private def ownerArgs (h : Hashes) (o : Opening) := (h.auth o.sk, h.nk o.sk)
private def innerArgs (h : Hashes) (o : Opening) := (o.receiver h, o.rho)

/-- Sufficient primitive obligations for BindingAt. Only the two compared NOTE, INNER
and OWNER preimages matter. AUTH, NK and NF need no injectivity assumption. -/
theorem binding_of_domain_bindings
    (note : BindsPair h.note (b.slot i.pos).note (i.note h a))
    (domains : ∀ old, (b.slot i.pos).redeemed = some old →
      BindsPair (Function.uncurry h.inner) (innerArgs h old) (innerArgs h i.opening) ∧
      BindsPair (Function.uncurry h.owner) (ownerArgs h old) (ownerArgs h i.opening)) :
    BindingAt h b a i := by
  refine ⟨note, ?_⟩
  intro old spent eq
  obtain ⟨inner, owner⟩ := domains old spent
  exact congrArg Prod.snd (owner (congrArg Prod.fst (inner eq)))

/-- If a creator also knows a receiver/rho preimage, local INNER binding identifies the
receiver. The transaction submitter can be a relayer. -/
theorem authorized_receiver (ok : InputOK h b a root i false) (bind : BindingAt h b a i)
    {receiver rho : Nat} (created : (b.slot i.pos).note.inner = h.inner receiver rho)
    (innerBinding : BindsPair (Function.uncurry h.inner) (receiver, rho)
      (i.opening.receiver h, i.opening.rho)) :
    receiver = i.opening.receiver h := by
  exact congrArg Prod.fst (innerBinding (created.symm.trans (congrArg Note.inner (bind.note ok.path.2.2))))

/-- Derived for every real input (including slot 1 after consuming slot 0).
The verifier checks NF freshness, never this ghost field. -/
theorem no_double_spend (rec : b.Recorded h) (ok : InputOK h b a root i false)
    (bind : BindingAt h b a i) : (b.slot i.pos).redeemed = none := by
  cases ho : (b.slot i.pos).redeemed with
  | none => rfl
  | some old =>
    obtain ⟨_, hi, hc⟩ := ok.path
    obtain ⟨inner, used⟩ := rec i.pos hi old ho
    have same := bind.note hc
    have key := bind.nullifierKey old ho (inner.symm.trans (congrArg Note.inner same))
    exact False.elim (ok.fresh (by simpa only [Input.nf, key, hc] using used))

@[simp] theorem consume_length (h : Hashes) (b : Book) (a : Asset) (i : Input) (d : Bool) :
    (consume h b a i d).slots.length = b.slots.length := by cases d <;> simp [consume]

theorem consume_recorded (rec : b.Recorded h) (ok : InputOK h b a root i d)
    (bind : d = false → BindingAt h b a i) : (consume h b a i d).Recorded h := by
  intro p hp o ho
  have hp' : p < b.slots.length := by simpa using hp
  cases d with
  | true =>
    have prev := rec p hp' o ho
    exact ⟨prev.1, List.mem_cons_of_mem _ prev.2⟩
  | false =>
    obtain ⟨_, hi, hc⟩ := ok.path
    by_cases eq : i.pos = p
    · subst p
      simp [consume, Book.slot, hi] at ho
      subst o
      have same := (bind rfl).note hc
      simpa [consume, Book.slot, hi, Input.nf] using
        (show (b.slot i.pos).note.inner = i.opening.inner h ∧
            h.nf (h.nk i.opening.sk) (h.note (b.slot i.pos).note) i.pos ∈ i.nf h a :: b.used from
          ⟨congrArg Note.inner same, by simp [hc, Input.nf]⟩)
    · simp [consume, Book.slot, eq] at ho ⊢
      have prev := rec p hp' o ho
      exact ⟨prev.1, Or.inr prev.2⟩

private theorem publish_recorded {ns : List Note} (rec : b.Recorded h) : (b.publish ns).Recorded h := by
  intro p _ o ho
  by_cases hp : p < b.slots.length
  · simpa [Book.publish, Book.slot, List.getElem?_append_left hp] using
      rec p hp o (by simpa [Book.publish, Book.slot, List.getElem?_append_left hp] using ho)
  · have le := Nat.le_of_not_gt hp
    simp only [Book.publish, Book.slot, List.getElem?_append_right le, List.getElem?_map] at ho
    cases e : ns[p - b.slots.length]? <;> simp [e] at ho
    contradiction

private theorem sum_set (xs : List Slot) (p : Nat) (old newSlot : Slot) (f : Slot → Nat)
    (atPos : xs[p]? = some old) :
    ((xs.set p newSlot).map f).sum + f old = (xs.map f).sum + f newSlot := by
  induction xs generalizing p with
  | nil => simp at atPos
  | cons x xs ih =>
    cases p with
    | zero => simp at atPos; subst old; simp [Nat.add_comm, Nat.add_left_comm]
    | succ p =>
      have := ih p (by simpa using atPos)
      simpa [List.set, Nat.add_assoc] using congrArg (f x + ·) this

/-- Exact debit of only the authorized note's asset. No value is debited for a dummy. -/
theorem consume_value (rec : b.Recorded h) (ok : InputOK h b a root i d)
    (bind : d = false → BindingAt h b a i) (asset : Asset) :
    (consume h b a i d).outstanding asset + credit asset a i.amount = b.outstanding asset := by
  cases d with
  | true =>
    have hz : i.amount = 0 := ok.path
    simp [consume, Book.outstanding, credit, hz]
  | false =>
    have fresh := no_double_spend rec ok (bind rfl)
    obtain ⟨_, hi, hc⟩ := ok.path
    have same := (bind rfl).note hc
    have effect := sum_set b.slots i.pos (b.slot i.pos) { b.slot i.pos with redeemed := some i.opening }
      (Slot.value · asset) (by simp [Book.slot, hi])
    simpa [consume, Book.outstanding, Slot.value, fresh, same, value, credit, Input.note] using effect

private theorem publish_value (b : Book) (ns : List Note) (a : Asset) :
    (b.publish ns).outstanding a = b.outstanding a + total a ns := by
  simp [Book.publish, Book.outstanding, total, List.sum_append, List.map_map, Function.comp_def, Slot.value]

theorem genesis_invariant (h : Hashes) (initialCustody : Asset → Nat) : Invariant h (genesis initialCustody) := by
  constructor <;> simp [genesis, Book.Recorded, Book.outstanding]

private theorem spend_preserves {s : State} {x : Spend} (inv : Invariant h s) (ok : SpendOK h s x)
    (bind : Bindings h s (.spend x)) : Invariant h (applyTx h s (.spend x)) := by
  have rec₁ := consume_recorded inv.recorded ok.first (fun _ => bind.1)
  have rec₂ := consume_recorded rec₁ ok.second bind.2
  constructor
  · exact publish_recorded rec₂
  · exact List.nodup_cons.mpr ⟨ok.second.fresh, List.nodup_cons.mpr ⟨ok.first.fresh, inv.unique⟩⟩
  · intro asset
    have debit₁ := consume_value inv.recorded ok.first (fun _ => bind.1) asset
    have debit₂ := consume_value rec₁ ok.second bind.2 asset
    change (x.afterFirst h s.book).outstanding asset + _ = _ at debit₁
    change (x.afterInputs h s.book).outstanding asset + _ = (x.afterFirst h s.book).outstanding asset at debit₂
    change ((x.afterInputs h s.book).publish _).outstanding asset = _
    rw [publish_value]
    simp only [applyTx, Spend.outputs, total, List.map_append, List.sum_append, List.map_cons,
      List.map_nil, List.sum_cons, List.sum_nil, Nat.add_zero, Output.note, value]
    have held := inv.accounted asset
    have balance := ok.balanced
    by_cases ha : x.asset = asset
    · subst asset
      have pay := ok.affordable
      simp [credit] at debit₁ debit₂ ⊢
      omega
    · simp [credit, ha] at debit₁ debit₂ ⊢
      omega
  · intro asset
    exact Nat.add_le_add_right (Nat.sub_le_sub_right (inv.backed asset) _) _
  · intro k hk
    have len : (applyTx h s (.spend x)).book.slots.length = s.book.slots.length + 2 + x.returns.length := by
      simp [applyTx, Book.publish, Spend.outputs, Spend.afterInputs, Spend.afterFirst,
        Nat.add_comm, Nat.add_left_comm]
    rw [len]
    simp only [applyTx, List.length_map] at hk
    split at hk <;> simp at hk <;> rcases hk with hnew | hold
    · omega
    · have := inv.prefixes k hold; omega
    · omega
    · rcases hold with hnew | hold
      · omega
      · have := inv.prefixes k hold; omega

theorem step_preserves {s : State} {tx : Tx} (inv : Invariant h s) (ok : Enabled h s tx)
    (bind : Bindings h s tx) : Invariant h (applyTx h s tx) := by
  cases tx with
  | spend x => exact spend_preserves inv ok bind
  | deposit via n =>
    constructor
    · exact publish_recorded inv.recorded
    · exact inv.unique
    · intro asset
      simp [applyTx, publish_value, total, inv.accounted]
    · intro asset
      have receipt := ok.2.2.2.2.2.2
      have cover := inv.backed asset
      by_cases eq : n.asset = asset
      · subst asset
        cases via <;> simp_all [applyTx, value]
      · simp [applyTx, value, eq, cover]
    · intro k hk
      simp [applyTx] at hk
      simp [applyTx, Book.publish]
      rcases hk with rfl | old
      · exact Nat.le_refl _
      · exact Nat.le_succ_of_le (inv.prefixes k old)

theorem run_preserves {s : State} {txs : List Tx} (inv : Invariant h s)
    (ok : Throughout h (Enabled h) s txs) (bind : Throughout h (Bindings h) s txs) :
    Invariant h (run h s txs) := by
  induction txs generalizing s with
  | nil => exact inv
  | cons tx txs ih => exact ih (step_preserves inv ok.1 bind.1) ok.2 bind.2

theorem reachable_invariant {cash : Asset → Nat} {txs : List Tx} (ok : Reachable h cash txs)
    (bind : Throughout h (Bindings h) (genesis cash) txs) : Invariant h (run h (genesis cash) txs) :=
  run_preserves (genesis_invariant h cash) ok bind

theorem reachable_backing {cash : Asset → Nat} {txs : List Tx} (ok : Reachable h cash txs)
    (bind : Throughout h (Bindings h) (genesis cash) txs) (a : Asset) :
    let s := run h (genesis cash) txs
    s.book.outstanding a = s.held a ∧ s.held a ≤ s.custody a :=
  ⟨(reachable_invariant ok bind).accounted a, (reachable_invariant ok bind).backed a⟩

def Tx.paid (asset : Asset) : Tx → Nat
  | .deposit .. => 0
  | .spend x => credit asset x.asset x.withdrawal

def Tx.funded (asset : Asset) : Tx → Nat
  | .deposit _ n => value asset n
  | .spend x => total asset (x.returns.map Funded.note)

private theorem held_flow (s : State) (tx : Tx) (ok : Enabled h s tx) (asset : Asset) :
    (applyTx h s tx).held asset + tx.paid asset = s.held asset + tx.funded asset := by
  cases tx with
  | deposit via n => simp [applyTx, Tx.paid, Tx.funded]
  | spend x =>
    have pay := ok.affordable
    by_cases same : x.asset = asset
    · subst asset; simp [applyTx, Tx.paid, Tx.funded, credit]; omega
    · simp [applyTx, Tx.paid, Tx.funded, credit, same]

private theorem run_flow (s : State) (txs : List Tx) (ok : Throughout h (Enabled h) s txs)
    (a : Asset) : (run h s txs).held a + (txs.map (Tx.paid a)).sum =
      s.held a + (txs.map (Tx.funded a)).sum := by
  induction txs generalizing s with
  | nil => simp [run]
  | cons tx txs ih =>
    have step := held_flow s tx ok.1 a
    have rest := ih _ ok.2
    simp only [run, List.map_cons, List.sum_cons]
    omega

/-- Outstanding leaf value plus every paid budget/withdrawal equals all admitted deposits
and actual funded returns, independently for each asset over the entire trace. -/
theorem reachable_conservation {cash : Asset → Nat} {txs : List Tx} (ok : Reachable h cash txs)
    (bind : Throughout h (Bindings h) (genesis cash) txs) (a : Asset) :
    (run h (genesis cash) txs).book.outstanding a + (txs.map (Tx.paid a)).sum =
      (txs.map (Tx.funded a)).sum := by
  rw [(reachable_invariant ok bind).accounted a]
  simpa [genesis] using run_flow (genesis cash) txs ok a

end Templar
