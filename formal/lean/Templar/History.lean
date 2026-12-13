import Templar.Soundness

namespace Templar

variable {h : Hashes} {b : Book} {s : State} {a p : Nat} {i : Input} {x : Spend}

theorem Throughout.snoc {guard : State → Tx → Prop} {txs : List Tx} {tx : Tx}
    (prior : Throughout h guard s txs) (next : guard (run h s txs) tx) :
    Throughout h guard s (txs ++ [tx]) := by
  induction txs generalizing s with
  | nil => exact ⟨next, trivial⟩
  | cons t ts ih => exact ⟨prior.1, ih prior.2 next⟩

def Book.notes (b : Book) := b.slots.map Slot.note

theorem consume_notes (b : Book) (a : Asset) (i : Input) (dummy : Bool) :
    (consume h b a i dummy).notes = b.notes := by
  cases dummy with
  | true => rfl
  | false =>
    by_cases hi : i.pos < b.slots.length
    · simp [consume, Book.notes, Book.slot, hi]
      have hm : i.pos < (b.slots.map Slot.note).length := by simpa using hi
      rw [← List.getElem_map (h := hm) Slot.note]
      exact List.set_getElem_self hm
    · simp [consume, Book.notes, List.set_eq_of_length_le (Nat.le_of_not_gt hi)]

theorem publish_notes (b : Book) (ns : List Note) : (b.publish ns).notes = b.notes ++ ns := by
  simp [Book.notes, Book.publish, Function.comp_def]

theorem spend_notes (h : Hashes) (s : State) (x : Spend) :
    (applyTx h s (.spend x)).book.notes = s.book.notes ++ x.outputs h := by
  change ((x.afterInputs h s.book).publish _).notes = _
  rw [publish_notes]
  simp [Spend.afterInputs, Spend.afterFirst, consume_notes]

theorem step_appends (h : Hashes) (s : State) (tx : Tx) :
    s.book.notes <+: (applyTx h s tx).book.notes := by
  cases tx with
  | deposit via n => exact ⟨[n], (publish_notes _ _).symm⟩
  | spend x => exact ⟨x.outputs h, (spend_notes _ _ _).symm⟩

theorem history_append_only (h : Hashes) (s : State) (txs : List Tx) :
    s.book.notes <+: (run h s txs).book.notes := by
  induction txs generalizing s with
  | nil => exact List.prefix_refl _
  | cons tx txs ih => exact (step_appends h s tx).trans (ih _)

/-- Tree properties that need only the transaction guards, including for invokes
and padded zero-amount outputs. The current root is the head of the recorded counts. -/
structure TreeInvariant (h : Hashes) (s : State) : Prop where
  current : s.roots.head? = some s.book.slots.length
  capacity : s.book.slots.length ≤ 2^32
  occupied : ∀ n ∈ s.book.notes, h.note n ≠ 0

theorem step_tree_invariant {tx : Tx} (inv : TreeInvariant h s) (ok : Enabled h s tx) :
    TreeInvariant h (applyTx h s tx) := by
  cases tx with
  | deposit via n =>
    have space := ok.2.2.2.2.2.1
    refine ⟨by simp [applyTx, Book.publish], ?_, ?_⟩
    · simp [applyTx, Book.publish]; omega
    · change ∀ m ∈ (s.book.publish [n]).notes, _
      intro m member
      rcases (by simpa [publish_notes] using member : m ∈ s.book.notes ∨ m = n) with old | rfl
      · exact inv.occupied m old
      · exact ok.2.2.2.2.1
  | spend x =>
    have len := congrArg List.length (spend_notes h s x)
    simp only [Book.notes, List.length_map, List.length_append, Spend.outputs, List.length_cons,
      List.length_nil] at len
    refine ⟨?_, by rw [len]; simpa [Nat.add_assoc] using ok.capacity, ?_⟩
    · rw [len]
      simp only [applyTx, List.length_map]
      cases x.returns <;> simp [Nat.add_assoc]
    · rw [spend_notes]
      intro m hm
      rcases List.mem_append.mp hm with old | added
      · exact inv.occupied m old
      · simp [Spend.outputs] at added
        rcases added with rfl | rfl | ⟨r, hr, rfl⟩
        · exact ok.outputs.1.2.2.2
        · exact ok.outputs.2.2.2.2
        · exact (ok.funding.2 r hr).2.2.2.2.2

theorem reachable_tree_invariant {cash : Asset → Nat} {txs : List Tx} (ok : Reachable h cash txs) :
    TreeInvariant h (run h (genesis cash) txs) := by
  have fromState (s : State) (xs : List Tx) (inv : TreeInvariant h s)
      (accepted : Throughout h (Enabled h) s xs) : TreeInvariant h (run h s xs) := by
    induction xs generalizing s with
    | nil => exact inv
    | cons tx xs ih => exact ih _ (step_tree_invariant inv accepted.1) accepted.2
  exact fromState _ _ (by constructor <;> simp [genesis, Book.notes]) ok

def Spend.UsesReal (x : Spend) (i : Input) : Prop :=
  i = x.first ∨ (x.dummy = false ∧ i = x.second)

/-- Both real slots open actual notes in the same recorded pre-transaction snapshot. -/
theorem spend_membership_authorization (ok : SpendOK h s x) (bind : Bindings h s (.spend x))
    (real : x.UsesReal i) : x.root ∈ s.roots ∧ i.pos < x.root ∧
      (s.book.notes.take x.root)[i.pos]? = some (i.note h x.asset) := by
  have indexed {b : Book} {i : Input} (ok : InputOK h b x.asset x.root i false)
      (bind : BindingAt h b x.asset i) :
      i.pos < x.root ∧ (b.notes.take x.root)[i.pos]? = some (i.note h x.asset) := by
    obtain ⟨hp, slot, atPos, eq⟩ := member_authorized ok bind
    exact ⟨hp, by simp [Book.notes, hp, atPos, eq, Input.note, Opening.inner, Opening.receiver]⟩
  refine ⟨ok.known, ?_⟩
  rcases real with rfl | ⟨hd, rfl⟩
  · exact indexed ok.first bind.1
  · have := indexed (hd ▸ ok.second) (bind.2 hd)
    simpa [Spend.afterFirst, consume_notes] using this

def Book.Redeemed (b : Book) (p : Nat) : Prop :=
  p < b.slots.length ∧ (b.slot p).redeemed ≠ none

private theorem consume_marks (hi : i.pos < b.slots.length) : (consume h b a i false).Redeemed i.pos := by
  simp [Book.Redeemed, consume, Book.slot, hi]

private theorem consume_remembers (prior : b.Redeemed p) (a : Nat) (i : Input) (d : Bool) :
    (consume h b a i d).Redeemed p := by
  refine ⟨by simpa using prior.1, ?_⟩
  cases d with
  | true => exact prior.2
  | false =>
    by_cases eq : i.pos = p
    · subst p; exact (consume_marks prior.1).2
    · simpa [consume, Book.slot, eq] using prior.2

private theorem publish_remembers (prior : b.Redeemed p) (ns : List Note) : (b.publish ns).Redeemed p := by
  exact ⟨by simp [Book.publish]; have := prior.1; omega,
    by simpa [Book.publish, Book.slot, List.getElem?_append_left prior.1] using prior.2⟩

private theorem run_remembers (prior : s.book.Redeemed p) (txs : List Tx) :
    (run h s txs).book.Redeemed p := by
  induction txs generalizing s with
  | nil => exact prior
  | cons tx txs ih =>
    apply ih
    cases tx with
    | deposit via n => exact publish_remembers prior _
    | spend x => exact publish_remembers (consume_remembers (consume_remembers prior _ _ _) _ _ _) _

private theorem spend_marks (ok : SpendOK h s x) (real : x.UsesReal i) :
    (applyTx h s (.spend x)).book.Redeemed i.pos := by
  apply publish_remembers
  rcases real with rfl | ⟨hd, rfl⟩
  · exact consume_remembers (consume_marks ok.first.path.2.1) _ _ _
  · have check : InputOK h (x.afterFirst h s.book) x.asset x.root x.second false := hd ▸ ok.second
    simpa [Spend.afterInputs, hd] using
      (consume_marks (h := h) (a := x.asset) (i := x.second) check.path.2.1)

private theorem spend_needs_unredeemed (inv : Invariant h s) (ok : SpendOK h s x)
    (bind : Bindings h s (.spend x)) (real : x.UsesReal i) : ¬ s.book.Redeemed i.pos := by
  intro prior
  rcases real with rfl | ⟨hd, rfl⟩
  · exact prior.2 (no_double_spend inv.recorded ok.first bind.1)
  · have rec₁ := consume_recorded inv.recorded ok.first (fun _ => bind.1)
    exact (consume_remembers (h := h) prior x.asset x.first false).2
      (no_double_spend rec₁ (hd ▸ ok.second) (bind.2 hd))

theorem distinct_real_positions (inv : Invariant h s) (ok : SpendOK h s x)
    (bind : Bindings h s (.spend x)) (hd : x.dummy = false) : x.first.pos ≠ x.second.pos := by
  intro eq
  have marked := consume_marks (h := h) (a := x.asset) (i := x.first) ok.first.path.2.1
  have rec₁ := consume_recorded inv.recorded ok.first (fun _ => bind.1)
  exact (eq ▸ marked).2 (no_double_spend rec₁ (hd ▸ ok.second) (bind.2 hd))

/-- Any two successful R0 calls, separated by an arbitrary accepted suffix, use disjoint
real positions, even if the second call chooses another witness or another historical root. -/
theorem no_position_replay {y : Spend} {j : Input} (middle : List Tx)
    (inv : Invariant h s) (ok : SpendOK h s x) (bind : Bindings h s (.spend x))
    (accepted : Throughout h (Enabled h) (applyTx h s (.spend x)) middle)
    (bound : Throughout h (Bindings h) (applyTx h s (.spend x)) middle)
    (later : SpendOK h (run h (applyTx h s (.spend x)) middle) y)
    (laterBound : Bindings h (run h (applyTx h s (.spend x)) middle) (.spend y))
    (firstUse : x.UsesReal i) (nextUse : y.UsesReal j) : i.pos ≠ j.pos := by
  intro eq
  have still := run_remembers (h := h) (spend_marks ok firstUse) middle
  have inv' := run_preserves (step_preserves (tx := .spend x) inv ok bind) accepted bound
  exact spend_needs_unredeemed inv' later laterBound nextUse (eq ▸ still)

end Templar
