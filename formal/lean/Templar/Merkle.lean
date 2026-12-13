import Templar.History

/-! Ideal padded Merkle tree for R0's path guard. Index bits are consumed
least-significant first. The node operation takes the bottom-up tree level. -/
namespace Templar.Merkle

abbrev Node := Nat → Digest → Digest → Digest
abbrev Row := Nat → Digest

def children (row : Row) (p : Nat) := (row (2*p), row (2*p+1))
def parents (node : Node) (level : Nat) (row : Row) : Row :=
  fun p => Function.uncurry (node level) (children row p)

def root (node : Node) (level : Nat) (row : Row) : Nat → Digest
  | 0 => row 0
  | height + 1 => root node (level + 1) (parents node level row) height

def ordered (pos leaf sibling : Nat) :=
  if pos % 2 = 0 then (leaf, sibling) else (sibling, leaf)

def path (node : Node) (level pos leaf : Nat) : List Digest → Digest
  | [] => leaf
  | sib :: siblings => path node (level + 1) (pos / 2)
      (Function.uncurry (node level) (ordered pos leaf sib)) siblings

/-- At each traversed level, exclude a collision between the supplied child pair and the
pair at the same parent in the canonical row. All off-path NODE calls are unrestricted. -/
def BindsPath (node : Node) (level : Nat) (row : Row) (pos leaf : Nat) : List Digest → Prop
  | [] => True
  | sib :: siblings =>
    let pair := ordered pos leaf sib
    BindsPair (Function.uncurry (node level)) pair (children row (pos / 2)) ∧
    BindsPath node (level + 1) (parents node level row) (pos / 2)
      (Function.uncurry (node level) pair) siblings

theorem path_binds_leaf {node : Node} {level : Nat} {row : Row} {pos leaf : Nat} {siblings}
    (bounded : pos < 2 ^ siblings.length)
    (rootEq : path node level pos leaf siblings = root node level row siblings.length)
    (binding : BindsPath node level row pos leaf siblings) : leaf = row pos := by
  induction siblings generalizing level row pos leaf with
  | nil =>
    have zero : pos = 0 := by simpa using bounded
    exact zero ▸ rootEq
  | cons sib rest ih =>
    have parentBound : pos / 2 < 2 ^ rest.length := by
      simp only [List.length_cons, Nat.pow_succ] at bounded
      omega
    have parentEq := ih (level := level + 1) (row := parents node level row) (pos := pos / 2)
      (leaf := Function.uncurry (node level) (ordered pos leaf sib)) parentBound rootEq binding.2
    have same := binding.1 parentEq
    by_cases even : pos % 2 = 0
    · have idx : 2 * (pos / 2) = pos := by omega
      simpa [ordered, even, children, idx] using congrArg Prod.fst same
    · have idx : 2 * (pos / 2) + 1 = pos := by omega
      simpa [ordered, even, children, idx] using congrArg Prod.snd same

/-- Padding starts at the end of the recorded prefix, even when later notes occupy those
positions in the current book. -/
def leaves (h : Hashes) (b : Book) (count : Nat) : Row :=
  fun p => if p < count then (b.slots[p]?.map (fun slot => h.note slot.note)).getD 0 else 0

private theorem leaves_at (h : Hashes) (b : Book) (count p : Nat) :
    leaves h b count p = if p < count then (b.notes[p]?.map h.note).getD 0 else 0 := by
  simp [leaves, Book.notes, Option.map_map, Function.comp_def]

theorem leaves_consume (h : Hashes) (b : Book) (count a : Nat) (i : Input) (dummy : Bool) :
    leaves h (consume h b a i dummy) count = leaves h b count := by
  funext p
  rw [leaves_at, leaves_at, consume_notes]

/-- A recorded count and the corresponding ideal padded digest. The representation of
Cairo's accepted root history by these snapshots is a separate storage obligation. -/
structure Snapshot (h : Hashes) (node : Node) (s : State) (count digest : Nat) : Prop where
  recorded : count ∈ s.roots
  fits : count ≤ s.book.slots.length
  digest_eq : digest = root node 0 (leaves h s.book count) 32

private theorem run_keeps_count (h : Hashes) {s : State} {count : Nat}
    (recorded : count ∈ s.roots) (txs : List Tx) : count ∈ (run h s txs).roots := by
  induction txs generalizing s with
  | nil => exact recorded
  | cons tx txs ih =>
    apply ih
    cases tx with
    | deposit => exact List.mem_cons_of_mem _ recorded
    | spend x => simp [applyTx]; split <;> simp [recorded]

/-- Subsequent appends and redemptions preserve every recorded ideal snapshot, including
its digest. The count bound excludes a prefix that did not yet exist. -/
theorem snapshot_after_run {h : Hashes} {node : Node} {s : State} {count digest : Nat}
    (snapshot : Snapshot h node s count digest) (txs : List Tx) :
    Snapshot h node (run h s txs) count digest := by
  have appended := history_append_only h s txs
  have fits : count ≤ s.book.notes.length := by simpa [Book.notes] using snapshot.fits
  refine ⟨run_keeps_count h snapshot.recorded txs, ?_, ?_⟩
  · simpa [Book.notes] using Nat.le_trans fits appended.length_le
  · rw [snapshot.digest_eq]
    congr 1
    funext p
    rw [leaves_at, leaves_at]
    by_cases inside : p < count
    · obtain ⟨tail, eq⟩ := appended
      rw [← eq, List.getElem?_append_left (Nat.lt_of_lt_of_le inside fits)]
    · simp [inside]

/-- Discharges the real branch of InputOK.path from a Cairo-shaped path against an ideal
recorded root. No occupied-position premise. The nonzero candidate excludes a NOTE opening
of the protocol's empty leaf. -/
theorem occupied_member {h : Hashes} {b : Book} {a count : Nat} {i : Input} {node : Node}
    {siblings : List Digest} (depth : siblings.length = 32) (bounded : i.pos < 2^32)
    (nonempty : h.note (i.note h a) ≠ 0)
    (rootEq : path node 0 i.pos (h.note (i.note h a)) siblings = root node 0 (leaves h b count) 32)
    (binding : BindsPath node 0 (leaves h b count) i.pos (h.note (i.note h a)) siblings) :
    i.pos < count ∧ i.pos < b.slots.length ∧ h.note (b.slot i.pos).note = h.note (i.note h a) := by
  have eq := path_binds_leaf (depth ▸ bounded) (depth ▸ rootEq) binding
  by_cases inside : i.pos < count
  · rcases found : b.slots[i.pos]? with _ | slot
    · exact False.elim (nonempty (by simpa [leaves, inside, found] using eq))
    · have existsSlot := List.getElem?_eq_some_iff.mp found
      exact ⟨inside, existsSlot.1, by simpa [Book.slot, leaves, inside, found] using eq.symm⟩
  · exact False.elim (nonempty (by simpa [leaves, inside] using eq))

end Templar.Merkle
