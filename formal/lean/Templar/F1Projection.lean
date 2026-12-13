import Templar.F1Openings

/-! From the extracted reader and opening guards to both accounting spans
and the public output. -/
namespace Templar.F1.Sierra.Slots
open Provisional

attribute [local irreducible] Hash.owner Hash.node Hash.note Hash.nullifier

theorem positive_sources (w : Wire.Witness) :
    sources (frame w).src = w.positive.map source := by
  simp only [frame, sources, entries_eq, List.filter_map, Wire.Witness.positive]
  rfl

theorem input_lots (w : Wire.Witness) :
    lots (frame w).src = w.positive.map Entry.lot := by
  rw [lots, positive_sources, List.map_map]
  rfl

theorem output_lots {w : Wire.Witness} (b : w.Bounded) :
    (frame w).dst = w.x.lots ++ w.y.lots ++ w.z.lots := by
  obtain ⟨_, _, _, _, x, y, z⟩ := b
  simp only [frame, destinations_eq x, destinations_eq y, destinations_eq z]

theorem spend_eq {w : Wire.Witness} (chain : Nat) (b : w.Bounded) :
    (frame w).spend = (w.candidate chain).spend := by
  rw [Frame.spend, input_lots, output_lots b]
  simp only [Wire.Witness.candidate, frame, live]

theorem snapshot_eq (w : Wire.Witness) (current : Nat → Status) :
    snapshot ⟨current, w.ctx.through⟩ (frame w).src = { w.snapshot with status := current } := by
  rw [snapshot, positive_sources]
  simp only [List.any_map]
  rfl

private theorem principal_live (xs : List Lot) : principal (live xs) = principal xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    by_cases h : x.amount = 0 <;> simp [principal, live, h] at * <;> exact ih

private theorem cover (v : Wire.Value) (h : v.valid = true) :
    v.first.amount + v.second.amount ≤ v.total := by
  simp only [Wire.Value.valid, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.2.1

private theorem owner_or_dummy {w : Wire.Witness} {chain} (h : w.openings chain = true) :
    w.second.value.total = 0 ∨ Hash.owner w.first.sk = Hash.owner w.second.sk := by
  simp only [Wire.Witness.openings, Bool.and_eq_true, decide_eq_true_eq] at h
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, common, _⟩ := h.1.1.1
  split at common
  · exact Or.inl common
  · exact Or.inr common.1

theorem frame_valid {w : Wire.Witness} {chain} (b : w.Bounded)
    (opening : w.openings chain = true) (ok : notes w = true) : Valid (frame w) := by
  rw [notes_eq b] at ok
  simp only [Wire.Witness.notesOK, Bool.and_eq_true] at ok
  obtain ⟨⟨⟨⟨a, d⟩, x⟩, y⟩, z⟩ := ok
  have left := cover _ a
  have right := cover _ d
  have outEq := output_lots b
  obtain ⟨withdrawal, _, first, second, dx, dy, dz⟩ := b
  apply valid_of_widths
  · rw [input_lots]
    intro t ht
    obtain ⟨s, hs, rfl⟩ := List.mem_map.mp ht
    obtain ⟨mem, pos⟩ := List.mem_filter.mp hs
    simp only [Wire.Witness.entries, Wire.Source.entries, List.mem_append,
      List.mem_cons, List.not_mem_nil, or_false] at mem
    change s.owner = Hash.owner w.first.sk
    rcases mem with (rfl | rfl) | (rfl | rfl)
    · rfl
    · rfl
    all_goals
      rcases owner_or_dummy opening with zero | same
      · simp only [bne_iff_ne] at pos
        dsimp at pos
        omega
      · exact same.symm
  · have proj (xs : List Source) : lots xs = live (xs.map Source.toLot) := by
      simp [lots, sources, live, List.filter_map, Function.comp_def]
    rw [proj, principal_live]
    simp only [principal, frame, entries, List.map_cons, List.map_nil, source,
      List.sum_cons, List.sum_nil]
    omega
  · rw [principal_live, outEq]
    have cx := cover _ x
    have cy := cover _ y
    have cz := cover _ z
    simp [principal, Wire.Destination.lots, Wire.Slot.lot, frame]
    omega
  · exact first.value.1
  · exact second.value.1
  · have hx := dx.value.1
    have hy := dy.value.1
    have hz := dz.value.1
    simp only [frame]
    omega
  · exact withdrawal

private theorem treatment {w : Wire.Witness} {current : Nat → Status}
    (b : w.Bounded) (reg : Current w current) (ok : proofs w = true)
    (a : Entry) (ha : a ∈ w.positive) :
    stateOf ⟨current, w.ctx.through⟩ (source a) = number (a.action w.ctx.through) := by
  rw [classification]
  change number (classify a.lot.label w.ctx.through
    (if a.witnessed then some (current a.slot.origin) else none)) = _
  unfold Entry.action
  cases h : a.witnessed with
  | false => rfl
  | true => rw [decision_current b reg ok a (List.mem_filter.mp ha).1 h]

private theorem number_inj {a b} (h : number a = number b) : a = b := by
  cases a <;> cases b <;> simp_all [number]

theorem coherent_iff {w : Wire.Witness} {current : Nat → Status}
    (b : w.Bounded) (reg : Current w current) (ok : proofs w = true) :
    w.coherent = true ↔ UniqueCutoff (frame w).src ∧
      Agree ⟨current, w.ctx.through⟩ (frame w).src := by
  simp only [Wire.Witness.coherent, List.all_eq_true, Bool.or_eq_true, bne_iff_ne,
    Bool.and_eq_true, beq_iff_eq, UniqueCutoff, Agree, positive_sources, List.forall_mem_map]
  constructor
  · intro h
    constructor
    · intro a ha d hd same
      exact ((h a ha d hd).resolve_left (fun ne => ne same)).1
    · intro a ha d hd same
      rw [treatment b reg ok a ha, treatment b reg ok d hd]
      exact congrArg number ((h a ha d hd).resolve_left (fun ne => ne same)).2
  · rintro ⟨cutoff, agree⟩ a ha d hd
    by_cases same : d.slot.origin = a.slot.origin
    · have h := agree a ha d hd same
      rw [treatment b reg ok a ha, treatment b reg ok d hd] at h
      exact Or.inr ⟨cutoff a ha d hd same, number_inj h⟩
    · exact Or.inl same

private theorem check_current {c : Candidate} {current : Nat → Status}
    (h : Authenticated c current) :
    check { c with snapshot := { c.snapshot with status := current } } = check c := by
  have eq (k : Label) :
      Snapshot.kind { c.snapshot with status := current } k = c.snapshot.kind k := by
    cases ev : c.snapshot.evidence k with
    | false => simp [Snapshot.kind, ev]
    | true => simp [Snapshot.kind, ev, h k ev]
  simp only [check, eq]

theorem passes_iff {w : Wire.Witness} {chain} {current : Nat → Status}
    (b : w.Bounded) (reg : Current w current) (ok : proofs w = true)
    (opening : w.openings chain = true) (n : notes w = true) :
    (frame w).passes ⟨current, w.ctx.through⟩ = true ↔
      check (w.candidate chain) = true ∧ w.coherent = true := by
  rw [gate_iff_check _ (frame_valid b opening n) (w.publicData chain),
    ← coherent_iff b reg ok, spend_eq chain b, snapshot_eq]
  exact and_congr_left' (iff_of_eq (congrArg (· = true)
    (check_current (authenticated chain b reg ok))))

/-- Reconstruct the commitments and root consumed by the binding using the
    extracted packing, domain levels, node order and actual receivers. -/
def publicData (chain : Nat) (w : Wire.Witness) : Public :=
  let a := Opening.input chain w.ctx w.first
  let b := Opening.input chain w.ctx w.second
  let out := Opening.output chain w.ctx
  ⟨chain, w.ctx, a.root, a.nf, b.nf, out w.x, out w.y, out w.z⟩

theorem public_eq {w : Wire.Witness} (chain : Nat) (b : w.Bounded) :
    publicData chain w = w.publicData chain := by
  obtain ⟨_, _, a, d, x, y, z⟩ := b
  simp only [publicData, Opening.input, Opening.output, commitment_eq a.value,
    commitment_eq d.value, commitment_eq x.value, commitment_eq y.value,
    commitment_eq z.value, path_eq, Wire.Witness.publicData, Wire.Source.cm]

/-- The registry represents the status values of the witnessed slots.
    state_eq proves this substitution for each occurrence under Current. -/
def accept (chain : Nat) (current : Nat → Status) (w : Wire.Witness) : Bool :=
  notes w && proofs w && openings chain w &&
    (frame w).passes ⟨current, w.ctx.through⟩

theorem accept_iff {w : Wire.Witness} {current : Nat → Status} (chain : Nat)
    (b : w.Bounded) (reg : Current w current) :
    accept chain current w = true ↔
      (validate chain w).filter check = some (w.candidate chain) := by
  simp only [accept, openings_eq chain b, Bool.and_eq_true]
  by_cases n : notes w = true
  · by_cases p : proofs w = true
    · by_cases o : w.openings chain = true
      · rw [passes_iff b reg p o n]
        simp [validate, ← notes_eq b, ← proofs_eq, n, p, o, and_comm]
      · simp [validate, o]
    · simp [validate, ← proofs_eq, p]
  · simp [validate, ← notes_eq b, n]

def evaluate (chain : Nat) (current : Nat → Status) (raw : List Nat) : Option Public := do
  let w ← WitnessIO.decode raw
  guard (accept chain current w)
  return publicData chain w

theorem evaluate_eq (chain : Nat) (raw : List Nat) (current : Nat → Status)
    (reg : ∀ w, Wire.decode raw = some w → Current w current) :
    evaluate chain current raw = (F1.run chain raw).map Candidate.publicData := by
  unfold evaluate F1.run F1.decode
  rw [WitnessIO.decode_eq]
  cases h : Wire.decode raw with
  | none => rfl
  | some w =>
    have b := Wire.bounded h
    have eq := accept_iff chain b (reg w h)
    by_cases ok : accept chain current w = true
    · simp [guard, ok, eq.mp ok, public_eq chain b, Wire.Witness.candidate]
    · have reject : (validate chain w).filter check = none := by
        have ne := mt eq.mpr ok
        unfold validate at *
        split <;> simp_all
      simp [guard, ok, reject]

/-- Compose the extracted checks with the public preimage and message
    serializers, using the same hash implementation on both sides. -/
theorem output_eq (ark : Array Nat) (address cls chain : Nat) (raw : List Nat)
    (current : Nat → Status) (reg : ∀ w, Wire.decode raw = some w → Current w current) :
    (evaluate chain current raw).map (WitnessIO.output (Hash.poseidon ark) address cls) =
      (F1.run chain raw).map (fun c => c.publicData.output ark address cls) := by
  simp only [evaluate_eq chain raw current reg, Option.map_map, Function.comp_def,
    WitnessIO.output_eq]

theorem run_retention {chain raw c current k} (accepted : F1.run chain raw = some c)
    (reg : ∀ w, Wire.decode raw = some w → Current w current)
    (flag : current k.origin = .flagged) (who : Nat) :
    owned k who c.spend.outputs = owned k who c.spend.inputs := by
  apply run_retains_flag accepted _ flag who
  simp [F1.run, F1.decode, Option.bind_eq_some_iff] at accepted
  obtain ⟨⟨w, hw, hv⟩, _⟩ := accepted
  unfold validate at hv
  split at hv
  · rename_i h
    cases hv
    rw [Bool.and_eq_true, Bool.and_eq_true, Bool.and_eq_true] at h
    exact authenticated chain (Wire.bounded hw) (reg w hw) (by rw [proofs_eq]; exact h.1.1.2)
  · contradiction

end Templar.F1.Sierra.Slots
