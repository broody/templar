import Templar.F1Pool

/-! Connect an accepted public settlement to the F1 statement and the
    authenticated provisional spend. Verification of the native proof and
    its delivery by the pinned route are external to this theorem. -/
namespace Templar.F1.Settlement
open Provisional Sierra

/-- Facts recovered from one pinned statement execution. The accounting
    gate ran on the actual per-occurrence treatment codes. Replacing them by
    identical codes must preserve its result. No registry is assumed here. -/
structure Execution (chain : Nat) (raw : List Nat) (w : Wire.Witness) : Prop where
  decoded : WitnessIO.decode raw = some w
  notes : Slots.notes w = true
  openings : Slots.openings chain w = true
  proofs : Slots.proofs w = true
  gate : ∀ status : Nat → Status,
    (∀ a ∈ w.entries, stateOf ⟨status, w.ctx.through⟩ (Slots.source a) =
      statusBranch a.proof.code w.ctx.through a.slot.cutoff) →
    (Slots.frame w).passes ⟨status, w.ctx.through⟩ = true

/-- Trust the verifier, OS handoff and route only up to a matching binding
    from a pinned execution on the same chain. -/
def Routed (ark : Array Nat) (p : Public) (verdict : Nat) (raw : List Nat) (w : Wire.Witness) :=
  verdict ≠ 0 → Execution p.chain raw w ∧
    Hash.poseidon ark (WitnessIO.preimage (Slots.publicData p.chain w)) =
      Hash.poseidon ark (Pool.preimage p)

/-- Local assumptions on the realized execution and the chosen snapshots.
    The decision binding is only needed for witnessed occurrences. -/
structure Binding (ark : Array Nat) (s : State) (p : Public) (w : Wire.Witness) : Prop where
  publicHash :
    Hash.poseidon ark (WitnessIO.preimage (Slots.publicData p.chain w)) =
      Hash.poseidon ark (Pool.preimage p) →
    WitnessIO.preimage (Slots.publicData p.chain w) = Pool.preimage p
  decisions : ∀ a ∈ w.entries, a.witnessed = true →
    Merkle.BindsPath Hash.node 0 (fun i => code (s.status i)) a.slot.origin
      a.proof.code a.proof.siblings
  notes : ∀ xs tail, s.tree.notes = xs ++ tail → p.root = root xs →
    ∀ n : Wire.Source, n = w.first ∨ (w.dummy ≠ 1 ∧ n = w.second) →
      Merkle.BindsPath Hash.node 0 (Slots.noteRow xs) n.position (n.cm p.chain w.ctx) n.siblings

def atPool (s : State) (w : Wire.Witness) : Snapshot :=
  { w.snapshot with status := s.status }

structure Settled (s : State) (t : Time) (p : Public) (raw : List Nat) (w : Wire.Witness) : Prop where
  decoded : WitnessIO.decode raw = some w
  public_eq : w.publicData p.chain = p
  run : F1.run p.chain raw = some (w.candidate p.chain)
  current : Slots.Current w s.status
  accepted : Accepted (atPool s w) (w.candidate p.chain).spend
  clock : s.last ≤ t.now ∧ t.now ≤ (atPool s w).through
  fresh : p.nf0 ≠ 0 ∧ p.nf1 ≠ 0 ∧ p.nf0 ≠ p.nf1 ∧ p.nf0 ∉ s.used ∧ p.nf1 ∉ s.used
  members : ∃ xs tail, s.tree.notes = xs ++ tail ∧ p.root = root xs ∧
    xs[w.first.position]? = some (w.first.cm p.chain w.ctx) ∧
    (w.dummy ≠ 1 → xs[w.second.position]? = some (w.second.cm p.chain w.ctx))

theorem refines {cfg s t p verdict ark raw w}
    (ok : allowed cfg s t p verdict = true) (state : s.Valid)
    (route : Routed ark p verdict raw w) (localBinding : Binding ark s p w) :
    Settled s t p raw w := by
  simp only [allowed, Bool.and_eq_true, decide_eq_true_eq, Pool.verified,
    clock_iff, decision_iff, freshPair_iff] at ok
  obtain ⟨⟨⟨⟨⟨⟨⟨_, time⟩, known⟩, decision⟩, _⟩, proof⟩, fresh⟩, _⟩ := ok
  obtain ⟨exec, hashed⟩ := route proof
  have decoded := exec.decoded
  rw [WitnessIO.decode_eq] at decoded
  have bounds := Wire.bounded decoded
  have words := localBinding.publicHash hashed
  rw [preimage_eq, Slots.public_eq p.chain bounds] at words
  have eq := WitnessIO.preimage_injective words
  have ctx : w.ctx = p.ctx := congrArg Public.ctx eq
  have reg : Slots.Current w s.status := by
    refine ⟨?_, localBinding.decisions⟩
    rw [ctx]
    exact decision
  have gate := exec.gate s.status (Slots.state_eq bounds reg exec.proofs)
  have accepted : Slots.accept p.chain s.status w = true := by
    simp only [Slots.accept, exec.notes, exec.proofs, exec.openings, gate, Bool.and_self]
  have run : F1.run p.chain raw = some (w.candidate p.chain) := by
    rw [F1.run, F1.decode, decoded, Option.bind_some]
    exact (Slots.accept_iff p.chain bounds reg).mp accepted
  obtain ⟨xs, tail, pref, snapshot⟩ := recorded_prefix state.1 known
  have membership := Slots.note_membership bounds exec.openings
    ((congrArg Public.root eq).trans snapshot) (localBinding.notes xs tail pref snapshot)
  refine ⟨exec.decoded, eq, run, reg, run_at_current run (Slots.authenticated _ bounds reg exec.proofs),
    ⟨time.1, ?_⟩, fresh, xs, tail, pref, snapshot, membership⟩
  change t.now ≤ w.ctx.through
  rw [ctx]
  exact time.2.1

namespace Settled
attribute [local irreducible] Hash.nullifier Hash.note Hash.owner Hash.node Hash.nk
variable {s : State} {t : Time} {p : Public} {raw : List Nat} {w : Wire.Witness}

theorem active (h : Settled s t p raw w) {k : Label} (act : (atPool s w).kind k = .active) :
    s.status k.origin = .pending ∧ t.now < k.cutoff :=
  (active_before_cutoff h.clock.2 act).2

theorem retained (h : Settled s t p raw w) {k : Label} (who : Nat)
    (hold : s.status k.origin = .flagged ∨ (s.status k.origin = .pending ∧ k.cutoff ≤ t.now)) :
    let spend := (w.candidate p.chain).spend
    owned k who spend.outputs = owned k who spend.inputs := by
  apply held_owner h.accepted _ who
  rcases hold with flag | ⟨pending, late⟩
  · exact flagged_held flag
  · exact missing_seal_held pending late h.clock.2

theorem exit_bound (h : Settled s t p raw w) :
    let spend := (w.candidate p.chain).spend
    p.ctx.withdrawal ≤ spend.finalIn + principal (retired (atPool s w) spend.inputs) := by
  have ctx : w.ctx = p.ctx := congrArg Public.ctx h.public_eq
  rw [← ctx]
  exact final_only_exit h.accepted

def Real (w : Wire.Witness) (a : Wire.Source) :=
  a = w.first ∨ (w.dummy ≠ 1 ∧ a = w.second)

private theorem still_present {xs : List Nat} {pos cm : Nat} (h : xs[pos]? = some cm)
    (tail : List Nat) : (xs ++ tail)[pos]? = some cm := by
  rw [List.getElem?_append_left (List.getElem?_eq_some_iff.mp h).1, h]

theorem member (h : Settled s t p raw w) {a : Wire.Source} (live : Real w a) :
    s.tree.notes[a.position]? = some (a.cm p.chain w.ctx) := by
  obtain ⟨xs, tail, eq, _, left, right⟩ := h.members
  rw [eq]
  rcases live with rfl | ⟨real, rfl⟩
  · exact still_present left tail
  · exact still_present (right real) tail

private theorem nf (h : Settled s t p raw w) {a : Wire.Source} (live : Real w a) :
    let n := Hash.nullifier a.sk (a.cm p.chain w.ctx) a.position
    n = p.nf0 ∨ n = p.nf1 := by
  rcases live with rfl | ⟨_, rfl⟩
  · exact Or.inl (congrArg Public.nf0 h.public_eq)
  · exact Or.inr (congrArg Public.nf1 h.public_eq)

/-- Local note/owner binding is needed to identify the nullifier key.
    It suffices for the particular pair of openings under comparison. -/
theorem distinct_positions (h : Settled s t p raw w) (real : w.dummy ≠ 1)
    (key : w.first.cm p.chain w.ctx = w.second.cm p.chain w.ctx →
      Hash.nk w.first.sk = Hash.nk w.second.sk) : w.first.position ≠ w.second.position := by
  intro pos
  have a := h.member (.inl rfl)
  rw [pos] at a
  have same := Option.some.inj (a.symm.trans (h.member (.inr ⟨real, rfl⟩)))
  apply h.fresh.2.2.1
  rw [← congrArg Public.nf0 h.public_eq, ← congrArg Public.nf1 h.public_eq]
  simp only [Wire.Witness.publicData, same, pos, Hash.same_nullifier (key same)]

theorem no_position_replay (h : Settled s t p raw w) {cfg later t' q raw' w'}
    (trace : Trace cfg (commit s t p) later) (next : Settled later t' q raw' w')
    {a b : Wire.Source} (left : Real w a) (right : Real w' b)
    (key : a.cm p.chain w.ctx = b.cm q.chain w'.ctx → Hash.nk a.sk = Hash.nk b.sk) :
    a.position ≠ b.position := by
  intro pos
  obtain ⟨tail, eq⟩ := trace_append trace
  have earlier := still_present (h.member left) [p.x.cm, p.y.cm, p.z.cm]
  rw [← (publish_stamps s.tree t.height p).1] at earlier
  have laterLeaf := next.member right
  rw [eq, ← pos] at laterLeaf
  have same := Option.some.inj ((still_present earlier tail).symm.trans laterLeaf)
  have used : Hash.nullifier a.sk (a.cm p.chain w.ctx) a.position ∈ later.used := by
    apply trace_used trace
    rcases h.nf left with n | n <;> simp [commit, n]
  rw [Hash.same_nullifier (key same), same, pos] at used
  rcases next.nf right with n | n
  · rw [n] at used; exact next.fresh.2.2.2.1 used
  · rw [n] at used; exact next.fresh.2.2.2.2 used

end Settled
end Templar.F1.Settlement
