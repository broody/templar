import Templar.F1Slots
import Templar.F1SierraOpenings

/-! Prove the compiled opening predicates independently of the registry.
    The transaction chain arrives as a felt. Its canonical representation
    check is explicit here since the executable model accepts naturals. -/
namespace Templar.F1.Sierra.Slots

attribute [local irreducible] Hash.owner Hash.node Hash.note Hash.nullifier

namespace Opening

theorem context_iff (chain : Nat) (c : Context) :
    context chain c = true ↔ 0 < chain ∧ c.pool ≠ 0 ∧ c.token ≠ 0 ∧
      (c.recipient = 0 ↔ c.withdrawal = 0) := by
  by_cases h : c.recipient = 0 <;> simp [context, h, Nat.pos_iff_ne_zero]

theorem nonzero_iff {x : Nat} (bound : x < 2^256) : nonzero x = true ↔ x ≠ 0 := by
  have zero : nonzero x = false ↔ change x 0 = true := by
    have digit (i : Nat) : limb 0 i = 0 := by simp [limb]
    simp only [nonzero, change, digit, Bool.and_eq_true, decide_eq_true_eq]
    repeat' split
    all_goals simp_all
  rw [change_iff bound (by decide)] at zero
  simpa only [Bool.not_eq_false] using (not_congr zero)

theorem paired_iff (dummy : Nat) (a b : Input)
    (ra : a.root < 2^256) (rb : b.root < 2^256)
    (oa : a.owner < 2^256) (ob : b.owner < 2^256) :
    paired dummy a b = true ↔ 0 < a.total ∧
      (if dummy = 1 then b.total = 0 else a.owner = b.owner ∧ a.root = b.root) := by
  by_cases h : dummy = 1
  · simp [paired, h]
  rw [ite_eq_right h, @and_comm (a.owner = b.owner) _, ← change_iff ra rb, ← change_iff oa ob]
  simp only [paired, ite_eq_right h, change, Bool.and_eq_true, decide_eq_true_eq, and_assoc]

theorem nullifiers_iff (a b : Nat) :
    nullifiers a b = true ↔ a ≠ 0 ∧ b ≠ 0 ∧ a ≠ b := by
  unfold nullifiers
  repeat' split
  all_goals simp <;> omega

theorem published_iff (p : Published) :
    published p = true ↔ p.delivery ≠ 0 ∧ p.cm ≠ 0 := by
  unfold published
  split <;> simp <;> omega

theorem destination_iff {d : Wire.Destination} (h : d.Bounded) (chain c) :
    destination chain c d = true ↔ d.receiver ≠ 0 ∧ d.rho ≠ 0 ∧ d.delivery ≠ 0 ∧
      d.value.cm chain c d.receiver d.rho ≠ 0 := by
  simp only [destination, Bool.and_eq_true, nonzero_iff h.receiver, nonzero_iff h.rho,
    published_iff, output, commitment_eq h.value, and_assoc]

private theorem cm_bound (chain c s) : (input chain c s).cm < 2^256 := by
  apply Hash.note_bound

private theorem root_bound (chain c s) : (input chain c s).root < 2^256 := by
  have bounded (level pos x : Nat) (xs : List Nat) (hx : x < 2^256) :
      path level pos x xs < 2^256 := by
    induction xs generalizing level pos x with
    | nil => exact hx
    | cons sib xs ih =>
      rw [path]
      split <;> exact ih _ _ _ (Hash.node_bound _ _ _)
  exact bounded _ _ _ _ (cm_bound chain c s)

theorem inputs_iff (chain c a b dummy) :
    paired dummy (input chain c a) (input chain c b) = true ↔ 0 < a.value.total ∧
      (if dummy = 1 then b.value.total = 0 else
        Hash.owner a.sk = Hash.owner b.sk ∧
        (input chain c a).root = (input chain c b).root) :=
  paired_iff _ _ _ (root_bound chain c a) (root_bound chain c b)
    (Hash.owner_bound a.sk) (Hash.owner_bound b.sk)

end Opening

open Templar.F1.Sierra.Slots.Opening

def openings (chain : Nat) (w : Wire.Witness) :=
  decide (chain < Hash.prime) && Opening.checks chain w

theorem openings_eq {w : Wire.Witness} (chain : Nat) (b : w.Bounded) :
    openings chain w = w.openings chain := by
  obtain ⟨_, _, a, d, x, y, z⟩ := b
  apply Bool.eq_iff_iff.mpr
  simp only [openings, checks, Wire.Witness.openings, Bool.and_eq_true, decide_eq_true_eq,
    context_iff, nonzero_iff a.sk, nonzero_iff a.rho, nonzero_iff d.sk, nonzero_iff d.rho,
    nonzero_iff (cm_bound chain w.ctx w.first), nonzero_iff (cm_bound chain w.ctx w.second),
    inputs_iff, nullifiers_iff, destination_iff x, destination_iff y, destination_iff z]
  simp only [Wire.Witness.publicData, Wire.Source.cm, input, path_eq,
    commitment_eq a.value, commitment_eq d.value, and_assoc]
  constructor
  · rintro ⟨felt, pos, pool, token, dest, sk, rho, cm, sk', rho', rest⟩
    exact ⟨pos, felt, pool, token, dest, sk, rho, sk', rho', cm, rest⟩
  · rintro ⟨pos, felt, pool, token, dest, sk, rho, sk', rho', cm, rest⟩
    exact ⟨felt, pos, pool, token, dest, sk, rho, cm, sk', rho', rest⟩

/-- A zero-padded list of commitments at a particular note root. -/
def noteRow (cms : List Nat) : Merkle.Row := fun i => cms[i]?.getD 0

private theorem member_of_path {s : Wire.Source} {chain ctx cms}
    (b : s.Bounded) (nz : s.cm chain ctx ≠ 0)
    (root : Merkle.path Hash.node 0 s.position (s.cm chain ctx) s.siblings =
      Merkle.root Hash.node 0 (noteRow cms) 32)
    (binds : Merkle.BindsPath Hash.node 0 (noteRow cms) s.position (s.cm chain ctx) s.siblings) :
    cms[s.position]? = some (s.cm chain ctx) := by
  have leaf := Merkle.path_binds_leaf (by rw [b.depth]; exact b.position)
    (by rw [b.depth]; exact root) binds
  unfold noteRow at leaf
  cases h : cms[s.position]? with
  | none => simp [h, nz] at leaf
  | some cm => simp [h] at leaf; rw [leaf]

/-- The supplied snapshot and local path binding connect the compiled root
    checks to actual positions. No second path premise is needed for a dummy. -/
theorem note_membership {w : Wire.Witness} {chain cms} (b : w.Bounded)
    (ok : openings chain w = true)
    (known : (w.publicData chain).root = Merkle.root Hash.node 0 (noteRow cms) 32)
    (binds : ∀ s : Wire.Source, s = w.first ∨ (w.dummy ≠ 1 ∧ s = w.second) →
      Merkle.BindsPath Hash.node 0 (noteRow cms) s.position (s.cm chain w.ctx) s.siblings) :
    cms[w.first.position]? = some (w.first.cm chain w.ctx) ∧
      (w.dummy ≠ 1 → cms[w.second.position]? = some (w.second.cm chain w.ctx)) := by
  rw [openings_eq chain b] at ok
  simp only [Wire.Witness.openings, Bool.and_eq_true, decide_eq_true_eq] at ok
  obtain ⟨_, _, _, _, _, _, _, _, _, nz, nz', _, common, _⟩ := ok.1.1.1
  refine ⟨member_of_path b.2.2.1 nz known (binds _ (.inl rfl)), ?_⟩
  intro real
  rw [ite_eq_right real] at common
  exact member_of_path b.2.2.2.1 nz' (common.2.symm.trans known) (binds _ (.inr ⟨real, rfl⟩))

end Templar.F1.Sierra.Slots
