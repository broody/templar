import Templar.Provisional
import Templar.F1Wire

/-! Executable F1 statement. Read the private data span in the same order as
    the Cairo entry point, including all padded paths. The separate pool checks
    (current registry root, note root, clock, fresh nullifiers) precede economic
    interpretation of the resulting spend. -/
namespace Templar.F1
open Provisional

/-- A decoded statement with its public Poseidon preimage and economic projection.
    If no evidence is used for an origin, its stored placeholder status is immaterial. -/
structure Candidate where
  publicData : Public
  snapshot : Snapshot
  spend : Provisional.Spend
  supplied : Nat
  produced : Nat

def Candidate.words (c : Candidate) := c.publicData.words

/-- Recompute the public fields directly from wire data, before
    the accounting projection. -/
def Wire.Value.cm (v : Wire.Value) (chain : Nat) (c : Context) (owner rho : Nat) : Nat :=
  let pack (s : Wire.Slot) := Provisional.word ⟨s.origin, s.cutoff⟩ s.amount
  let labels := Hash.node 101 (pack v.first) (pack v.second)
  Hash.note chain c.pool c.token v.total (Hash.node 100 (Hash.inner owner rho) labels)

def Wire.Source.cm (s : Wire.Source) (chain : Nat) (c : Context) :=
  s.value.cm chain c (Hash.owner s.sk) s.rho

def Wire.Witness.publicData (w : Wire.Witness) (chain : Nat) : Public :=
  let nf (s : Wire.Source) := Hash.nullifier s.sk (s.cm chain w.ctx) s.position
  let published (d : Wire.Destination) : Published :=
    ⟨d.value.cm chain w.ctx d.receiver d.rho, d.delivery⟩
  ⟨chain, w.ctx, Merkle.path Hash.node 0 w.first.position (w.first.cm chain w.ctx) w.first.siblings,
    nf w.first, nf w.second, published w.x, published w.y, published w.z⟩


def Wire.Slot.lot (s : Wire.Slot) (owner : Nat) : Lot :=
  ⟨⟨s.origin, s.cutoff⟩, owner, s.amount⟩

def Wire.Slot.valid (s : Wire.Slot) : Bool :=
  decide (if s.amount = 0 then s.origin = 0 ∧ s.cutoff = 0 else s.cutoff ≠ 0)

def Wire.Value.valid (v : Wire.Value) : Bool :=
  v.first.valid && v.second.valid &&
    decide (v.first.amount + v.second.amount ≤ v.total ∧
      (v.second.amount = 0 ∨ (v.first.amount > 0 ∧ v.first.origin < v.second.origin)))

/-- Keep each slot's own evidence even when the same origin occurs twice. -/
structure Entry where
  slot : Wire.Slot
  owner : Nat
  proof : Wire.Evidence

def Entry.lot (a : Entry) := a.slot.lot a.owner
def Entry.witnessed (a : Entry) := a.proof.code != 3
def Entry.status (a : Entry) : Status :=
  if a.proof.code = 0 then .pending else if a.proof.code = 1 then .flagged else .sealed

def Entry.action (a : Entry) (through : Nat) :=
  classify a.lot.label through (if a.witnessed then some a.status else none)

def Entry.auth (a : Entry) (c : Context) : Bool :=
  if a.proof.code = 3 then true else
    decide (a.slot.amount ≠ 0 ∧ c.decisions ≠ 0 ∧
      Merkle.path Hash.node 0 a.slot.origin a.proof.code a.proof.siblings = c.decisions)

def Wire.Source.entries (s : Wire.Source) : List Entry :=
  let owner := Hash.owner s.sk
  [⟨s.value.first, owner, s.first⟩, ⟨s.value.second, owner, s.second⟩]

def Wire.Destination.lots (d : Wire.Destination) :=
  [d.value.first.lot d.receiver, d.value.second.lot d.receiver]

namespace Wire.Witness

def entries (w : Witness) := w.first.entries ++ w.second.entries
def positive (w : Witness) := w.entries.filter (·.slot.amount != 0)

def notesOK (w : Witness) :=
  w.first.value.valid && w.second.value.valid &&
    w.x.value.valid && w.y.value.valid && w.z.value.valid

def evidenceOK (w : Witness) := w.entries.all fun a => a.auth w.ctx

/-- The remaining checks on the statement context, openings and public data.
    A dummy can differ in authority and note root only with a zero total. -/
def openings (w : Witness) (chain : Nat) : Bool :=
  let c := w.ctx
  let a := w.first
  let b := w.second
  let p := w.publicData chain
  let dest (d : Destination) (o : Published) :=
    decide (d.receiver ≠ 0 ∧ d.rho ≠ 0 ∧ d.delivery ≠ 0 ∧ o.cm ≠ 0)
  decide (0 < chain ∧ chain < Hash.prime ∧ c.pool ≠ 0 ∧ c.token ≠ 0 ∧
    (c.recipient = 0 ↔ c.withdrawal = 0) ∧
    a.sk ≠ 0 ∧ a.rho ≠ 0 ∧ b.sk ≠ 0 ∧ b.rho ≠ 0 ∧
    a.cm chain c ≠ 0 ∧ b.cm chain c ≠ 0 ∧ a.value.total > 0 ∧
    (if w.dummy = 1 then b.value.total = 0 else
      Hash.owner a.sk = Hash.owner b.sk ∧
      p.root = Merkle.path Hash.node 0 b.position (b.cm chain c) b.siblings) ∧
    p.nf0 ≠ 0 ∧ p.nf1 ≠ 0 ∧ p.nf0 ≠ p.nf1) &&
    dest w.x p.x && dest w.y p.y && dest w.z p.z

def snapshot (w : Witness) : Snapshot :=
  let used (i : Nat) (a : Entry) := a.slot.origin == i && a.witnessed
  ⟨fun i => ((w.positive.find? (used i)).map Entry.status).getD .pending,
   fun k => w.positive.any (used k.origin), w.ctx.through⟩

/-- One cutoff and one effective treatment per origin. Witness codes can differ. -/
def coherent (w : Witness) :=
  w.positive.all fun a => w.positive.all fun b =>
    b.slot.origin != a.slot.origin ||
      (b.lot.label == a.lot.label && b.action w.ctx.through == a.action w.ctx.through)

def candidate (w : Witness) (chain : Nat) : Candidate :=
  let xs := w.positive.map Entry.lot
  let ys := (w.x.lots ++ w.y.lots ++ w.z.lots).filter (·.amount != 0)
  let before := w.first.value.total + w.second.value.total
  let after := w.x.value.total + w.y.value.total + w.z.value.total
  let s := Provisional.Spend.mk (Hash.owner w.first.sk) xs ys (before - principal xs)
    (after - principal ys) w.ctx.withdrawal
  ⟨w.publicData chain, w.snapshot, s, before, after⟩

end Wire.Witness

def validate (chain : Nat) (w : Wire.Witness) : Option Candidate :=
  if w.notesOK && w.evidenceOK && w.openings chain && w.coherent then
    some (w.candidate chain)
  else none

theorem validate_public {chain w c} (h : validate chain w = some c) :
    c.publicData = w.publicData chain := by
  unfold validate at h
  split at h
  · cases h; rfl
  · contradiction

def decode (chain : Nat) (raw : List Nat) : Option Candidate :=
  (Wire.decode raw).bind (validate chain)

/-- Finite checks on positive slots, in both directions. All sums in Cairo have
    at most six u128 terms. -/
def check (c : Candidate) : Bool :=
  let s := c.spend
  let r := c.snapshot
  decide (principal s.inputs ≤ c.supplied ∧ principal s.outputs ≤ c.produced ∧
    s.finalIn = c.supplied - principal s.inputs ∧ s.finalOut = c.produced - principal s.outputs ∧
    c.supplied = c.produced + s.exitAmount) &&
  s.inputs.all (fun x => x.owner == s.owner &&
    qty x.label s.outputs == (if r.kind x.label = .retire then 0 else qty x.label s.inputs)) &&
  s.outputs.all (fun y => (s.inputs.any (fun x => x.label == y.label)) &&
    (r.kind y.label != .held || y.owner == s.owner))

def run (chain : Nat) (raw : List Nat) : Option Candidate :=
  (decode chain raw).filter check

theorem sums_exact : 6 * (2^128 - 1) < Hash.prime := by decide

theorem checked {c : Candidate} (h : check c = true) : Accepted c.snapshot c.spend := by
  simp [check, List.all_eq_true, List.any_eq_true] at h
  obtain ⟨⟨⟨hi, ho, fi, fo, total⟩, ins⟩, outs⟩ := h
  constructor
  · exact fun x hx => (ins x hx).1
  · exact all_labels (fun x hx => (ins x hx).2) (fun y hy => (outs y hy).1)
  · intro y hy held
    have h := (outs y hy).2
    simpa [held] using h
  · omega

theorem run_refines {chain raw c} (ok : run chain raw = some c) :
    Accepted c.snapshot c.spend := by
  simp [run] at ok
  exact checked ok.2

theorem run_exit {chain raw c} (ok : run chain raw = some c) :
    c.spend.exitAmount ≤ c.spend.finalIn + principal (retired c.snapshot c.spend.inputs) :=
  final_only_exit (run_refines ok)

/-- Only status claims actually used by the relation require authentication.
    For a real settlement this premise follows per witnessed origin from
    decision_binds, a current root and the corresponding path binding. -/
def Authenticated (c : Candidate) (current : Nat → Status) :=
  ∀ k, c.snapshot.evidence k = true → c.snapshot.status k.origin = current k.origin

theorem run_at_current {chain raw c current} (ok : run chain raw = some c)
    (auth : Authenticated c current) :
    Accepted { c.snapshot with status := current } c.spend := by
  have eq (k : Label) :
      Snapshot.kind { c.snapshot with status := current } k = c.snapshot.kind k := by
    cases ev : c.snapshot.evidence k with
    | false => simp [Snapshot.kind, ev]
    | true => simp [Snapshot.kind, ev, auth k ev]
  have h := run_refines ok
  exact ⟨h.sameOwner, fun k => by rw [eq]; exact h.labels k,
    fun y hy held => h.held y hy ((eq y.label).symm.trans held), h.total⟩

theorem run_retains_flag {chain raw c current k} (ok : run chain raw = some c)
    (auth : Authenticated c current) (flag : current k.origin = .flagged) (who : Nat) :
    owned k who c.spend.outputs = owned k who c.spend.inputs :=
  held_owner (run_at_current ok auth) (flagged_held flag) who

end Templar.F1
