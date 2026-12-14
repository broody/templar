import Templar.F1Notes
import Templar.F1Decision

/-! Concrete logical storage projection. Slots are addressed by their Cairo
    keys. Syscall layout, authorizations, parsed outputs and external token
    effects are separate obligations. The ledger tracks the F1 asset only. -/
namespace Templar.F1.Storage
open Settlement Sierra Provisional
attribute [local irreducible] Hash.node climb decidePath

structure Store where
  notes : Notes
  decisions : Memory
  nullifiers : Nat → Nat
  last : Nat
  held : Nat

structure Models (r : Store) (s : Settlement.State) : Prop where
  notes : r.notes.Models s.tree
  decisions : Decisions r.decisions s.status
  bits : r.nullifiers = spent s.used
  clock : r.last = s.last
  held : r.held = s.held

def Store.empty (all : Bool) : Store :=
  ⟨Notes.empty all, blank, fun _ => 0, 0, 0⟩

theorem initialized (all) : Models (Store.empty all) initial :=
  ⟨empty_notes all, blank_fits true 32 0 1, by funext i; simp [Store.empty, initial, spent], rfl, rfl⟩

theorem tick_refines {r s} (cfg : Config) (now : Nat) (before : Models r s)
    (later : r.last ≤ now) :
    Models {r with last := now} {s with last := now} ∧ Step cfg s {s with last := now} :=
  ⟨⟨before.notes, before.decisions, before.bits, rfl, before.held⟩,
    .tick s now (before.clock ▸ later)⟩

def Store.install (all : Bool) (now : Nat) : Store := {Store.empty all with last := now}

theorem install_refines (cfg : Config) (all now) :
    Models (Store.install all now) {initial with last := now} ∧
    Step cfg initial {initial with last := now} :=
  tick_refines cfg now (initialized all) (Nat.zero_le now)

def mark (bits : Nat → Nat) (nf : Nat) : Nat → Nat :=
  fun k => if k = nf then 1 else bits k

theorem mark_spent (xs nf) : mark (spent xs) nf = spent (nf :: xs) := by
  funext k
  by_cases hit : k = nf <;> simp [mark, spent, hit]

def Store.check (r : Store) (cfg : Config) (t : Time) (p : Public) (verdict : Nat) : Bool :=
  decide (p.chain = cfg.chain ∧ p.ctx.pool = cfg.pool ∧ p.ctx.token = cfg.token) &&
  Pool.clock p r.last t.now t.height cfg.quantum cfg.ahead &&
  Pool.rootOK p.root r.notes.current (r.notes.stamp p.root) cfg.window t.height &&
  Pool.decision p (read 32 (r.decisions 32) 0) && Pool.withdrawal p && Pool.verified verdict &&
  (Pool.fresh p.nf0 (r.nullifiers p.nf0) &&
   Pool.fresh p.nf1 (mark r.nullifiers p.nf0 p.nf1)) &&
  decide (t.height + 1 < 2^64 ∧ r.notes.count + 3 ≤ 2^32 ∧
    0 < p.x.cm ∧ 0 < p.y.cm ∧ 0 < p.z.cm ∧
    (p.ctx.withdrawal = 0 ∨ p.ctx.recipient ≠ cfg.pool) ∧ p.ctx.withdrawal ≤ r.held)

theorem check_eq {r s} (before : Models r s) (cfg t p verdict) :
    r.check cfg t p verdict = allowed cfg s t p verdict := by
  rw [Store.check, before.clock, before.notes.current, before.notes.stamp,
    live_read before.decisions, before.bits, mark_spent, before.notes.count, before.held]
  rfl

def Store.applySpend (r : Store) (t : Time) (p : Public) : Store :=
  {r with
    last := t.now, notes := (r.notes.publish t.height p).1,
    nullifiers := mark (mark r.nullifiers p.nf0) p.nf1, held := r.held - p.ctx.withdrawal}

theorem spend_refines {r s cfg t p verdict} (before : Models r s)
    (ok : r.check cfg t p verdict = true)
    (sentinel : (r.notes.publish t.height p).2 = true) :
    Models (r.applySpend t p) (commit s t p) ∧ Step cfg s (commit s t p) := by
  have chk := ok
  simp only [Store.check, Bool.and_eq_true, decide_eq_true_eq] at chk
  rw [check_eq before] at ok
  refine ⟨⟨publish_refines before.notes chk.2.2.1 sentinel, before.decisions, ?_, rfl, ?_⟩,
    .spend s t p verdict ok⟩
  · simp only [Store.applySpend, commit, before.bits, mark_spent]
  · simp only [Store.applySpend, commit, before.held]

/-- A failed call rolls back in the VM. Payout success is a separate input.
    The sentinel obligation applies only to a successful write. -/
def Store.transaction (r : Store) (cfg : Config) (t : Time) (p : Public)
    (verdict : Nat) (effectsOK : Bool) :=
  if r.check cfg t p verdict && effectsOK then r.applySpend t p else r

theorem transaction_refines {r s cfg t p verdict effectsOK} (before : Models r s)
    (sentinel : r.check cfg t p verdict = true → effectsOK = true →
      (r.notes.publish t.height p).2 = true) :
    let out := r.transaction cfg t p verdict effectsOK
    Models out (if effectsOK then settle cfg s t p verdict else s) ∧
      Trace cfg s (if effectsOK then settle cfg s t p verdict else s) := by
  cases effectsOK
  · simpa [Store.transaction] using And.intro before (Trace.nil (cfg := cfg) (start := s))
  · by_cases ok : r.check cfg t p verdict = true
    · obtain ⟨post, step⟩ := spend_refines before ok (sentinel ok rfl)
      simpa [Store.transaction, ok, settle, ← check_eq before] using And.intro post (Trace.next .nil step)
    · simpa [Store.transaction, ok, settle, ← check_eq before] using
        And.intro before (Trace.nil (cfg := cfg) (start := s))

def Store.admit (r : Store) (t : Time) (cm amount : Nat) : Store :=
  {r with notes := (r.notes.single t.height cm).1, last := t.now, held := r.held + amount}

/-- After authorization, transfer and successful checked insertion. The
    caller supplies a nonzero commitment and representable height + 1. -/
theorem fund_refines {r s} (cfg : Config) (t : Time) (cm amount : Nat) (before : Models r s)
    (later : r.last ≤ t.now) (room : r.notes.count + 1 ≤ 2^32)
    (sentinel : (r.notes.single t.height cm).2 = true) :
    ∃ s', Models (r.admit t cm amount) s' ∧ Step cfg s s' := by
  rw [before.clock] at later
  refine ⟨_, ?_, .fund s t cm amount later⟩
  exact ⟨single_refines before.notes room sentinel, before.decisions, before.bits, rfl,
    congrArg (· + amount) before.held⟩

def outcome : Action → Status
  | .flag => .flagged
  | .approve => .sealed

def Store.review (r : Store) (origin now : Nat) (a : Action) : Store :=
  {r with last := now, decisions := (decidePath 32 0 r.decisions origin (code (outcome a))).mem}

/-- After reviewer authorization and serial lookup. A guard at the raw
    decision leaf rules out a second decision, even for an unclosed flag. -/
theorem review_refines {r s} (cfg : Config) (l : Label) (amount now : Nat) (a : Action)
    (before : Models r s) (later : r.last ≤ now) (bound : l.origin < 2^32)
    (openLeaf : (r.decisions 0).nodes l.origin = 0)
    (guard : (match a with
      | .flag => Pool.flag amount l.cutoff now
      | .approve => Pool.approve amount l.cutoff now) = true)
    (nonzero : (decidePath 32 0 r.decisions l.origin (code (outcome a))).ok = true) :
    ∃ s', Models (r.review l.origin now a) s' ∧ Step cfg s s' := by
  rw [before.clock] at later
  rw [leaf_read before.decisions] at openLeaf
  have pending : s.status l.origin = .pending := by
    cases eq : s.status l.origin <;> simp_all only [code, reduceCtorEq] <;> omega
  have time := ((review_iff l amount now a).mp guard).2
  have ok : decideAt l now (s.status l.origin) a = some (outcome a) := by
    rw [pending]
    cases a <;> simp [decideAt, outcome] at time ⊢ <;> exact time
  refine ⟨_, ?_, .review s l now a _ later ok⟩
  exact ⟨before.notes, (decide_writes before.decisions bound nonzero).1, before.bits, rfl, before.held⟩

end Templar.F1.Storage
