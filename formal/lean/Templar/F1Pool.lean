import Templar.F1Projection
import Templar.F1SierraPool

/-! F1 public settlement projection. The entry is an initialized, unlocked F1
    pool with typed inputs. A successful transaction commits its effects as
    one unit. Tree storage is represented by an ideal ordered list. -/
namespace Templar.F1.Settlement
open Provisional Sierra

theorem clock_iff (p last now height q ahead) :
    Pool.clock p last now height q ahead = true ↔
      last ≤ now ∧ now ≤ p.ctx.through ∧ 0 < p.ctx.expiry ∧ height ≤ p.ctx.expiry ∧
      0 < q ∧ p.ctx.expiry % q = 0 ∧ height + ahead + q < 2^64 ∧
      p.ctx.expiry ≤ height + ahead + q := by
  simp only [Pool.clock, Bool.and_eq_true, decide_eq_true_eq]
  omega

theorem root_iff (root current stamp window height) :
    Pool.rootOK root current stamp window height = true ↔
      root = current ∨ (stamp ≠ 0 ∧ stamp + window < 2^64 ∧ height < stamp + window) := by
  unfold Pool.rootOK
  repeat' split
  all_goals simp <;> omega

theorem replaced_iff {root current : Nat} (old : root ≠ current) (block window height : Nat)
    (fits : block + 1 + window < 2^64) :
    Pool.rootOK root current (block + 1) window height = true ↔ height ≤ block + window := by
  rw [root_iff]
  omega

theorem decision_iff (p live) : Pool.decision p live = true ↔
    p.ctx.decisions = 0 ∨ p.ctx.decisions = live := by
  unfold Pool.decision
  repeat' split
  all_goals simp <;> omega

theorem withdrawal_iff (p) : Pool.withdrawal p = true ↔
    (p.ctx.recipient = 0 ↔ p.ctx.withdrawal = 0) := by
  unfold Pool.withdrawal
  split <;> simp_all

theorem preimage_eq (p) : Pool.preimage p = WitnessIO.preimage p := by rfl

theorem fresh_iff (nf used) : Pool.fresh nf used = true ↔ nf ≠ 0 ∧ used = 0 := by
  unfold Pool.fresh
  split <;> simp <;> omega

/-- The reviewer and serial-to-origin lookup are external. Here the supplied
    amount and cutoff come from that review, and the leaf is still pending. -/
theorem review_iff (l : Label) (amount now : Nat) (a : Action) :
    (match a with
     | .flag => Pool.flag amount l.cutoff now
     | .approve => Pool.approve amount l.cutoff now) = true ↔
      amount ≠ 0 ∧ (decideAt l now .pending a).isSome = true := by
  cases a <;> simp [Pool.flag, Pool.approve, decideAt] <;> split <;> simp_all <;> omega

def root (xs : List Nat) := Merkle.root Hash.node 0 (Slots.noteRow xs) 32

structure Tree where
  notes : List Nat
  stamp : Nat → Nat

def Tree.empty : Tree := ⟨[], fun _ => 0⟩

/-- A pair insertion records one root. A third output uses a second insertion. -/
def Tree.push (t : Tree) (block : Nat) (cms : List Nat) : Tree :=
  ⟨t.notes ++ cms, fun r => if r = root t.notes then block + 1 else t.stamp r⟩

def Tree.publish (t : Tree) (block : Nat) (p : Public) :=
  (t.push block [p.x.cm, p.y.cm]).push block [p.z.cm]

def Tree.Recorded (t : Tree) : Prop :=
  ∀ r, t.stamp r ≠ 0 → ∃ xs tail, t.notes = xs ++ tail ∧ r = root xs

theorem empty_recorded : Tree.empty.Recorded := by simp [Tree.Recorded, Tree.empty]

theorem push_recorded {t : Tree} (h : t.Recorded) (block cms) :
    (t.push block cms).Recorded := by
  intro r used
  by_cases same : r = root t.notes
  · exact ⟨t.notes, cms, rfl, same⟩
  obtain ⟨xs, tail, eq, hr⟩ := h r (by simpa [Tree.push, same] using used)
  exact ⟨xs, tail ++ cms, by simp [Tree.push, eq], hr⟩

theorem recorded_prefix {t : Tree} (h : t.Recorded) {r window height}
    (ok : Pool.rootOK r (root t.notes) (t.stamp r) window height = true) :
    ∃ xs tail, t.notes = xs ++ tail ∧ r = root xs := by
  rcases (root_iff _ _ _ _ _).mp ok with same | old
  · exact ⟨t.notes, [], by simp, same⟩
  · exact h r old.1

theorem publish_stamps (t : Tree) (block : Nat) (p : Public) :
    let next := t.publish block p
    next.notes = t.notes ++ [p.x.cm, p.y.cm, p.z.cm] ∧
    next.stamp (root t.notes) = block + 1 ∧
    next.stamp (root (t.notes ++ [p.x.cm, p.y.cm])) = block + 1 := by
  simp [Tree.publish, Tree.push]

structure Config where
  chain : Nat
  pool : Nat
  token : Nat
  window : Nat
  quantum : Nat
  ahead : Nat

structure State where
  tree : Tree
  status : Nat → Status
  last : Nat
  used : List Nat
  held : Nat
  paid : Nat
  funded : Nat

structure Time where
  now : Nat
  height : Nat

def State.live (s : State) :=
  Merkle.root Hash.node 0 (fun i => code (s.status i)) 32

def spent (xs : List Nat) (nf : Nat) : Nat := if nf ∈ xs then 1 else 0

def freshPair (xs : List Nat) (p : Public) :=
  Pool.fresh p.nf0 (spent xs p.nf0) &&
  Pool.fresh p.nf1 (spent (p.nf0 :: xs) p.nf1)

theorem freshPair_iff (xs p) : freshPair xs p = true ↔
    p.nf0 ≠ 0 ∧ p.nf1 ≠ 0 ∧ p.nf0 ≠ p.nf1 ∧ p.nf0 ∉ xs ∧ p.nf1 ∉ xs := by
  simp only [freshPair, Bool.and_eq_true, fresh_iff, spent, List.mem_cons]
  split <;> split <;> simp_all <;> grind

/-- Selected compiled checks plus the capacity and custody conditions for
    successful append and payout. A failed call has no committed effects. -/
def allowed (cfg : Config) (s : State) (t : Time) (p : Public) (verdict : Nat) : Bool :=
  decide (p.chain = cfg.chain ∧ p.ctx.pool = cfg.pool ∧ p.ctx.token = cfg.token) &&
  Pool.clock p s.last t.now t.height cfg.quantum cfg.ahead &&
  Pool.rootOK p.root (root s.tree.notes) (s.tree.stamp p.root) cfg.window t.height &&
  Pool.decision p s.live && Pool.withdrawal p && Pool.verified verdict && freshPair s.used p &&
  decide (t.height + 1 < 2^64 ∧ s.tree.notes.length + 3 ≤ 2^32 ∧
    0 < p.x.cm ∧ 0 < p.y.cm ∧ 0 < p.z.cm ∧
    (p.ctx.withdrawal = 0 ∨ p.ctx.recipient ≠ cfg.pool) ∧ p.ctx.withdrawal ≤ s.held)

def commit (s : State) (t : Time) (p : Public) : State :=
  { s with
    tree := s.tree.publish t.height p, last := t.now, used := p.nf1 :: p.nf0 :: s.used,
    held := s.held - p.ctx.withdrawal, paid := s.paid + p.ctx.withdrawal }

def settle (cfg : Config) (s : State) (t : Time) (p : Public) (verdict : Nat) :=
  if allowed cfg s t p verdict then commit s t p else s

/-- Funding is projected after admission. Reviews are projected after
    authorization and lookup. Other successful gate actions can advance time. -/
inductive Step (cfg : Config) : State → State → Prop
  | fund (s : State) (t : Time) (cm amount : Nat) (later : s.last ≤ t.now) :
      Step cfg s { s with
        tree := s.tree.push t.height [cm], last := t.now,
        held := s.held + amount, funded := s.funded + amount }
  | review (s : State) (l : Label) (now : Nat) (a : Action) (v : Status)
      (later : s.last ≤ now) (ok : decideAt l now (s.status l.origin) a = some v) :
      Step cfg s { s with last := now, status := fun i => if i = l.origin then v else s.status i }
  | tick (s : State) (now : Nat) (later : s.last ≤ now) : Step cfg s { s with last := now }
  | spend (s : State) (t : Time) (p : Public) (v : Nat) (ok : allowed cfg s t p v = true) :
      Step cfg s (commit s t p)

inductive Trace (cfg : Config) (start : State) : State → Prop
  | nil : Trace cfg start start
  | next {s s'} (prior : Trace cfg start s) (step : Step cfg s s') : Trace cfg start s'

def State.Valid (s : State) := s.tree.Recorded ∧ s.used.Nodup ∧ s.held + s.paid = s.funded

def initial : State := ⟨Tree.empty, fun _ => .pending, 0, [], 0, 0, 0⟩

theorem initial_valid : initial.Valid := ⟨empty_recorded, List.nodup_nil, rfl⟩

theorem step_valid {cfg s s'} (ok : Step cfg s s') (h : s.Valid) : s'.Valid := by
  obtain ⟨tree, unique, balance⟩ := h
  cases ok with
  | fund t cm amount _ =>
    exact ⟨push_recorded tree _ _, unique, by dsimp; omega⟩
  | review | tick => exact ⟨tree, unique, balance⟩
  | spend t p v ok =>
    simp only [allowed, Bool.and_eq_true, decide_eq_true_eq, freshPair_iff] at ok
    obtain ⟨⟨_, _, _, ne, a, b⟩, _, _, _, _, _, _, enough⟩ := ok
    refine ⟨push_recorded (push_recorded tree _ _) _ _, ?_, ?_⟩
    · simp [commit, unique, a, b, Ne.symm ne]
    · dsimp [commit]; omega

theorem trace_valid {cfg s s'} (h : Trace cfg s s') (start : s.Valid) : s'.Valid := by
  induction h with
  | nil => exact start
  | next _ step ih => exact step_valid step ih

theorem trace_used {cfg s s' nf} (h : Trace cfg s s') (used : nf ∈ s.used) :
    nf ∈ s'.used := by
  induction h with
  | nil => exact used
  | next _ step ih => cases step <;> simp [commit, ih]

theorem trace_clock {cfg s s'} (h : Trace cfg s s') : s.last ≤ s'.last := by
  induction h with
  | nil => exact Nat.le_refl _
  | next _ step ih =>
    apply Nat.le_trans ih
    cases step with
    | fund _ _ _ later | review _ _ _ _ later _ | tick _ later => exact later
    | spend _ _ _ ok =>
      simp only [allowed, Bool.and_eq_true, clock_iff] at ok
      obtain ⟨⟨⟨⟨⟨⟨⟨_, time⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩ := ok
      exact time.1

theorem trace_append {cfg s s'} (h : Trace cfg s s') :
    ∃ tail, s'.tree.notes = s.tree.notes ++ tail := by
  induction h with
  | nil => exact ⟨[], by simp⟩
  | next _ step ih =>
    obtain ⟨tail, eq⟩ := ih
    cases step with
    | fund _ cm _ _ => exact ⟨tail ++ [cm], by simp [Tree.push, eq]⟩
    | spend _ p _ _ =>
      exact ⟨tail ++ [p.x.cm, p.y.cm, p.z.cm], by simp [commit, Tree.publish, Tree.push, eq]⟩
    | review | tick => exact ⟨tail, eq⟩

theorem trace_terminal {cfg s s' i} (h : Trace cfg s s') (decided : s.status i ≠ .pending) :
    s'.status i = s.status i := by
  induction h with
  | nil => rfl
  | next _ step ih =>
    cases step with
    | fund | tick | spend => exact ih
    | review l now a v _ ok =>
      dsimp
      split
      · rename_i same
        rw [← same, ih] at ok
        cases hs : s.status i <;> simp [decideAt, hs] at ok decided
      · exact ih

/-- Both digests remain unavailable after any intervening successful steps.
    This includes a dummy nullifier and reuse in the opposite argument. -/
theorem no_replay {cfg s t p later} (h : Trace cfg (commit s t p) later)
    (t' : Time) (q : Public) (v : Nat)
    (overlap : q.nf0 = p.nf0 ∨ q.nf0 = p.nf1 ∨ q.nf1 = p.nf0 ∨ q.nf1 = p.nf1) :
    allowed cfg later t' q v = false ∧ settle cfg later t' q v = later := by
  have a : p.nf0 ∈ later.used := trace_used h (by simp [commit])
  have b : p.nf1 ∈ later.used := trace_used h (by simp [commit])
  have reject : freshPair later.used q = false := by
    apply Bool.eq_false_iff.mpr
    rw [Ne, freshPair_iff]
    grind
  simp [allowed, settle, reject]

end Templar.F1.Settlement
