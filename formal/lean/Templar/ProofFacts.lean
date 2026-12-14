import Templar.Statement

/-! Phase-1 RoutingAdapter.verify and the VIRTUAL_SNOS0 output projection.
Native proof verification and the semantics of the executing class are theorem
parameters. Neither the adapter nor its public facts have access to calldata. -/
namespace Templar.R0.OS

structure Header where
  proofVersion : Nat
  proofVariant : Nat
  programHash : Nat
  outputVersion : Nat
  deriving DecidableEq

structure Pin extends Route where
  header : Header
  maxAge : Fin (2^64)

structure Adapter where
  routes : List Pin
  caller : Nat
  pool : Nat
  chain : Nat
  currentBlock : Fin (2^64)
  liveClass : Nat → Nat

private def expected (r : Pin) (chain pool binding : Nat) :=
  [r.statement, 0, 5, r.statementClass, r.accountTag, chain, pool, binding]

private def matchRoute (hash : List Nat → Nat) (head : Header)
    (chain pool binding digest : Nat) (r : Pin) : Bool :=
  decide (r.header = head) && hash (expected r chain pool binding) == digest

private def landable (a : Adapter) (base : Nat) (r : Pin) : Prop :=
  a.liveClass r.statement = r.statementClass ∧ base < 2^64 ∧
  base < a.currentBlock.val ∧ a.currentBlock.val - base ≤ r.maxAge.val

private instance (a : Adapter) (base : Nat) (r : Pin) : Decidable (landable a base r) := by
  unfold landable
  infer_instance

/-- Select the first matching route. Cairo checks live class and age *after* leaving
the route loop. The raw lists model canonical felt representatives from the syscall. -/
def verify (hash : List Nat → Nat) (a : Adapter) :
    List Nat → List Nat → List Nat → Option Pin
  | [], [chain, pool, binding], [v, variant, program, output, base, _, _, 1, digest] => do
    if a.caller = a.pool ∧ chain = a.chain ∧ pool = a.pool then
      let r ← a.routes.find? (matchRoute hash ⟨v, variant, program, output⟩ chain pool binding digest)
      if landable a base r then some r else none
    else none
  | _, _, _ => none

theorem singleton_iff {a : Adapter} {r : Pin} (one : a.routes = [r])
    (hash chain pool binding v variant program output base blockHash config digest) :
    (verify hash a [] [chain,pool,binding]
      [v,variant,program,output,base,blockHash,config,1,digest]).isSome = true ↔
    (a.caller = a.pool ∧ chain = a.chain ∧ pool = a.pool) ∧
    (r.header = ⟨v, variant, program, output⟩ ∧
     hash [r.statement,0,5,r.statementClass,r.accountTag,chain,pool,binding] = digest) ∧
    (a.liveClass r.statement = r.statementClass ∧ base < 2^64 ∧
     base < a.currentBlock.val ∧ a.currentBlock.val - base ≤ r.maxAge.val) := by
  simp only [verify, one, List.find?_cons, List.find?_nil, matchRoute, expected]
  split
  · split <;> simp_all [landable] <;> grind
  · simp_all

structure Emission where
  frame : Frame
  message : Message

def Emission.words (e : Emission) := e.message.words e.frame.address

/-- The private trace and the base state on which the virtual block was executed. -/
structure Trace where
  baseBlock : Nat
  baseHash : Nat
  configHash : Nat
  emissions : List Emission

structure Run extends Trace where
  header : Header

def Run.factWords (t : Run) (hash : List Nat → Nat) :=
  [t.header.proofVersion, t.header.proofVariant, t.header.programHash, t.header.outputVersion,
   t.baseBlock, t.baseHash, t.configHash, t.emissions.length] ++
  t.emissions.map (fun e => hash e.words)

structure Match (s : Suite) (a : Adapter) (p : Fields Halves) (r : Pin) (t : Run)
    (e : Emission) : Prop where
  sole : t.emissions = [e]
  active : r ∈ a.routes
  header : r.header = t.header
  contextOK : a.caller = a.pool ∧ p.chain = a.chain ∧ p.pool = a.pool
  live : a.liveClass r.statement = r.statementClass
  recent : t.baseBlock < a.currentBlock.val ∧ a.currentBlock.val - t.baseBlock ≤ r.maxAge.val
  digest : s.poseidon e.words = s.poseidon (r.toRoute.expectedWords (s.context p.chain p.pool) p)

/-- Common adapter projection. No particular application, inner binding
    preimage, or compiler profile is assumed at this boundary. -/
theorem match_emission {hash a chain pool binding r t proof}
    (ok : verify hash a proof [chain, pool, binding] (Run.factWords t hash) = some r) :
    ∃ e, t.emissions = [e] ∧ r ∈ a.routes ∧ r.header = t.header ∧
      (a.caller = a.pool ∧ chain = a.chain ∧ pool = a.pool) ∧
      a.liveClass r.statement = r.statementClass ∧
      (t.baseBlock < a.currentBlock.val ∧ a.currentBlock.val - t.baseBlock ≤ r.maxAge.val) ∧
      hash e.words = hash [r.statement, 0, 5, r.statementClass, r.accountTag, chain, pool, binding] := by
  cases proof with
  | cons => simp [verify] at ok
  | nil =>
    cases hs : t.emissions with
    | nil => simp [Run.factWords, hs, verify] at ok
    | cons e tail =>
      cases tail with
      | cons => simp [Run.factWords, hs, verify] at ok
      | nil =>
        simp only [Run.factWords, hs, List.length_cons, List.length_nil, List.map_cons,
          List.map_nil, List.cons_append, List.nil_append, verify] at ok
        split at ok
        next ctx =>
          cases found : a.routes.find? (matchRoute hash t.header chain pool binding (hash e.words)) with
          | none => simp [found] at ok
          | some selected =>
            simp [found] at ok
            obtain ⟨canLand, rfl⟩ := ok
            have hm := List.find?_some found
            simp only [matchRoute, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hm
            exact ⟨e, rfl, List.mem_of_find?_eq_some found, hm.1, ctx,
              canLand.1, canLand.2.2, hm.2.symm⟩
        · contradiction

/-- Acceptance identifies the single actual emission in an output with this
serialization. No class identity or decoded witness is needed for this result. -/
theorem match_of_verified_output {s : Suite} {a p r t proof}
    (ok : verify s.poseidon a proof [p.chain, p.pool, s.poseidon p.poolWords]
      (Run.factWords t s.poseidon) = some r) : ∃ e, Match s a p r t e := by
  obtain ⟨e, only, active, header, ctx, live, age, digest⟩ := match_emission ok
  exact ⟨e, only, active, header, ctx, live, age, digest⟩

/-- Two independent obligations about genuine executions. The first is historical
code provenance for the emitting frame at this address. The second is the source
semantics of every message-producing call of that audited class, including dispatch,
ABI, syscalls and the concrete Cairo hash implementations. -/
structure PinnedCode (genuine : Run → Prop) (s : Suite) (r : Pin) : Prop where
  historical : ∀ t, genuine t → ∀ e ∈ t.emissions, e.frame.address = r.statement →
    e.frame.codeClass = r.statementClass
  semantics : ∀ t, genuine t → ∀ e ∈ t.emissions, e.frame.codeClass = r.statementClass →
    execute s e.frame = some e.message

/-- The native verifier/OS interface attests a whole output from some genuine run.
It mentions neither an R0 witness nor a successful Lean decoder. -/
def Attested (genuine : Run → Prop) (s : Suite) (facts : List Nat) : Prop :=
  ∃ t, genuine t ∧ t.factWords s.poseidon = facts

structure Recovery (s : Suite) (p : Fields Halves) (r : Pin) (e : Emission) (w : Witness) : Prop where
  sender : e.frame.address = r.statement
  codeClass : e.frame.codeClass = r.statementClass
  reportedClass : e.frame.classAtSelf = r.statementClass
  tag : messageTag = r.accountTag
  entry : e.frame.isExecute = true ∧ e.frame.caller = 0
  chain : e.frame.chain = p.chain
  decoded : Calldata.decode e.frame.calldata = some (p.pool, w)
  relation : Relation (s.context p.chain p.pool) w
  message : e.message = ⟨0, [r.statementClass, messageTag, p.chain, p.pool, s.poseidon p.poolWords]⟩
  publicInputs : SamePublicInputs (s.context p.chain p.pool) w p

/-- Relative soundness for an accepted pinned fact. Only a genuine trace's actual
message and the matched route preimage need outer Poseidon binding. Witness existence
refers to private calldata of that execution. -/
theorem accepted_fact_recovers {s : Suite} {a p r proof facts} {genuine : Run → Prop}
    (accepted : verify s.poseidon a proof [p.chain, p.pool, s.poseidon p.poolWords] facts = some r)
    (attested : Attested genuine s facts) (code : PinnedCode genuine s r)
    (outer : ∀ t, genuine t → t.factWords s.poseidon = facts → ∀ e ∈ t.emissions,
      BindsPair s.poseidon e.words (r.toRoute.expectedWords (s.context p.chain p.pool) p)) :
    ∃ t e w, genuine t ∧ t.factWords s.poseidon = facts ∧ Match s a p r t e ∧ Recovery s p r e w := by
  obtain ⟨t, valid, serialized⟩ := attested
  obtain ⟨e, matched⟩ := match_of_verified_output (serialized ▸ accepted)
  have member : e ∈ t.emissions := by simp [matched.sole]
  have words := outer t valid serialized e member matched.digest
  have sender : e.frame.address = r.statement := (List.cons.inj words).1
  have pinned := code.historical t valid e member sender
  obtain ⟨entry, caller, pool, w, read, relation, message⟩ :=
    execute_sound (code.semantics t valid e member pinned)
  have payload := congrArg (List.drop 3) words
  change e.message.payload =
    [r.statementClass, r.accountTag, p.chain, p.pool, s.poseidon p.poolWords] at payload
  simp only [message, statementMessage, List.cons.injEq, and_true] at payload
  obtain ⟨cls, tag, chain, poolEq, binding⟩ := payload
  subst pool
  rw [chain] at relation binding
  refine ⟨t, e, w, valid, serialized, matched, sender, pinned, cls, tag, ⟨entry, caller⟩,
    chain, read, relation, ?_, ?_⟩
  · simp [message, statementMessage, cls, chain, binding]
  · simp [SamePublicInputs, Suite.context] at binding ⊢
    exact binding

end Templar.R0.OS
