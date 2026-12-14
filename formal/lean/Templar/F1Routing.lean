import Templar.F1SierraRoute
import Templar.F1Store
import Templar.Native

/-! The one frozen F1 route. The generic proof uses attestation of the actual
    facts. Native.Verified specializes the older PROOF1 OS only. -/
namespace Templar.F1.Routing
open Settlement Sierra R0.OS
attribute [local irreducible] Hash.poseidon Hash.node Hash.note Hash.owner

theorem adapter_eq {a : Adapter} {r : Pin} (one : a.routes = [r])
    (hash proof inputs facts) :
    Sierra.Route.check hash a r proof inputs facts =
      (verify hash a proof inputs facts).isSome := by
  apply Bool.eq_iff_iff.mpr
  fun_cases Sierra.Route.check hash a r proof inputs facts
  · rw [singleton_iff one]
    simp only [decide_eq_true_eq]
    cases r with
    | mk route header age =>
      cases header
      simp only [Header.mk.injEq]
      grind
  · simp [verify]


def binding (ark : Array Nat) (p : Public) := Hash.poseidon ark (Pool.preimage p)

def expected (ark : Array Nat) (p : Public) (r : Pin) :=
  [r.statement, 0, 5, r.statementClass, message, p.chain, p.ctx.pool, binding ark p]

/-- Project the route installed at the configured verifier. In this pool
    mode the constructor enforces a singleton and the F1 account tag. -/
structure Installed (a : Adapter) (r : Pin) (t : Time) : Prop where
  single : a.routes = [r]
  tag : r.accountTag = message
  height : a.currentBlock.val = t.height

/-- The outer proof is carried by the transaction. The adapter's own proof
    span is a separate argument. A failed call cannot supply a true verdict. -/
def verdict (ark : Array Nat) (a : Adapter) (r : Pin) (p : Public) (proof facts : List Nat) : Nat :=
  if Sierra.Route.check (Hash.poseidon ark) a r proof [p.chain, p.ctx.pool, binding ark p] facts
  then 1 else 0

def attested (ark : Array Nat) (genuine : Run → Prop) (facts : List Nat) :=
  ∃ run, genuine run ∧ run.factWords (Hash.poseidon ark) = facts

/-- Separate historical class provenance from the semantics of each real
    emission. Neither premise refers to the pool's public data or verdict. -/
structure Pinned (ark : Array Nat) (genuine : Run → Prop) (r : Pin) : Prop where
  history : ∀ run, genuine run → ∀ e ∈ run.emissions, e.frame.address = r.statement →
    e.frame.codeClass = r.statementClass
  execution : ∀ run, genuine run → ∀ e ∈ run.emissions, e.frame.codeClass = r.statementClass →
    e.frame.isExecute = true ∧ e.frame.caller = 0 ∧
    ∃ raw w, e.frame.calldata = raw.length :: raw ∧ Execution e.frame.chain raw w ∧
      let pub := Slots.publicData e.frame.chain w
      e.message = ⟨WitnessIO.destination, WitnessIO.payload pub e.frame.classAtSelf
        (Hash.poseidon ark (WitnessIO.preimage pub))⟩

def OuterBinding (ark : Array Nat) (genuine : Run → Prop) (p : Public) (r : Pin)
    (facts : List Nat) : Prop :=
  ∀ run, genuine run → run.factWords (Hash.poseidon ark) = facts → ∀ e, run.emissions = [e] →
    Hash.poseidon ark e.words = Hash.poseidon ark (expected ark p r) → e.words = expected ark p r

structure Recovery (ark : Array Nat) (a : Adapter) (r : Pin) (t : Time) (p : Public)
    (proof facts : List Nat) (run : Run) (e : Emission) (raw : List Nat) (w : Wire.Witness) : Prop where
  sole : run.emissions = [e]
  facts_eq : run.factWords (Hash.poseidon ark) = facts
  words_eq : e.words = expected ark p r
  empty : proof = []
  header : run.header = r.header
  current : a.liveClass r.statement = r.statementClass
  age : run.baseBlock < t.height ∧ t.height - run.baseBlock ≤ r.maxAge.val
  caller : a.caller = a.pool ∧ p.chain = a.chain ∧ p.ctx.pool = a.pool
  sender : e.frame.address = r.statement
  code : e.frame.codeClass = r.statementClass
  classAtSelf : e.frame.classAtSelf = r.statementClass
  dispatch : e.frame.isExecute = true ∧ e.frame.caller = 0
  chain : e.frame.chain = p.chain
  calldata : e.frame.calldata = 457 :: raw
  preimage : Native.reconstruct facts = some
    [1, 8, r.header.programHash, r.header.outputVersion, run.baseBlock, run.baseHash,
      run.configHash, 1, Hash.poseidon ark (expected ark p r)]
  routed : Routed ark p (verdict ark a r p proof facts) raw w

theorem recover {ark genuine a r t p proof facts}
    (installed : Installed a r t) (os : attested ark genuine facts)
    (pin : Pinned ark genuine r) (outer : OuterBinding ark genuine p r facts)
    (positive : verdict ark a r p proof facts ≠ 0) :
    ∃ run e raw w, genuine run ∧ Recovery ark a r t p proof facts run e raw w := by
  obtain ⟨run, real, rfl⟩ := os
  unfold verdict at positive
  rw [adapter_eq installed.single] at positive
  cases ok : verify (Hash.poseidon ark) a proof [p.chain, p.ctx.pool, binding ark p]
      (run.factWords (Hash.poseidon ark)) with
  | none => simp [ok] at positive
  | some selected =>
    have empty : proof = [] := by cases proof <;> simp_all only [verify, reduceCtorEq]
    obtain ⟨e, sole, active, header, ctx, live, age, digest⟩ := match_emission ok
    have eq : selected = r := by simpa [installed.single] using active
    subst selected
    rw [installed.height] at age
    rw [installed.tag] at digest
    have words := outer run real rfl e sole digest
    have member : e ∈ run.emissions := by simp [sole]
    have address : e.frame.address = r.statement := (List.cons.inj words).1
    have code := pin.history run real e member address
    obtain ⟨entry, caller, raw, w, abi, exec, payload⟩ := pin.execution run real e member code
    have original := words
    simp only [Emission.words, payload, R0.Message.words, WitnessIO.payload, expected,
      Slots.publicData, List.cons.injEq] at words
    obtain ⟨_, _, _, cls, _, chain, _, inner, _⟩ := words
    have len : raw.length = 457 := Wire.decoded_length
      (by rw [← WitnessIO.decode_eq]; exact exec.decoded : Wire.decode raw = some w)
    rw [len] at abi
    refine ⟨run, e, raw, w, real, sole, rfl, original, empty, header.symm, live, age, ctx, address, code,
      cls, ⟨entry, caller⟩, chain, abi, ?_, ?_⟩
    · simp [Run.factWords, sole, original, Native.reconstruct, header]
    · intro _
      rw [chain] at exec inner
      exact ⟨exec, inner⟩


/-- Version-specific verifier and OS axioms are supplied for the selected
    program. The two outer labels are checked separately by the host/route. -/
structure Sound (ark : Array Nat) (h : Header)
    (recursive : List UInt8 → List Nat → Prop) (executed : Native.Task → Prop)
    (genuine : Run → Prop) : Prop where
  boot : ∀ bytes facts words, Native.reconstruct facts = some words → recursive bytes words →
    ∃ task, executed task ∧ task.preimage = words
  os : ∀ output, executed ⟨h.programHash, output⟩ →
    ∃ trace : R0.OS.Trace, genuine ⟨trace,h⟩ ∧
      h.outputVersion :: trace.baseBlock :: trace.baseHash :: trace.configHash ::
        trace.emissions.length :: trace.emissions.map (fun e => Hash.poseidon ark e.words) = output

theorem attest_output {ark h recursive executed genuine bytes facts words}
    (sound : Sound ark h recursive executed genuine)
    (header : facts.take 4 = [h.proofVersion,h.proofVariant,h.programHash,h.outputVersion])
    (pre : Native.reconstruct facts = some words) (ok : recursive bytes words) :
    attested ark genuine facts := by
  obtain ⟨task, ran, encoded⟩ := sound.boot bytes facts words pre ok
  have fields := List.take_append_drop 4 facts
  rw [header] at fields
  generalize facts.drop 4 = rest at fields
  subst facts
  have content := congrArg (List.drop 2) (encoded.trans (Option.some.inj pre).symm)
  change task.programHash :: task.output = h.programHash :: h.outputVersion :: rest at content
  obtain ⟨program, out⟩ := List.cons.inj content
  obtain ⟨trace, actual, result⟩ := sound.os task.output (by simpa only [← program] using ran)
  refine ⟨⟨trace,h⟩, actual, ?_⟩
  simp only [Run.factWords, List.cons_append, List.nil_append]
  rw [result, out]

/-- Bridge to the separately pinned PROOF1 model and its actual landing
    checks. This implication is not an assertion about any PROOF2 verifier. -/
theorem attest_pinned {ark recursive executed genuine facts bytes chain current} {s : R0.Suite}
    (hash : s.poseidon = Hash.poseidon ark)
    (verified : Native.Verified recursive bytes facts)
    (landing : Native.LandingChecks chain current facts)
    (sound : Native.Soundness recursive executed genuine s) :
    attested ark genuine facts := by
  obtain ⟨run, good, output⟩ := Native.attested_of_verified verified landing sound
  exact ⟨run, good, by rw [← hash, output]⟩

/-- End-to-end at the declared boundaries. Neither an arbitrary successful
    verdict nor Routed is a premise. Storage and settlement share a single
    block height, public object, adapter result and recovered witness. -/
theorem settle_from_facts {ark genuine a r t p proof facts cfg s store}
    (installed : Installed a r t) (os : attested ark genuine facts)
    (pin : Pinned ark genuine r) (outer : OuterBinding ark genuine p r facts)
    (state : Settlement.State.Valid s) (before : Storage.Models store s)
    (guards : store.check cfg t p (verdict ark a r p proof facts) = true)
    (sentinel : (store.notes.publish t.height p).2 = true)
    (localBinding : ∀ run e raw w, genuine run → run.factWords (Hash.poseidon ark) = facts →
      run.emissions = [e] → e.frame.calldata = 457 :: raw →
      Execution p.chain raw w → Binding ark s p w) :
    (∃ run e raw w, genuine run ∧ Recovery ark a r t p proof facts run e raw w ∧
        Settled s t p raw w) ∧
      Storage.Models (store.applySpend t p) (commit s t p) ∧
      Settlement.Step cfg s (commit s t p) ∧ (commit s t p).Valid := by
  obtain ⟨after, step⟩ := Storage.spend_refines before guards sentinel
  rw [Storage.check_eq before] at guards
  have positive : verdict ark a r p proof facts ≠ 0 := by
    simp only [allowed, Pool.verified, Bool.and_eq_true, decide_eq_true_eq] at guards
    exact guards.1.1.2
  obtain ⟨run, e, raw, w, real, recovered⟩ := recover installed os pin outer positive
  have bind := localBinding run e raw w real recovered.facts_eq recovered.sole
    recovered.calldata (recovered.routed positive).1
  exact ⟨⟨run, e, raw, w, real, recovered, refines guards state recovered.routed bind⟩,
    after, step, step_valid step state⟩

end Templar.F1.Routing
