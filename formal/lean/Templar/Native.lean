import Templar.ProofFacts

/-! Native PROOF1 and VIRTUAL_SNOS0 at sequencer 625929ac. The opaque recursive
verifier consumes proof bytes and a bootloader public output. Successful adapter
verification has a separate, empty proof argument. -/
namespace Templar.R0.OS.Native

def pinned : Header :=
  ⟨0x50524f4f4631, 0x5649525455414c5f534e4f53,
   0x053f6c9fcfd31d27279ff7d7e422b44623550a732b59fe193354a7316a96daa1,
   0x5649525455414c5f534e4f5330⟩

structure Task where
  programHash : Nat
  output : List Nat

def Task.preimage (t : Task) := 1 :: (t.output.length + 2) :: t.programHash :: t.output

/-- Rust reconstruct_output_preimage skips the two outer labels. The size word
counts itself, the program hash and all the task output words. -/
def reconstruct : List Nat → Option (List Nat)
  | _ :: _ :: program :: output => some (1 :: ((program :: output).length + 1) :: program :: output)
  | _ => none

def Verified (recursive : List UInt8 → List Nat → Prop) (bytes : List UInt8) (facts : List Nat) : Prop :=
  bytes ≠ [] ∧ facts.head? = some pinned.proofVersion ∧
  ∃ publicOutput, reconstruct facts = some publicOutput ∧ recursive bytes publicOutput

structure ChainState where
  storedHash : Nat → Nat
  configHash : Nat

structure Anchored (chain : ChainState) (current base blockHash config : Nat) : Prop where
  oldEnough : base + 10 ≤ current
  nonzero : blockHash ≠ 0
  canonical : blockHash = chain.storedHash base
  config_eq : config = chain.configHash

/-- Applicable full-OS checks on the proof header and base state at this revision.
The host supplies canonical felt representatives, chain storage and the u64 height. -/
def LandingChecks (chain : ChainState) (current : Fin (2^64)) : List Nat → Prop
  | v :: variant :: program :: version :: base :: blockHash :: config :: _ =>
    Header.mk v variant program version = pinned ∧ Anchored chain current base blockHash config
  | _ => False

def taskOutput (s : Suite) (trace : Trace) :=
  [pinned.outputVersion, trace.baseBlock, trace.baseHash, trace.configHash, trace.emissions.length] ++
  trace.emissions.map (fun e => s.poseidon e.words)

/-- Soundness of the recursive verifier/bootloader on the wrapper's single-task
preimages, including binding of the verifier's output commitments to those words.
The pinned virtual OS semantics applies to that same task. Its raw output starts at outputVersion;
the wrapper attaches the proof version, variant and program hash. -/
structure Soundness (recursive : List UInt8 → List Nat → Prop) (executed : Task → Prop)
    (genuine : Run → Prop) (s : Suite) : Prop where
  bootloader : ∀ bytes facts words, reconstruct facts = some words → recursive bytes words →
    ∃ task, executed task ∧ task.preimage = words
  virtualOS : ∀ output, executed ⟨pinned.programHash, output⟩ →
    ∃ trace, genuine ⟨trace, pinned⟩ ∧ taskOutput s trace = output

/-- The native verifier's public output and the accepted header attest precisely
the application's fact list. No Poseidon injectivity premise is needed here. -/
theorem attested_of_verified {recursive executed genuine s facts bytes chain current}
    (verified : Verified recursive bytes facts) (landing : LandingChecks chain current facts)
    (sound : Soundness recursive executed genuine s) : Attested genuine s facts := by
  obtain ⟨_, _, words, rebuilt, verdict⟩ := verified
  obtain ⟨task, ran, encoded⟩ := sound.bootloader bytes facts words rebuilt verdict
  unfold LandingChecks at landing
  split at landing
  next v variant program version base blockHash config rest _ =>
    obtain ⟨headerEq, _⟩ := landing
    change some _ = some words at rebuilt
    have same := encoded.trans (Option.some.inj rebuilt).symm
    have content := congrArg (List.drop 2) same
    change task.programHash :: task.output = program :: version :: base :: blockHash :: config :: rest at content
    obtain ⟨prog, outputEq⟩ := List.cons.inj content
    have pv := congrArg Header.programHash headerEq
    obtain ⟨trace, valid, output⟩ := sound.virtualOS task.output
      (by simpa only [← pv, ← prog] using ran)
    refine ⟨⟨trace, pinned⟩, valid, ?_⟩
    change pinned.proofVersion :: pinned.proofVariant :: pinned.programHash :: taskOutput s trace = _
    rw [output, outputEq]
    exact congrArg (fun h : Header => h.proofVersion :: h.proofVariant :: h.programHash ::
      version :: base :: blockHash :: config :: rest) headerEq.symm
  next => contradiction

/-- End-to-end implication *relative* to the specified native, OS and class semantics.
The private decode, base-state anchor, and the sole emitted message refer to one run. -/
theorem recovers {s : Suite} {a p r bytes facts chain recursive executed genuine}
    (verified : Verified recursive bytes facts) (landing : LandingChecks chain a.currentBlock facts)
    (sound : Soundness recursive executed genuine s)
    (adapter : verify s.poseidon a [] [p.chain, p.pool, s.poseidon p.poolWords] facts = some r)
    (code : PinnedCode genuine s r)
    (outer : ∀ t, genuine t → t.factWords s.poseidon = facts → ∀ e ∈ t.emissions,
      BindsPair s.poseidon e.words (r.toRoute.expectedWords (s.context p.chain p.pool) p)) :
    ∃ t e w, genuine t ∧ t.factWords s.poseidon = facts ∧ t.header = pinned ∧
      Anchored chain a.currentBlock t.baseBlock t.baseHash t.configHash ∧
      Match s a p r t e ∧ Recovery s p r e w := by
  obtain ⟨t, e, w, valid, eq, matched, recovered⟩ :=
    accepted_fact_recovers adapter (attested_of_verified verified landing sound) code outer
  rw [← eq] at landing
  exact ⟨t, e, w, valid, eq, landing.1, landing.2, matched, recovered⟩

end Templar.R0.OS.Native
