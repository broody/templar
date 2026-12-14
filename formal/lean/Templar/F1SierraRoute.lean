-- Generated from both pinned RoutingAdapter classes by bench/b2s/f1_route.py.
import Templar.ProofFacts

namespace Templar.F1.Sierra.Route
open R0.OS

-- Successful paths of verifier 11 and loop 33 with one installed F1 route.
def check (hash : List Nat → Nat) (a : Adapter) (r : Pin) :
    List Nat → List Nat → List Nat → Bool
  | [], [chain, pool, binding], [v, variant, program, output, base, _, _, 1, digest] =>
      decide (a.caller = a.pool ∧
        chain = a.chain ∧
        pool = a.pool ∧
        v = r.header.proofVersion ∧
        variant = r.header.proofVariant ∧
        program = r.header.programHash ∧
        output = r.header.outputVersion ∧
        digest = hash [r.statement, 0, 5, r.statementClass, r.accountTag, chain, pool, binding] ∧
        a.liveClass r.statement = r.statementClass ∧
        base < 2^64 ∧
        base < a.currentBlock.val ∧
        base ≤ a.currentBlock.val ∧
        (a.currentBlock.val - base) ≤ r.maxAge.val)
  | _, _, _ => false

end Templar.F1.Sierra.Route
