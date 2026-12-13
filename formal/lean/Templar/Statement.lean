import Templar.R0

/-! Executable source model of the phase-1 R0 account's __execute__ entry point.
The ABI argument is a length-prefixed Span of felts. __validate__ is a separate call. -/
namespace Templar.R0

/-- NOTE is specialized only after reading the execution chain and calldata pool. -/
structure Suite where
  hashes : Nat → Nat → Hashes
  node : Merkle.Node
  identity : Digest → Digest → Digest
  poseidon : List Nat → Nat

def Suite.context (s : Suite) (chain pool : Nat) : Context :=
  ⟨chain, pool, s.hashes chain pool, s.node, s.identity, s.poseidon⟩

namespace Calldata

private abbrev Reader := StateT (List Nat) Option

private def word : Reader Nat
  | x :: xs => some (x, xs)
  | [] => none

private def bounded (limit : Nat) : Reader Nat := do
  let x ← word
  guard (x < limit)
  return x

private def flag : Reader Bool := do
  let x ← bounded 2
  return x == 1

private def digest : Reader Digest := do
  let low ← bounded radix
  let high ← bounded radix
  return join low high

private def siblings : Nat → Reader (List Digest)
  | 0 => pure []
  | n + 1 => do
    let head ← digest
    return head :: (← siblings n)

private def leg : Reader Leg := do
  let sk ← digest
  let rho ← digest
  let amount ← bounded radix
  let pos ← bounded (2^32)
  return ⟨⟨pos, amount, ⟨sk, rho⟩⟩, ← siblings 32⟩

private def output : Reader Output := do
  let receiver ← digest
  let rho ← digest
  return ⟨receiver, rho, ← bounded radix⟩

private def body : Reader (Nat × Witness) := do
  let pool ← word
  let d₀ ← word
  let d₁ ← word
  let recipient ← word
  let withdrawal ← bounded radix
  let intent ← word
  let expiry ← bounded (2^64)
  let asset ← word
  let dummy ← flag
  let idActive ← flag
  let scope ← digest
  let first ← leg
  let second ← leg
  let out₀ ← output
  let out₁ ← output
  return (pool, ⟨asset, first, second, dummy, out₀, out₁, d₀, d₁, recipient,
                 withdrawal, intent, idActive, scope, expiry⟩)

def decode : List Nat → Option (Nat × Witness)
  | len :: raw => do
    guard (len = raw.length && raw.all (· < feltPrime))
    let (result, []) ← body.run raw | none
    return result
  | [] => none

end Calldata

/-- Boolean tests on the decoded values in spend.cairo. The range and length
checks from the typed reads are retained here to expose Relation directly. -/
private def legOK (l : Leg) : Bool :=
  l.input.opening.sk != 0 && l.input.opening.rho != 0 &&
  l.input.amount < radix && l.input.pos < 2^32

private def outputOK (o : Output) : Bool :=
  o.receiver != 0 && o.rho != 0 && o.amount < radix

def spendChecks (c : Context) (w : Witness) : Bool :=
  c.chain != 0 && c.pool != 0 && c.pool < 2^251 && w.asset != 0 && w.asset < 2^251 &&
  w.recipient < 2^251 && ((w.recipient != 0) == (w.withdrawal != 0)) &&
  w.validUntil != 0 && w.validUntil < 2^56 && w.delivery₀ != 0 && w.delivery₁ != 0 &&
  (!w.idActive || w.intent != 0) && legOK w.first && legOK w.second &&
  w.first.siblings.length == 32 && w.second.siblings.length == 32 && w.first.input.amount != 0 &&
  (if w.dummy then w.second.input.amount == 0 else w.first.root c w.asset == w.second.root c w.asset) &&
  w.first.input.nf c.hashes w.asset != w.second.input.nf c.hashes w.asset &&
  outputOK w.out₀ && outputOK w.out₁ && w.withdrawal < radix &&
  (w.first.input.amount + w.second.input.amount) % feltPrime ==
    (w.out₀.amount + w.out₁.amount + w.withdrawal) % feltPrime

theorem relation_of_checks {c w} (ok : spendChecks c w = true) : Relation c w := by
  have input {l} (pass : legOK l) : l.Encoded := by
    simpa [legOK, Leg.Encoded, and_assoc] using pass
  have output {o} (pass : outputOK o) : OutputEncoded o := by
    simpa [outputOK, OutputEncoded, and_assoc] using pass
  simp only [spendChecks, Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq, beq_iff_eq,
    Bool.or_eq_true, Bool.not_eq_true', and_assoc] at ok
  obtain ⟨chain, pool, poolBound, asset, assetBound, addressBound, payout, expiry, expiryBound,
    d₀, d₁, identity, first, second, depth₀, depth₁, positive, path, distinct, out₀, out₁,
    payoutBound, balance⟩ := ok
  refine ⟨⟨chain, pool, poolBound⟩, ⟨asset, assetBound⟩, ⟨addressBound, ?_⟩,
    ⟨Nat.pos_of_ne_zero expiry, expiryBound⟩, ⟨d₀, d₁⟩, ?_, input first, input second,
    ⟨depth₀, depth₁⟩, positive, ?_, distinct, ⟨output out₀, output out₁⟩, payoutBound, balance⟩
  · simp only [← bne_iff_ne, payout]
  · intro active
    simpa [active] using identity
  · cases hd : w.dummy with
    | false => exact (by simpa [hd] using path : w.first.root c w.asset = w.second.root c w.asset).symm
    | true => simpa [hd] using path

/-- Code running in the emitting frame and the value returned by get_class_hash_at
are separate. The OS supplies the sender address used in the message envelope. -/
structure Frame where
  address : Nat
  codeClass : Nat
  classAtSelf : Nat
  isExecute : Bool
  caller : Nat
  chain : Nat
  calldata : List Nat

structure Message where
  toAddress : Nat
  payload : List Nat
  deriving DecidableEq

def Message.words (m : Message) (sender : Nat) :=
  sender :: m.toAddress :: m.payload.length :: m.payload

def statementMessage (s : Suite) (f : Frame) (pool : Nat) (w : Witness) : Message :=
  ⟨0, [f.classAtSelf, messageTag, f.chain, pool,
       s.poseidon (w.fields (s.context f.chain pool)).statementWords]⟩

def execute (s : Suite) (f : Frame) : Option Message :=
  if f.isExecute && f.caller == 0 then do
    let (pool, w) ← Calldata.decode f.calldata
    if spendChecks (s.context f.chain pool) w then some (statementMessage s f pool w) else none
  else none

/-- Successful execution recovers the deterministic decode from the actual call's
calldata and the only message this source entry point emits. -/
theorem execute_sound {s f m} (ok : execute s f = some m) :
    f.isExecute = true ∧ f.caller = 0 ∧ ∃ pool w,
    Calldata.decode f.calldata = some (pool, w) ∧ Relation (s.context f.chain pool) w ∧
      m = statementMessage s f pool w := by
  by_cases entry : f.isExecute = true ∧ f.caller = 0
  case neg => simp [execute, entry] at ok
  cases read : Calldata.decode f.calldata with
  | none => simp [execute, entry, read] at ok
  | some pair =>
    obtain ⟨pool, w⟩ := pair
    by_cases checks : spendChecks (s.context f.chain pool) w = true
    · exact ⟨entry.1, entry.2, pool, w, rfl, relation_of_checks checks,
        (by simpa [execute, entry, read, checks] using ok.symm)⟩
    · simp [execute, entry, read, checks] at ok

end Templar.R0
