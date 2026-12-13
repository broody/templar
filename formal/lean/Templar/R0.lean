import Templar.Merkle

/-! Decoded ordinary R0 at the phase-1 BLAKE2s pool. The starting point is the
successful relation's guards and output triple. Proof extraction, Cairo execution
and the representation of contract storage are external obligations. -/
namespace Templar.R0

abbrev radix : Nat := 2^128
abbrev feltPrime : Nat := 2^251 + 17 * 2^192 + 1
-- Cairo short string 'TMR0_BIND_B2S'.
def bindingTag : Nat := 0x544d52305f42494e445f423253

/-- A successfully decoded two-felt pool digest, in contract order. -/
structure Halves where
  low : Fin radix
  high : Fin radix
  deriving DecidableEq

def join (low high : Nat) := low + radix * high
def Halves.value (d : Halves) := join d.low d.high

structure Fields (D : Type) where
  chain : Nat
  pool : Nat
  asset : Asset
  root : D
  nf₀ : D
  nf₁ : D
  cm₀ : D
  delivery₀ : Nat
  cm₁ : D
  delivery₁ : Nat
  recipient : Nat
  withdrawal : Nat
  intent : Nat
  identity : D
  validUntil : Nat
  deriving DecidableEq

def Fields.decoded (p : Fields Halves) : Fields Digest :=
  { p with root := p.root.value, nf₀ := p.nf₀.value, nf₁ := p.nf₁.value,
           cm₀ := p.cm₀.value, cm₁ := p.cm₁.value, identity := p.identity.value }

/-- The pool copies these words from the public spans. Delivery fields are the
results of the pool's two ciphertext hashes. -/
def Fields.poolWords (p : Fields Halves) : List Nat :=
  [bindingTag, p.chain, p.pool, p.asset, p.root.low, p.root.high,
   p.nf₀.low, p.nf₀.high, p.nf₁.low, p.nf₁.high, p.cm₀.low, p.cm₀.high, p.delivery₀,
   p.cm₁.low, p.cm₁.high, p.delivery₁, p.recipient, p.withdrawal, p.intent,
   p.identity.low, p.identity.high, p.validUntil]

private def halves (d : Digest) := [d % radix, d / radix]

/-- The relation appends each computed digest low half first. At the Cairo boundary
these digests are u256. Division retains all high bits in this Nat generalization. -/
def Fields.statementWords (v : Fields Digest) : List Nat :=
  [bindingTag, v.chain, v.pool, v.asset] ++ halves v.root ++ halves v.nf₀ ++ halves v.nf₁ ++
  halves v.cm₀ ++ [v.delivery₀] ++ halves v.cm₁ ++
  [v.delivery₁, v.recipient, v.withdrawal, v.intent] ++ halves v.identity ++ [v.validUntil]

private def readWords : List Nat → Option (Fields Digest)
  | [_, chain, pool, asset, rl, rh, n0l, n0h, n1l, n1h, c0l, c0h, d0,
     c1l, c1h, d1, recipient, amount, intent, il, ih, expiry] =>
    some ⟨chain, pool, asset, join rl rh, join n0l n0h, join n1l n1h, join c0l c0h,
          d0, join c1l c1h, d1, recipient, amount, intent, join il ih, expiry⟩
  | _ => none

/-- Agreement of the public input triples, plus binding at just these Poseidon
preimages, identifies every public field, including all six full digests. -/
theorem fields_of_public_inputs {v : Fields Digest} {p : Fields Halves}
    {poseidon : List Nat → Nat}
    (fact : [v.chain, v.pool, poseidon v.statementWords] =
            [p.chain, p.pool, poseidon p.poolWords])
    (bind : BindsPair poseidon v.statementWords p.poolWords) : v = p.decoded := by
  have hashEq := (List.cons.inj (List.cons.inj (List.cons.inj fact).2).2).1
  have decoded := congrArg readWords (bind hashEq)
  change readWords v.statementWords = some p.decoded at decoded
  have left : readWords v.statementWords = some v := by
    cases v
    simp [Fields.statementWords, readWords, halves, join, Nat.mod_add_div]
  exact Option.some.inj (left.symm.trans decoded)

/-- One chain and pool, with NOTE specialized to that context. -/
structure Context where
  chain : Nat
  pool : Nat
  hashes : Hashes
  node : Merkle.Node
  identity : Digest → Digest → Digest
  poseidon : List Nat → Nat

structure Leg where
  input : Input
  siblings : List Digest

def Leg.root (l : Leg) (c : Context) (a : Asset) :=
  Merkle.path c.node 0 l.input.pos (c.hashes.note (l.input.note c.hashes a)) l.siblings

structure Witness where
  asset : Asset
  first : Leg
  second : Leg
  dummy : Bool
  out₀ : Output
  out₁ : Output
  delivery₀ : Nat
  delivery₁ : Nat
  recipient : Nat
  withdrawal : Nat
  intent : Nat
  idActive : Bool
  scope : Digest
  validUntil : Nat

def Witness.fields (w : Witness) (c : Context) : Fields Digest where
  chain := c.chain
  pool := c.pool
  asset := if w.withdrawal ≠ 0 ∨ w.intent ≠ 0 then w.asset else 0
  root := w.first.root c w.asset
  nf₀ := w.first.input.nf c.hashes w.asset
  nf₁ := w.second.input.nf c.hashes w.asset
  cm₀ := c.hashes.note (w.out₀.note c.hashes w.asset)
  delivery₀ := w.delivery₀
  cm₁ := c.hashes.note (w.out₁.note c.hashes w.asset)
  delivery₁ := w.delivery₁
  recipient := w.recipient
  withdrawal := w.withdrawal
  intent := w.intent
  identity := if w.idActive then c.identity (c.hashes.auth w.first.input.opening.sk) w.scope else 0
  validUntil := w.validUntil

def Witness.spend (w : Witness) (count : Nat) : Spend :=
  ⟨w.asset, count, w.first.input, w.second.input, w.dummy, w.out₀, w.out₁, w.withdrawal, []⟩

def Leg.Encoded (l : Leg) : Prop :=
  l.input.opening.sk ≠ 0 ∧ l.input.opening.rho ≠ 0 ∧ l.input.amount < radix ∧ l.input.pos < 2^32

def OutputEncoded (o : Output) : Prop := o.receiver ≠ 0 ∧ o.rho ≠ 0 ∧ o.amount < radix

/-- Projection of the successful decoded relation, before consulting pool storage.
The equation is the equality of felt residues checked in Cairo. -/
structure Relation (c : Context) (w : Witness) : Prop where
  contextOK : c.chain ≠ 0 ∧ c.pool ≠ 0 ∧ c.pool < 2^251
  asset : w.asset ≠ 0 ∧ w.asset < 2^251
  recipient : w.recipient < 2^251 ∧ (w.recipient ≠ 0 ↔ w.withdrawal ≠ 0)
  expiry : 0 < w.validUntil ∧ w.validUntil < 2^56
  deliveries : w.delivery₀ ≠ 0 ∧ w.delivery₁ ≠ 0
  identityIntent : w.idActive = true → w.intent ≠ 0
  first : w.first.Encoded
  second : w.second.Encoded
  depths : w.first.siblings.length = 32 ∧ w.second.siblings.length = 32
  positive : w.first.input.amount ≠ 0
  secondPath : if w.dummy then w.second.input.amount = 0 else
    w.second.root c w.asset = w.first.root c w.asset
  distinct : w.first.input.nf c.hashes w.asset ≠ w.second.input.nf c.hashes w.asset
  outputs : OutputEncoded w.out₀ ∧ OutputEncoded w.out₁
  payoutRange : w.withdrawal < radix
  balance : (w.first.input.amount + w.second.input.amount) % feltPrime =
    (w.out₀.amount + w.out₁.amount + w.withdrawal) % feltPrime

theorem Relation.nat_balance {c : Context} {w : Witness} (r : Relation c w) :
    w.first.input.amount + w.second.input.amount = w.out₀.amount + w.out₁.amount + w.withdrawal := by
  have h₀ := r.first.2.2.1
  have h₁ := r.second.2.2.1
  have o₀ := r.outputs.1.2.2
  have o₁ := r.outputs.2.2.2
  have pay := r.payoutRange
  have room : 3 * radix < feltPrime := by decide
  exact (Nat.mod_eq_of_lt (by omega)).symm.trans (r.balance.trans (Nat.mod_eq_of_lt (by omega)))

/-- Storage guards needed from a successful ordinary apply_spend. The payout guard
uses the public asset and is checked only when the pool calls pay_out. -/
structure OrdinaryGuards (s : State) (p : Fields Digest) : Prop where
  mode : p.intent = 0 ∧ p.identity = 0
  nf₀ : p.nf₀ ≠ 0 ∧ p.nf₀ ∉ s.book.used
  nf₁ : p.nf₁ ≠ 0 ∧ p.nf₁ ∉ s.book.used
  outputs : p.cm₀ ≠ 0 ∧ p.cm₁ ≠ 0
  affordable : p.withdrawal ≠ 0 → p.withdrawal ≤ s.held p.asset
  capacity : s.book.slots.length + 2 ≤ 2^32

/-- Only real inputs need a local NODE collision exclusion and an exclusion of a NOTE
opening of the zero padding leaf. Neither premise asserts an occupied position. -/
structure Leg.TreeBinding (l : Leg) (c : Context) (a : Asset) (row : Merkle.Row) : Prop where
  nonempty : c.hashes.note (l.input.note c.hashes a) ≠ 0
  nodes : Merkle.BindsPath c.node 0 row l.input.pos (c.hashes.note (l.input.note c.hashes a)) l.siblings

/-- The starting proof boundary: the relation produced the adapter's public triple for
the pool's recomputed binding. Attesting this output from proof facts is external. -/
def SamePublicInputs (c : Context) (w : Witness) (p : Fields Halves) : Prop :=
  [c.chain, c.pool, c.poseidon (w.fields c).statementWords] =
  [p.chain, p.pool, c.poseidon p.poolWords]

-- Cairo short string 'TMPZR0_DIRECT_B2S' in R0Statement.__execute__.
def messageTag : Nat := 0x544d505a52305f4449524543545f423253

structure Route where
  statement : Nat
  statementClass : Nat
  accountTag : Nat

/-- OS framing of the one emitted L2-to-L1 message: sender, recipient, payload length,
then the statement's five payload words. -/
def Witness.messageWords (w : Witness) (c : Context) (sender classHash : Nat) :=
  [sender, 0, 5, classHash, messageTag] ++
  [c.chain, c.pool, c.poseidon (w.fields c).statementWords]

/-- The preimage constructed by the matching route in RoutingAdapter.verify. -/
def Route.expectedWords (r : Route) (c : Context) (p : Fields Halves) :=
  [r.statement, 0, 5, r.statementClass, r.accountTag, p.chain, p.pool, c.poseidon p.poolWords]

/-- If facts[8] attests the genuine emitted message and the adapter matches that
same word, outer message binding discharges SamePublicInputs in ordinary_refines.
Attribution of a genuine R0 execution to the OS fact is a premise. -/
theorem public_inputs_of_matched_message {c w p} {r : Route} {sender classHash factDigest : Nat}
    (emitted : c.poseidon (w.messageWords c sender classHash) = factDigest)
    (matched : c.poseidon (r.expectedWords c p) = factDigest)
    (binding : BindsPair c.poseidon (w.messageWords c sender classHash) (r.expectedWords c p)) :
    sender = r.statement ∧ classHash = r.statementClass ∧ messageTag = r.accountTag ∧
    SamePublicInputs c w p := by
  have eq := binding (emitted.trans matched.symm)
  simpa [Witness.messageWords, Route.expectedWords, SamePublicInputs] using eq

structure OrdinaryStep (c : Context) (w : Witness) (p : Fields Halves) (s : State) (count : Nat) :
    Prop where
  fields_eq : w.fields c = p.decoded
  ordinary : w.intent = 0 ∧ w.idActive = false
  enabled : Enabled c.hashes s (.spend (w.spend count))

/-- Decoded ordinary R0 refines an enabled abstract spend. The result also identifies
all public effects by equality with the fields computed from the witness. -/
theorem ordinary_refines {c : Context} {w : Witness} {s : State} {p : Fields Halves} {count : Nat}
    (relation : Relation c w) (fact : SamePublicInputs c w p)
    (binding : BindsPair c.poseidon (w.fields c).statementWords p.poolWords)
    (pool : OrdinaryGuards s p.decoded)
    (snapshot : Merkle.Snapshot c.hashes c.node s count p.root.value)
    (firstTree : w.first.TreeBinding c w.asset (Merkle.leaves c.hashes s.book count))
    (secondTree : w.dummy = false →
      w.second.TreeBinding c w.asset (Merkle.leaves c.hashes s.book count)) :
    OrdinaryStep c w p s count := by
  have agree := fields_of_public_inputs (v := w.fields c) fact binding
  rw [← agree] at pool
  have noIntent : w.intent = 0 := pool.mode.1
  have inactive : w.idActive = false := by
    cases active : w.idActive with
    | false => rfl
    | true => exact False.elim (relation.identityIntent active noIntent)
  refine ⟨agree, ⟨noIntent, inactive⟩, ?_⟩
  have firstRoot : w.first.root c w.asset =
      Merkle.root c.node 0 (Merkle.leaves c.hashes s.book count) 32 :=
    (congrArg Fields.root agree).trans snapshot.digest_eq
  constructor
  case asset => exact relation.asset
  case known => exact snapshot.recorded
  case first =>
    exact ⟨relation.first, pool.nf₀.1, pool.nf₀.2,
      Merkle.occupied_member relation.depths.1 relation.first.2.2.2
        firstTree.nonempty firstRoot firstTree.nodes⟩
  case positive => exact Nat.pos_of_ne_zero relation.positive
  case second =>
    refine ⟨relation.second, pool.nf₁.1, ?_, ?_⟩
    · intro used
      exact (List.mem_cons.mp used).elim (Ne.symm relation.distinct) pool.nf₁.2
    · have branch := relation.secondPath
      cases hd : w.dummy with
      | true => simpa [Witness.spend, hd] using branch
      | false =>
        have tree := secondTree hd
        have eq : w.second.root c w.asset = w.first.root c w.asset := by simpa [hd] using branch
        have sameRow := Merkle.leaves_consume c.hashes s.book count w.asset w.first.input false
        simp only [Witness.spend, hd, Bool.false_eq_true, ite_false]
        apply Merkle.occupied_member (node := c.node) relation.depths.2 relation.second.2.2.2 tree.nonempty
        · rw [Spend.afterFirst, sameRow]
          exact eq.trans firstRoot
        · rw [Spend.afterFirst, sameRow]
          exact tree.nodes
  case outputs =>
    exact ⟨⟨relation.outputs.1.1, relation.outputs.1.2.1, relation.outputs.1.2.2, pool.outputs.1⟩,
           ⟨relation.outputs.2.1, relation.outputs.2.2.1, relation.outputs.2.2.2, pool.outputs.2⟩⟩
  case balanced => exact relation.nat_balance
  case payoutRange => exact relation.payoutRange
  case affordable =>
    by_cases paid : w.withdrawal = 0
    · simp [Witness.spend, paid]
    · simpa [Witness.fields, Witness.spend, paid] using pool.affordable paid
  case funding => simp [Witness.spend]
  case capacity => simpa [Witness.spend] using pool.capacity

/-- The projected post-state uses exactly the public NFs, appends the ordered public
commitments, and debits precisely the published payout, even for a hidden-asset transfer. -/
theorem OrdinaryStep.public_effects {c w p s count} (step : OrdinaryStep c w p s count) :
    let post := applyTx c.hashes s (.spend (w.spend count))
    post.book.used = p.nf₁.value :: p.nf₀.value :: s.book.used ∧
    post.book.notes.map c.hashes.note =
      s.book.notes.map c.hashes.note ++ [p.cm₀.value, p.cm₁.value] ∧
    ∀ a, post.held a + credit a p.asset p.withdrawal = s.held a := by
  have eq := step.fields_eq
  refine ⟨?_, ?_, ?_⟩
  · change (w.fields c).nf₁ :: (w.fields c).nf₀ :: s.book.used =
      p.decoded.nf₁ :: p.decoded.nf₀ :: s.book.used
    rw [eq]
  · rw [spend_notes]
    simp only [Spend.outputs, Witness.spend, List.map_append, List.map_cons, List.map_nil,
      List.append_nil]
    rw [← show (w.fields c).cm₀ = p.cm₀.value from congrArg Fields.cm₀ eq,
        ← show (w.fields c).cm₁ = p.cm₁.value from congrArg Fields.cm₁ eq]
    rfl
  · intro a
    have assetEq := congrArg Fields.asset eq
    have withdrawalEq := congrArg Fields.withdrawal eq
    change (if w.withdrawal ≠ 0 ∨ w.intent ≠ 0 then w.asset else 0) = p.asset at assetEq
    change w.withdrawal = p.withdrawal at withdrawalEq
    have cover : w.withdrawal ≤ s.held w.asset := step.enabled.affordable
    by_cases paid : w.withdrawal = 0
    · simp [applyTx, total, Witness.spend, ← withdrawalEq, credit, paid]
    · have sameAsset : w.asset = p.asset := by simpa [paid] using assetEq
      by_cases same : w.asset = a
      · subst a
        simp [applyTx, total, Witness.spend, ← sameAsset, ← withdrawalEq, credit, Nat.sub_add_cancel cover]
      · simp [applyTx, total, Witness.spend, ← sameAsset, credit, same]

theorem OrdinaryStep.extends_reachable {c w p count} {cash : Asset → Nat} {txs : List Tx}
    (prior : Reachable c.hashes cash txs)
    (step : OrdinaryStep c w p (run c.hashes (genesis cash) txs) count) :
    Reachable c.hashes cash (txs ++ [.spend (w.spend count)]) :=
  prior.snoc step.enabled

end Templar.R0
