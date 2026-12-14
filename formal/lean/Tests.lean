import Templar

/-! Concrete, kernel-checked examples with toy functions. Only the finite comparisons
on this trace need binding. No BLAKE2s claims are inferred from these functions. -/
namespace Templar.Tests

private def h : Hashes where
  note n := 1 + n.asset + 19 * n.amount + 313 * n.inner
  auth sk := 2 * sk
  nk sk := 3 * sk
  owner ak nk := ak + 17 * nk
  inner receiver rho := receiver + 23 * rho
  nf nk cm pos := 1 + 29 * nk + 37 * cm + pos

private def owner : Opening := ⟨7, 5⟩
private def firstNote : Note := ⟨1, 8, owner.inner h⟩
private def deposit := Tx.deposit .erc20 firstNote
private def initial := genesis fun _ => 0
private def funded := applyTx h (applyTx h initial deposit) deposit

/-- Two identical deposits at positions 0 and 1. Spend position 0 under the first
deposit's root. The dummy's position 99 is outside every snapshot. -/
private def swap : Spend where
  asset := 1
  root := 1
  first := ⟨0, 8, owner⟩
  second := ⟨99, 0, ⟨9, 3⟩⟩
  dummy := true
  out₀ := ⟨owner.receiver h, 23, 3⟩
  out₁ := ⟨owner.receiver h, 24, 0⟩
  withdrawal := 5
  returns := [⟨2, 45, 10, 11⟩]

private def swapped := applyTx h funded (.spend swap)

/-- Spend the identical deposit at position 1 and the change at position 2 together. -/
private def transfer : Spend :=
  { swap with root := 5, first := ⟨1, 8, owner⟩, second := ⟨2, 3, ⟨7, 23⟩⟩, dummy := false
              out₀ := ⟨owner.receiver h, 30, 11⟩, out₁ := ⟨owner.receiver h, 31, 0⟩
              withdrawal := 0, returns := [] }

private def trace := [deposit, deposit, .spend swap, .spend transfer]

private theorem swap_ok : SpendOK h funded swap := by
  constructor
  case first | second => constructor <;> decide
  case outputs => unfold Output.OK; decide
  case funding => simp [swap, Funded.OK, h, Funded.note]
  all_goals decide

private theorem transfer_ok : SpendOK h swapped transfer := by
  constructor
  case first | second => constructor <;> decide
  case outputs => unfold Output.OK; decide
  case funding => simp [transfer]
  all_goals decide

private theorem trace_ok : Reachable h (fun _ => 0) trace :=
  ⟨by unfold deposit Enabled; decide, by unfold deposit Enabled; decide, swap_ok, transfer_ok, trivial⟩

private theorem trace_bound : Throughout h (Bindings h) initial trace := by
  refine ⟨trivial, trivial, ⟨⟨fun _ => rfl, ?_⟩, ?_⟩, ⟨⟨fun _ => rfl, ?_⟩, ?_⟩, trivial⟩
  · intro _ ho; contradiction
  · intro hd; contradiction
  · intro _ ho; contradiction
  · intro _
    exact ⟨fun _ => rfl, fun _ ho => by contradiction⟩

example : Invariant h (run h initial trace) := reachable_invariant trace_ok trace_bound
example : (run h initial trace).book.outstanding 1 = 11 ∧
    (run h initial trace).book.outstanding 2 = 11 ∧
    (trace.map (Tx.paid 1)).sum = 5 := by decide
example : swap.second.nf h 1 ∈ swapped.book.used := by decide
example : ¬ SpendOK h swapped swap := fun ok => ok.first.fresh (by decide)
example : ¬ SpendOK h funded { swap with root := 0 } := fun ok => by
  have impossible := ok.first.path.1
  exact Nat.not_lt_zero _ impossible
example : ¬ SpendOK h funded { swap with first := { swap.first with opening := ⟨8, 5⟩ } } :=
  by
    intro ok
    have bad := ok.first.path.2.2
    revert bad
    decide
example : ¬ SpendOK h funded { swap with withdrawal := 4 } := by
  intro ok
  have bad := ok.balanced
  revert bad
  decide
example : ¬ SpendOK h funded { swap with second := { swap.second with amount := 1 } } :=
  by
    intro ok
    have bad : swap.second.amount + 1 = 0 := ok.second.path
    contradiction

/-- ERC1155 can use pre-existing surplus. An uncovered callback fails its observed-balance guard. -/
example : Enabled h (genesis fun _ => 20) (.deposit (.erc1155 20) firstNote) := by unfold Enabled; decide
example : ¬ Enabled h initial (.deposit (.erc1155 7) firstNote) := by unfold Enabled; decide

example : Enabled h initial (.deposit .erc721 ⟨3, 1, 45⟩) := by unfold Enabled; decide
example : ¬ Enabled h funded (.deposit .erc721 ⟨1, 1, 45⟩) := by unfold Enabled; decide

-- A padded output at position 3 can later be a real zero-valued second input.
private def realZero : Spend :=
  { transfer with second := ⟨3, 0, ⟨7, 24⟩⟩, out₀ := ⟨owner.receiver h, 30, 8⟩ }

example : SpendOK h swapped realZero := by
  constructor
  case first | second => constructor <;> decide
  case outputs => unfold Output.OK; decide
  case funding => simp [realZero, transfer]
  all_goals decide

private def node (level left right : Nat) := level + 31 * left + right
example : Merkle.path node 0 1 2 [1, node 0 3 4] = Merkle.root node 0 (fun p => p+1) 2 := rfl
example : Merkle.BindsPath node 0 (fun p => p+1) 1 2 [1, node 0 3 4] :=
  ⟨fun _ => rfl, fun _ => rfl, trivial⟩

namespace Ordinary

-- A left-projection node keeps evaluation of a depth-32 ideal root cheap. Its
-- path-binding obligations below are discharged only for the actual compared pairs.
private def leftNode : Merkle.Node := fun _ left _ => left
private def ctx : R0.Context := ⟨1, 2, h, leftNode, Nat.add, List.sum⟩
private def zeros := List.replicate 32 0

private theorem bindsZeros (n level cm : Nat) (row : Merkle.Row) (occupied : row 0 = cm)
    (empty : ∀ p, 0 < p → row p = 0) :
    Merkle.BindsPath leftNode level row 0 cm (List.replicate n 0) := by
  induction n generalizing level row with
  | zero => trivial
  | succ n ih =>
    refine ⟨fun _ => ?_, ih (level + 1) (Merkle.parents leftNode level row) occupied ?_⟩
    · simp [Merkle.ordered, Merkle.children, occupied, empty 1]
    · intro p hp
      exact empty (2*p) (by omega)
private def paid : R0.Witness where
  asset := 1
  first := ⟨swap.first, zeros⟩
  second := ⟨swap.second, zeros⟩
  dummy := true
  out₀ := swap.out₀
  out₁ := swap.out₁
  delivery₀ := 31
  delivery₁ := 32
  recipient := 4
  withdrawal := 5
  intent := 0
  idActive := false
  scope := 0
  validUntil := 64

-- Public halves supplied independently of Witness.fields.
private def paidPublic : R0.Fields R0.Halves :=
  ⟨1, 2, 1, ⟨152272, 0⟩, ⟨5634674, 0⟩, ⟨6324183, 0⟩, ⟨281759, 0⟩, 31,
   ⟨288901, 0⟩, 32, 4, 5, 0, ⟨0, 0⟩, 64⟩

private def route : R0.Route := ⟨41, 73, 0x544d505a52305f4449524543545f423253⟩

private theorem paidStep : R0.OrdinaryStep ctx paid paidPublic funded 1 := by
  apply R0.ordinary_refines
  case relation =>
    constructor
    case first | second => unfold R0.Leg.Encoded; decide
    case outputs => unfold R0.OutputEncoded; decide
    all_goals decide
  case fact =>
    exact (R0.public_inputs_of_matched_message (c := ctx) (w := paid) (p := paidPublic)
      (r := route) (sender := 41) (classHash := 73) rfl rfl (fun _ => rfl)).2.2.2
  case binding => exact fun _ => rfl
  case pool => constructor <;> decide
  case snapshot =>
    -- Record the first deposit's snapshot, then carry it across the second deposit.
    apply Merkle.snapshot_after_run (s := applyTx h initial deposit) (txs := [deposit])
    constructor <;> decide
  case firstTree =>
    constructor
    · decide
    · apply bindsZeros 32 0 _ _ rfl
      intro p hp
      simp [Merkle.leaves, show ¬ p < 1 by omega]
  case secondTree => intro hd; contradiction

example : Reachable h (fun _ => 0) [deposit, deposit, .spend (paid.spend 1)] :=
  paidStep.extends_reachable (txs := [deposit, deposit])
    ⟨by unfold deposit Enabled; decide, by unfold deposit Enabled; decide, trivial⟩

-- Two real notes under the same root. Public asset zero and private asset one.
private def hidden : R0.Witness :=
  let siblings := 152272 :: List.replicate 31 0
  { paid with first := ⟨swap.first, siblings⟩, second := ⟨{swap.first with pos := 1}, siblings⟩,
              dummy := false, out₀ := {swap.out₀ with amount := 16}, recipient := 0, withdrawal := 0 }

private def hiddenPublic : R0.Fields R0.Halves :=
  { paidPublic with asset := 0, nf₁ := ⟨5634675, 0⟩, cm₀ := ⟨282006, 0⟩,
                    recipient := 0, withdrawal := 0 }

private theorem hiddenStep : R0.OrdinaryStep ctx hidden hiddenPublic funded 2 := by
  apply R0.ordinary_refines
  case relation =>
    constructor
    case first | second => unfold R0.Leg.Encoded; decide
    case outputs => unfold R0.OutputEncoded; decide
    all_goals decide
  case fact => rfl
  case binding => exact fun _ => rfl
  case pool => constructor <;> decide
  case snapshot => constructor <;> decide
  case firstTree | secondTree =>
    try intro _
    constructor
    · decide
    · refine ⟨fun _ => rfl, ?_⟩
      apply bindsZeros 31 1 _ _ rfl
      intro p hp
      change Merkle.leaves h funded.book 2 (2*p) = 0
      simp [Merkle.leaves, show ¬ 2*p < 2 by omega]

example : (applyTx h funded (.spend (hidden.spend 2))).book.used = [5634675, 5634674] :=
  hiddenStep.public_effects.1

-- The toy sum gives swapped NFs the same binding. The required pair-local assumption
-- fails for this pair, so equality of the public triples alone cannot authorize it.
private def swappedNFs := {hiddenPublic with nf₀ := hiddenPublic.nf₁, nf₁ := hiddenPublic.nf₀}
example : R0.SamePublicInputs ctx hidden swappedNFs := by unfold R0.SamePublicInputs; decide
example : ¬ BindsPair ctx.poseidon (hidden.fields ctx).statementWords swappedNFs.poolWords := by
  intro collisionFree
  have eq := R0.fields_of_public_inputs (v := hidden.fields ctx) (p := swappedNFs)
    (poseidon := ctx.poseidon) (by decide) collisionFree
  exact (by decide : (hidden.fields ctx).nf₀ ≠ swappedNFs.decoded.nf₀) (congrArg R0.Fields.nf₀ eq)

-- Pin the wire layout with distinct values at every position, including bit 255.
private def wire : R0.Fields R0.Halves :=
  ⟨1, 2, 3, ⟨4, 2^127⟩, ⟨6, 7⟩, ⟨8, 9⟩, ⟨10, 11⟩, 12,
   ⟨13, 14⟩, 15, 16, 17, 18, ⟨19, 20⟩, 21⟩
private def words := [0x544d52305f42494e445f423253, 1, 2, 3, 4, 2^127, 6, 7, 8, 9,
                      10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]
example : wire.poolWords = words ∧ wire.decoded.statementWords = words ∧
    wire.root.value = 2^255 + 4 := by decide

namespace Fact
open R0 OS

-- Kernel reduction of the 32 sequential digest reads in each leg.
set_option maxRecDepth 8192

private def suite : Suite := ⟨fun _ _ => h, leftNode, Nat.add, List.sum⟩
private def spanBody :=
  [2, 31, 32, 4, 5, 0, 64, 1, 1, 0, 0, 0, 7, 0, 5, 0, 8, 0] ++
  List.replicate 64 0 ++ [9, 0, 3, 0, 0, 99] ++ List.replicate 64 0 ++
  [371, 0, 23, 0, 3, 371, 0, 24, 0, 0]
private def frame : Frame := ⟨41, 73, 73, true, 0, 1, 162 :: spanBody⟩
private def emitted : Message := ⟨0, [73, messageTag, 1, 2, paidPublic.poolWords.sum]⟩
private def pin : Pin := ⟨route, Native.pinned, 10⟩
private def adapter : Adapter := ⟨[pin], 2, 2, 1, 110, fun _ => 73⟩
private def osRun : Run := ⟨⟨100, 456, 789, [⟨frame, emitted⟩]⟩, Native.pinned⟩
private def facts := osRun.factWords List.sum
private def publicArgs := [1, 2, paidPublic.poolWords.sum]

example : Calldata.decode frame.calldata = some (2, paid) := rfl
example : execute suite frame = some emitted := rfl
example : (Calldata.decode (161 :: spanBody)).isNone := by decide
example : (Calldata.decode (163 :: (spanBody ++ [0]))).isNone := by decide
example : (Calldata.decode (162 :: spanBody.set 8 2)).isNone := by decide
example : (Calldata.decode (162 :: spanBody.set 13 radix)).isNone := by decide
example : (execute suite {frame with calldata := 162 :: spanBody.set 4 6}).isNone := by decide
example : (execute suite {frame with caller := 1}).isNone := by decide
example : verify List.sum adapter [] publicArgs facts = some pin := rfl
example : (verify List.sum adapter [1] publicArgs facts).isNone := by decide
example : (verify List.sum adapter [] publicArgs (facts.set 7 0)).isNone := by decide
example : (verify List.sum {adapter with liveClass := fun _ => 75} [] publicArgs facts).isNone := by decide
-- The first matching route's age check fails. A later match permits this age.
example : (verify List.sum {adapter with routes := [{pin with maxAge := 9}, pin]}
    [] publicArgs facts).isNone := by decide

example : Native.reconstruct facts = some (1 :: 8 :: facts.drop 2) := rfl
-- The native preimage omits the two outer labels. Landing checks pin them independently.
example : Native.reconstruct (facts.set 1 2) = Native.reconstruct facts := rfl
private def chain : Native.ChainState := ⟨fun _ => 456, 789⟩
example : Native.LandingChecks chain 110 facts := ⟨rfl, by constructor <;> decide⟩
example : ¬ Native.LandingChecks chain 109 facts := fun ok =>
  (by decide : ¬ 100 + 10 ≤ 109) ok.2.oldEnough
example : ¬ Native.LandingChecks chain 110 (facts.set 6 1) := fun ok =>
  (by decide : 1 ≠ 789) ok.2.config_eq
example : ¬ Native.LandingChecks chain 110 (facts.set 0 0x50524f4f4632) := fun ok =>
  (by decide : 0x50524f4f4632 ≠ Native.pinned.proofVersion) (congrArg Header.proofVersion ok.1)

-- Only the message envelope is serialized. Private execution metadata needs a
-- provenance premise even when the public fact and the landing class are fixed.
example : ({osRun with emissions := [⟨{frame with codeClass := 19, calldata := []}, emitted⟩]}
    : Run).factWords List.sum = facts := rfl

-- Single concrete run instantiating the existential theorem. The toy verifier below
-- accepts exactly one byte string and one independently framed public output.
private def sameRun (t : Run) := t = osRun
private theorem code : PinnedCode sameRun suite pin := by
  constructor
  · intro t same e member _
    subst t
    rw [List.mem_singleton.mp member]
    rfl
  · intro t same e member _
    subst t
    have eq := List.mem_singleton.mp member
    rw [eq]
    rfl

private def task : Native.Task := ⟨Native.pinned.programHash, Native.taskOutput suite osRun.toTrace⟩
private def verdict (bytes : List UInt8) (words : List Nat) :=
  bytes = [7] ∧ words = 1 :: 8 :: facts.drop 2

private theorem sound : Native.Soundness verdict (· = task) sameRun suite where
  bootloader := fun _ _ _ _ good => ⟨task, rfl, good.2.symm⟩
  virtualOS := fun _ ran => ⟨osRun.toTrace, rfl, (congrArg Native.Task.output ran).symm⟩

example : ∃ t e w, sameRun t ∧ t.factWords suite.poseidon = facts ∧ t.header = Native.pinned ∧
    Native.Anchored chain 110 t.baseBlock t.baseHash t.configHash ∧
    Match suite adapter paidPublic pin t e ∧ Recovery suite paidPublic pin e w := by
  apply Native.recovers (s := suite) (a := adapter) (p := paidPublic) (r := pin)
    (genuine := sameRun) (facts := facts) (recursive := verdict) (bytes := [7])
    ⟨by decide, rfl, _, rfl, rfl, rfl⟩ ⟨rfl, by constructor <;> decide⟩ sound rfl code
  intro t same _ e member
  subst t
  rw [List.mem_singleton.mp member]
  exact fun _ => rfl

end Fact
end Ordinary

open Legacy

private def ph : PolicyHashes where
  outcome o := o.payload + 1
  rest ds := ds 0 + ds 1 + ds 2
  policy args := args.1.salt + args.2.1 + args.2.2
  pnk c := c
  receiver c terms := c + terms
  inner receiver rho := receiver + rho

private def refund : Outcome := ⟨true, 0, true, 8, 0, 0, 42⟩
private def issue : Issued :=
  ⟨7, 8, ⟨1, 5, 1, 10, 55⟩, fun idx => if idx.isNone then some refund else none⟩
private def witness : Witness := ⟨7, 8, issue.header, fun _ => 999, 0⟩
private def selection : Selection := ⟨none, refund, 0, []⟩
private def storedInner := policyInner ph issue.cap issue.rho (issue.args ph)

private theorem refund_bound : PolicyBinding ph issue witness selection := by
  constructor
  case rest => intro selected; exact False.elim (selected rfl)
  case selected =>
    intro o slot _
    exact Option.some.inj slot.symm
  case unused => intro absent; contradiction
  all_goals intro _; rfl

private theorem late_refund : SettlementOK ph 8 storedInner witness selection 11 2
    (fun _ => 0) (fun _ _ => False) := by
  constructor
  case amounts => unfold Selection.amountsOK; decide
  case refund => intro _; decide
  all_goals decide

example : issue.menu selection.index = some selection.outcome :=
  (issued_policy_authorization late_refund refund_bound).1

-- The same refund still needs the controller ON the deadline block.
example : ¬ SettlementOK ph 8 storedInner witness selection 10 2 (fun _ => 5) (fun _ _ => False) := by
  intro ok
  have gate := ok.window
  simp [witness, issue] at gate

end Templar.Tests

/- Matching fixtures for bench/b2s/pool/src/tests/test_pool_v4/spigot.cairo. -/
namespace Templar.Spigot.Tests

private def limits : Policy where
  ordinary w := match w with | .hour => 600 | .day => 1500
  hard w := match w with | .hour => 1000 | .day => 1800
  outstanding := 2000
  reviewSeconds := 3600

private def first : Entry := ⟨108000, 600, false, 1⟩
private def second : Entry := ⟨108000, 400, true, 2⟩
private def one := charge limits {} first
private def two := charge limits one second

example : allow limits {} .normal first = true := by decide
example : allow limits one .normal { second with enhanced := false } = false := by decide
example : allow limits one .normal second = true := by decide
example : allow limits two .normal ⟨108000, 1, true, 3⟩ = false := by decide
example : allow limits {} .strict first = false := by decide
example : allow limits {} .paused second = false := by decide
example : volume .hour two.history 111600 = 1000 := by decide
example : volume .hour two.history 111900 = 0 := by decide
example : volume .day two.history 111900 = 1000 := by decide
example : volume .day two.history 288000 = 0 := by decide
example : volume .hour [⟨1, 7, false, 1⟩] 1 = 7 := by decide

private theorem accepted : Valid limits two := by
  have v : Valid limits one :=
    Valid.fund (m := .normal) (a := first) Valid.empty (by decide)
      (by simp) (by decide) (by decide)
  exact Valid.fund (m := .normal) (a := second) v (by decide)
    (by simp [one, charge, first, second]) (by decide) (by decide)

example : Valid limits (release two first [second] 111601) :=
  Valid.close (left := [second]) (right := []) accepted rfl (by decide)

private def req : Request := ⟨13, 600, 7, 42⟩
private def issued := issue {} req 108600

example : (settle limits {} issued req 108000).isSome := by decide
example : (settle limits {} issued req 108600).isNone := by decide
example : (settle limits {} (rotate issued .normal) req 108000).isNone := by decide
example : (settle limits {} issued { req with amount := 1 } 108000).isNone := by decide
example : (endorse issued req 108000 2).isNone := by decide

end Templar.Spigot.Tests

namespace Templar.Provisional.Tests

private def a : Label := ⟨0, 13600⟩
private def b : Label := ⟨1, 13600⟩
private def decisions : Snapshot :=
  ⟨fun i => if i = 0 then .sealed else .flagged, fun _ => true, 13650⟩

-- Bob's residual after forwarding 75 A + 25 B to Carol.
private def residual : Spend :=
  ⟨32, [⟨a, 32, 275⟩, ⟨b, 32, 25⟩], [⟨b, 32, 25⟩], 0, 0, 275⟩

private theorem allowed : Accepted decisions residual := by
  constructor
  · simp [residual]
  · apply all_labels
    · intro x hx
      simp [residual] at hx
      rcases hx with rfl | rfl <;> decide
    · simp [residual]
  · simp [residual]
  · decide

example : residual.exitAmount = 275 ∧ owned b 32 residual.outputs = 25 := by decide
example : owned b 32 residual.outputs = owned b 32 residual.inputs :=
  held_owner allowed (by decide) _
example : decideAt b 13600 .pending .flag = some .flagged := by decide
example : decideAt a 13600 .pending .approve = none := by decide
example : decideAt a 13601 .pending .approve = some .sealed := by decide
example : decideAt a 13602 .sealed .flag = none := by decide
example : classify a 13599 (some .pending) = .active := by decide
example : classify a 13600 (some .pending) = .held := by decide
example : classify a 13650 none = .held := by decide
example : ¬ Accepted decisions { residual with outputs := [], exitAmount := 300 } := by
  intro ok
  have h := ok.labels b
  revert h
  decide

section
open Templar.F1.Sierra

private def registry : Registry := ⟨decisions.status, decisions.through⟩
private def pad : Lot := ⟨⟨0, 0⟩, 32, 0⟩
private def paid : Frame :=
  ⟨32, [⟨⟨a, 32, 275⟩, true⟩, ⟨⟨b, 32, 25⟩, true⟩, ⟨pad, false⟩, ⟨pad, false⟩],
   [⟨b, 32, 25⟩, pad, pad, pad, pad, pad], 300, 0, 25, 275⟩

example : paid.spend = residual := by rfl
example : paid.passes registry = true := by decide
example : ({ paid with withdrawal := 276 }).passes registry = false := by decide
example : ({ paid with dst := [⟨b, 33, 25⟩] }).passes registry = false := by decide
example : ({ paid with dst := [⟨⟨1, 13601⟩, 32, 25⟩] }).passes registry = false := by decide
example : ({ paid with dst := [⟨b, 32, 24⟩] }).passes registry = false := by decide
example : ({ paid with dst := [⟨a, 32, 1⟩, ⟨b, 32, 25⟩], produced := 26, withdrawal := 274
           }).passes registry = false := by decide
-- The extra unit of final value cannot be turned into a new label.
example : ({ paid with
            dst := [⟨b, 32, 25⟩, ⟨⟨2, 13700⟩, 32, 1⟩],
            produced := 26, withdrawal := 274 }).passes registry = false := by decide

-- One witness plus voluntary carry agrees for flagged or overdue value only.
private def mixed : Frame :=
  ⟨32, [⟨⟨b, 32, 10⟩, true⟩, ⟨⟨b, 32, 15⟩, false⟩],
   [⟨b, 32, 20⟩, ⟨b, 32, 5⟩], 10, 15, 25, 0⟩
example : mixed.passes registry = true := by decide
example : mixed.passes ⟨fun _ => .pending, 13600⟩ = true := by decide
example : mixed.passes ⟨fun _ => .pending, 13599⟩ = false := by decide
example : mixed.passes ⟨fun _ => .sealed, 13600⟩ = false := by decide
example : ({ mixed with
            src := [⟨⟨b, 32, 10⟩, true⟩, ⟨⟨⟨1, 13601⟩, 32, 15⟩, true⟩],
            dst := [⟨b, 32, 10⟩, ⟨⟨1, 13601⟩, 32, 15⟩] }).passes registry = false := by decide

end

private def pending : Decisions := fun _ => some .pending
private def partA : Lot := ⟨⟨0, 80⟩, 32, 10⟩
private def partB : Lot := ⟨⟨1, 90⟩, 32, 15⟩

-- Same two-part invoice as the wallet reference. Each part fits 20 in isolation.
private theorem invoice :
    InvoiceAccepted pending 70 25 20 100 75 ([partA] ++ [partB]) := by
  constructor
  · decide
  · simp [eligible, pending, partA, partB]
  · decide

example : exposure pending [partA] + exposure pending [partB] ≤ 25 :=
  invoice_split invoice
example : ¬ InvoiceAccepted pending 70 20 20 100 75 ([partA] ++ [partB]) := by
  intro ok
  have h := invoice_split ok
  revert h
  decide

end Templar.Provisional.Tests

namespace Templar.F1.WireTests
open Sierra.WitnessIO

-- Independent ABI limits for each field, including all padded path halves.
private def bounds : List Nat :=
  let felt := Hash.prime
  let limb := 2^128
  let ctx := [felt, felt, limb, limb, 2^64, 2^64, felt, limb, 2]
  let slot := [limb, 2^32, 2^64]
  let note := [limb, limb, limb, limb, limb] ++ slot ++ slot
  let path := List.replicate 64 limb
  let evidence := [4] ++ path
  let src := note ++ [2^32] ++ path ++ evidence ++ evidence
  let dst := note ++ [felt]
  ctx ++ src ++ src ++ dst ++ dst ++ dst

-- These inputs exercise the reader only. No Merkle or accounting validity
-- is required. Check both sides of every bound and every truncation.
private def checkWire : Bool := Id.run do
  let raw := bounds.map (· - 1)
  let some w := Sierra.WitnessIO.decode raw | return false
  if raw.length != 457 || w.encode != raw then return false
  if (Sierra.WitnessIO.decode (raw ++ [0])).isSome then return false
  for (limit, i) in bounds.zipIdx do
    if (Sierra.WitnessIO.decode (raw.set i limit)).isSome then return false
    if (Sierra.WitnessIO.decode (raw.take i)).isSome then return false
  return true

#guard checkWire

end Templar.F1.WireTests

namespace Templar.F1.SlotTests
open Sierra.Slots

private def empty : Wire.Slot := ⟨0, 0, 0⟩
private def first : Wire.Slot := ⟨1, 0, 1⟩
private def last : Wire.Slot := ⟨2^128 - 2, 2^32 - 1, 2^64 - 1⟩

example : valid ⟨2^128 - 1, first, last⟩ = true := by decide
example : valid ⟨2^128 - 2, first, last⟩ = false := by decide
example : valid ⟨2^128 - 1, last, first⟩ = false := by decide
example : valid ⟨1, empty, first⟩ = false := by decide
example : valid ⟨1, first, { empty with cutoff := 1 }⟩ = false := by decide
example : valid ⟨1, { first with cutoff := 0 }, empty⟩ = false := by decide

-- An all-zero low half alone does not make the root empty.
example : auth 0 1 (2^128) (2^128) = true := by decide
example : auth 1 1 1 (1 + 2^128) = false := by decide
example : auth 2 0 1 1 = false := by decide
example : auth 0 1 0 0 = false := by decide
example : auth 3 0 0 9 = true := by decide

example : change (2^256 - 1) (2^256 - 1) = true := by decide
example : change 1 (1 + 2^224) = false := by decide

end Templar.F1.SlotTests

namespace Templar.F1.OpeningTests
open Templar.F1.Sierra.Slots.Opening

private def ctx : Context := ⟨1, 1, 0, 0, 0, 0, 0⟩
example : context 0 ctx = false := by decide
example : context (Hash.prime - 1) ctx = true := by decide
example : context 1 { ctx with recipient := 1 } = false := by decide
example : context 1 { ctx with withdrawal := 1 } = false := by decide
example : context 1 { ctx with recipient := 1, withdrawal := 1 } = true := by decide

example : nonzero 0 = false := by decide
example : nonzero (2^255) = true := by decide
example : published ⟨0, 1⟩ = false := by decide
example : published ⟨2^128, 1⟩ = true := by decide
example : published ⟨1, 0⟩ = false := by decide

private def first : Sierra.Slots.Opening.Input := ⟨1, 2, 3, 1, 4⟩
private def zero : Sierra.Slots.Opening.Input := ⟨1, 2, 5, 0, 6⟩
example : paired 0 first zero = true := by decide
example : paired 0 first { zero with root := 2 + 2^224 } = false := by decide
example : paired 0 first { zero with owner := 1 + 2^224 } = false := by decide
example : paired 1 first { zero with root := 0, owner := 0 } = true := by decide
example : paired 1 first first = false := by decide
example : paired 0 zero first = false := by decide

-- Exercise each u128 half without needing a preimage of a chosen hash.
example : nullifiers 0 (2^128) = false := by decide
example : nullifiers (2^128) 0 = false := by decide
example : nullifiers (2^128) (2^128) = false := by decide
example : nullifiers (2^128) (2^129) = true := by decide
example : nullifiers 1 (1 + 2^128) = true := by decide
example : nullifiers (2^128) (1 + 2^128) = true := by decide

end Templar.F1.OpeningTests

namespace Templar.F1.SettlementTests
open Settlement Sierra

private def pub : Public :=
  ⟨1, ⟨2, 3, 9, 13000, 2500, 0, 0⟩, 4, 5, 6, ⟨7, 8⟩, ⟨9, 10⟩, ⟨11, 12⟩⟩

example : Pool.clock pub 10000 13000 2500 100 1500 = true := by decide
example : Pool.clock pub 10000 13001 2500 100 1500 = false := by decide
example : Pool.clock pub 10000 9999 2500 100 1500 = false := by decide
example : Pool.clock pub 10000 13000 2501 100 1500 = false := by decide
example : Pool.clock pub 10000 13000 1000 0 1500 = false := by decide
example : Pool.clock pub 10000 13000 1000 100 (2^64 - 1100) = false := by decide

-- Block 1000 supersedes the old root and stores 1001.
example : Pool.rootOK 4 5 1001 4096 5096 = true := by decide
example : Pool.rootOK 4 5 1001 4096 5097 = false := by decide
example : Pool.rootOK 4 5 0 4096 0 = false := by decide
example : Pool.rootOK 4 4 0 4096 (2^64 - 1) = true := by decide
example : Pool.rootOK 4 5 (2^64 - 1) 1 4096 = false := by decide

example : Pool.decision pub 9 = true := by decide
example : Pool.decision pub (9 + 2^128) = false := by decide
example : Pool.decision { pub with ctx := { pub.ctx with decisions := 0 } } 2 = true := by decide
example : Pool.flag 1 13600 13600 = true := by decide
example : Pool.approve 1 13600 13600 = false := by decide
example : Pool.approve 1 13600 13601 = true := by decide

example : freshPair [] pub = true := by decide
example : freshPair [6] pub = false := by decide
example : freshPair [] { pub with nf1 := 5 } = false := by decide
example : freshPair [] { pub with nf1 := 0 } = false := by decide
example : freshPair [5] { pub with nf0 := 5 + 2^128 } = true := by decide

end Templar.F1.SettlementTests

namespace Templar.F1.RouteTests
open R0.OS

private def pin : Pin := ⟨⟨9, 10, message⟩, ⟨1, 2, 3, 4⟩, 10⟩
private def adapter : Adapter := ⟨[pin], 6, 6, 7, 100, fun _ => 10⟩
private def facts (base : Nat) :=
  [1, 2, 3, 4, base, 0, 0, 1, [9, 0, 5, 10, message, 7, 6, 42].sum]
private def check := Sierra.Route.check List.sum adapter pin

-- Toy digest to exercise the outer shape and inclusive age bound.
example : check [] [7, 6, 42] (facts 90) = true := by decide
example : check [] [7, 6, 42] (facts 89) = false := by decide
example : check [] [7, 6, 42] (facts 100) = false := by decide
example : check [] [7, 6, 43] (facts 90) = false := by decide
example : check [1] [7, 6, 42] (facts 90) = false := by decide
example : check [] [7, 6, 42] (facts 90 ++ [0]) = false := by decide
example : (Storage.Store.install false 91).last = 91 := by decide

end Templar.F1.RouteTests

namespace Templar.F1.AdmissionTests
open Admission Spigot

private def roles : Roles := ⟨7,8,9,60⟩
private def req : Request := ⟨1,20,3,4⟩
private def grant := issue {} req 160
private def stale := rotate grant .normal

example : (manage roles {} 7 100 (.issue req 1 160)).isSome = true := by decide
example : (manage roles {} 8 100 (.issue req 1 160)).isNone = true := by decide
example : (manage roles {} 7 100 (.issue req 1 161)).isNone = true := by decide
example : (manage roles {} 7 100 (.issue req 2 160)).isNone = true := by decide
example : (manage roles grant 7 130 (.endorse req 1)).isNone = true := by decide
example : (manage roles grant 8 159 (.endorse req 1)).isSome = true := by decide
example : (manage roles grant 8 160 (.endorse req 1)).isNone = true := by decide
example : (manage roles grant 8 130 (.rotate 1 .normal)).isNone = true := by decide
example : (manage roles grant 9 130 (.rotate 1 .normal)).isSome = true := by decide
example : (manage roles stale 8 130 (.endorse req 1)).isNone = true := by decide
example : (manage roles stale 8 130 (.revoke req 1)).isSome = true := by decide
example : (manage roles stale 7 130 (.revoke req 2)).isNone = true := by decide

private def policy : Policy := ⟨fun _ => 100, fun _ => 200, 300, 3600⟩
private def tight (n : Nat) : Ledger :=
  {history := [⟨1,n,true,1⟩], latched := true, last := 1, unresolved := n}

-- At exactly 75% the latch resets. A crossing request itself needs endorsement.
example : capacity policy (tight 75) .normal ⟨1,25,false,2⟩ = .ok := by decide
example : capacity policy (tight 75) .normal ⟨1,26,false,2⟩ = .endorsement := by decide
example : capacity policy (tight 76) .normal ⟨1,1,false,2⟩ = .endorsement := by decide
example : capacity policy (tight 75) .strict ⟨1,1,false,2⟩ = .endorsement := by decide
example : capacity policy (tight 76) .strict ⟨1,124,true,2⟩ = .ok := by decide
example : capacity policy (tight 76) .strict ⟨1,125,true,2⟩ = .flow := by decide

end Templar.F1.AdmissionTests

namespace Templar.F1.EntryTests
open Cairo

private def rules : Lifetime.Rules :=
  ⟨⟨1,2,3,4096,100,1500⟩, ⟨fun _ => 100, fun _ => 200, 300, 3600⟩, ⟨7,8,9,60⟩, fun _ => 0⟩
private def req : Spigot.Request := ⟨1,20,3,4⟩

example : (install rules 7 7 5 0 100 false true).isSome = true := by decide
example : (install rules 7 8 5 0 100 false true).isNone = true := by decide
example : (install rules 7 7 5 1 100 false true).isNone = true := by decide
example : (install rules 7 7 5 0 100 true true).isNone = true := by decide
example : (install rules 7 7 2 0 100 false true).isNone = true := by decide
example : (install {rules with roles := ⟨7,7,9,60⟩} 7 7 5 0 100 false true).isNone = true := by
  decide

-- Both counters stop before the u64 wrap.
example : (edit rules.roles {version := 2^64-1} 9 100
    (.rotate (2^64-1) .normal)).isNone = true := by decide
example : (edit rules.roles {lastSerial := 2^64-1} 7 100
    (.issue req 1 160)).isNone = true := by decide

-- Reject truncated, oversized and out-of-range public words before hashing.
example : (request #[] 1 20 [7] []).isNone = true := by decide
example : (Wire.finish Wire.digest [7,8,0]).isNone = true := by decide
example : (Wire.finish Wire.digest [2^128,8]).isNone = true := by decide
example : (delivery #[] (List.replicate 9 0)).isNone = true := by decide
example : (delivery #[] (2^248 :: List.replicate 9 0)).isNone = true := by decide

example : exactPull 50 70 30 10 20 true = true := by decide
example : exactPull 50 69 30 10 20 true = false := by decide
example : exactPull 50 70 30 9 20 true = false := by decide
example : exactPull 50 70 30 10 20 false = false := by decide
example : payout 70 50 20 true = true := by decide
example : payout 70 51 20 true = false := by decide
example : payout 70 50 20 false = false := by decide
example : payout 70 70 0 false = true := by decide

end Templar.F1.EntryTests
