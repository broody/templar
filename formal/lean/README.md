# Templar Lean models for Pool V4

The [optional admission gate](../../docs/deposit-spigot.md) extends the ordinary R0 model with a
[separate model](Templar/Spigot.lean). It covers rolling ceilings, grant consumption,
unresolved principal and conservation for matched direct ERC20 and ordinary spend traces.
[SpigotVectors.lean](SpigotVectors.lean) emits a replay for the Cairo pool tests.

The [F1 pilot](../../docs/provisional.md#verification) has a separate
[provisional funds model](Templar/Provisional.lean). It proves timing, decision path
binding, per-origin conservation, owner retention after a flag, final-only withdrawal
and invoice limits for decoded values. The ordinary R0 refinement below does not
extend to the F1 executable or its OS proof.

[`ReviewCapacity.lean`](Templar/ReviewCapacity.lean) relates these review
decisions to the admission ledger. Under a fixed policy and authenticated
one-to-one mapping between admission serials and deposit origins, `accounting`
conserves unresolved principal, `outage` bounds new funding with no approvals
and `headroom` bounds an accepted amount in the presence of flags. These
results impose no upper bound on the time a user may wait for approval.

The [F1 lifetime model](../../docs/reviews/f1-lifetime.md) proves the
serial-to-origin relation for its own histories, starting at installation.
[`F1Admission`](Templar/F1Admission.lean) and [`F1Register`](Templar/F1Register.lean)
track grants, rolling limits and reviews. [`F1Claims`](Templar/F1Claims.lean)
and [`F1Balances`](Templar/F1Balances.lean) track live and consumed positions,
converted principal and per-holder quantities. [`F1Lifetime`](Templar/F1Lifetime.lean)
connects them to logical storage and routed settlement in one history.
[`F1Calls`](Templar/F1Calls.lean) gives executable entry guards and proves
decision finality. [`F1Authority`](Templar/F1Authority.lean) recovers an
issuance and any required endorsement for each admitted request.
The [entry-point proof](../../docs/reviews/f1-correspondence.md) relates
the generated [Cairo equations](Templar/F1Cairo.lean) and [logical maps](Templar/F1GateSlots.lean)
to these calls. [F1GateBridge](Templar/F1GateBridge.lean) includes refusal.
[F1Entry](Templar/F1Entry.lean) composes the transitions for a fixed deployment.
[F1Widths](Templar/F1Widths.lean) bounds the rolling scans and balance additions.
[F1EntryFacts](Templar/F1EntryFacts.lean) gives the deposit and review consequences.
`lake build F1GateCheck F1Lifecycle F1Replay` builds all three replay drivers.

The [F1 decoder and checks](Templar/F1.lean) read a full statement witness.
`Templar.F1.run_refines` proves that acceptance by this executable implies
`Provisional.Accepted`. Run `lake build F1Check` to build the batch driver.
The [native proof report](../../docs/f1-native.md) describes the comparison with
compiled Cairo and the assumptions behind the registry and balance results.

[`F1Sierra.lean`](Templar/F1Sierra.lean) contains equations generated from the
native run's pinned class. [`F1Equivalence.lean`](Templar/F1Equivalence.lean)
proves their accounting result in both directions and derives the withdrawal
bound and flagged-owner invariant. `lake build` checks the committed equations.
The [reproduction steps](../../docs/f1-native.md#reproduce) also check their
provenance against a fresh contract build. The [two-profile check](../../docs/reviews/f1-qualification.md)
compares the selected equations from the Sierra 1.10 build with the same Lean
definitions used for Sierra 1.8.

[`F1Wire.lean`](Templar/F1Wire.lean) defines the typed structural reader and
public fields. [`F1WireEquivalence.lean`](Templar/F1WireEquivalence.lean) proves
exact re-encoding, agreement with the [extracted reader and serializers](Templar/F1SierraWire.lean)
and uniqueness of the public preimage encoding.

[`F1Slots.lean`](Templar/F1Slots.lean) proves the [compiled guards](Templar/F1SierraSlots.lean)
for note validity, packing, decision paths and change ownership.
[`F1Projection.lean`](Templar/F1Projection.lean) constructs the accounting
frame and proves equality of rejection or public data with `F1.run`.
`Sierra.Slots.Current` states the zero-or-current decision root check and
local binding for each witnessed path.

[`F1Openings.lean`](Templar/F1Openings.lean) proves the
[extracted opening checks](Templar/F1SierraOpenings.lean) agree with
`Wire.Witness.openings`. It derives commitment membership from a known note
snapshot and local path binding for real inputs. `Sierra.Slots.output_eq`
composes the checks with both public serializers. See the
[scope and assumptions](../../docs/f1-native.md#opening-checks) for the statement.

[`F1Pool.lean`](Templar/F1Pool.lean) proves the [selected PoolV4 guards](Templar/F1SierraPool.lean)
and tracks note prefixes, spent digests and modeled custody over a trace.
[`F1Settlement.lean`](Templar/F1Settlement.lean) connects an accepted public
settlement to the routed execution and the current decision registry. See the
[settlement scope](../../docs/f1-native.md#pool-settlement) for its storage,
verifier and local binding premises.

[`F1Storage.lean`](Templar/F1Storage.lean) proves the bottom-up row invariant
for the full node map and the frontier. [Note publication](Templar/F1Notes.lean)
and [review decisions](Templar/F1Decision.lean) instantiate it for the two
32-level trees. [`F1Store.lean`](Templar/F1Store.lean) relates those writes,
the clock, spent bits and held balance to the public state machine.
[`F1Routing.lean`](Templar/F1Routing.lean) proves the
[extracted singleton route](Templar/F1SierraRoute.lean) agrees with the
adapter model. `Routing.settle_from_facts` recovers a witness from attested
facts and proves the committed storage represents a valid next state.
[`F1Replay.lean`](F1Replay.lean) produces the expected slots for the
[two-profile replay and its trust boundaries](../../docs/reviews/f1-storage-routing.md).

## Ordinary R0 accounting

For any accepted trace of the abstract Pool V4 machine, under the local binding assumptions below, the following holds **independently for every asset**.

```text
outstanding note value + cumulative payouts = admitted deposits + funded open-note returns
outstanding note value = held ≤ modeled token custody
```

Every real input opens an occupied position under the spend's recorded root with a spending-key witness. Each position can be redeemed at most once. The result includes historical roots, coincident commitments at distinct positions, dummy nullifiers and zero-valued output leaves. The unit of accounting is a claim recorded at a position. A depositor can supply an opaque inner digest and permanently lose the ability to open that claim.

**Source baseline.** Commit `966f64cdae6fe516571b1c40ca9de23764753a2a` implements phase 1 of ADR-0029 in `bench/b2s`. V4 is a new pool with its own tree and nullifier map. The ordinary relation moved from the wrapped Poseidon2-M31 circuit to direct Cairo execution using full BLAKE2s-256 note/tree digests. The public spend binding remains felt252 Poseidon. Migrating an outstanding M31 note or its spent status into V4 has no transition here. [ADR-0029](../../docs/adr/0029-blake2s-notes-proven-on-the-device.md) · [V4 implementation](../../bench/b2s/README.md) · [M31 R0 circuit](../../bench/m31-private-wrapper/client-port/src/payment6.rs)

## Run

Run these commands from the repository root with the pinned Lean 4.36.0 toolchain available through Elan.

```sh
cd formal/lean
lake build
lake test
```

The package uses Lean's bundled standard library. The test target type-checks examples, including a nonempty accepted trace under explicit toy functions. It deposits two identical 8-unit notes, spends the first under an older root, pays a 5-unit budget, receives 11 units of a second asset, then spends the second deposit together with the 3-unit change. The final outstanding amounts are 11 of each asset. The tests also check replay rejection, incorrect openings, unbalanced payouts, the two meanings of a zero-valued second input, NFT receipt guards and the policy deadline boundary. [Tests.lean](Tests.lean)

Two additional examples exercise the ordinary R0 refinement with independently supplied public fields. One withdraws five units with a dummy input under an older snapshot. The other spends two real notes and hides the asset. The wire-layout check places bit 255 in a root. A toy hash that collides on swapped nullifiers exercises the local binding premise. [Refinement examples](Tests.lean#L118)

## From Cairo to transitions

| Source at the R0 baseline | Layer 1 representation |
| --- | --- |
| [R0 input/output and spend](../../bench/b2s/cairo/relation/src/spend.cairo#L44), [hash domains](../../bench/b2s/cairo/relation/src/blake.cairo#L117) | A funded leaf carries an asset ID, a natural-number amount and an inner digest. A real input derives OWNER(AUTH(sk), NK(sk)), INNER(receiver, rho), NOTE and NF(NK(sk), cm, position). Chain and pool are fixed parameters of NOTE. Output amounts and real/dummy input amounts are bounded as u128. |
| [Pool verification and effects](../../bench/b2s/pool/src/pool_v4.cairo#L688) | R0 balances one private asset as integers. Slot 0 is real and positive. Slot 1 is either real under the same root (zero allowed) or an unchecked-path, zero-value dummy. Both actual NFs must be nonzero, distinct and fresh. Sequential insertion into the used list enforces intra-call distinctness. Both output leaves are appended even when their amounts are zero. |
| [Root history and pair insertion](../../bench/b2s/pool/src/tree.cairo#L113), [pool append order](../../bench/b2s/pool/src/pool_v4.cairo#L767) | A root identifies a recorded prefix length. A single append records its new length. Paired insertion records the length after both leaves. A spend with returns records the first pair and the final length. Lean retains all recorded prefixes. Cairo further restricts replaced roots by a block window. |
| [ERC20 deposit](../../bench/b2s/pool/src/pool_v4.cairo#L270), [NFT hooks](../../bench/b2s/pool/src/pool_v4.cairo#L535), [exact pull](../../bench/b2s/pool/src/pool_v4.cairo#L615), [payout](../../bench/b2s/pool/src/pool_v4.cairo#L739) | ERC20 deposits credit the exact receipt. ERC721 records one unit after observing pool ownership and zero prior held. ERC1155 requires reported balance at least equal to the new held amount and can use existing surplus. Payouts debit held and custody. ERC20/1155 payout checks concern the pool-side balance decrease. Exact recipient credit is outside this claim. |
| [Invoke and compute](../../bench/b2s/pool/src/pool_v4.cairo#L305), [execution intent](../../bench/b2s/pool/src/open_note.cairo#L80) | The budget must be affordable before returns. An invoke contributes one or two ordered, positive, exact ERC20 receipts meeting the destination minima. Both held and the appended note use the actual amount received, which can be in a different asset. The whole spend and its funded returns form one atomic transition. |

The on-chain nullifier map corresponds to membership in `Book.used`. The ghost opening in each redeemed slot records how that position was consumed. `Enabled` never consults it. `Book.outstanding` independently sums the amounts in unredeemed slots, including opaque deposits. `State.held` changes only on deposits, payouts and open-note funding. The proof connects these two computations by induction. [Model.lean](Templar/Model.lean) · [Soundness.lean](Templar/Soundness.lean)

## Machine-checked results

Names below are in the `Templar` namespace.

| Theorems | Conclusion |
| --- | --- |
| `consume_value`, `reachable_conservation`, `reachable_backing` | Each real consumption debits exactly the recorded amount of its asset. Over any reachable trace, outstanding value plus gross payouts equals gross funding. Held covers precisely the outstanding liabilities and custody covers held. |
| `genesis_invariant`, `step_preserves`, `run_preserves`, `reachable_invariant` | At every step, recorded redemption witnesses agree with the stored inners and used NFs. Used NFs have no duplicates, outstanding equals held, custody covers held, and recorded prefix lengths fit the tree. |
| `history_append_only`, `spend_membership_authorization`, `authorized_receiver` | All previously issued leaves keep their positions and contents. Each real input opens a matching note in the recorded pre-transaction prefix. Given the creator's receiver/rho preimage and local INNER binding, that receiver equals the one derived from the witness's sk. |
| `no_double_spend`, `distinct_real_positions`, `no_position_replay` | Fresh NF implies an unredeemed position. The two real slots in a single spend are distinct. Real positions used by two spends separated by any accepted sequence are disjoint, including across alternate openings and changes of root. |
| `Merkle.path_binds_leaf`, `Merkle.occupied_member` | A path reconstructing an ideal prefix root binds the candidate to its actual leaf at that index. For a 32-level path and nonzero candidate, this yields the full occupied-position guard used by the real input. |
| `reachable_tree_invariant`, `Merkle.snapshot_after_run` | The newest recorded count equals the number of slots, which is at most 2³². Every issued leaf has a nonzero commitment. Later transactions preserve the count and digest of every earlier ideal snapshot. These statements need no cryptographic binding premises. |
| `R0.public_inputs_of_matched_message`, `R0.fields_of_public_inputs` | Given the genuine emitted message and a matching route at the same fact digest, local binding of the eight-word message identifies the sender, class, tag and public triple. Local binding of the 22-word spend preimage then identifies every decoded field. |
| `R0.ordinary_refines`, `R0.OrdinaryStep.extends_reachable`, `R0.OrdinaryStep.public_effects` | The decoded ordinary call extends a reachable trace under the premises below. Both public nullifiers enter the used list, both public commitments appear in order, and each asset's post-state held plus its public payout equals its prior held. |
| `R0.execute_sound`, `R0.OS.accepted_fact_recovers`, `R0.OS.Native.recovers` | Under the native, OS and class assumptions below, a pinned PROOF1 acceptance identifies a genuine run on the anchored base block, its sole emitted message, and a witness obtained by decoding the actual emitting call's calldata. That witness satisfies `R0.Relation` and `SamePublicInputs`. |
| `Legacy.controlled_leg_needs_cosign`, `Legacy.policy_binding`, `Legacy.issued_policy_authorization` | The historical co-signature gate and capability-policy selection/window guarantees described below. |

The kernel reports only standard Lean axioms across the public theorems. Layer 1 uses `propext` and `Quot.sound`. The OS recovery theorem also uses `Classical.choice`. Cryptographic and execution assumptions appear as theorem parameters. [History.lean](Templar/History.lean) · [Merkle.lean](Templar/Merkle.lean) · [Native.lean](Templar/Native.lean)

## Ordinary V4 spend refinement

`R0.ordinary_refines` starts with the guards of a successful decoded R0 relation, the pool's recomputed public triple, and the storage guards used by an ordinary `apply_spend`. The relation computes its root, nullifiers and commitments from the witness. The pool supplies independent public spans with low and high u128 halves. Given a local Poseidon binding premise, the two serializations determine the same public data, including the interleaved delivery digests, recipient, hidden or exit asset, identity and expiry. The u128 bounds lift the relation's conservation equation from felt residues to equality of natural numbers. [Lean theorem](Templar/R0.lean) · [Cairo relation](../../bench/b2s/cairo/relation/src/spend.cairo#L85) · [Pool serialization](../../bench/b2s/pool/src/spend.cairo#L69)

The caller supplies a recorded count whose ideal padded tree has the accepted public root. For each real input, local NODE binding and exclusion of an opening of the zero padding leaf turn path equality into occupied membership. The second real input uses the same tree after the first redemption updates its ghost slot. A dummy needs a fresh nonzero nullifier and zero amount. For a withdrawal the proof uses the pool's held guard on the public asset. A hidden transfer debits zero from every asset. The resulting `Enabled` step can be appended to a reachable trace. Layer 1 conservation for the extended trace additionally needs the NOTE, INNER and OWNER binding conditions at its real inputs. [Spend refinement](Templar/R0.lean) · [Historical roots](Templar/Merkle.lean) · [Pool checks](../../bench/b2s/pool/src/pool_v4.cairo#L688)

## From a pinned OS fact to an R0 witness

`R0.OS.Native.recovers` takes the native proof verdict, the landing checks and the adapter verdict on the **same fact words**. Its existential conclusion names one run, one emission and one witness. In that run the emitting address equals the selected route's statement, its execution chain equals the public chain, and its calldata decodes to the public pool and the witness. The call emitted one message to zero with payload `[pinnedClass, TMPZR0_DIRECT_B2S, chain, pool, binding]`. The witness satisfies the existing relation for this chain and pool. Only the actual private calldata is an input to the decoder. [Native theorem](Templar/Native.lean) · [Fact and class interfaces](Templar/ProofFacts.lean) · [Statement decoder](Templar/Statement.lean)

| Boundary at sequencer `625929ac` | What Lean checks |
| --- | --- |
| Native PROOF1 wrapper and landing checks | For nine fact words the recursive verifier receives the bootloader preimage `[1, 8, programHash, outputVersion, base, baseHash, configHash, 1, messageHash]`. The wrapper and landing checks together pin both outer labels, the allowed program and the output version. The base is at least ten blocks old, its nonzero hash matches stored chain state and its config hash matches the chain configuration. |
| Routing adapter | Empty adapter proof argument, three public inputs, pool caller and context, nine fact words and a single message. The first route whose header and digest match must also pass its live class and age checks. The theorem identifies the genuine message using Poseidon binding at the two compared envelopes. |
| Pinned statement | The Lean source model reads an ABI span length plus the 162 body felts, including both full sibling paths. It enforces canonical felts, digest halves, flags, amount and position bounds, complete consumption, caller zero and the spend guards. Successful execution yields the exact decoded witness and the actual five-word payload. The account's fee and transaction version rules belong to its separate validation entry point. |

The remaining assumptions are explicit theorem parameters. The recursive verifier and bootloader must bind the submitted proof to an execution of the task with those precise public words, including binding of their output commitments. The pinned virtual OS must faithfully project a genuine execution to those outputs. The admitted statement address must have run the audited R0 code **in the emitting frame at execution time**, and the compiled code, dispatch, syscalls and hash functions must implement the source model. The OS authenticates the sender in the envelope. The class word is application data, and the adapter's class lookup occurs at landing. Establishing historical code and dispatch provenance for a particular deployment would discharge a separate assumption. The existential theorem supplies no public procedure for recovering private calldata. [Pinned runner revision](../../server/os-runner/Cargo.toml) · [Native verifier](https://github.com/starkware-libs/sequencer/blob/e6b6fd2e9932909107833579e5b6efd6c75fa0af/crates/starknet_proof_verifier/src/proof_verifier.rs#L103) · [Virtual OS output](https://github.com/starkware-libs/sequencer/blob/e6b6fd2e9932909107833579e5b6efd6c75fa0af/crates/apollo_starknet_os_program/src/cairo/starkware/starknet/core/os/virtual_os_output.cairo) · [Route admission policy](../../docs/pool-v3-spec.md)

The pinned native verifier accepts `PROOF1`. Some checked-in V4 adapter tests inject `PROOF2` facts. The native theorem specializes to the former. A synthetic-state transfer using the actual R0 class produced six raw virtual OS output words. Its sole message had digest `0x1eca48daeadc4144cf25f921d482adc3fe17e6be6422c92d69d7ad507935554`. Lean reproduced the reference witness and message using the actual ABI input and finite hash tables for that transfer. The nine-word PROOF1 list in this check was reconstructed from the captured output. Generating a native proof and submitting it onchain are separate exercises. [Reference vector generator](../../bench/b2s/reference.py) · [Statement account tests](../../bench/b2s/pool/src/tests/test_statement.cairo)

## Assumptions and outstanding refinement work

1. **Binding on the actual trace.** `Reachable` checks the transaction guards. `Throughout h (Bindings h)` is a separate premise over the same pre-states. At each real input, equal NOTE digests for the issued and presented openings must bind the asset, amount and inner. If that position was already redeemed, equal inners must determine the same NK for those two openings. `binding_of_domain_bindings` derives the latter from just the compared INNER and OWNER pairs. Determinism then repeats the NF and the public guard rejects it. A collision between two different positions' NFs can block an otherwise legitimate spend. The safety result needs neither NF injectivity nor unique commitments, sk values or rhos.
2. **Tree representation.** `Merkle.occupied_member` assumes binding of the two child pairs at each compared NODE call, a correct ideal root for that recorded snapshot, and a nonzero candidate NOTE. The last premise excludes an opening of the zero padding leaf. The Cairo input routine accepts a reconstructed root and does not check the candidate cm against zero. The remaining proof must relate frontier/nodes storage, zero subtrees, root history, digest decoding and root acceptance to the ideal prefix tree. The retained-prefix abstraction permits spends with older roots than Cairo's window permits.
3. **Statement and verifier.** The pinned OS refinement above supplies `R0.Relation` and `SamePublicInputs` to `ordinary_refines`. Its verdict and storage inputs still need correspondence to the deployed verifier and contract execution. Class/OS upgrades require evidence specific to their revisions. The delivery fields start at the pool's computed ciphertext digests. Witness authorization establishes existence of a satisfying opening. Attributing knowledge of a key to a person requires an additional model. [Statement account](../../bench/b2s/cairo/statement/src/lib.cairo#L43) · [Pool binding](../../bench/b2s/pool/src/spend.cairo#L69) · [Routing adapter](../../bench/b2s/pool/src/routing_adapter.cairo#L137)
4. **Custody and atomicity.** The external custody interpretation assumes stable, truthful token ledgers, a consistent one-to-one registration of assets (including NFT contract, standard and ID), successful observed pulls/payouts, and transaction rollback and reentrancy isolation. The ERC1155 receipt uses the observed post-balance. Initial custody may include surplus. Later unsolicited balance changes, rebases, dishonest balance reports or callbacks affecting unrelated assets need additional environment transitions. The model omits the per-contract standard registry, the ERC20-only invoke guard, ERC721 payout shape, sender/recipient details, u256 overflow reverts and failed transactions. Their successful Cairo effects still need a refinement proof. [Asset registration](../../bench/b2s/pool/src/pool_v4.cairo#L656)
5. **Application and privacy boundaries.** The funded-return projection starts after matching the signed destinations and exact pulls. Adapter/calldata authorization, shadow-class allowlisting and identity, fair value, screening and pending/refund admission flows have no theorem here. The ordinary R0 model assumes immediate admission. The separate spigot and F1 models above cover the pilot rules. Wallet scanning, delivery correctness, indistinguishability, anonymity, liveness and recovery also need separate specifications.

## Historical controlled notes

The co-signature experiment commits the controller and policy into the note. Its statement checks spending-key ownership and requires the same controller on all input and output legs. The Lean gate starts from those authenticated controller fields. It proves that any nonzero controlled leg requires that controller's successful signature check on the computed transition through the deadline. Signature security, ownership extraction and the old ledger are outside this projection. [Controlled statement](../../bench/controlled-push-e2e/cairo/src/statement.cairo#L33) · [controller check](../../bench/controlled-push-e2e/cairo/src/pool.cairo#L97) · [ADR-0025](../../docs/adr/0025-policy-notes.md)

M31 V3's P1 uses a bearer capability. The issued menu specifies four slots. A witness supplies a selected preimage, opaque unselected digests and, for refund, the opaque OREST digest. Pairwise binding in INNER, PRECV, POLICY, the opened OREST and selected OUTCOME, plus exclusion of a zero OUTCOME preimage for an unused slot, ties the witness to the issued menu. Through the deadline the issued controller with its pinned class must approve the public call. After the deadline only slot zero can settle, fixed, with an active first output, zero split amount and zero withdrawal. Returning to the depositor's own receiver depends on the menu the creator issued. This theorem starts from P1-authenticated principal and inner. The M31 membership/nullifier ledger, controller implementation, serialization and cross-relation isolation remain outside it. The later Blake2s P1 statement and V4 settlement entry point are outside this M31 theorem. [P1 circuit](../../bench/m31-private-wrapper/client-port/src/policy.rs#L461) · [V3 settlement](../../bench/m31-pool/cairo/src/pool_v3.cairo#L364) · [controller ABI](../../bench/m31-pool/cairo/src/policy.cairo#L124) · [Blake2s P1 implementation](../../bench/b2s/README.md)
