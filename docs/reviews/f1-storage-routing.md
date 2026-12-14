# F1 storage updates and proof routing

14 December 2026 · [Previous qualification](f1-qualification.md) · [Run summary](../../bench/b2s/results/f1-storage-routing.json) · [Reproduce](#reproduce)

**The F1 settlement proof now starts from the adapter's transaction facts and
ends with the updated logical store.** It used to need a routed witness and
an ideal tree transition as inputs. The new result derives the witness and
proves that the updates preserve the tree and settlement invariants. It is
conditional on the execution and cryptographic assumptions below.

This was an offline check of the original build and the build used in the
[Sepolia exercise](f1-sepolia.md). No contract, deployment, review window or
admission limit changed.

## Results

| Offline check | Sierra 1.8 | Sierra 1.10 |
|---|---:|---:|
| Pool and adapter suite | 311 passed | 311 passed |
| Storage replay, full nodes and frontier | 10 checkpoints per mode | 10 checkpoints per mode |
| Generated equation groups, including the adapter | 6 matched | 6 matched |
| Statement, pool and route operand checks | 67 + 26 + 15 | 67 + 26 + 15 |
| Additional symbolic storage operand checks | 64 passed | 64 passed |
| Native proofs against rebuilt outputs | 4 verified | 4 verified |
| Shared Lean and Cairo cases | 53 accepted, 79 rejected | 53 accepted, 79 rejected |

The storage checks cover the same ten checkpoints in four configurations.
The [extended history run](../../bench/b2s/results/f1-storage-routing.json)
also exercised 9,344 synthetic spends and 2,048 gate actions on Sierra 1.10.
Those histories test the statement and gate separately from the slot replay.
The 64 storage operand checks were repeated on fresh builds of each profile.

Foundry 0.64.1 warned about the pinned `snforge_std` 0.63.0 dependency.
The dependency and class pins stayed unchanged. Lean built and tested
successfully. An axiom check of twelve main theorems, including
`settle_from_facts`, reported only standard Lean axioms. Independent local
math review covered the proof scope, projections and replay. An external
audit is still open.

## What Lean proves

Consider a pool whose logical store represents a valid settlement state, with
the configured F1 adapter installed. If the adapter receives genuine facts,
the selected pool checks pass and the note writes can be read back faithfully,
[`Routing.settle_from_facts`](../../formal/lean/Templar/F1Routing.lean) proves
all three conclusions for the **same** spend and block height.

1. The attested run emitted a single matching message. Its statement call used
   the length word 457 followed by a witness that decodes, runs successfully
   and produces the pool's exact public fields.
2. The spend is accepted under the pool's current decision registry. Its real
   inputs belong to the accepted note prefix. The existing [retention and
   withdrawal bounds](../f1-native.md#pool-settlement) apply.
3. The committed logical store represents the next public state. The change
   is an allowed settlement step and preserves the state invariant.

### Storage

| Lean module | Result |
|---|---|
| [F1Storage](../../formal/lean/Templar/F1Storage.lean) | `climb_refines` proves by induction that updating one path or two adjacent paths gives the root of the updated rows. For a full node map the invariant covers every decoded cell. For a frontier it covers the completed left subtree needed at each subsequent right-child read. The packed key `level * 2^64 + index` is injective for 64-bit indices. |
| [F1Notes](../../formal/lean/Templar/F1Notes.lean) | `publish_refines` proves that the pair and then the third output extend the ordered note history. Each insertion stamps the replaced root with the replacing block plus one. The first output alone creates no additional root record. |
| [F1Decision](../../formal/lean/Templar/F1Decision.lean) | `sibling_xor`, `decide_refines` and `live_read` connect sibling choice, path writes and the decoded root at level 32 to the status function. A raw zero leaf means pending. |
| [F1Store](../../formal/lean/Templar/F1Store.lean) | Installation sets the clock. Successful funding, review, clock and spend transitions preserve the representation. The second nullifier read sees the first write, including when one input is dummy. `transaction_refines` models a failed check or failed external effect as retaining the prior state. |

**Zero sentinel.** The full note map decodes a raw zero as the empty subtree at
that level. If the empty digest is nonzero, a newly computed nonempty subtree
must not produce a zero digest. This is an explicit readback premise. The
note contract checks nonzero leaves only. `frontier_publish` discharges the
premise for frontier mode because it reads the stored digest directly.
Decision updates check every computed parent for zero in Cairo.

### Proof routing

The [adapter extractor](../../bench/b2s/f1_route.py) follows Sierra functions
11 and 33 for one installed F1 route. It checks the successful path and the
five ways a candidate can fail to match. [`adapter_eq`](../../formal/lean/Templar/F1Routing.lean)
proves the [extracted predicate](../../formal/lean/Templar/F1SierraRoute.lean)
agrees with [route selection](../../formal/lean/Templar/ProofFacts.lean) for
arbitrary proof, public input and fact lists under that singleton premise.

The adapter requires an empty proof argument, the pool as caller, three
public inputs and nine transaction facts. It checks the chain, pool, four
header fields, one message, its digest and the live statement class. The base
block must precede the current block and its age may equal the route limit.
The message binds these eight words.

```text
[statement, 0, 5, statement_class, F1_tag, chain, pool, binding]
```

`recover` uses the actual attested emission and local Poseidon binding to
identify those words. Historical code identity and the semantics of message
emission by that class supply the execution. The inner binding and witnessed
Merkle paths identify the public fields and the relevant snapshot entries.
These assumptions concern the compared preimages and paths in the relevant
runs. They impose no global injectivity requirement on a finite hash.

`attest_output` relates an accepted recursive proof's reconstructed single
task to the exact transaction facts, given soundness of the verifier,
bootloader and selected OS and a matching header. The two outer labels are
outside the reconstructed task. `attest_pinned` specializes the earlier
[`PROOF1` model](../../formal/lean/Templar/Native.lean) and its landing checks.
The F1 replay uses `PROOF2`. Verifier soundness, base block hash and
configuration anchoring, and delivery of those facts to the transaction
remain external for that version. A live class check alone cannot establish
which code ran at the historical block.

## Evidence from compiled Cairo

The original [PoolV4](../../bench/b2s/verify_f1_pool.py) and
[RoutingAdapter](../../bench/b2s/f1_route.py) checks pin the Sierra files by
SHA-256. The [release check](../../bench/b2s/verify_f1_release.py) compares
Sierra, CASM and class hashes with the [1.10 pins](../../bench/b2s/results/f1-sierra110/pins.json)
and [recorded deployment](../../bench/b2s/results/f1-sepolia/report.json).

The [storage checker](../../bench/b2s/f1_effects.py) follows successful Sierra
paths and compares the operands and ordered effects with the expected logical
operations. The correspondence between these symbolic traces and the Lean
definitions is reviewed by hand. Only the route and previously extracted
guard equations are generated as Lean definitions.

| PoolV4 functions | What is checked |
|---|---|
| 155, 306, 354 | Count read, handoff of the parsed span and state, then the pair and the third note in order. |
| 134, 353, 293, 364, 365 | Nonzero limbs, capacity checks, leaf writes, both branches of each path round, completion of frontier subtrees, merging, child order and the shared path. |
| 294 | Replacement key, height increment, both limbs of the new root and updated count. |
| 104, 254, 338 | Raw decision reads, empty defaults, serial lookup key, pending-leaf check, decision code write, sibling index, parent order, nonzero guard and parent writes. |

An additional pass on both builds checked the storage checker itself. It
hid each address and value in turn at 32 static write sites in the symbolic
flow. Each of the 64 changes had to trigger the expected trace mismatch.
This measures sensitivity of the checker. Runtime path coverage is separate.

The [replay](../../bench/b2s/f1_storage.py) runs the original contracts in
disposable Foundry projects. [Lean](../../formal/lean/F1Replay.lean) produces
expected state after installation, two deposits, four spends, a flag, a seal
and one reverted payout. On the partial withdrawal, Foundry mocks the first
token transfer to return false. [The test](../../bench/b2s/f1_storage.cairo) checks the revert
reason, history accumulators, counters, both unspent nullifiers and the stored
state before retrying the identical spend successfully.

At each checkpoint it checks the frontier, occupied note slots and first
unused position, and decision indices zero and one across all 33 levels.
The rollback check also covers attempted output positions. It compares raw
loads and contract getters with expected roots, replacement stamps, spent
bits, counts, clock, held balance and pool token balance. This is one
synthetic trace per configuration at a fixed height. Foundry supplies the
transaction facts. Native proof verification runs separately.

## Limits and next step

The results rely on the Sierra decoder, path traversal, tail-call convention,
typed arithmetic, hash and serialization helpers and the interpretation of
storage syscalls. The proofs start from an installed route and valid prior
state. They assume correct authorization, serial assignment, parsed outputs,
storage addressing, atomic VM behavior and exact token effects. They do not
certify every entry point, event, compiler pass, CASM instruction or external
contract. The replay samples physical storage and cannot establish general
VM semantics.

The [lifetime follow-up](f1-lifetime.md) takes Starknet execution and native
proof verification as trusted. It derives grant authority, serial assignment
and review finality in the application model. Connecting Templar's actual
entry points and storage keys to that model remains open.

## Reproduce

Use the [pinned prerequisites and PATH settings](f1-qualification.md#reproduce).
From the repository root run

```sh
(cd formal/lean && lake build Templar F1Replay && lake test)
python3 -I -B bench/b2s/qualify_f1.py --full --jobs 12
```

For the storage and adapter subset, run the first command below on the
original toolchain and the second on the Sepolia toolchain.

```sh
python3 -I -B bench/b2s/verify_f1_pool.py --storage
python3 -I -B bench/b2s/verify_f1_release.py --full
```
