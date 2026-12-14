# F1 admission, review and payment entry points

14 December 2026 · [Protocol](../provisional.md) · [Lifetime proof](f1-lifetime.md) · [Run summary](../../bench/b2s/results/f1-correspondence.json) · [Reproduce](#reproduce)

**For a configured F1 pool, the translated grant, admission and review
operations agree with Lean on acceptance, rejection and the resulting
logical storage.** The proof starts at installation. An accepted payment
uses the routed statement witness for that payment. The proof covers
arbitrary finite histories subject to the [assumptions below](#scope).

A single deposit illustrates why the distinction between serials and
positions matters. A screener can issue two grants before either is used.
The second grant can fund the first leaf, at position zero. An unknown
serial also reads as position zero in an empty origin map. The review must
first find a nonzero outstanding charge for *that serial*. Otherwise it
could act on the first deposit. Lean proves the lookup rule and Foundry
exercises this case, including serial zero.

## What Lean checks

[The translator](../../bench/b2s/f1_entry.py) recognizes 42 complete
function bodies from the pinned Cairo sources. It translates selected
expressions and constants and matches fixed sequences for control flow,
calls, storage writes and event arguments. It rejects unrecognized syntax
in those bodies. The output is [F1Cairo.lean](../../formal/lean/Templar/F1Cairo.lean).
The translator and its interpretation of those sequences are trusted.
This is a restricted grammar for these sources.

[The projection](../../formal/lean/Templar/F1GateSlots.lean) keeps the clock,
tree state, spent bits, reserve, grants, two rings, latch, outstanding amount,
reviews and origins. Cairo has a serial-indexed review map. The independent
model keeps a list of pending deposits, including flagged ones, and the full
deposit history. Equality of the projected maps applies to every key.

| Result | Consequence |
|---|---|
| [`init_ok`, `request_ok`, `packet_ok`](../../formal/lean/Templar/F1Entry.lean) | Successful initialization requires the owner, an empty uninitialized tree, distinct roles and a positive window. Deposit requests use the caller and the exact digest halves. A spend binds exactly three ordered commitments and their ciphertext digests to the public context. |
| [`admin_eq`, `deposit_eq`, `review_eq`](../../formal/lean/Templar/F1GateBridge.lean) | Equality of optional results includes failed calls. Grant issue, replacement, endorsement, revocation and mode changes use the shared pool clock. Capacity uses both windows, the reset rule, current mode, open balance and the live grant. |
| [`admitted`, `decided`](../../formal/lean/Templar/F1EntryFacts.lean) | Successful funding consumes the exact authorized request, uses the pre-insertion count as origin, records the amount and cutoff and binds both to the leaf. The reviewer may flag through the cutoff. Approval requires a later timestamp, clears the review and releases exactly its amount. A flag keeps the charge. Future calls cannot decide the same serial again. |
| [`scan_bound`, `additions`, `reserve_bound`](../../formal/lean/Templar/F1Widths.lean) | With typed limits, both whole-bucket scans fit u128 at or after the stored clock. For successful admissions, the bucket and open additions fit u128 and the reserve addition fits u256. The tree limit and distinct positions bound gross funding by 2¹⁶⁰. |
| [`success`, `refines`, `accounting`](../../formal/lean/Templar/F1Entry.lean) | An accepted call gives a lifetime step with matching projected state. A rejected call preserves that state. Over a trace, live claims equal held value, held plus paid equals gross deposits, unresolved value stays within the cap and final value plus payouts cannot exceed approvals. |

The trace fixes one verifier address, statement pin and notion of genuine
execution. Evidence for an accepted spend applies to the inventory reached
by its own prefix. The step uses the matching [recovered execution](f1-storage-routing.md).
The eligibility decision for a deposit comes from grant history. The caller
does not supply a separate claim that the request is valid.

## Checks on the compiled contracts

[The Sierra checker](../../bench/b2s/f1_gate_effects.py) checks nine external
selectors against the wrapper indices and their body calls. It traces
selected operands across 13 functions on both pinned programs. For the F1
branch it follows the request into the grant key, the review and origin
writes, the two halves of the inner digest, the lot passed to the commitment,
the insertion and the delivery fields passed to publication. It distinguishes
a matching bucket epoch from slot reuse. The existing [storage and routing
checks](f1-storage-routing.md) cover the note and decision paths and verifier.

| Offline check | Sierra 1.8 | Sierra 1.10 |
|---|---:|---:|
| Pool suite | 311 passed | 311 passed |
| Source and compiled operand substitutions detected | 12 and 71 | 12 and 71 |
| [Lifecycle attempts](../../bench/b2s/f1_storage.py) per storage mode | 17 accepted, 33 rejected | 17 accepted, 33 rejected |
| [Mixed payment replay](../../formal/lean/F1Replay.lean) per storage mode | 10 snapshots | 10 snapshots |
| Native proofs checked against rebuilt public outputs | 4 | 4 |
| Shared witness comparison | 53 accepted, 79 rejected | 53 accepted, 79 rejected |

The substitutions check whether the checkers notice specific changes in
memory. They do not measure error coverage. The 50 attempted operations use
the same scenario in each profile and storage mode. [The Lean driver](../../formal/lean/F1Lifecycle.lean)
receives inputs only. [The Foundry test](../../bench/b2s/f1_lifecycle.cairo)
checks each response and reads back the clock, serial counter, latch, usage,
selected grant, review, origin, decision root, leaf count and token balances.
For one deposit, the token rejects the pull after the pool has charged the
gate. The reverted call preserves the grant and the retry succeeds.

The mixed replay uses public synthetic fixtures. It supplies the raw deposit
and spend spans to Lean, checks reconstructed public words against the
statement and compares committed storage with Cairo. Changing one ciphertext
word while retaining the proof facts must fail. A false payout response and
an unchanged pool balance must each fail for a nonzero withdrawal.
The [full qualification](../../bench/b2s/qualify_f1.py) also compares 9,344
synthetic spend steps and 2,048 gate actions on Sierra 1.10.

The linked JSON records the full run. During that run we tightened the
compiled checks for F1 branch selection, bucket reuse and publication,
added the raw spend replay and proved the arithmetic bounds. We reran
the affected checks with `verify_f1_pool.py --storage` on 1.8 and
`verify_f1_release.py --full` on 1.10. The final Lean build and tests
passed. Lean reported only standard axioms (`propext`, `Classical.choice`
and `Quot.sound`) across 16 entry, trace and arithmetic results.

## Scope

- We trust Starknet execution, typed ABI decoding, storage addressing,
  checked arithmetic and atomic rollback. The model starts with fresh
  storage and covers calls to the unlocked F1 pool with the configured
  ERC20 standard. Modes are decoded to the three supported values.
- The verifier identity, statement pin, historical class identity, OS facts,
  token observations, nonzero subtree readback and local hash binding are
  explicit trust or deployment conditions. Initialization alone cannot
  establish that a verifier is trustworthy.
- The pool checks both sides of a deposit. For a payout it checks transfer
  success and the pool's debit. A token could debit the full amount and
  credit less to the recipient. Exact recipient credit requires a compatible
  token. A failed external call that aborts execution relies on VM rollback.
- The theorem concerns the listed storage projection. The checker reads
  selected compiled operands and relies on the source rules for other
  predicates and helper calls. It checks reserve write addresses in Sierra.
  Event logs, accumulator/checkpoint histories, wrapper decoding, callback
  effects and every compiled branch are outside the equivalence theorem.
  Recovery, availability and the choice of a review window remain separate.

## Reproduce

Use the [pinned tools and PATH settings](f1-qualification.md#reproduce).
Run from the repository root. The tests add fixtures in disposable copies.
Foundry 0.64.1 warns about the pinned `snforge_std` 0.63.0 on the newer profile.

```sh
python3 -I -B bench/b2s/f1_entry.py
(cd formal/lean && lake build Templar F1GateCheck F1Lifecycle F1Replay && lake test)
python3 -I -B bench/b2s/qualify_f1.py --full --jobs 12
```

To regenerate the translated equations after reviewing a source change, run
`python3 -I -B bench/b2s/f1_entry.py --write`. Regeneration does not update
the class pins. Recheck both profiles before accepting a new release.
