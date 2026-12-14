# F1 deposit, payment and review accounting

14 December 2026 · [Protocol](../provisional.md) · [Storage and routing](f1-storage-routing.md) · [Run summary](../../bench/b2s/results/f1-lifetime.json) · [Reproduce](#reproduce)

**For every prefix of a modeled F1 pool history, the value of live claims
equals the recorded reserve.** Each deposit has one origin. Its full amount
remains labeled until approval, including after a flag. Approval releases
admission capacity once. A later spend can convert some or all of that
approved principal to final value.

The proof covers arbitrary interleavings of successful calls on one configured
pool and token, with either note storage mode. The comparison with Cairo is
finite. The contracts, deployment and admission parameters are unchanged.

## One payment history

Alice deposits 350 and 250. She pays Bob 400, including 50 from the second
deposit. Bob pays Carol 100, including 25 from that deposit. The reviewer
flags the second deposit and approves the first after its cutoff.

| Checkpoint | Pool reserve | Unresolved | Approved to date | Converted to date | Paid out |
|---|---:|---:|---:|---:|---:|
| After both payments | 600 | 600 | 0 | 0 | 0 |
| Flag the 250 | 600 | 600 | 0 | 0 | 0 |
| Approve the 350 | 600 | 250 | 350 | 0 | 0 |
| Payout returns false | 600 | 250 | 350 | 0 | 0 |
| Bob retries and withdraws 275 | 325 | 250 | 350 | 275 | 275 |
| Bob carries his 25 to a fresh note | 325 | 250 | 350 | 275 | 275 |

The 325 in reserve consists of Carol's 75 approved but still labeled units
and the 250 flagged units. The flagged balances stay at Alice 200, Bob 25
and Carol 25. An approval can therefore release more capacity than the
amount withdrawn. The model also permits conversion to a final private note.

## What Lean proves

[Lifetime.System](../../formal/lean/Templar/F1Lifetime.lean) connects the
public settlement state, logical storage, grants and reviews, and a private
book of claims. The book and cumulative conversions are proof variables.
They require no new public data. For a history starting at installation,
`reachable` proves the invariant by induction. Its consequences include

```text
live claim value                       = recorded reserve
live claim value + payouts             = gross deposits
unresolved + cumulative approvals      = gross deposits
live final value + payouts             = cumulative conversions
live labeled amount for a deposit
  + amount converted from that deposit = original deposit
```

- **Inputs and outputs.** [F1Claims](../../formal/lean/Templar/F1Claims.lean)
  derives the live inputs at their positions from membership, local opening
  binding and fresh nullifiers. A real second input needs a distinct position.
  A dummy input consumes no claim. The proof debits the real inputs and
  appends all three outputs, including zero-value notes.
  [F1Balances](../../formal/lean/Templar/F1Balances.lean) lifts the statement
  equations to the whole inventory.
- **Origin and ownership.** `provenance` identifies a unique deposit for any
  positive live or converted label, including its cutoff. `per_deposit` and
  `budget` imply that converted principal cannot exceed approvals. Once a
  pending label is overdue, `locked` preserves each holder's share until
  approval. `flagged_balance` preserves that share permanently after a flag.
  These results allow subsequent deposits, administrative calls and spends.
- **Authority.** [F1Admission](../../formal/lean/Templar/F1Admission.lean)
  models role, version, expiry, replacement, revocation and endorsement checks.
  [deposit_authority](../../formal/lean/Templar/F1Authority.lean) gives a
  path to the pre-deposit state with a screener issuance for that request,
  serial, version and expiry. An enhanced grant also requires a subsequent
  reviewer endorsement for that request and serial. The proof establishes
  existence of a path. It does not reconstruct an operator event log.
- **Limits.** `capacity_eq` equates the checked subtraction tests with
  the rolling admission rule. `requires_endorsement` covers strict mode,
  an active volume latch and the request that crosses either ordinary limit.
  `rolling` bounds total and unenhanced volume across all funders.
  The outstanding limit applies even with endorsement.
- **Review.** [F1Register](../../formal/lean/Templar/F1Register.lean) proves
  the serial-to-origin relation from the empty register and accepted calls.
  [F1Calls](../../formal/lean/Templar/F1Calls.lean) proves a consumed serial
  cannot become live again or change its origin. Only the reviewer can flag
  through the cutoff or approve strictly after it. `decision_final` rules
  out a second decision on the serial. Flagging retains the charge. Approval
  releases exactly the original amount.
- **Routing.** `payment_from_facts` composes the prior
  [routed settlement result](f1-storage-routing.md) with one more payment
  in this history. Each such step needs the stated execution and local
  binding premises for the recovered call.

## What the comparison exercises

[The storage replay](../../bench/b2s/f1_storage.py) retains the four native
fixtures and changes grant order only in a disposable test copy. It renews
the mode, revokes stale serial 1, then consumes serial 3 at position 0 and
serial 2 at position 1. [Lean](../../formal/lean/F1Replay.lean) checks live
openings and the balances above using public synthetic seeds.
[Foundry](../../bench/b2s/f1_storage.cairo) compares public storage, including
the grant version, review records, origin slots and unresolved amount, at ten
checkpoints per mode. It simulates transaction facts and one failed payout.
Native proofs are verified separately. Private claims are never read from Cairo.

[The gate test](../../bench/b2s/check_gate_histories.py) uses a Python
reference that sums receipts by time interval. [Lean](../../formal/lean/F1GateCheck.lean)
receives only actions, with symbolic addresses and a fixed delivery digest.
[PoolV4](../../bench/b2s/gate_history.cairo) runs the same actions. Each
response is compared with the reference, including rejected deposits, usage,
the selected review, origin, decision root, note count and held amount.
These generated histories exercise the gate separately from the mixed replay.

## Offline results

| Check | Sierra 1.8 | Sierra 1.10 |
|---|---:|---:|
| Pool and adapter tests | 311 passed | 311 passed |
| Native proofs checked against rebuilt outputs | 4 verified | 4 verified |
| Mixed replay, full nodes and frontier | 10 checkpoints each | 10 checkpoints each |
| Shared statement witnesses | 53 accepted, 79 rejected | 53 accepted, 79 rejected |
| Three-way gate comparison | 32 histories × 64 actions | 64 histories × 32 actions |

On Sierra 1.10 the [separate payment generator](../../bench/b2s/check_f1_histories.py)
also compared 9,344 synthetic spends with the executable Lean statement.
All agreed across 2,048 four-spend histories and 32 histories with 32
extra transfers each. These use supplied decision snapshots.

The two gate runs used disjoint seeds and agreed on all 4,096 actions.
The [automated report](../../bench/b2s/results/f1-lifetime.json) includes
the Sierra 1.10 gate run. The separate Sierra 1.8 run used seeds 64–95,
with 409 successful deposits, 831 rejections, 421 mode updates, 93 flags
and 294 approvals. Foundry 0.64.1 warned about the pinned `snforge_std`
0.63.0 on the newer profile. The dependency stayed pinned.

Two additional manual checks ran outside the qualification script. Changing
the original receiver, final holder or first commitment independently made
the Lean replay reject the fixture each time. Lean's `#print axioms` on 26
results, including `conservation`, `deposit_authority`, `decision_final` and
`payment_from_facts`, reported only `propext`, `Classical.choice` and
`Quot.sound`. The hypotheses below remain part of the theorems.

## Trust boundary and remaining work

We rely on Starknet execution, storage addressing, atomic rollback, the
cryptographic primitives and authenticated native proof facts. Templar
still has to choose and bind the right inputs to those services.

1. The proof starts with a configured, fixed F1 pool. It assumes correct
   installation, route and statement pins, typed and authenticated calls,
   exact token transfers and faithful mapping of Templar's Cairo calls to
   the model. The logical tree proof needs its nonzero readback convention.
   Checking selected compiled equations and sampled storage leaves work on
   the full entry points, storage keys, event fields and token interactions.
2. Binding applies to the actual paths, preimages, nullifier keys and openings
   used in the history. A deposit supplies an opaque inner digest. The model
   assigns a consistent receiver to that digest when opened, independently
   of the funder. An unopened commitment can be unusable forever and still
   count toward reserves. Accounting cannot guarantee delivery or recovery.
3. No theorem promises timely review, accurate classification, availability
   or privacy of wallet metadata. The [capacity study](f1-qualification.md)
   and the choice of a review window remain separate. A pending deposit
   still needs explicit approval after its deadline.

The next application check should follow the same request through
[`PoolV4`](../../bench/b2s/pool/src/pool_v4.cairo). Start at `deposit` and
trace the funder, amount, inner digest and ciphertext digest into the
grant key. Show that `charge_admission` clears that grant, writes the
review under its serial and returns the cutoff used in the commitment.
Then connect the origin written at the pre-insertion count to the leaf
read by `decide`. Deployment policy, token compatibility and wallet
recovery require separate evidence.

## Reproduce

Use the [pinned tools and PATH settings](f1-qualification.md#reproduce).
Run from the repository root.

```sh
(cd formal/lean && lake build Templar F1Replay F1GateCheck && lake test)
python3 -I -B bench/b2s/qualify_f1.py --full --jobs 12
```

For just the gate check on the newer profile, run
`python3 -I -B bench/b2s/check_gate_histories.py --histories 64 --steps 32`.
For the supplementary check on the original profile, run
`python3 -I -B bench/b2s/check_gate_histories.py --start 64 --histories 32 --steps 64`.
