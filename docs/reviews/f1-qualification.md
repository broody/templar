# F1 offline qualification

13 December 2026 · [Sepolia exercise](f1-sepolia.md) · [Run summary](../../bench/b2s/results/f1-qualification.json) · [Reproduce](#reproduce)

**Keep F1 on testnet.** The selected checks extracted from the Sepolia build
agree with the existing Lean definitions. The [14 December follow-up](f1-storage-routing.md)
extends this baseline to logical storage writes and the pinned proof route.
The counts and proof boundary below describe the 13 December run.
Before choosing a review window, measure how quickly
the reviewer can identify incidents and clear a backlog.

The runs below were offline. They used the contract sources from `57ec095`
and public synthetic fixtures. The [four live proof transactions](f1-sepolia.md)
were a separate exercise. No deployment, policy or pool state changed here.

## What passed

| Check | Sierra 1.8 | Sierra 1.10 |
|---|---:|---:|
| Pool and adapter tests, including the F1 public replay | 311/311 | 311/311 |
| Selected sets of compiled equations matched | 5/5 | 5/5 |
| Operand sensitivity checks | 93/93 | 93/93 |
| Synthetic native proofs verified against rebuilt public outputs | 4/4 | 4/4 |
| Shared Cairo and Lean examples | 53 accepted, 79 rejected | 53 accepted, 79 rejected |
| Additional valid payment histories | — | 2,080 histories with 9,344 spends |
| Additional gate histories on the contract | — | 64 histories with 2,048 actions |

Both profiles use the same test cases where counts repeat. All Cairo and
Lean comparisons agreed. The Lean build and tests passed, including the new
capacity theorems. Independent local math review covered the change to the
extraction checks and the scope of the capacity proofs.

### Deployed build

The [release check](../../bench/b2s/verify_f1_release.py) rebuilt F1Statement,
PoolV4, RoutingAdapter and E2EToken. The Sierra and CASM files matched the
[recorded SHA-256 digests](../../bench/b2s/results/f1-sierra110/pins.json).
The four Sierra class hashes also matched the [deployment record](../../bench/b2s/results/f1-sepolia/report.json).
These comparisons use the saved artifacts and records. They do not authenticate
the current chain state.

For F1Statement and PoolV4, the extractor follows each build's instructions
using an explicit mapping of selected locations. The resulting accounting,
reader and binding, slot, opening and settlement equations match the checked-in
Lean files byte for byte after adjusting five source range comments. Changing
each of 67 statement operands and 26 pool operands in memory either changed
the corresponding equations or triggered the expected rejection.

The verifier checked each saved proof against a public output reconstructed
from the synthetic witness, Lean binding, statement class and fixture block.
The Sierra 1.10 replay uses its own statement address, class, base blocks and
expiry. The Foundry test injects proof facts and runs the adapter and pool.
Proof verification and contract replay are separate checks.

**Scope.** The [conditional proofs](../f1-native.md#pool-settlement) assume
correct extraction, libfunc semantics, hashing and path binding, authenticated
state, routing, rollback and token behavior. File identity alone establishes
no CASM semantics. The full compiler, VM, verifier, OS handoff, adapter route
and concrete storage updates remain outside the proof. Neither this run nor
the local review is an external audit.

### Payment and funding histories

The [payment generator](../../bench/b2s/check_f1_histories.py) ran 2,048
four-spend histories from seeds 0–2047, then 32 histories of 36 spends from
seeds 2048–2079. The longer cases add 1,024 transfers that repeatedly split
and recombine two origins. The generator tracks live positions, ownership,
cutoffs, nullifiers, principal by origin and total value including withdrawals.
Cases include a reviewer catching up after both deadlines, a partial withdrawal,
a restricted remainder and a second approval.

Each spend passed the Cairo relation and the executable Lean check with the
expected public binding. Times and decisions were supplied snapshots. These
are valid witness comparisons, with separate rejection coverage in the shared
examples. Native proofs were verified only for the fixtures above.

The [gate generator](../../bench/b2s/check_gate_histories.py) independently
sums original receipts in overlapping time buckets. A [Foundry harness](../../bench/b2s/gate_history.cairo)
exercised the F1 entry points with four funders in each fresh pool, including
strict mode, pause, recovery and decisions at cutoff boundaries. It checked
pool holdings, token balances, leaf count, decision root and usage after every
action. These histories exercise funding and reviews only.

| Outcome | Count |
|---|---:|
| Funded | 460 |
| Flagged / approved | 102 / 279 |
| Mode updates | 420 |
| Expected refusals for endorsement / flow / unresolved cap / pause | 236 / 124 / 137 / 290 |

## Wallet recovery

The [journal](../../bench/wallet-formats/reference/provisional_recovery.py)
stores public pages. It rechecks the full prefix after a restart against the
supplied block, note root, decision root, stream counts and accumulators.
Seed-derived keys stay out of the checkpoint.

The [recovery tests](../../bench/wallet-formats/check_f1_recovery.py) restore
three wallets across nine synthetic blocks. At each step a resumed scan agreed
with a cold scan. A replacement branch removed Bob's forward and restored his
400 units as unspent and overdue. Restoring the original branch reinstated
the spend. Incomplete streams, inconsistent roots and incorrect cutoffs on
recovered lots were rejected.

After the full run started, a fifth recovery test was added and passed in a
fresh copy of the committed sources. It reads the [original proof replay](../../bench/b2s/pool/src/tests/test_pool_v4/f1_public.txt)
and the rebuilt Sierra 1.10 replay fields directly. Their encrypted outputs
use fixture change channels. The restart test uses contact delivery for the
payments and leaves two counter gaps. These variants have different ciphertexts.
All recover 75 final and 250 flagged units in the pool after a 275-unit
withdrawal from 600.

The caller supplies the canonical block and common ancestor, authenticated
snapshot and token, plus a counter limit covering all channel reservations.
The tests use simulated anchors and a limit of 16. The reference does not
perform fork choice, obtain storage proofs or infer missing counter reservations.
SDK integration and real event pagination remain open.

## Review capacity

The [Lean model](../../formal/lean/Templar/ReviewCapacity.lean) assumes a fixed
policy, a valid starting ledger, nondecreasing observation times and a trusted
one-to-one mapping between admission serials and deposit origins. Over every
modeled interval it proves

```text
ending unresolved + positively approved = starting unresolved + admitted
admitted ≤ outstanding limit − starting unresolved      (no approvals)
starting flagged ≤ ending flagged
ending flagged + next admitted amount ≤ outstanding limit
```

Only a positive decision strictly after cutoff releases capacity. Time alone
cannot release a flag or seal a pending deposit. These bounds permit earlier
refusals under other gate rules. They give no guarantee of service.

The [queue study](../../bench/provenance/reviewer_backlog.py) ran [30 scenarios](../../bench/provenance/reviewer_backlog.json)
over 28 days. Ten units arrive every 15 minutes. The reviewer handles four
deposits hourly, oldest eligible first. Service stops for 72 hours after nine
days. The unresolved limit is 9,000 units. The table shows a restart at eight
approvals per hour. Other admission limits do not bind and refused requests
are never retried. The outage offers 2,880 units.

| Window | Prior flags | Peak unresolved, including flags | First refusal during outage | Units refused during outage |
|---|---:|---:|---|---:|
| 1 day | 0 | 3,880 | None | 0 |
| 3 days | 0 | 5,800 | None | 0 |
| 7 days | 0 | 9,000 | After 56 hours | 640 |
| 1 day | 2,250 | 6,130 | None | 0 |
| 3 days | 2,250 | 8,050 | None | 0 |
| 7 days | 2,250 | 9,000 | Immediately | 2,880 |

In the seven-day case with 25% of capacity already flagged, even uninterrupted
service refused 30 units over 28 days. Hourly batches and the strict cutoff
matter. For one- and three-day windows, returning at four approvals per hour
left 2,880 units overdue at the final hourly sample. Returning at eight cleared
the due queue on the 72nd batch, 71 hours after restart.

**Recommendation.** Compare one and three days in the next testnet trial.
Three days is the longest tested window that accommodated this load under
both flag reserves. The simulation contains no real incident detection times.
Choose a window only after collecting those times, deposit sizes, burst rates
and reviewer throughput. Define a catch-up target, separate reporting of
flagged and pending principal, and an appeal policy before accepting real value.

## What to verify next

1. **Pool storage.** Compare the note frontier, recorded root replacement
   times, nullifier set and decision nodes after each concrete write against
   the modeled snapshots. Include a reverted payout and a successful retry.
2. **Proof routing.** Trace the deployed adapter's statement address and class,
   OS version, block and emitted message through to the exact public binding
   accepted by PoolV4. Document any trust assumptions left in `Routed`.
3. **Wallet integration.** Rebuild the three balances from paginated events
   against independently authenticated state at a common finalized block.
   Repeat across a restart and an unfinalized fork with persistent counter
   reservations. Keep the synthetic tests as repeatable reference cases.

## Reproduce

Use Python 3.10+ with `cryptography`, the repository's Lean 4.36 toolchain and
the two Rust binaries built in [the native instructions](../f1-native.md#reproduce).
Populate both Scarb dependency caches before running offline. Each PATH prefix
must resolve the following exact tools.

| Environment variable | Scarb | sncast and snforge | universal-sierra-compiler |
|---|---|---|---|
| `TEMPLAR_F1_LEGACY_PATH` | 2.18.0 | 0.63.0 | 2.10.3 |
| `TEMPLAR_F1_MODERN_PATH` | 2.22.0 | 0.64.1 | 2.12.0 |

Set each variable to a colon-separated list of absolute binary directories,
with `lake` available on PATH. From the repository root run

```sh
python3 -I -B bench/b2s/qualify_f1.py --full --jobs 8
```

The [runner](../../bench/b2s/qualify_f1.py) gives each profile a private copy
of the same source snapshot and leaves
per-step logs and a JSON report in `target/f1/checks-*/`. Check `complete` and
`full` before using a report. Omit `--full` for a smaller history sample.
Lower `--jobs` on memory-constrained machines. To replay a particular case
with the newer toolchain active, use the corresponding seed and hop count.

```sh
python3 -I -B bench/b2s/check_f1_histories.py --start 2048 --histories 1 --hops 32
python3 -I -B bench/b2s/check_gate_histories.py --start 0 --histories 1 --steps 32
python3 -I -B bench/wallet-formats/check_f1_recovery.py
python3 -I -B bench/provenance/check_reviewer_backlog.py
```

Foundry 0.64.1 warns that the project pins `snforge_std` 0.63.0. The suite
passed with that original dependency. Qualify any dependency change separately
and compare the class pins again.
