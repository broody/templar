# Mergeable notes with indefinite revocation

Research · 2026-12-13 · Pool V4 baseline `d65c65d`

Can a recipient merge value from different deposits,
restore the wallet from seed and later separate exactly the amount affected by a new flag,
without learning which public deposits funded the payment? Keep proving local. No global
viewing key, threshold decryption of wallet histories or routine disclosure to a provider.

The [privacy study](../../docs/reviews/indefinite-provenance.md) compares stable labels,
fresh commitments, recursive proofs and a finite review window. A named flag can reveal an
origin to a holder. Even before a flag, exact consolidation into a limited number of slots
can reveal overlap. These simulations compare several alternatives. The subsequent
[F1 pilot](../../docs/provisional.md) implements one finite-window design in a
separate Pool V4 mode. No production window has been selected.

## Reproduce the starting point

Run from the repository root with Python 3.10+ and the standard library.

```sh
python3 -I bench/provenance/model.py
python3 -I bench/provenance/check.py
```

Expect 12 passing tests. The two-output solver covers 11,240 amounts across 1,348 ordered
input pairs. The planner with change bound to the owner covers 8,330 payable amounts across
2,401 pairs. These are small synthetic cases. The [model](model.py) can see every origin,
trusts the registry and assumes the change belongs to the payer. It checks accounting only.

- Set `window=None` for indefinite eligibility. No amount matures in this mode. It currently
  models **internal payments only**. Specify how an exit consumes approved amounts before
  testing withdrawals. A flag can restrict future use inside the pool. It cannot recall an exit.
- `K=2` means at most two distinct labeled amounts per note. The [three-output result](../../docs/reviews/mergeable-provenance-research.md#three-outputs-even-after-a-flag)
  covers two inputs, one owner, one asset, one payee, freely divisible integer amounts, no
  extra fees and a payment within the eligible balance and u128 limit. A recipient can get
  two notes. More than two distinct origins can still require multiple notes.
- The [V4 relation](../b2s/cairo/relation/src/spend.cairo) uses two inputs and two outputs
  and checks aggregate value. [ADR-0031](../../docs/adr/0031-screening-and-mergeable-notes.md)
  covers admission alone. Neither enforces the research model.

## Replay from seed

The seven additional tests use `cryptography`, the Python dependency of the
[wallet reference](../wallet-formats/README.md). Run them from the repository root.

```sh
python3 -I bench/provenance/check_indefinite.py
```

[The replay](check_indefinite.py) repeats `test_merge_split_then_flag` with `window=None`
and a flag on day 10. Alice merges 350 A and 250 B, pays Bob 400 and keeps 200. Bob restores
from seed and simulated authenticated history after Alice goes offline and B is flagged.

| Encrypted allocation | Bob can still spend | Bob must retain | Alice must retain |
|---|---:|---:|---:|
| 350 A + 50 B | 350 | 50 | 200 |
| 150 A + 250 B | 150 | 250 | 0 |

Both cases run again with Bob paying Carol 75 A and 25 B before the flag. The wallet
reference recovers the encrypted data. The integer model checks the split and policy
separately. V4 ignores these experimental extension bytes and cannot enforce the allocation.
See the [worked example](../../docs/reviews/indefinite-provenance.md#restore-after-the-payer-goes-offline)
for the results, failure cases and limits of the simulation.

## Replay a year of wallet activity

The [wallet study](../../docs/reviews/provenance-wallet-year.md) compares 400 synthetic
wallet years across five workloads. It counts payment and consolidation proofs, retries,
funds held by the wallet and payees, and encrypted payload bytes. DeFi returns are
represented by hypothetical direct receipts only. The replay generates no proofs.

```sh
python3 -I bench/provenance/check_year.py
python3 -I bench/provenance/year.py > /tmp/templar-year.csv
diff -u bench/provenance/year.csv /tmp/templar-year.csv
```

[Results](year.csv) include clean and stressed schedules with and without daily
consolidation. For two origins per note, the third output saved proofs in 14 of
80 comparisons and increased encrypted history in all 80. Daily consolidation
reduced the number of live notes at the cost of more total proofs in 180 of 200
comparisons.

## Choosing a direction

The [engineering recommendation](../../docs/reviews/admission-recommendation.md)
favors screening at entry and final ordinary notes. It leaves partner acceptance,
the admission rule and deployment approval open.

The [paired results](sensitivity.md) vary the share of new deposits, screening
delays, opening reserves, payment sizes and the number of origins already in a
receipt. They compare targeted merges with using the spare input on a payment
that already creates change. A separate count shows when a third output matters.

```sh
python3 -I bench/provenance/check_sensitivity.py
python3 -I bench/provenance/sensitivity.py > /tmp/templar-sensitivity.md
diff -u bench/provenance/sensitivity.md /tmp/templar-sensitivity.md
```

## Flexible review windows

The [finite review study](../../docs/reviews/flexible-review-windows.md) separates
the pool's decision deadline from each recipient's willingness to accept funds
before that deadline. [Results](windows.md) compare seven durations, different
invoice limits and publication schedules. The offline planner minimizes the
opening balance, then the amount paid provisionally. It assumes every deposit
clears and ignores proof costs. The simulation allows an immediate positive seal
at the cutoff tick. In F1, the reviewer can flag through the cutoff timestamp
and can approve only strictly afterward. Nine tests include an exhaustive search over
possible assignments in each of 3,200 small cases and checks on deposits
retaining different review durations through transfers.

```sh
python3 -I bench/provenance/check_windows.py
python3 -I bench/provenance/windows.py > /tmp/templar-windows.md
diff -u bench/provenance/windows.md /tmp/templar-windows.md
```

## Pool-wide deposit spigot

The [admission study](../../docs/reviews/deposit-spigot.md) tests whether the
same shared budgets hold across funding addresses. Replay synthetic bursts and
eight days of steady demand with different review lengths, then run eight tests.
The model uses one asset and trusted events. No rates are calibrated.

```sh
python3 -I bench/provenance/spigot.py
python3 -I bench/provenance/check_spigot.py
```

## Reviewer backlog

The [queue experiment](../../docs/reviews/f1-qualification.md#review-capacity)
isolates the unresolved budget under three review windows, with and without
existing flags. It uses synthetic arrivals, hourly reviews and no retries.
Reproduce the [30 cases](reviewer_backlog.json) and their accounting checks
from the repository root.

```sh
python3 -I -B bench/provenance/check_reviewer_backlog.py
python3 -I -B bench/provenance/reviewer_backlog.py
```

## Pilot and follow-up work

The [Cairo implementation and Lean checks](../../docs/f1-native.md) cover the F1
pilot with two inputs, three outputs and up to two origins per note. See the
[settlement assumptions](../../docs/f1-native.md#pool-settlement) before using
these results. The pilot has its own note commitment and recovery rules.

1. **Measure on the larger machine.** Use [the pinned tools](../b2s/.tool-versions) and
   [baseline commands](../b2s/README.md#building-and-running-tests). Compare R0 2/2,
   2/3 with padding alone and 2/3 with provenance on the same host. Record hardware,
   versions, threads, peak memory, proving time, Blake compressions, payload size and gas.
   Run timed workloads in isolation. [Existing results](../b2s/README.md#proving) are
   reference measurements. The phone target is 3,276 Blake compressions.
2. **Decide the policy.** Establish what evidence accepting services need, review delays and
   false positives, and define appeals, outages and exit rights with counsel. Decide whether
   indefinite exclusion justifies the continuing provider power and privacy cost. Record the
   decision separately from the benchmark.
