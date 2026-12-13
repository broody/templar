# A year of payments under different review windows

Research · 2026-12-13 · [Replay](../../bench/provenance/year.py) · [400 results](../../bench/provenance/year.csv) · [Privacy analysis](indefinite-provenance.md)

**Keep two outputs as the comparison point. Charge the wallet for every merge.**
In the seven-day merchant example, daily consolidation let 37 of 52 orders settle
on time in one proof. Without consolidation none did. The annual work still rose
from 1,664 to 3,472 proofs. A wallet can make the checkout experience much better
by doing more work earlier.

These are synthetic counts. One proof means one modeled spend of at most two
notes. No Cairo proof was generated. There are no estimates here of phone latency,
fees, real incident rates or how long a review should last. Pool V4 is unchanged.

## Who can pay on time?

Each cell counts orders paid **on the requested day in one send**, after any
morning merges. The denominator includes orders that finished late and orders
that expired. This table uses the stress schedule below. Transfers during review
allow two distinct origins per note (`K=2`) and three padded output slots. Entry
and hold issue final notes with two slots. All columns use daily consolidation.

| Wallet | Orders | Entry only | Hold 7 days | Review 1 day | Review 7 days | Review 30 days | Indefinite |
|---|---:|---:|---:|---:|---:|---:|---:|
| Consumer | 365 | 365 | 354 | 365 | 365 | 359 | 359 |
| Merchant | 52 | 52 | 51 | 51 | 37 | 0 | 0 |
| Payroll | 91 | 91 | 84 | 91 | 90 | 89 | 89 |
| Consumer with dust | 365 | 365 | 357 | 365 | 365 | 365 | 357 |
| Hypothetical returns | 121 | 121 | 112 | 117 | 84 | 12 | 0 |

**Zero in the last column can still mean every order was paid.** With indefinite
checks the merchant paid 50 on time and two late. Each 637-unit order needed 16
sends. Ten-unit receipts from distinct origins permit at most 20 per note and
40 per two-input spend. Even perfect packing needs at least 16 sends, regardless
of output count. With no flags or outages the same wallet still needed 832 sends.
Shorter windows let older amounts shed their labels on the next spend.

**A hold shifts the cost to the start.** The seven-day hold missed the first
seven payroll orders, due on day 3 with retries on days 4 and 5. All 84 later
orders were paid on time from final funds. Allowing transfers during seven-day
review paid all 91 on time, but 8,955 of the 14,105 units delivered were still
provisional. The difference depends on starting with zero reserves.

## Which holder bears the restriction?

Same stressed merchant, daily consolidation, 36,500 units received. Flags observed
by year-end cover 1,120 units. The first three columns are disjoint. The last
column counts the subset with an effective adverse decision. The remainder
includes pending deposits or missing evidence.

| Policy | Unissued | Held in wallet | Held by payees | Blocked by decision |
|---|---:|---:|---:|---:|
| Entry only | 0 | 0 | 0 | 0 |
| Hold 7 days | 1,450 | 0 | 0 | 590 |
| Review 1 day | 0 | 490 | 0 | 300 |
| Review 7 days | 0 | 700 | 60 | 590 |
| Review 30 days | 0 | 663 | 367 | 870 |
| Indefinite | 0 | 413 | 707 | 1,120 |

Both seven-day designs block the same 590 units by decision. Only the transfer
design passes any unavailable value to payees. Under indefinite review, payees
hold 707 of 1,120 restricted units. Each payee keeps every receipt in this replay.
Further transfers could move that exposure again. A flag is a model input and
says nothing about a holder's conduct.

The consumer under indefinite review had no final balance to use through six
outage days. All six affected orders eventually cleared with nine retries. Under
one- and seven-day review the same consumer needed no retries. A long window
can still leave too little final value during an outage.

## What does a third output buy?

Across 160 pairs with only the slot count changed, three outputs lowered total
proof count in 50 pairs and tied in 110. They reduced encrypted history in only
eight pairs, all single-origin payroll cases. The frequency of each case in
real wallets is unknown.

| Origins per note | Pairs | More on-time single sends | Fewer total proofs | Fewer history bytes |
|---|---:|---:|---:|---:|
| 1 | 80 | 18 | 36 | 8 |
| 2 | 80 | 4 | 14 | 0 |

For a fixed issuance count, the third slot saves payload bytes only if total
proofs fall by **more than one third**. Every spend publishes 930 bytes instead
of 620. A concrete exception where it helps is the seven-day payroll trace with
one origin per note, stress and no morning merges. Sends fall from 193 to 106
and history from 171,740 to 150,660 bytes. Allowing two origins with two slots
also takes 106 sends and only 117,800 bytes in that trace.

Three slots still have a precise benefit. They [guarantee a feasible split](mergeable-provenance-research.md#three-outputs-even-after-a-flag)
under the two-input assumptions. The comparison depends on how often a wallet
selects a pair that needs that guarantee. For example, two notes each containing
two unique 50-unit lots cannot pay 155 and return 45 with just two output slots.
Three slots suffice. The planner tests include this case.

## Merge cost and recovery

With and without daily consolidation, the same stressed seven-day wallets use
two origins and three slots. Each pair of values is **without → with** daily
consolidation. Wallet kB counts encrypted receipts and change, rounded to the
nearest 1,000 bytes.

| Wallet | On time in one send | Sends | Merge proofs | Year-end notes | Wallet kB |
|---|---:|---:|---:|---:|---:|
| Consumer | 365 → 365 | 365 → 365 | 0 → 50 | 41 → 3 | 128 → 145 |
| Merchant | 0 → 37 | 1,664 → 165 | 0 → 3,307 | 374 → 105 | 1,148 → 2,173 |
| Payroll | 76 → 90 | 106 → 92 | 0 → 153 | 49 → 10 | 80 → 128 |
| Consumer with dust | 365 → 365 | 365 → 365 | 0 → 2,883 | 2,961 → 90 | 1,034 → 1,929 |
| Hypothetical returns | 0 → 84 | 606 → 170 | 0 → 918 | 124 → 33 | 377 → 664 |

In 180 of 200 paired runs daily consolidation reduced year-end note count and
increased total proof count. The other 20 tied on both. The dust wallet illustrates
the difference between a smaller current balance file and a cheaper restore.
Spending a receipt does not remove its ciphertext from public history. With
indefinite checks even daily consolidation left 1,480 notes in the dust wallet.

The [follow-up study](admission-recommendation.md) tests limited preparation
merges, spending a second note when making change, and the cost of requiring
a single recipient send. A wallet that can pay in one proof may still be
passing risk to the recipient. The [privacy limits](indefinite-provenance.md#decision)
still stand, including the information a holder can infer by testing consolidation.

## Reproduce and interpret the replay

From the repository root with Python 3.10+ and the standard library, run

```sh
python3 -I bench/provenance/check_year.py
python3 -I bench/provenance/year.py > /tmp/templar-year.csv
diff -u bench/provenance/year.csv /tmp/templar-year.csv
```

The [checks](../../bench/provenance/check_year.py) compare the allocator with
exhaustive integer splits on 13,468 requests across the four shapes. The small
input domain includes shared labels, held lots and final value. Each modeled
merge and send runs through [the accounting checker](../../bench/provenance/model.py).
At year-end the replay reconciles total value, including unissued funds, and
reconciles all surviving labels across the wallet and payees in transfer mode.
Owner control of change, honest inputs and current decisions are assumptions.

### Workloads and policy clock

Five traces × 20 policies × two merge strategies × two schedules give 400 rows.
Days run from 0 through 364. Each wallet starts empty. Every receipt is a
distinct origin of one fungible asset. Each order pays one passive recipient.

- **Consumer** receives 700 every seventh day starting on day 0 and pays 70,
  90, 120, 75, 105, 90 and 100 on successive days of each week.
- **Merchant** receives ten payments of 10 daily and pays 637 every seventh
  day starting on day 6.
- **Payroll** receives twelve lots of 100 every 28 days starting on day 0.
  Seven separate orders of 155 are due three days later.
- **Dust** adds eight unsolicited one-unit receipts per day to the consumer.
  The main funding schedule and decisions stay identical.
- **Hypothetical returns** uses three direct receipts of 24 daily and an order
  of 199 every third day starting on day 2. This tests a receipt pattern only.
  No adapter, external return, exit, NFT, fee or policy settlement is modeled.

Entry accepts everything immediately. Hold issues only after a positive seal at
1, 7 or 30 days. Transfer allows currently eligible provisional funds to circulate
under the same three windows or indefinitely, crossed with one or two origins
and two or three outputs. These experimental windows leave the proposed settings
in [ADR-0028](../adr/0028-deposit-admission-and-screening.md) unchanged. The cutoff includes
flags effective on the cutoff day. Missing decisions have no automatic release.

The clean schedule has no incidents. In stress runs each 31st receipt receives
a flag with successive lags cycling through 1, 4, 14 and 45 days. Each 23rd seal
is three days late and each 211th seal never arrives. Dust uses its own counter.
Days 61–62, 181–182 and 301–302 have no live eligibility service. Seals due
then move to the next live day. Existing seals remain available. Scheduled
funding is independent of this outage. These deliberately chosen timings
can align with order dates. No real distribution is assumed.

### Selection and measurements

Credits arrive before any morning merges. The daily strategy combines fully final
notes into one and, when capacity permits, pairs notes with one active label each.
It skips notes with any held value. There is no free repacking on maturity.
Orders run oldest first. Select the largest available amounts first, breaking ties
by the last position in the wallet. Use one input if sufficient, otherwise two.
The allocator tries the existing payment plan, packs each side and, for two slots,
tries moving whole eligible lots until the residual fits. If that pair cannot
pay the requested chunk, send the first note's available value and continue.
An alternate input pair might do better. Multiple sends settle separately.
No interruption between chunks is simulated.

The wallet must cover the whole order before sending anything. An uncovered
order is retried once on each of the next two days, then counted as missed.
Retries measure lack of eligible funds, including startup delay. They exclude
stale proofs, network failures and fees. No order remained queued at year-end.

- `on_time_one` counts first-day single sends. `one` and `multi` also include
  orders completed later. `sends + merges` counts all modeled proofs. Padded
  slots do not count as real `recipient_notes`.
- `final_cover` counts orders whose first attempt could draw enough final money
  in aggregate. The wallet may still use provisional value. `provisional_paid`
  measures that value at delivery. `held_by_payees` measures availability lost
  or unresolved at year-end. `peak_notes` is sampled at the end of each day.
- `owned_bytes` counts 310 bytes per issued receipt and real owner output over
  the year. `history_bytes` counts 310 bytes per issued receipt and every
  padded slot on all wallet spends, including merges. `live_lot_bytes` counts
  48 bytes per stored label and amount on remaining notes, including labels
  that matured in place. These bytes are already inside the note payload.
  All three omit contacts, registry data, policy updates, pending events, proofs,
  scanning overhead and unrelated pool traffic. They measure payload volume.
  For an actual simulated seed restore see the [two-hop replay](indefinite-provenance.md#restore-after-the-payer-goes-offline).
