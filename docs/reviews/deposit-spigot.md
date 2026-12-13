# A pool-wide spigot for new deposits

Research · 2026-12-13 · [Accounting model](../../bench/provenance/spigot.py) · [Tests](../../bench/provenance/check_spigot.py) · [Review windows](flexible-review-windows.md)

The [implementation supplement](../deposit-spigot.md) describes the gated V4 pilot and the Lean proofs. This study uses exact event times. The pilot conservatively rounds rolling usage and issues ordinary notes.

**Keep the deposit gate dynamic even if the review window replaces the blanket deposit delay.** Use gross admitted value across all funding addresses. Check both short bursts and sustained inflow. Require stronger authorization for the entire deposit that would cross either ordinary threshold. Set a higher ceiling that even enhanced approval cannot override.

The [earlier proposal](../adr/0028-deposit-admission-and-screening.md) combines a global hourly queue with a hold after funding. This variant checks capacity [before custody](../adr/0031-screening-and-mergeable-notes.md). If capacity or approval is missing, leave the assets with the depositor. Use the same review clock for every admission under a given policy version. A spike changes the terms for **new funding only**. Never restart an existing review or interrupt spending and withdrawals of final balances.

## Admission rule

For each rolling duration L, sum successfully admitted external value with settlement timestamps in (now − L, now]. Include earlier transactions at the same timestamp. Compute the projected total including the **entire** candidate. Also compute projected unresolved principal for a pool with provisional balances.

| State at settlement, in priority order | Action before accepting funds |
|---|---|
| Authorized incident pause, missing required screening, or unreliable required accounting | Decline new funding |
| Projected gross value exceeds any hard ceiling, or unresolved principal would exceed its ceiling | Decline the full deposit. No override or automatic partial fill |
| Incident alert, ongoing strict mode, or projected value exceeds either ordinary threshold | Require enhanced authorization over the exact request |
| Otherwise | Require ordinary screening and authorization, then issue immediately |

Enhanced approval should mean an actual additional check. For a pilot, require a fresh incident and source review plus independent approval, scoped to the current incident and policy version. If that service is unavailable, the request waits outside custody. A credible incident alert can raise the minimum approval level before a volume spike. A separate emergency power could pause deposits. Define its authority, scope, public reason, expiry and renewal. Keep loosening limits behind advance notice.

After a successful crossing, stay strict until **both** rolling totals have fallen to or below their reset levels. The experiment uses 75% of each ordinary threshold. A trusted incident alert still takes priority. At exactly the ordinary limit an ordinary request can settle if strict mode is inactive. At exactly a hard limit a properly approved request can settle. A refused quote or failed transfer consumes no capacity and cannot latch strict mode. Large attempted flows may prompt investigation separately.

### Settlement and scope

- Recompute in chain order under the pool lock. Prior approval cannot reserve capacity. Bind the authorization level, active rules and exact public funding terms. If a normal quote now requires enhanced approval, decline and reauthorize. Commit counters, authorization consumption, exact token receipt and note issuance atomically. Carry recent history across rule updates.
- Count **gross external funding** once. Withdrawals, refunds and final approvals never replenish the rolling allowance. Internal transfers and merges never consume it. A withdrawal followed by a fresh deposit is a new admission. A wallet, signer, relayer or new funding address never gets a separate budget.
- Start with one fungible asset in native units and one deployment. Apply one common check to every enabled ingress path. Leave other paths disabled. For multiple assets keep native ceilings and add a common value ceiling across assets and wrappers with conservative prices, rounding and freshness checks. Independent pools or chains cannot promise a shared real-time limit without coordination or preallocated shares.
- If using provisional notes, charge the original principal once until an authenticated final approval or completed resolution. Splitting notes, forwarding them, a flag, passage of time or a missing seal releases no capacity. This requires durable, exactly-once resolution accounting against the original deposit, independent of wallet activity. Never require a holder to spend to free capacity. Publish aggregate utilization and avoid exposing any private transfer graph.

## What splitting changes

Example budgets in synthetic units. The ordinary and hard hourly ceilings are 600 and 1,000. Daily ceilings are 3,600 and 6,000. The separate ceiling on unresolved principal is 9,000. These values illustrate behavior only.

Offer 1,200 units at the same time to an empty pool. Assume every eligible request gets the additional approval when needed. The table counts value.

| Requests | Funding addresses | Ordinary | Enhanced | Declined |
|---|---:|---:|---:|---:|
| 1 | 1 | 0 | 0 | 1,200 |
| 12 equal | 1 | 600 | 400 | 200 |
| 12 equal | 12 | 600 | 400 | 200 |
| 120 equal | 120 | 600 | 400 | 200 |

**Changing addresses gives no extra allowance.** Splitting one indivisible request can use more of the remaining allowance. The ordinary and hard ceilings still hold. The gate cannot recognize common ownership or ensure every unit associated with an incident gets enhanced screening. This is why the ordinary allowance itself must be small enough to tolerate, and why a separate incident signal and the original review window still matter.

The [checks](../../bench/provenance/check_spigot.py) compare one sender with distinct senders for all 2,048 ordered partitions of 12 integer units under scaled hourly ceilings of 6 and 10. Another test recomputes both rolling totals from history over 1,200 synthetic requests. The model also checks the crossing transaction, reset behavior, an incident override, missing decisions and release accounting.

## Rate limits and the review clock

Offer 200 units every hour for eight days, totaling 38,400. With only the hourly limit and prompt approval at 24 hours, all 38,400 pass ordinary checks. Adding the daily limit moves 34,800 into enhanced review. If enhanced checks are unavailable, 9,600 of the original demand is declined over those eight days. No retries are modeled.

With both limits and immediate enhanced authorization when needed, the duration of unresolved exposure becomes decisive.

| Time to final approval | Admitted | Declined by unresolved ceiling | Peak unresolved |
|---|---:|---:|---:|
| 24 hours | 38,400 | 0 | 4,800 |
| 72 hours | 27,000 | 11,400 | 9,000 |
| 7 days | 13,800 | 24,600 | 9,000 |
| No final decisions | 9,000 | 29,400 | 9,000 |

Each replay uses one fixed duration. Every resolved deposit clears exactly on time before new arrivals at that minute. The last row isolates a stalled final decision service while admission screening stays live. If admission screening itself fails, stop new funding immediately. The model trusts resolution events and does not verify approval deadlines or signatures.

With steady gross funding of r units per hour and approval after W hours, about r × W units can be under review at once. If approval can stall indefinitely, a rate limit alone gives no fixed bound on outstanding exposure over arbitrary time. A hard outstanding ceiling can stop new funding indefinitely too. Before enabling it, specify how unresolved cases will be closed and model legitimate deposit delays during outages. An admission-only pool has no provisional balance to meter.

## What to validate before adoption

1. **Calibrate from a loss tolerance and actual benign demand.** Set an absolute maximum for exposure before responders could act. Replay normal peaks, payroll and other legitimate batches alongside incident periods. Record share of value escalated or declined, clearance latency, longest strict period, peak unresolved value and recovery time. Do not let a surge automatically increase its own allowance through live TVL or recent volume. Tune parameters prospectively. Raising scrutiny for busy periods also affects unrelated depositors.
2. **Choose a bounded-cost implementation.** This reference stores exact event queues. A production pool cannot assume bounded work per call with this queue. Compare conservative time buckets that retain the full overlapping oldest bucket with exact rolling totals. A fixed clock-hour reset has different boundary behavior. A continuously refilling token bucket has different burst semantics. [Chainlink documents the latter](https://docs.chain.link/ccip/v1/concepts/rate-limit-management/how-rate-limits-work). [Wormhole's Governor](https://wormhole.com/blog/understanding-the-flow-canceling-governor-in-wormhole) illustrates the availability tradeoff and a net-flow alternative for bridges. Templar's proposed objective is to bound new external funding regardless of payouts.
3. **Keep the guarantee narrow.** Volume indicates pressure. It cannot establish the source of funds. Use basic screening on every request. Test the cost of legitimate congestion and alternate funding routes, independent incident controls, policy transitions and status recovery. Nothing here selects a production rate, authenticates a screener, changes the spend proof or adds enforcement to V4.
