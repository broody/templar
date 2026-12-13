# How long should a new deposit stay provisional?

Research · 2026-12-13 · [Paired results](../../bench/provenance/windows.md) · [Reproduce](../../bench/provenance/README.md#flexible-review-windows) · [Admission alternatives](admission-recommendation.md)

**Implementation update.** The [experimental F1 pool](../provisional.md) fixes one duration
per pool, posts decisions individually and checks recipient preferences in the wallet.
The study below also discusses options beyond the pilot.

**If later flags must follow private payments, test one review clock per original deposit.** Screen before custody, then issue provisional value immediately. Give the pool a bounded, versioned review duration for new funding. Give recipients control over how much unresolved value they accept. Default invoices and all exits to final funds. There is no separate wait before the review clock starts.

**Test 24 hours first, with 72 hours and seven days as comparisons.** This is a choice for a simulated pilot. A day gives us a useful test of opt-in payments across three different funding patterns. We have no evidence that a day, a week or any other interval meets a screening target. Keep [admission only](../adr/0031-screening-and-mergeable-notes.md) as the simpler control and [a hold](../adr/0028-deposit-admission-and-screening.md) as the control for review after funding. Nothing here changes V4 or approves a policy.

Pair this with a [pool-wide deposit spigot](deposit-spigot.md). The gate limits new funding before custody. The clock limits how long a new flag can affect funds once admitted. Each has a separate job.

## Who chooses what?

| Decision | Who sets it | What survives a transfer |
|---|---|---|
| Minimum and maximum review, decision rules and authority | Pool terms at deployment | A common minimum guarantee for all final value and a bound on how long new flags can count |
| Actual duration W within those bounds | Announced policy version active at admission | Each deposit keeps its original deadline through splits, payments and merges |
| Whether to accept provisional payment | Recipient, per invoice | Consent applies to this invoice only. A later payee makes their own choice |
| Whether to fund an opt-in payment with provisional value | Payer, within those terms | The current holder bears the restriction if a flag takes effect |

Do not let the payer choose the review length. For the first experiment avoid per-address and per-amount windows. They reveal extra information and make the assurance attached to a final unit harder to explain. Changes need advance notice, an activation point in chain order and new authorizations for funding that crosses versions. No policy edit may shorten, extend or reopen an existing review.

**Final means the pool can no longer restrict that value under this rule.** It says nothing about the owner's identity, lawful origin, an exchange's acceptance or independent token controls.

### Three different requests a recipient might make

- **“Only final money.”** Verify that the entire payment is final at settlement. A transfer of already final value is immediately final for its recipient. No new clock starts.
- **“I'll take up to 25% provisional if each such portion has at most 24 hours left.”** Check remaining time on *every* unresolved origin, using the settlement clock. On a seven-day review that portion first qualifies after six days. Even then, availability at the deadline depends on a published outcome. The 25% cap applies to the whole invoice, including installments. A separate wallet limit on outstanding exposure across invoices and devices needs coordinated reservations.
- **“Every unit must have had at least seven days of review.”** If one final balance merges previously approved 24-hour and seven-day deposits, the final amount alone cannot answer this. Waiting six more days adds age without adding review. Raising W tomorrow leaves the older balance unchanged. To promise seven days, preserve that minimum from launch, separate pools, or retain authenticated evidence of the weakest review through merges. The last option fragments value or makes a mixed balance inherit its weakest guarantee.

A request for *age alone* is different again. An input already present in an authenticated pool snapshot seven days ago could conservatively establish a lower bound on funding age under sound value conservation. It would reject recent transfers of old funds. A more precise age check after labels disappear needs extra evidence. Neither feature exists in the current spend relation.

For example, with a fixed seven-day review, a recipient willing to accept funds at three days of age can allow up to four days remaining. A flag can still affect that payment on day six. If W varies across deposits, the wallet must check the actual age separately to preserve a three-day minimum. A fixed allowance of four days remaining would admit a brand-new one-day deposit.

Use a final-only wallet preference to decide when to mark an invoice paid or deliver goods. A preference cannot stop unsolicited notes arriving at an address. A hard condition on settlement would need recipient-authorized terms bound to the payee, asset, total, caps, expiry and unique invoice, enforced across the whole payment. Start with one atomic invoice and keep unrequested receipts separate. A recipient who opts in can lose access to that portion even after delivering goods.

## What changes at the cutoff?

At admission record the original chain time t, policy version, W, decision authority and deadline D = t + W. Authenticate the terms and the deposit's unique handle. Define one canonical clock and ordering for admissions, decisions and spends. Use **effective registry inclusion through D, inclusive**, with a completed cutoff interval before finalization. A backdated report received later cannot change the result. A flag before a same-interval payment must be reflected at settlement. A later flag in the interval can still affect an earlier provisional payment.

| State | Internal payment | Withdraw or use outside the review mechanism |
|---|---|---|
| Before D, current positive status | Only with explicit opt-in, preserving the original amount by origin | No |
| Flagged in time, missing status, or at D without a sealed decision | Retain that amount with its current owner, allow unrelated eligible value to move | No |
| Authenticated final approval covering all decisions through D | Merge into ordinary final balance | Yes, subject to normal pool rules |

A **seal** is durable evidence of the cutoff result. A clock reading or a stale approval cannot substitute for it. Publish results in batches if useful, preserving each exact cutoff. Late publication may delay use but cannot extend the flag window. Final approval must remain usable from authenticated history without a live provider. During an outage, pause affected admissions and provisional payments, preserve spending of final value and avoid blocking an entire batch on one unresolved case.

Example with two policy versions, measured in hours from the first deposit.

1. A contributes 60 at hour 0 under W = 168. B contributes 40 at hour 12 under a later W = 24.
2. At hour 36, B has a positive seal. Of the merged 100, a final-only recipient can take 40. An opt-in recipient could accept the other 60 if A is current. Changing policy never moves A's deadline.
3. A flag for B at hour 37 is too late under these terms. A flag for A at hour 168 counts. Whoever now holds A's 60 must retain that amount. No earlier payment is undone.

**A finite flag window can still leave funds unavailable indefinitely.** Specify who can publish a missing decision, how a replacement proves continuity, what evidence survives an outage, and the appeal and resolution rights of the current holder. A blanket refund to the original depositor would harm downstream owners. A rule that releases value automatically on silence would make a provider outage sufficient to release unresolved funds. Neither is assumed here.

Remove the separate deposit hold only if early transfers are worth supporting. A hold and immediate provisional issuance deliver the same earliest final-only payment under identical review and publication schedules, ignoring dispatch time. The latter lets consenting recipients take risk sooner. It also requires binding the per-origin balances and eligibility to the proof, preserving held change under the same ownership and recovering decisions after seed restore. The [seed replay](indefinite-provenance.md) shows that stable handles link receipts and named flags can reveal amounts. Finalization stops carrying a label forward. It cannot erase a holder's saved history.

Restrict a first experiment to one fungible asset and ordinary internal payments. Keep withdrawals, externally paid fees, swaps, bridges and policy escrow final-only. Leave additional funding paths, including NFT hooks and DeFi returns, disabled until separately specified. Exchanging a provisional payment for goods or other value outside the pool remains possible. The pool cannot guarantee recovery.

## How much does opt-in actually buy?

The [planner](../../bench/provenance/windows.py) reuses the [same schedules](admission-recommendation.md#delays-apply-only-to-new-funding) over 52 weeks and 32 seeds per wallet. It tests one hour, six hours, one, two, three, seven and fourteen days. For each schedule it finds the smallest opening final balance that pays **every** invoice on time. Among those solutions it minimizes the face value paid provisionally. All credits here are new deposits. All clear at cutoff. No incidents, outages, fees, payment preparation, proof latency or note limits enter this calculation. These are optimistic liquidity bounds with advance knowledge of invoices.

| Payer and review | Final-only reserve | Limited opt-in reserve | Schedules helped out of 32 | Median saving within a schedule |
|---|---:|---:|---:|---:|
| Consumer, 24 h | 131.5 | 85.5 | 32 | 40.5 |
| Consumer, 72 h | 299 | 279.5 | 29 | 23.5 |
| Consumer, 7 d | 650 | 624.5 | 32 | 25.5 |
| Merchant, 24 h | 35 | 0 | 29 | 35 |
| Merchant, 72 h | 223 | 125.5 | 32 | 92 |
| Merchant, 7 d | 637 | 545 | 32 | 92 |
| Payroll, 24 h | 0 | 0 | 0 | 0 |
| Payroll, 72 h | 226 | 85.5 | 30 | 135 |
| Payroll, 7 d | 1,085 | 1,085 | 0 | 0 |

Limited opt-in allows at most 25% of each invoice with at most 24 hours left. Reserve columns are medians in artificial units. The median paired saving can differ from the difference of medians. These wallets **pay** 650 weekly in daily purchases, 637 weekly in one merchant settlement or 1,085 every four weeks in seven payroll payments. A merchant in the table is the sender of the settlement. Its payee sets the limits.

- **Short windows can make limited opt-in useful.** At 24 hours every merchant schedule could run with zero opening reserve under the two limits. At that reserve the median provisional share was just 0.12% of annual payments. That annual percentage can hide concentration in one invoice.
- **For long windows, the last day may come too late.** At seven days even allowing 100% in the last 24 hours saved no payroll reserve. Allowing 25% from the start instead reduced the median to 816.5. Unrestricted opt-in eliminated that reserve, with a median 40.23% of annual payroll paid provisionally. This measures exposure at receipt. Estimating losses would require incident data.
- **Publication speed matters separately.** With 24-hour review, moving final decisions from exact cutoff to the next daily batch raised the merchant median final-only reserve from 35 to 119.5. At 72 hours payroll went from 226 to 1,062. These schedules align funding with particular hours. Vary batch phase before estimating production impact.
- **Invoice mix changes which funds to use.** With 100 final and 100 provisional, a flexible invoice for 100 now and a strict one for 100 an hour later may require reserving all final money for the second. Automatically using final money first can strand the second order. The [full results](../../bench/provenance/windows.md) include a 50% chance of unrestricted opt-in per invoice. Actual demand and consent are unknown.

### Why the planning bound works

Assume one W for the run and immediate positive seals. For an invoice due at hour h with amount q, at most floor(q × allowed percentage / 100) units can use the flexible rule. The rest require admission by h − W. The flexible part requires admission by h − W + min(W, remaining hours allowed). It can always use final funds too. This splits a demand for planning purposes only.

Sort the portions by latest acceptable admission time. Each can use a prefix of all credits and those prefixes only grow. The largest positive difference between cumulative demand and eligible cumulative credits is the necessary opening balance. It suffices because every earlier assignment used only credits eligible for the current portion.

At that opening balance, assign each unit the newest eligible final credit if available, otherwise the newest eligible provisional credit. To see optimality, exchange this choice with the credit assigned to the unit in any optimal plan. The displaced credit fits any later portion that was using the chosen one. If both choices have the same status, the displaced credit is at least as old and cannot increase later exposure. If the choice replaces a provisional credit with a final one, the unit saved offsets at most one extra provisional unit later. An unused chosen credit is simpler. Repeating gives the minimum provisional face value. This does not optimize duration or worst individual exposure.

The [tests](../../bench/provenance/check_windows.py) compare both objectives against exhaustive unit assignments in 3,200 small cases. They also check overlapping durations, a transfer just before cutoff, late publication, missing seals and exits from mixed balances in the [trusted integer model](../../bench/provenance/model.py). Each deposit stores its own W. Version identifiers, authority binding and activation ordering remain untested. The planner does not apply across overlapping policy versions or missing seals. The separate cadence experiment uses final-only credits. No proof, registry authentication, wallet synchronization or cryptographic privacy has been tested here.

## What outside evidence supports

[Circle Research's recoverable wrapper design](https://www.circle.com/hubfs/Circle%20Research/Whitepapers/Recoverable_Wrapper_Tokens_Circle_Research.pdf#page=9) treats recovery duration and transferability while unsettled as separate choices. It starts a new unsettled balance upon transfer and contemplates recovery. Here, a payment preserves the original funding clock and a timely flag restricts future use. The distinction matters for salaries and merchants who receive money repeatedly.

[Privacy Pools v2](https://docs.privacypools.com/protocol/asp/attestation-flow) describes reviews often within an hour and sometimes up to seven days before spendability. [RAILGUN](https://docs.railgun.org/wiki/assurance/private-proofs-of-innocence) describes a one-hour standby in supporting wallets with a limited return path. These are operating choices for different mechanisms. Neither establishes the share of later incidents a review of that length would catch.

[Global Ledger](https://blog.globalledger.io/research-investigations/crypto-hacks-h1-2026) reports a mean of 17.72 hours from incident to public disclosure for its H1 2026 sample. Our clock starts at admission and ends when an actionable decision takes effect. An incident may be reported before a deposit, or identifying a related deposit may take longer. A mean cannot tell us the tail. [Lubbertsen et al., USENIX Security 2025, p. 15](https://www.usenix.org/system/files/usenixsecurity25-lubbertsen.pdf#page=15) also explain why a current snapshot of address attribution cannot reconstruct when labels first appeared.

## How to choose W with a screening partner

1. **Agree on the outcome first.** Ask the accepting service whether it needs entry authorization, a minimum duration, an irreversible approval after review or a current assessment at withdrawal. A finite policy cannot promise continuous eligibility after finality.
2. **Replay historical decisions in time order or run in observation mode.** Keep the same entry screen and record only the public funding events that would pass it. Separate entry refusals. Use timestamped provider decisions with rules as they stood then. Measure admission, first actionable detection, effective registry inclusion, publication of the final result and subsequent corrections separately. Retain aggregate counts and values by delay bucket where possible. No private payment graph or viewing key is needed for this measurement.
3. **Compare the same cohort at every W.** Choose a follow-up horizon H longer than the largest candidate. Among deposits independently adjudicated as requiring restriction by H, count how many had a valid flag effective by t + W. Repeat by value, report missed cases, and show exactly what was gained from 24 to 72 hours and from 72 hours to seven days. Include cases the provider never flagged. Without independent labels report the fraction of eventual flags observed by W and explicitly leave true detection coverage unknown. Separate incomplete follow-up and unresolved cases. Check uncertainty by incident so a single event funding many deposits cannot dominate the count unnoticed.
4. **Measure the price on the same timeline.** Report wrongful restrictions, affected value and time to correction, missing and delayed approvals, service outages, actual funding mix, reserves and voluntary acceptance. Ask about the maximum outstanding exposure, including simultaneous invoices. Re-run the wallet study with those inputs.
5. **Choose the shortest interval meeting agreed coverage, uncertainty, resolution and liquidity limits.** If the extra days catch little and require substantial prefunding, favor the shorter interval. If meaningful later cases continue past every candidate, say so. If payees require finality throughout, prefer a hold when observation after funding is required. If the partner accepts admission alone, avoid the ongoing per-origin work.

Before changing a spend statement, resolve governance and appeals and test recovery, stale decisions and invoice enforcement independently. Any cryptographic design and implementation requires the project's separate math review.
