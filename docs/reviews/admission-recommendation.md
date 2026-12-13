# Where Templar should screen funds

Engineering recommendation · 2026-12-13 · [Paired results](../../bench/provenance/sensitivity.md) · [Earlier wallet replay](provenance-wallet-year.md) · [Privacy analysis](indefinite-provenance.md)

**Build toward [ADR-0031](../adr/0031-screening-and-mergeable-notes.md). Screen new public funding before taking it. Once admitted, ordinary notes should be final, mergeable and spendable without further permission from the screener.** Keep R0 at two inputs and two outputs for the first pilot. Do the next work in the wallet and the admission specification. Defer any change to the private spend proof.

This is a recommendation for a test deployment. The owner has not chosen an admission rule. Standard V4 initialization remains ungated. A [local pilot](../deposit-spigot.md) adds an optional one-time gated initializer. The evidence supports a privacy and engineering direction. Acceptance by a specific service, screening quality, operating responsibilities and a release decision are open.

If flags must follow private payments for a limited time, see the [flexible review study](flexible-review-windows.md). It tests immediate provisional issuance, recipient preferences and the cost of waiting for a final decision.

## Why this direction

1. **Someone receiving payment should know whether they can keep it.** A named late flag on one deposit can identify the exact contribution to an isolated receipt. Stable labels let recipients compare histories even earlier. A provider with the mapping can identify funding deposits for a cooperating holder. [The seed replay](indefinite-provenance.md#restore-after-the-payer-goes-offline) recovers the amounts but exposes this tradeoff. An always-current eligibility requirement also makes private payments depend on live decisions long after funding.
2. **If funds need time to clear, keep that wait at the boundary.** Provisional transfers cannot advance the original deposit's finality time under identical decision rules. They can save dispatch time by settling before release. With a seven-day review the [synthetic merchant](provenance-wallet-year.md#which-holder-bears-the-restriction) had 590 units blocked by decision under both policies. With provisional transfers, 60 units were unavailable to downstream holders, including their share of those 590 and any unresolved value. With a hold, zero reached downstream holders before approval. A hold shifts the burden to the funding party and introduces custody, resolution and recovery work.
3. **A policy on external value is smaller and easier to explain.** Entry checks add no per-origin data to the ordinary note or private spend. Refusal before funding leaves the assets with the funder. A provider outage stops new admission. Existing balances must continue to work even if that provider disappears. The owner, token, chain, verifier, relayers and history service remain separate dependencies.
4. **There is a real cost.** A bad admission, compromised signer or subsequent designation cannot selectively invalidate the admitted value. Even an indefinite policy cannot recall units already withdrawn. The most an entry-only pool can establish about a particular exit is that it came from a pool whose external credits followed the published admission rules, assuming verified history and sound accounting. Anyone needing stronger evidence must agree on it up front.

### Conditions that would change the recommendation

| Evidence actually required | Direction |
|---|---|
| An authorized public deposit and independently verifiable pool history | Pilot ADR-0031. Measure response time, missed decisions, reversals and refusal rates. |
| More review time using information available before funding | Delay the decision outside custody, then issue a short-lived authorization against fresh terms. Recheck at settlement. This cannot observe the eventual funding transaction in advance. |
| Observation of the actual funding transaction | Revisit [ADR-0028](../adr/0028-deposit-admission-and-screening.md). Keep value pending until positive release. Define denial, expiry, outage, appeal and lawful resolution before custody. |
| One invoice, wallet ownership or source documents | Specify the exact evidence separately. The [current voluntary output disclosure](../../bench/wallet-formats/README.md#disclosing-one-output) proves only an output's value and asset at an authenticated leaf. It cannot establish payer identity or source history. |
| Current eligibility of all ancestors, or retroactive tracing | Stop the entry-only proposal for that use case. Test a separate opt-in pool with explicit disclosure and exit rules. Tracing and revoking eligibility are different requirements. Do not silently change existing users' rights. |

Public examples show why the accepting service matters. [STRK20](https://strk20.starknet.io/docs/compliance) couples admission screening with auditor access to account viewing keys. [Privacy Pools v2](https://docs.privacypools.com/protocol/asp/attestation-flow) describes review often within an hour and sometimes up to seven days. It also supports [revocable approval](https://0xbow.io/blog/privacy-pools-v2-is-live) and a [public recovery path](https://docs.privacypools.com/operations/ragequit). [Coinbase's account review guidance](https://help.coinbase.com/en/coinbase/managing-my-account/other/account-review) gives examples of transaction records and wallet control evidence it may request. None of these sources establishes that a service will accept a Templar withdrawal. Review duration alone tells us nothing about the delay between an incident and its detection.

## What the follow-up experiments changed

The [400-run study](provenance-wallet-year.md) treated each receipt as new funding and let several independent sends complete one order. Both assumptions matter. The new [replay](../../bench/provenance/sensitivity.py) separates funding delays, the cost of a single payment to the recipient and the behavior of already merged notes. All results are modeled, with no proving, fees or time-to-settlement measurements.

### Delays apply only to new funding

The first comparison asks how much final money must already be in the wallet for every payment to clear on schedule. Each incoming amount is either a new deposit or an internal payment of already final value. Only deposits wait. At each hour compute cumulative obligations less cumulative available credits. The largest positive deficit is the exact minimum opening reserve, allowing credits at the deadline. This is a timing comparison with all funding ultimately approved.

| Wallet | Demand per cycle | Entry | 3 hours | 24 hours | 7 days |
|---|---:|---:|---:|---:|---:|
| Consumer | 650 | 0 | 0 | 131.5 | 650 |
| Merchant | 637 | 0 | 0 | 35 | 637 |
| Payroll | 1,085 | 0 | 0 | 0 | 1,085 |

Medians across 32 synthetic schedules with all receipts fresh and no outage. The range matters. A three-hour delay still required up to 233 consumer units. When each merchant receipt had a 25% chance of being fresh, the median reserve for seven days fell from 637 to 139. With only existing final funds all three wallets required zero reserve even during a screening outage. With all funding fresh, a 48-hour outage raised the consumer's maximum entry-only reserve to 292. Entry checks also have a liveness cost.

A short hold is plausible for some pre-funded products. There is no basis in these trials to select an hour, a day or a week as an incident-detection threshold. Validate the funding mix and detection lag separately.

### Use the spare input when making change

[Today's R0](../../bench/b2s/cairo/relation/src/spend.cairo) already pads a one-input spend with a dummy. If the largest ordinary note covers an invoice with change, the wallet can spend a second trusted final note of the same asset and return larger change. This consumes one more real leaf in the same proof. If the largest note matches exactly, the replay leaves the spare input unused. It does not search for a smaller exact match.

Keep both inputs under the same wallet authority, check amount bounds, avoid mixing accounts or privacy contexts, exclude unsolicited dust by default and reserve both inputs against concurrent sends. A larger single note reduces parallel spending capacity. The [existing Cairo tests](../../bench/b2s/pool/src/tests/test_e2e.cairo) exercise both single and double inputs using injected proof facts. They do not validate this selection policy in a live wallet.

| Zero opening reserve, median of 32 runs | Consumer, 364 orders | Payroll, 91 orders | Merchant, 52 orders |
|---|---:|---:|---:|
| Split payments when needed | 364 | 117 | 1,193 |
| Also use the spare input | 364 | 94 | 1,193 |
| Also allow up to two preparation merges per day | 364 | 95 | 1,193 |
| Prepare every invoice for one recipient send | 364 | 95 | 2,308 |
| Merge everything each evening | 415 | 246 | 3,690 |

Numbers count total proofs, including self-merges. Split sends can leave a partly paid invoice. Only the full preparation strategy requires one final send for every order. Each earlier self-merge is a separate transaction. No atomic batch or zero-latency guarantee is assumed.

- **Consumer.** Using the spare input reduced year-end notes from 52 to one in all runs without any additional proofs. This counts proofs only. A second real input still needs a path, may affect fees and must be available.
- **Payroll.** The two-merge budget allowed 90–91 of 91 invoices to use one send. Full preparation always reached 91 and used at most 102 proofs. With one payroll cycle in reserve the spare input alone reached 91 in every run. Make extra work explicit when a payment needs more preparation than the budget. Never silently split a single invoice.
- **Merchant.** Two merges a day at checkout failed to make even one order fit when starting empty. These merchants receive 70 notes per week. Even with one cycle in reserve only the first order fit immediately. For a merchant product, measure a separate four-input, two-output experiment before adding output slots.

For a fixed selection of n notes, a preparation spend with b inputs can reduce the note count by at most b − 1. Leaving at most b for one last send therefore needs at least `max(0, ceil((n-b)/(b-1)))` preparations. On the same zero-reserve merchant selections, four inputs lower the median count bound from 2,308 to 786.5 total proofs. This is a capacity calculation. A larger statement may cost more per proof, exceed the [phone trace budget](../../bench/b2s/README.md#proving) or identify a distinct activity class. Do not change the default shape on this evidence.

### A third output matters if provenance is mandatory

The earlier result favoring two slots depended on many single-origin receipts. Repeat with two eligible notes worth 100 each. Limit each output to two unresolved origins. Request every amount from 101 through 199 so both inputs are necessary.

| Input origins | Cases | Fits two slots | Fits three slots |
|---|---:|---:|---:|
| One per note | 99 | 99 | 99 |
| One and two | 2,475 | 1,874 | 2,475 |
| Two per note, disjoint | 61,875 | 1,152 | 61,875 |
| Two per note, one shared | 61,875 | 45,122 | 61,875 |
| Two per note, both shared | 61,875 | 61,875 | 61,875 |

With four distinct origins, a partial payment and change fill all four label slots. No origin can split. A payment must equal the sum of two whole lots. Taking both from one input gives exactly 100. The four ways to take one from each input form two complementary pairs, each summing to 200. At most one amount in each pair exceeds 100. **At most two of the 99 requested amounts can fit, regardless of split sizes.** Only 1.86% fit on this grid. A third output permits [sending one input and splitting the other](mergeable-provenance-research.md#when-two-outputs-fall-short). This is a controlled counterexample. It does not estimate how often these pairs will occur.

**Keep two slots for final money.** If the project ever requires two revocable origins per note and a one-proof guarantee from two inputs, test three slots. The [guarantee](mergeable-provenance-research.md#three-outputs-even-after-a-flag) assumes one owner, one asset, one payee, freely split integer lots, an eligible payment fitting in u128, owner-bound change that can contain held lots, and no fees or other destinations. The recipient may get two notes. Privacy and long-term fragmentation remain open.

## What to do next

1. **Proceed with the existing B3 and C1 work** in [TODO](../../TODO.md). Qualify the current R0/P1 statements on the accepted OS and measure actual phone and browser costs. Test the spare-input policy in the wallet reference with real paths, concurrent payments, recovery and change before product integration.
2. **Validate the promise before building a gate.** Show an accepting service a 600-unit withdrawal from two merged deposits. Offer an independently replayable admission history and voluntary scoped evidence. Ask whether it would still accept that evidence if one origin were flagged after settlement, the signer set changed, or a historical policy were weaker. Get a clear answer on what extra evidence is required. Review the roles and incident process with counsel.
3. **If that promise is accepted**, specify a new empty test pool with reviewed direct ERC20 funding only. Require a fresh, single-use authorization bound to the exact funding call before pulling funds. Close alternative credits including NFT hooks, adapters, shadow accounts and pooled intermediaries. Preserve ordinary payments, withdrawals and previously committed refunds through screener outages. Require independent protocol and math review, tests of all value paths and external review before real value. Keep the existing deployment and owner approvals in force.

## Reproduction and limits

Run from the repository root with Python 3.10+ and the standard library.

```sh
python3 -I bench/provenance/check_sensitivity.py
python3 -I bench/provenance/sensitivity.py > /tmp/templar-sensitivity.md
diff -u bench/provenance/sensitivity.md /tmp/templar-sensitivity.md
```

[Full ranges](../../bench/provenance/sensitivity.md) use seeds 0–31, 52 weeks and fixed totals split at random positive integer cuts. Consumers receive 700 weekly at hour zero and pay 650 in seven varying daily orders. Merchants receive ten amounts each day totaling 700 per week, then pay 637 after the last receipt. Payroll receives twelve amounts totaling 1,200 every four weeks and pays 1,085 across seven recipients three days later. The same events drive every alternative within each seed. The trials vary timing and size within a profile. They cannot establish representative adoption or confidence intervals.

The timing test uses 0%, 25% and 100% fresh-funding probabilities and a separate outage trial starting at week `seed mod 8`. Requests and releases during the outage wait until service resumes. The wallet test isolates final funds without delays, in-flight conflicts, dust or policy holds. It starts with either zero or one cycle of demand in a single note. Selection is largest first. The capped strategy prepares only when the whole job fits the day's remaining two-merge budget, otherwise the simulation allows separate sends. It has no advance knowledge of future orders. End-of-day sweeping is a separate alternative. The earlier study swept before orders.

The origin test uses two-lot splits of 2/98, 6/94 through 98/2, in every ordered combination. Two-slot feasibility uses [the integer solver](../../bench/provenance/model.py). Three-slot feasibility uses the constructive result above. [Tests](../../bench/provenance/check_sensitivity.py) independently count the disjoint case by subset sums and replay examples of the three-slot construction. The choices of profiles, budget and timing are experimental assumptions.
