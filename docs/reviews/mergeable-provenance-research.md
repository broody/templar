# Can Templar merge notes and still exclude a deposit later?

The [privacy study](indefinite-provenance.md) tests recovery after a late flag.
The [year-long replay](provenance-wallet-year.md) compares 400 synthetic wallet
years. [Reproduce the experiments](../../bench/provenance/README.md).

Research, 2026-12-13. This explores alternatives to [admission only](../adr/0031-screening-and-mergeable-notes.md).
It changes no pool rules. The [executable model](../../bench/provenance/model.py) tests integer accounting.
It assumes a truthful registry, authentic notes and one owner per input wallet. It proves nothing about
cryptographic soundness, authorization, privacy, real-world flagging accuracy or legal compliance.

**Keep merging. Test two provisional origins plus a mature balance per note, with two inputs and
three padded outputs.** This is the smallest of the candidate formats that merges two *different*
fresh deposits into one note. It can eventually forget both. Let the payer keep restricted amounts
inside their own change. That one rule lets the wallet [pay any eligible amount up to the per-note
limit](#three-outputs-even-after-a-flag) from the two inputs under the assumptions below.
Compare it with holding deposits until approval and keeping today's two outputs.
Only pay the extra cost if people actually need to pay
each other during review. Leave V4 unchanged while measuring.

The key product question is whether a deposit can ever become final. A window gives the holder a
point after which a screening provider cannot change that value's eligibility. Indefinite exclusion
gives the provider continuing power over downstream holders. Both designs can omit auditor keys.
They make different promises to someone accepting a payment.

## What exactly can be excluded?

Exclusion here restricts **future use of the amount still attributed to a deposit inside the pool**.
It does not undo a payment, locate its current holder, identify anyone or recall external withdrawals.
A flag is a policy decision. It does not establish that a recipient did anything wrong.

Merge 350 from A and 250 from B into one 600 note. Pay 400, keep 200, then flag B. Both of these
allocations satisfy exact conservation, and both payments looked like 400 to the customer.

| Allocation committed at payment | Recipient gets | Payer keeps | Recipient restricted | Payer restricted |
|---|---|---|---:|---:|
| Spend A first | 350 A + 50 B | 200 B | 50 | 200 |
| Spend B first | 150 A + 250 B | 200 A | 250 | 0 |

The recipient retains **350** available in the first case and **150** in the second, subject to A's
own status. A boolean proof of prior approval cannot distinguish these outcomes. Even the set
`{A, B}` on the recipient note is identical. Freezing every descendant in full would let a small
flagged contribution immobilize unrelated value. An exact amount rule keeps total exposure to B
at 250 across holders, though even tiny pieces can still impose recovery costs on many wallets.

**Decide allocation before a flag arrives.** The prototype minimizes recipient notes, then uses
mature value first within a split and consumes the largest active lots in order.
This can limit how many lots are split. It lets the payer choose inputs and
potentially pass risk to others. A wallet convention cannot force fair selection. Proportional
allocation spreads risk across more holders, needs deterministic integer rounding, and can require
both parties to keep every label. For example, splitting four distinct two-unit lots exactly in half
needs four outputs at two labels per note. The capacity results below allow free allocation.

## Four choices for finality

| Policy | Can merge different deposits? | Effect of a new flag | Who depends on the provider? |
|---|---|---|---|
| Approve at entry | Immediately, without origin limits | Cannot target admitted descendants | New depositors |
| Hold before issuing ordinary notes | After release, without origin limits | Can stop release while pending | Pending depositors |
| Transfer during a finite review window | Up to K provisional labels per note, mature value freely | Restricts that amount if effective by its original cutoff | Holders of affected or unresolved provisional value |
| Recheck indefinitely | Up to K, or use growing provenance state | Follows surviving labeled amounts indefinitely | All holders needing a current decision |

### A finite window with an explicit final decision

1. At admission bind a unique opaque label to the funded amount, asset, admission time and fixed
   policy. Give it a cutoff at admission plus W. Splitting, paying or merging never resets that clock.
2. Before cutoff, privately prove current eligibility for every transferable lot against a common
   authenticated policy snapshot. A flagged or unresolved lot must remain with its current owner.
   Allow separation of the other value even when evidence for this lot is unavailable.
3. At cutoff require an immutable authenticated decision covering **all flags effective through the
   cutoff, inclusive**. A missing decision leaves the lot unresolved, even if its wallet waits a year.
   A delayed decision must still describe the original cutoff. Define effective time by finalized
   registry ordering and disallow backdating once sealed. A later flag cannot reopen an approved lot.
4. Only after positive finalization may a spend remove that label and add its exact amount to the
   mature balance. An offline holder gets the same result as one online at cutoff. The old encrypted
   note and any copies still exist. Future notes no longer need to transmit the retired label.

The window bounds when new adverse decisions can take effect. The number of receipts, the time a
decision might be withheld and the lifetime of a blocked lot remain unbounded. The model treats adverse decisions
as terminal. A deployment needs an appeal, correction, outage and lawful resolution process.
Resolve who holds any duties over restricted funds before enabling them. A public refund is a
separate policy choice. The [hold proposal](../adr/0028-deposit-admission-and-screening.md) has
fewer downstream risks if early payment has little value.

### What the wallet should promise

Show **final**, **provisional until review** and **unavailable** amounts, with the reason for an
unavailable amount where known. Default invoices to final value. A merchant accepting provisional
payments explicitly takes that risk. A wallet should verify the delivered final amount locally before
marking the invoice paid, even if the transfer settled. Never count an unsolicited provisional receipt
toward final payment. A single displayed payment may consist of several recipient notes.

For the finite-window experiment, allow public exits only from mature value. Keep provisional funds
out of external fees, swaps, adapter returns, shadow accounts, P1 policies and NFT paths. Otherwise
value can leave the accounting system before its deadline. Start from an empty test pool with one
direct fungible deposit route. The indefinite variant models internal payments only. Real exits
would require a rule to retire specific currently approved amounts at settlement, which ends the
pool's power over them. A mature-only exit with no maturity would trap all funds.

## When two outputs fall short

Let K be the maximum distinct unresolved origins **per note**. A note also holds any mature amount
that fits within its total u128 limit. Consider two fully transferable notes, one payee, no fees or
other destinations. Use either input or both. The following are **all** feasible positive integer
payments in a single 2-in / 2-out spend under the model.

| Inputs | K | Feasible payments |
|---|---:|---|
| Two 200s, each divided evenly among K labels, all distinct | 1, 2 or 4 | 1–200 and 400 |
| Same, each with 100 mature and 100 divided evenly among K labels | 1, 2 or 4 | 1–300 and 400 |
| 2 A + 8 D and 4 B + 6 C | 2 | 1–10, 12, 14 and 20 |

A partial payment using both inputs leaves one note each for recipient and change. With 2K
distinct labels and no spare slots, no label can appear on both sides. A full payment can simply
send both notes. Larger K helps when there is slack or overlap. Increasing K alone leaves this
worst case intact.

**Three outputs suffice for any amount under these assumptions.** Pay from one input if possible.
Otherwise send one whole input and split the second between the payee and change. Each piece
inherits at most K labels and fits the original amount bound. Consolidation is a separate problem.
If the recipient demands exactly one note, its capacity is the mature total plus the K largest
combined label amounts, capped at u128, with up to two change outputs available.

**Exception when a separate restricted output is required.** Take 2 A + 4 B and 6 C + 8 D,
with D blocked, K = 2. Paying 11 requires both inputs. Even the two largest eligible labels total
only 10. The transaction needs two recipient notes (2 A + 4 B and 5 C), one change note (1 C)
and a separate owner-only note (8 D). First separate C from D in a self-spend, then pay using
three outputs. That costs another proof and settlement.

### Three outputs even after a flag

**Let the holder keep D alongside C in change.** The same example becomes a single payment.

| Recipient note 1 | Recipient note 2 | Change restricted to the same owner |
|---|---|---|
| 2 A + 4 B | 5 C | 1 C available + 8 D held |

This works generally for **K = 2**, one asset, one holder, one recipient, no fees or other
destinations and a positive payment q up to both the eligible balance and the u128 maximum.
Lots can be split in integer units. Let Cmax be mature value plus the two largest active label
totals across both inputs, counting a repeated label once after summing its amounts.

1. If q ≤ Cmax, make one recipient note. Return each input's residual separately as change.
   Each residual fits its original note's value and label limits. Both inputs can contain held lots.
2. If q > Cmax, at least three active labels occupy the four input slots. At most one slot can
   be held. One input is fully eligible and worth less than q. Send it whole. Split the other
   into the remaining payment and one change note containing any held amount.

The [planner](../../bench/provenance/model.py) constructs both cases. This result also works
with **indefinite** checks if mature value is always zero. The same per-note cap still applies.
The proof depends on **owner-bound change**. A sender must prove that every held amount remains labeled under the
same spending authority, even after re-randomization. Calling a recipient “change” cannot be
sufficient. This is assumed by the model and remains a cryptographic design requirement. Also
test how much recipients learn from splitting payments and whether the same authority can be
proven without publishing a persistent identifier.

Larger K does not automatically inherit this guarantee. For K = 3 let each input contain two
distinct eligible one-unit lots and a held lot of u128 maximum minus two, with all labels distinct.
Paying four needs two recipient notes for four labels and two owner notes for the held value.

### How many notes accumulate?

Synthetic example with ten **distinct** one-unit receipts per day, 60 days, no spending, no flags,
prompt finalization, snapshot after day 59 arrivals. These are ideal repacking lower bounds. They
exclude the transactions needed to reach them. “Separate” means one note per active label plus a
separate mature note if needed. Mixed notes can carry both kinds of value.

| Review window | Active labels | Mature units | Separate | Mixed K=1 | Mixed K=2 | Mixed K=4 |
|---|---:|---:|---:|---:|---:|---:|
| Indefinite | 600 | 0 | 600 | 600 | 300 | 150 |
| 30 days | 300 | 300 | 301 | 300 | 150 | 75 |
| 7 days | 70 | 530 | 71 | 70 | 35 | 18 |
| 1 day | 10 | 590 | 11 | 10 | 5 | 3 |

An unrestricted note can hold all 600 units, but must retain the active information somewhere.
Even K=2 with seven days leaves at least 35 notes. Receiving many payments and spending a large
fraction of them quickly still requires batching. A merchant may prefer holding final funds apart
from provisional receipts, even at the cost of an extra note. These examples do not select W.

## Can recursive proofs remove the cap?

The [original Privacy Pools paper](https://v1.privacypools.com/whitepaper.pdf#page=6) discusses
committing to the union of source IDs. That supports an all-or-nothing membership question.
[Privacy Pools v2](https://docs.privacypools.com/protocol/circuits/transact) instead supports
multi-input spends with separate single-label outputs and conservation per label. Its
[ASP root](https://docs.privacypools.com/introduction/threat-model) must be current. An update can
invalidate a proof in flight. Its [public exit](https://docs.privacypools.com/operations/ragequit)
reveals information and preserves an escape route for the current holder.

A recursive proof can attest that two parent histories were valid and the new commitment was
formed correctly. If every state transition is already verified by the pool, induction gives this
invariant without requiring each recipient to re-prove the history. Recursion is useful for
optional disclosures or batching a variable amount of work. A valid proof at epoch 10 says
nothing about a new flag at epoch 11. [Derecho, §7](https://opencryptology.org/2023/273/versions/20260428T172000Z.pdf#page=12)
explicitly discusses why refreshing old proofs after selective removal conflicts with unlinkability.

**An indefinite experiment worth testing** would commit each note to a blinded authenticated
map of opaque origin to amount. Each transfer would prove a complete partition of the input maps,
including collisions across inputs. The wallet would privately check against the current registry,
or prove it processed every authenticated update since a verified prior snapshot. A positive
intersection must yield precisely the affected amounts. A fresh proof of disjointness helps only
on the unaffected path. Test omission, rollback, offline catch-up and recovery from public encrypted
history after the sender disappears. Variable-size evidence also needs a delivery and padding plan.

[Dynamic accumulators](https://opencryptology.org/2020/777) support batch updates to membership and
non-membership witnesses. [Tas and Boneh](https://arxiv.org/abs/2307.04085) analyze the trade between update
data and local proof refresh for vector commitments. Neither supplies the private amount map on
its own. An [Ethereum Research proposal](https://ethresear.ch/t/tracing-bad-funds-through-shielded-pools/23624)
explores encrypted fractions, reset records and selective release of deposit keys. It moves some
state to history and introduces key-holder cooperation, rounding and disclosure risks. Treat it
as exploratory. Require a separate review of assumptions before using any construction with
Templar's post-quantum goals.

**Where can the information go?** Assume fixed public context, n distinct unit contributions
chosen freely from N deposits, and self-contained state that can answer the exact amount affected
by any single hypothetical flag. Two different subsets cannot share that state. Query a label
in their difference and the answers must differ. A fixed-length record therefore needs at least
`ceil(log2(binomial(N,n)))` bits. For N = 1,000,000, that is at least 184 bytes for 100 origins,
1,426 bytes for 1,000 or 10,099 bytes for 10,000. This is a bound on all accessible subset-dependent
information under these assumptions. The proof itself can be much smaller. Auxiliary encrypted history,
an online service, restricted queries or a different answer change the problem. A constant-size
digest alone gives the next owner no way to reconstruct arbitrary amounts.

## What Templar would have to prove

- **Value.** Commit to asset, owner, total and a canonical, sorted, unique list of positive lots.
  Mature value is total minus the lot sum. Range-check the remainder and use wide sums. For each
  active label the input amount equals the sum sent and returned under that label. For each held
  label the full amount returns to the same holder. Mature inputs plus positively finalized lots
  equal mature outputs plus the public exit. No duplicated leaves, new labels, deadline resets,
  negative balances or value in padding. If the two inputs have different holders, prove separate
  owner returns or disallow that combination. The model assumes one holder.
- **Control.** Today's [R0 input and output checks](../../bench/b2s/cairo/relation/src/spend.cairo#L41-L82)
  derive the input receiver from the spending secret and accept an output receiver from the witness.
  For a single-account prototype, test equality of the hidden receivers on real inputs and every
  output that carries held value. Use fresh note randomness. A [self-note encryption channel](../wallet-formats-spec.md#26-change-self-note-keys)
  alone cannot enforce this equality. Control of a spending key also cannot establish a legal identity
  or prevent someone sharing that key.
- **Freshness.** Bind chain, pool, asset context, rule version, policy epoch and authenticated
  roots into the statement. Pin a common effective epoch at settlement and reject stale decisions.
  The [tree's historical roots](../pool-v4-spec.md#8-the-tree-as-built) serve note membership.
  Copying that grace period for policy would delay revocation. Test root churn and missing seals.
  Mature money must remain independently spendable through an outage. A distinct public proof
  type for mature spends could expose payment status. Test one padded shape with common epochs.
- **Delivery.** The [wallet format](../wallet-formats-spec.md#64-plaintext-layout) has 140
  extension bytes that old readers ignore. Two 32-byte handles and two 16-byte amounts cost 96
  bytes, leaving 44 if times and decisions can be recovered elsewhere. Four lots cost 192 bytes.
  Use a new note type, commitment domain and verification route. Prove or independently validate
  that recovered data opens the commitment. A ciphertext digest alone does not guarantee delivery.
  Require restore from seed and authenticated history without payer cooperation.
- **Cost.** Both the [R0 relation](../../bench/b2s/cairo/relation/src/spend.cairo#L85-L145) and
  [pool binding](../../bench/b2s/pool/src/spend.cairo#L70-L97) fix two outputs. At today's
  [310 bytes per encrypted note](../wallet-formats-spec.md#6-encrypted-notes), three cost 930
  bytes versus 620 before any other data. Keeping the [four-note cap](../../bench/b2s/pool/src/open_note.cairo#L27-L28)
  leaves room for just one [open destination](../../bench/b2s/pool/src/pool_v4.cairo#L516-L519).
  The [recorded R0 baseline](../../bench/b2s/README.md#proving) leaves about 600 Blake
  compressions before its phone target. No new proving or gas cost has been measured here.

## Privacy and decision gates

**Keep payment requests private from the registry.** Publish common authenticated snapshots and deltas for
local scanning. Avoid per-label requests, individualized roots and account registration. One
provider that can selectively remove a label and observe who fails can learn about a payment.
Opaque handles only help if they cannot be matched to the public deposit by default. Recipients
and viewing-key holders who see the same handle can correlate it. A provider with the mapping
can link it to the deposit if they cooperate. Rotating handles requires a way to prove consistent
revocation without exposing the link. Treat this as an open privacy problem. Never grant a
service a wallet decryption key or require users to submit private history to refresh.

1. **Agree on the promise.** Ask accepting services how long they require recourse and whether
   they accept finality. Obtain incident detection lags, false positives and correction times.
   Compare how much value would already be final at each candidate W. Publish governance,
   provider independence, appeal deadlines and outage behavior. Validate with counsel.
2. **Measure wallet impact.** Replay representative private test workloads for merchants, payroll,
   occasional payments and high receipt rates. Compare hold-then-issue 2/2, K=1 and K=2 with 2/2
   and 2/3. Measure one-proof success, number of recipient notes, final funds available, retry
   rate, recovery bytes, peak memory, proving time and fees. Include delayed status and dust.
3. **Gate the proof prototype.** First demonstrate private snapshot access, late wallet recovery,
   correct separation and uninterrupted final spends. Review the relation and every funding and
   exit path independently. Exclude old verifier routes. If perpetual eligibility is mandatory,
   stop the maturity design and measure the growing-map alternative against single-label notes.

## Reproduce

From the repository root with Python 3.10 or later, no dependencies or network required.

```sh
python3 -I bench/provenance/model.py
python3 -I bench/provenance/check.py
```

The [tests](../../bench/provenance/check.py) compare the two-output solver against exhaustive
integer splits for 1,348 ordered, distinct-label input pairs and 11,240 requested amounts. Each
slot holds 0–2 units, each note has 0–1 mature units and K ranges from one to four. Equivalent
permutations within each note are collapsed. The owner-change planner is separately checked
on 2,401 ordered K=2 input pairs and all 8,330 payable amounts with each label absent, eligible
or held in one or two units. Additional cases cover overlapping labels, skew, cutoff timing,
unavailable decisions, invalid allocations, u128 limits and owner-only separation.
This is a small exact test domain. No measured user distribution is assumed.
