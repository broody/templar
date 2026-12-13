# ADR-0031: Screen public deposits and keep private notes mergeable

- Status: Proposed for discussion. The [local spigot pilot](../deposit-spigot.md) tests a subset of this proposal. Standard V4 initialization remains ungated.
- Date: 2026-12-12
- Deciders: Pending
- Keeps [ADR-0002](0002-remove-mandatory-auditor.md). If accepted, would supersede
  [ADR-0003](0003-remove-onchain-screening.md) and replace the pending-deposit proposal in
  [ADR-0028](0028-deposit-admission-and-screening.md) for a new deployment.

## Decision proposed

Check a short-lived authorization for **each public deposit before taking funds**. Keep
one common set of ordinary notes. After entry, owners can combine, pay and withdraw without
permission from the screening provider. Give users a way to disclose one output at a time.
No party, including a quorum, gets a key that can decrypt other people's histories.

An observer could check that each external credit met the pool's admission rule **at entry**.
They would still have to trust the screeners' decisions. A later designation cannot selectively
recall a deposit's descendants. If a partner requires ongoing checks on every original deposit,
this design cannot make that promise.

## Can Privacy Pools v2 combine notes?

Yes, with a distinction that matters for payments. Take two notes of the same asset worth 350
and 250. Ignore fees. A label identifies the original deposit lineage.

| Operation | Privacy Pools v2 | Templar R0 |
|---|---|---|
| Spend both notes in one transaction | Yes, with current association proofs | Yes, with both openings and paths |
| Consolidate two notes from the same label into 600 | Allowed by the circuit | Allowed, no label needed |
| Pay 600 from **different** labels | The recipient gets separate portions, e.g. 350 A and 250 B | One 600 note and a dummy |
| One origin is flagged later | That label can lose private spend eligibility | The provider cannot disable the merged note |

0xbow's [transact circuit](https://docs.privacypools.com/protocol/circuits/transact) has
1–5 inputs and 1–5 outputs. It checks [each input label against an association root](https://github.com/0xbow-io/privacy-pools-v2-monorepo/blob/61fac03acd1fc306164ddc234f7fac4147d04493/packages/circuits/circuits/templates/Transact.circom#L208-L224).
[ValueConservation](https://github.com/0xbow-io/privacy-pools-v2-monorepo/blob/61fac03acd1fc306164ddc234f7fac4147d04493/packages/circuits/circuits/templates/helpers/ValueConservation.circom#L76-L160)
requires each output to inherit an input label and limits total output per label to its
input value. A single 600 A would exceed 350 A. The SDK's recipient and change pair per
label is a separate convention. A label alone need not reveal the original depositor to a
recipient. The [ASP](https://docs.privacypools.com/concepts/asp-attestation) has the mapping.
After [revocation](https://0xbow.io/blog/privacy-pools-v2-is-live), the **current owner**
can still [exit publicly](https://docs.privacypools.com/operations/ragequit), revealing the
label, commitment and owner. This differs from refunding an unadmitted deposit to its funder.

Templar's [R0](../../bench/b2s/cairo/relation/src/spend.cairo#L85-L119) balances one asset
across both inputs. Its padded public shape hides the number of real inputs and outputs on
ordinary internal transfers. The [one-output test](../../bench/b2s/pool/src/tests/test_e2e.cairo)
makes two deposit calls from one test account, merges 350 and 250, then withdraws 600 from the
merged leaf alone. It uses the real relation and pool with synthetic payloads and injected
proof facts. Run `cd bench/b2s/pool && snforge test e2e_shape_one_out`.

## Where to enforce the rule

**Start a fresh pool with an empty tree.** Never confer admission status on existing leaves.
Limit new funding in the first pilot to direct deposits of reviewed ERC20s. Keep ordinary
payments, withdrawals and policy settlement. V4 supports more funding routes today.

| Value path in [Pool V4](../../bench/b2s/pool/src/pool_v4.cairo) | Today | Proposed pilot |
|---|---|---|
| `deposit` | Pulls tokens, updates `held` and publishes immediately | Authorize before the pull, including deposits to a policy receiver |
| ERC721 and ERC1155 hooks | Publish immediately | Disable until token behavior and the real funding party (`from`, distinct from operator and token contract) are covered |
| `apply_spend_with_invoke` | `INVOKE` excludes shadow classes. `COMPUTE` requires one. Exact proceeds and minimums are checked | Disable both. Amount checks alone cannot attest the origin of external proceeds |
| Ordinary R0 and P1 settlement | Consume existing value under their respective rules | Keep transfer, change, withdrawal and existing policy refunds independent of the screener |
| Bridges, wrappers, unsolicited token transfers | An immediate caller can be an intermediary | Exclude pooled funding intermediaries until source attribution is defined. Never credit unaccounted surplus |

**Deposit flow**

1. The wallet creates the note locally. A provider evaluates the public funding account,
   asset, amount and available public history against a published policy. Send only the public
   terms and binding digests, never a viewing key, note opening, recipient contact or spend
   witness. Even refused or abandoned requests can expose intent and network metadata.
2. Providers attest to the same canonical request. Bind purpose and version, chain, pool,
   active policy epoch, actual funding caller, token, exact amount, note commitment, delivery
   digest, one-use nonce and bounded validity interval. Use common epochs and expiry buckets
   to limit fingerprints. A signature authorizes admission only. The funder still initiates
   the transfer.
3. Under the pool lock, recompute the terms from the call, check freshness, signer set, nonce
   and per-asset limits. Consume the authorization once, call `pull_exact`, update accounting
   and publish the existing note. All effects revert together. On refusal or timeout, funds
   stay with the user. Never attach a signer, epoch or risk class to a private descendant.
4. Publish versioned policies, signer changes, issuance totals, error rates where measurable
   and an appeal process. Keep a verifiable record of accepted authorizations. Avoid a public
   list of rejected users. Set retention and reporting rules per operator with counsel.

**Why before custody?** [ADR-0028](0028-deposit-admission-and-screening.md) buys time to
observe an actual funding transaction. It also introduces custody questions, a queue, refunds
and a [sixth authenticated wallet stream](../pool-v4-spec.md#13-open-questions). A pre-check
avoids that state. It cannot bind the precise fungible inventory or detect all new incidents
between screening and settlement. A short validity window reduces that gap. Waiting before
issuance is weaker than holding an actual deposit. If post-funding review is required, revisit
ADR-0028 with counsel before enabling that route. Do not promise unconditional refunds.

**DeFi extension.** Review each route separately. Require a pinned address and implementation,
an explicit funding source and accounting for all destinations together. A fair-value ceiling
bounds proceeds but cannot identify their source. A shadow account can receive unrelated
funds. Leave a route disabled until any external contribution is independently admitted or
the route can establish closed accounting. Preserve the existing spend path for ordinary users.

## What an exchange could check without a user key

Suppose the exchange receives 600 after a private merge. It can verify the public withdrawal
to its address and check a **pool-wide** statement without asking the user to identify either
deposit. An independent monitor would pin the deployment, genesis state, verifier routes and
allowed policies, then replay finalized public history. Every credit must be either an
authorized external deposit or the result of a verified, value-conserving spend. Reconcile
each asset's recorded holdings with deposits and payouts, keeping unsolicited transfers
separate. Publish coverage through a specific finalized block, including gaps and policy changes.

This works only if the exchange accepts **every** policy and verifier in that history. If a
signer quorum was compromised or an earlier policy was weaker, the monitor must report that
gap for the pool. Rotating a key cannot certify previously admitted funds. No one can infer
that a given exit avoided the affected deposits. This is the main cost of dispensing with
lineage tracking. Validate partner acceptance of that limitation before building the gate.

## Who can say no, and who can see what?

- **Admission.** A provider can refuse deposits or approve them incorrectly. A candidate
  production policy is two of three independent attestations over identical terms. That
  tolerates one outage, exposes requests to multiple parties and still permits collusion.
  Measure refusal rates, latency and shared data dependencies before choosing a quorum.
  Stale or unavailable providers stop new admission only. An appeal needs no wallet history.
  Separate operators for policy, transaction submission and data access.
- **Governance.** The current owner can replace verifiers and change routes behind timelocks
  ([V4 §9](../pool-v4-spec.md)). That power can affect existing spenders. For a durable
  guarantee, freeze audited spend rules and verifier routes per deployment, allow voluntary
  migration, and confine emergency controls to new entry. Freezing also limits bug fixes.
  Plan incident response before freezing. A valid exit still depends on the token, chain,
  proof system and access to history.
- **Wallet.** Keep proving and scanning local. Fetch authenticated history in common ranges.
  Separate deposit requests from proof submission, support independent relayers and document
  the address exposure of direct submission. No per-note status queries, session identifiers
  shared across services or silent key exports. Warn about unique amounts, immediate exits,
  identifiable NFTs and repeated shadow handles. Fixed shape cannot hide these correlations.
- **Regulated endpoints.** A service can apply its own customer and public destination checks
  and request specific evidence privately. A relayer declining service is a service decision.
  Pool V4 permits other submitters, so this cannot be described as pool-wide recipient
  screening. A protocol without escrow cannot produce private histories on demand.

## Disclose the smallest useful fact

STRK20 separates [deposit checks](https://github.com/starkware-libs/starknet-privacy/blob/11664fbc19c92457b8b08219a2c0276fa8c187d6/packages/privacy/src/privacy.cairo#L858-L943)
from [registration escrow](https://github.com/starkware-libs/starknet-privacy/blob/11664fbc19c92457b8b08219a2c0276fa8c187d6/packages/privacy/src/privacy.cairo#L331-L356).
Each account has a distinct viewing key encrypted to a common auditor. Its
[stated policy](https://strk20.starknet.io/docs/compliance) limits disclosure to scoped
requests. Threshold custody changes who must cooperate. It retains the recovery capability.
Templar should keep both escrow ciphertexts and mandatory tracing handles out of the protocol.

| Request | Minimum evidence | Limit |
|---|---|---|
| Did this public withdrawal settle? | Independently checked transaction, pool, asset, amount and destination | Does not identify the private spender |
| What value was committed at this leaf? | [Reference output disclosure](../../bench/wallet-formats/README.md#disclosing-one-output) | Transferable and links to a public event. No identity, delivery, ownership, spent status or provenance |
| Who paid this invoice? | Future challenge-bound proof of payment tied to the invoice, verifier and relevant authority | Separate design and review needed. A copied registry entry or value disclosure is insufficient |
| Monitor an account | Explicitly consented [incoming or full viewing key](../wallet-formats-spec.md#8-viewing-keys) | Copies are irrevocable. Full view can expose ordinary spend timing and change. Neither reconstructs all payees or the origin of merged funds |

[Privacy Pools receipts](https://docs.privacypools.com/concepts/selective-disclosure) and
[Zcash's draft ZIP 311](https://zips.z.cash/zip-0311) motivate narrow disclosure. Templar's
reference reveals only the asset, value, leaf locator and `INNER(receiver, rho)`. Verifiers
must independently authenticate that leaf. Never send a viewing key as the default response.

## Alternatives and decision tests

- **Current eligibility of each deposit is mandatory.** Compare v2-style separate notes
  with [tracking the amounts from distinct deposits inside a merged note](../reviews/mergeable-provenance-research.md).
  Rechecking just the inputs at merge time loses later revocation. A finite review window
  only works if services accept permanent finality after a positive cutoff decision.
- **Different institutions need different source sets.** Explore
  [Derecho](https://eprint.iacr.org/2023/273.pdf) for recursive disclosures and
  [RAILGUN](https://docs.railgun.org/wiki/assurance/private-proofs-of-innocence) for optional
  proofs outside core contracts. A merged output would need evidence covering both input
  histories under a compatible policy. Benchmark proof delivery, recovery after seed restore,
  missing evidence at one hop, list changes and mobile cost. Historical proofs do not become
  current automatically. Avoid this dependency on ordinary payments.
- **Before implementation**, ask potential accepting services whether they need admission
  evidence, specific payment evidence or current ancestry. Ask counsel to map responsibilities
  for the wallet, relayers, admission operators, governance and exchanges by jurisdiction.
  [FinCEN §4.5.1](https://www.fincen.gov/system/files/2019-05/FinCEN%20Guidance%20CVC%20FINAL%20508.pdf#page=19)
  distinguishes software supply and transmission services. [OFAC FAQ 646](https://ofac.treasury.gov/faqs/646)
  limits returns of property that a US person must block. For EU service providers, review
  [AMLR Articles 79 and 90](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A32024R1624),
  generally applicable from 10 July 2027. These questions require legal advice for the actual deployment.
- **Before enabling entry**, specify canonical encodings, policy and signer rotation, caps,
  evidence availability and supported tokens. Obtain independent protocol and math review.
  Test wrong context or terms, stale and repeated approvals, duplicate signers, rollback on
  failed token transfer, closed alternative funding paths and custody accounting. With providers
  offline and the epoch changed, repeat the merge and withdrawal test and settle a P1 refund.
  Verify public records can reconstruct the admission rule in effect for every external credit.
  Qualify local proof privacy, metadata leakage and independent exits, then audit externally.
