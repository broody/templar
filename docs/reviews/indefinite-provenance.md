# What a recipient learns when a deposit can be flagged forever

Research · 2026-12-13 · [Experiment](../../bench/provenance/check_indefinite.py) · [Prior study](mergeable-provenance-research.md)

**Keep Pool V4 unchanged.** In the simulation a holder can recover the exact split of a
merged payment after the payer disappears. The recovered labels also let holders match
receipts. Even a system that perfectly hid the split until a flag would disclose a link
when the only newly flagged public deposit accounts for a drop in spendable value.

The first decision is whether a payment can ever be final. Prefer
[admission before funding](../adr/0031-screening-and-mergeable-notes.md) if entry
evidence suffices. If an actual deposit must be observed first, compare
[holding it before issuance](../adr/0028-deposit-admission-and-screening.md).
If indefinite exclusion is essential, decide which disclosures to accept
[before building a circuit](#decision). No proposal here is approved.

## What privacy can mean

A flag restricts future transfers of the surviving amount inside the pool. It neither
locates holders nor undoes settled payments. Consider one fungible asset, one owner
per spend, one payee, divisible integer amounts, no fees or exits, and an honest payer
unless stated otherwise. The registry is authoritative for decisions. No operator can
decrypt wallet history. A curious holder can save everything, inspect the prover inputs
and run wallet logic offline, even on a spent receipt.

**After a flag.** Bob has one unspent receipt worth 400. Only deposit B changes status.
With complete data, no other balance change and no outage, the amount from B is

```text
available before − available after = 400 − 350 = 50
```

Even a wallet that hides the balance field must let Bob find a payable amount.
With exact, locally testable payment feasibility on this single receipt he can recover
the limit. If the announcement names B, he learns the public origin of 50. If it names
only an opaque handle, he learns exposure to that event. A provider with the mapping
can complete the link. Several simultaneous flags may reveal only a sum to a holder
with aggregate results. A holder who can test each published update separately may
still separate them. Batching alone gives no such guarantee.

**Before a flag.** Demand that holders cannot distinguish histories with the same
public funding, times, payment sizes and allowed status changes, apart from what their
own dealings already tell them. Even the ability to consolidate can reveal overlap.

### Two histories with identical balances

Deposit 100 each from A, B, C and D. Split each into two 50s privately, then pair
the pieces in four payments at the same respective times and with the same padded
shape in both histories. Each letter below is one 50. B alone is flagged later.

| Receipt | History 1 | History 2 | Available before → after, both histories |
|---|---|---|---|
| Bob | AB | AB | 100 → 50 |
| Carol | AB | BC | 100 → 50 |
| Dave | CD | AD | 100 → 100 |
| Eve | CD | CD | 100 → 100 |

- **Compare labels.** Bob and Dave can intersect their opaque handle sets. They
  share none in history 1 and one in history 2. They need no deposit mapping.
- **Try consolidation.** Put the first two receipts under one spending authority,
  for example two sales to the same merchant. Before the flag, can the holder put
  all 200 in one note with at most two distinct origins (`K=2`)? Yes in history 1
  (100 A and 100 B), impossible in history 2 (50 A, 100 B and 50 C). The local
  planner returns one versus two recipient notes. Public padding cannot hide this
  from the planner. Two separate owners cannot simply spend each other's notes.
  This test applies when exact packing by distinct origin is available to one holder.
  Charging capacity per piece even when labels coincide removes this particular test.
- **Try a different flag.** In both histories Carol loses 50 under the real B flag.
  An earlier hypothetical flag on A alone would cost her 50 versus zero. A provider
  able to generate such tests privately and a cooperating holder can distinguish
  the histories without settling a transaction. Checking a root on chain prevents
  stale settlement. It cannot stop local experiments with readable handles or
  privately generated test keys. This last result depends on access to that test.

These examples rule out specific interfaces. Other private update designs remain
an open question. [Derecho §7](https://opencryptology.org/2023/273/versions/20260428T172000Z.pdf#page=12)
describes the analogous collusion problem for selective removal from an allowlist.
Exact amounts here give a stronger signal than a yes/no outcome.

## Restore after the payer goes offline

Use the [accounting model](../../bench/provenance/model.py) with `window=None`.
Alice deposits 350 A on day 0 and 250 B on day 1. She merges on day 2, pays Bob
400 on day 3, keeps 200 and goes offline. In the second run Bob recovers the
payment and sends Carol 75 A and 25 B on day 4. Carol can be offline throughout.
B is flagged on day 10. On day 11 each holder starts again with only their seed
and public history. Days refer to the model's policy clock.

| Alice's payment | Bob pays Carol | Alice free / held | Bob free / held | Carol free / held | Total free / held |
|---|---:|---:|---:|---:|---:|
| 350 A + 50 B | 0 | 0 / 200 | 350 / 50 | — | 350 / 250 |
| 150 A + 250 B | 0 | 200 / 0 | 150 / 250 | — | 350 / 250 |
| 350 A + 50 B | 100 | 0 / 200 | 275 / 25 | 75 / 25 | 350 / 250 |
| 150 A + 250 B | 100 | 200 / 0 | 75 / 225 | 75 / 25 | 350 / 250 |

The payment fixes the allocation. A record saying only “400, origins A and B,
both eligible” fits both rows without the second hop. No decoder of just that
record and the same flag can return both right answers. After the hop Bob must
count only his change. His old receipt can still tell him what he forwarded.

**Piece sizes can give away the deposit before a flag.** If A and B are the only
possible sources, the total of 400 already puts B's contribution between 50 and
250. A piece of 350 identifies A and exhausts it, so the 50 must be B. For 150 and
250, either assignment fits the public deposit sizes. Knowing the payer's selection
rule could narrow that further. The equal-sized histories above control for this
effect. In the replay Bob can forward without a mapping. He takes 75 from the
piece of 350 or 150 and 25 from the other piece, using its handle as received.

### What the experiment verifies

Run from the repository root with Python 3.10+ and the wallet reference's
`cryptography` dependency. The original accounting suite needs only Python.

```sh
python3 -I bench/provenance/check.py
python3 -I bench/provenance/check_indefinite.py
```

1. The [new replay](../../bench/provenance/check_indefinite.py) uses the existing
   [wallet reference](../../bench/wallet-formats/README.md) to register accounts,
   authenticate contacts, encrypt notes and publish simulated deposits, nullifiers,
   change and payments. For this test only, the encrypted extension carries up to
   two 32-byte handles with 16-byte amounts. The rest is zero. No sender database
   or provider query is used to restore.
2. Each fresh scan derives the Outis root from a 16-byte test seed, checks the
   simulated pool's event history against its trusted snapshot, recovers contact
   and change keys, and filters spent leaves. The test reopens the surviving
   ciphertext since the ordinary scanner ignores extensions. It checks the note
   opening, slot encoding and sum. Dropping the last spend's nullifiers makes
   the scan incomplete.
3. Separately, the integer model supplies the policy table. It validates each
   allocation, plans a payment of every available unit and checks that every
   held unit remains in change. The tests reproduce the two histories, stale
   policy, outage and seven-day cases. They assume the owner controls change.
   They generate no Cairo proof and verify no network or registry signatures.

**Delivery and truth are separate.** A test holds receiver, randomness, asset and
amount constant and substitutes the other 400 allocation. The plaintext changes.
The [ordinary V4 commitment](../../bench/wallet-formats/reference/notes.py) stays
identical. The delivery digest binds the chosen ciphertext to the transaction,
but [R0](../../bench/b2s/cairo/relation/src/spend.cairo) never checks its split.
An honest sender can deliver the bytes today in a simulation. A dishonest sender
could choose a false split at creation. A future design needs a new, enforced note
type and a recipient check that recovered data opens its committed allocation.
An unreadable or inconsistent output must never count as a paid invoice. Guaranteeing
delivery even against a malicious payer would require additional work.

## Four ways to carry the allocation

The following are proposed message flows. Only the stable-handle case has a
seed replay. All four need a public, authenticated policy history independent of
the note tree. Wallets download common ranges and verify a finalized snapshot or
a complete sequence of updates locally. No wallet sends a handle, path, note,
viewing key or payment request to the policy provider.

### 1. Stable opaque labels

- **At entry** a provider assigns a unique random handle to each funded deposit,
  retains the mapping and authenticates a common table of handles and statuses.
  The deposit must bind that exact handle and funded amount. Publishing a handle
  beside its deposit or adding it alone to the table at that time reveals the
  mapping. Even granting a perfectly shuffled batch with hidden correspondence,
  the equality test above works.
- **At payment** Alice encrypts `[(hA,350),(hB,50)]` or `[(hA,150),(hB,250)]` to Bob.
  Bob recovers the list from history and forwards `[(hA,75),(hB,25)]` to Carol.
  Each keeps a separately encrypted residual. The provider publishes the new
  status of `hB`. Restored holders find matches locally and rebuild status paths.
- **At the next spend** the proof opens every lot, sums equal labels across inputs
  and enforces exact conservation per label. To transfer any amount it proves
  current eligibility for that label. It returns all held amounts to the same
  hidden spending authority. Alice knows her split. Bob and Carol can compare
  handles indefinitely. A cooperating provider can map even unflagged receipts.
  Anyone with a viewing key that opens these payloads gets the same handles.

This is the simplest accounting baseline. It fails the pre-flag comparison.

### 2. Fresh commitments and private updates

Giving Bob a fresh commitment plus its opening to the stable handle recreates
case 1. A Merkle index or a reusable path can be an identifier too. Giving Bob
only a blinded commitment and yesterday's membership proof leaves him unable to
decide which amount to hold when a public update names B.

Consider a stronger **hypothetical** interface to see what would close that gap.

1. Admission binds a unique hidden origin to a token. The provider retains a
   per-origin test secret. A holder can randomize a token again without knowing
   the origin. No holder can derive a matching test from public admission data.
2. Alice encrypts a fresh token and exact amount for each piece to Bob. For
   the 350/50 split he gets two tokens, keeps pieces worth 275 and 25, and
   independently randomizes the 75 and 25 sent to Carol. For 150/250 he keeps
   75 and 225. The proof checks that each input piece partitions exactly into
   children of the same hidden origin. Never combine unknown pieces by equality.
3. To flag B the provider publishes an authenticated test for B in the common
   log, verifiably tied to that admission. Bob and Carol recover tokens from
   encrypted history and replay **all** effective tests locally. Their B pieces
   match independently. A spend proves complete coverage of the current log,
   correct test results and owner retention of matches. A single positive test
   cannot certify the other pieces.

This could avoid direct equality for two recipients before a flag if even repeated
randomizations are unlinkable. It still exposes the amounts and number of pieces
to each holder. Repeated splitting can create many pieces of the same origin.
The provider can test a cooperating recipient's tokens before any public flag.
Past recipients can recheck old receipts after release. Preventing private tests
would need an additional trust or cryptographic assumption about who can produce
them. A rule in wallet software is insufficient.

[Universal re-encryption](https://crypto.stanford.edu/~pgolle/papers/univrenc.pdf)
illustrates randomization without knowing a public key. Its ElGamal example is
outside Templar's post-quantum goals. It supplies no Templar proof of unique
matching, resistance to malicious token construction, or private release control.
[Common witness updates](https://opencryptology.org/2020/777) illustrate a different
part of the problem under bilinear-group assumptions. Neither is an approved primitive.

### 3. Recursive proof and committed amount map

Alice commits to a blinded map with two entries. She sends Bob the map entries,
opening data and any proof needed to establish that map's validity at the payment
epoch, all recoverable from encrypted history. A side channel to Alice would fail
the offline test. Bob constructs a new map for Carol containing 75 and 25 and a
separate one for his residual. Each new root uses fresh blinding.

The provider publishes current status updates. Bob restores the map and checks
its opening. The next proof verifies the prior state, partitions **all** entries
including shared origins, and refreshes eligibility against the current root.
A proof of no intersection can help an unaffected holder. A positive intersection
still needs the exact allocation. If every transition is already enforced by the
pool, validity follows by induction. Recursion could batch work.

If the keys are readable stable handles, recipients and the provider retain case 1's
matching powers. If the keys are hidden tokens, the refresh and comparison problems
of case 2 return. A root and historical proof alone provide no recovery algorithm
for a lost map. Omitting a required encrypted chunk must halt acceptance until it
can be recovered. Variable chunk counts can reveal how fragmented a payment is.

### 4. A final decision after a finite window

For the seven-day comparison, the provider binds A to cutoff day 7 and B to day 8.
A payment never resets these dates. Until finality Alice and Bob send the same
lots as in case 1, with authenticated original deadlines available on restore.
The provider seals one immutable decision per origin covering flags effective
**through** its cutoff. At spend time the proof checks each seal before retiring
the label into freely mergeable value. Provisional transfers still need current
eligibility. A missing seal keeps that amount unavailable after cutoff.

With two positive seals, day 10's B flag restricts **zero**. Bob can spend 400,
or 300 after paying Carol, who can spend 100. Alice can spend 200 in both cases.
If B never gets a seal, the held amounts match the indefinite table, now because
evidence is missing. A flag effective on day 8 counts even if the seal arrives
late. New outputs can forget finalized labels. Old recipients and the provider
can still compare retained copies. Hold before issuance if nobody needs to
transfer provisional value.

## Settlement and failure cases

Every proposed spend must bind the chain, pool, asset context, rule version,
consumed leaves, nullifiers, committed allocations and output deliveries. Prove
private membership of the consumed leaves under an accepted note root. For any
transfer subject to review, bind the policy epoch and root and enforce both at
settlement. Never apply the grace period for old note roots to policy roots.
Use a common schedule with an explicit expiry so a stalled registry cannot make
the last approval valid forever. A fully finalized payment must be independent
of live approvals. Keep the public proof shape independent of held status.

| Event | What must happen |
|---|---|
| Day 9 proof to pay 400 arrives on day 11 | Reject the old policy even if note membership is still valid. Rebuild under the new root and reduce or cancel the payment. The test compares whole tables and epochs as a stand-in for that check. |
| Update omitted or old table relabeled with the current epoch | Reject the incomplete or inconsistent view. Resume from a verified checkpoint or full snapshot. Silence cannot establish eligibility. |
| Only B's evidence missing | With an independently valid current proof for A, pay A and keep all of B with the owner. If completeness is required for every piece, as in a full log scan, restore that log first. |
| Provider offline | A complete current decision can be served by mirrors while valid. Once no current decision exists, all indefinite amounts are unavailable under this policy. Already finalized value must remain usable without a live provider. |
| Provider and relayer cooperate | A relayer may associate retries, timing, network identity and submissions with policy changes. A common root and padded spend alone give them no receipt contents. Selective changes plus observable failures can narrow the set of affected users. Avoid shared identifiers, per-note downloads and status-specific public failures. |
| Provider and recipient cooperate | Stable handles or private tests can identify funding deposits for that recipient's receipts. This need not reveal other holders. Neither a provider quorum nor a short proof eliminates the information learned by the holder. |

Indefinite mode has **no exit rule in the model**. Before any such experiment,
require that an exit retire exact amounts from currently approved lots, prove their
sum equals the public withdrawal and conserve all remaining lots including held
change. A later flag cannot recall withdrawn units. A mature-only exit would trap
everyone in indefinite mode. Keep DeFi, NFT, policy-note and other external paths
outside this experiment.

## Costs and missing measurements

The [year-long replay](provenance-wallet-year.md) compares wallet activity, retries
and encrypted bytes across 400 synthetic runs. It counts modeled spends only.

Let `n` count entries in a note, `N` admissions, `u` changed entries since sync
and `F` all effective flag tests. These are illustrative encodings and direct
algorithms. No new proof or gas figure has been measured.

| Variant | Recipient data beyond the ordinary opening | Public history | Update traffic and local work | Continuing trust |
|---|---|---|---|---|
| Stable | 48 bytes per lot | Encrypted slots, common table of N handles, authenticated roots | Full table on restore or u changes from a verified copy, rebuild local paths | Provider knows mapping, controls eligibility |
| Fresh | n × (16 bytes + token size), plus any witness data | Encrypted pieces, admissions, all F releases | Download missing releases. Direct restore tests n × F pairs per note | Custody and release of test secrets |
| Recursive | 48n bytes for a flat stable map, plus blinding, openings and any carried proof | Recoverable padded encrypted maps or chunks plus policy history | Restore all required chunks, process changes and partition entries. A direct scan visits all n | Provider and durable data availability |
| Finite | 48 bytes per unresolved lot if cutoffs come from history | Admissions, updates, permanent seals and old encrypted receipts | Catch up through each cutoff and obtain its seal. Finalized outputs need no updates | Provider until a final decision, potentially forever if withheld |

**Proof bytes.** The [recorded R0 transfer](../../bench/b2s/results/summary.json)
used 230,224 proof bytes. This is a baseline only. Settlement proof sizes for all
four variants and any additional recursive evidence are unknown. Measure them
separately from encrypted data and public updates. The [phone target](../../bench/b2s/README.md#proving)
leaves roughly 600 Blake compressions in that baseline.

**Delivery bytes.** Two stable lots use 96 of the [140 extension bytes](../wallet-formats-spec.md#64-plaintext-layout).
That leaves 44 for everything else. Two fresh tokens could use at most 54 bytes
each with no other fields. Three padded 310-byte deliveries cost 930 bytes versus
620 for two. At 1,000 origins the flat map alone takes 48,000 bytes.

**Information that must survive.** With fixed public context, n distinct unit
contributors chosen from N and the ability to answer every hypothetical singleton
flag exactly, two distinct subsets cannot have the same recoverable state. A flag
in their difference separates them. For N = 1,000,000 and n = 1,000 the
[lower bound](mergeable-provenance-research.md#can-recursive-proofs-remove-the-cap)
is 1,426 bytes across accessible subset-dependent information. It does not bound
proof size. A service, encrypted auxiliary history or restricted access to flag
tests changes the premise. [Tas and Boneh](https://arxiv.org/abs/2307.04085)
study the trade between update data and local witness refresh. Neither resource
substitutes for the missing amounts.

## Decision

**Stop before a provenance circuit.** None of the four variants meets the full
combination of indefinite named flags, exact separation, offline recovery and
origin privacy even from cooperating recipients and the provider.

1. The smallest unavoidable concession for a **single named flag** is to allow
   the holder to infer the affected origin and amount on an isolated live receipt.
   The examples with locally reusable tests also expose saved receipts. Accepting
   this disclosure alone does not solve pre-flag privacy.
2. If indefinite checks outweigh pre-flag unlinkability, explicitly accept equality
   between receipts and provider-assisted identification. Only then consider the
   stable two-lot baseline with three padded outputs and owner-bound change.
   It also requires accepting the risk of a pool-wide provider outage.
3. If pre-flag unlinkability is essential, require a worked demonstration of
   offline refresh without stable identifiers, private provider probes or
   origin-dependent packing decisions. Include a post-quantum assumption review
   and a bound on fragment growth. Otherwise choose a point of finality and
   accept that later flags cannot follow finalized funds.

Ask accepting services whether they need entry evidence, a decision by a cutoff,
or perpetual recourse. Record that policy separately. Any new proof design
requires independent math review before implementation and again afterward.
