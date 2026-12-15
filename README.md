# Templar

Templar is a private payment protocol for people and software agents on Starknet.
**Any Starknet wallet can integrate the pool.** Once recipients register their
existing Starknet address, you can pay them even while they're offline. Your
wallet holds funds as private **notes** and proves payments on your device.

- **Post-quantum note delivery.** Someone could record encrypted payments
  today and try to decrypt them with a future quantum computer. To protect
  against that risk, the [wallet design](docs/wallet-formats-spec.md) combines
  X-Wing (ML-KEM-768 and X25519) with HQC-1. The post-quantum goal covers
  note delivery and excludes account signatures and Starknet storage proofs.
- **Private budgets for agents.** Give an agent a spending cap and an expiry
  without sharing your wallet's spending key. The [account session](#agent-payments)
  limits calls and fees. The pool enforces the budget across private payments.
- **Screening without an auditor key.** A pool can limit deposits and review
  funds without giving reviewers a key to read your payment history. You choose
  what to disclose and whether to count [funds still under review](#screening-and-privacy)
  as payment.

> **Experimental.** The protocol has not been externally audited. Use test assets only.

[Wallet integration](#wallet-integration) · [Implementation status](#implementation-status) ·
[Proofs and Lean checks](docs/f1-native.md) ·
[Proving measurements](#desktop-proving-measurements) · [Roadmap](TODO.md#next-milestones)

## How Templar compares

All four designs allow payments within the pool. They differ in how a payer
reaches a recipient and when a new deposit can fund a payment.

| Protocol | Receiving a payment | Deposit review and disclosure |
|---|---|---|
| **Templar** | Register a Starknet address once. The payer opens an encrypted contact for post-quantum note delivery. | In [provisional mode](docs/provisional.md), admitted funds can move privately during review. Each deposit has a deadline for flags. There is no global viewing key. |
| **STRK20** | Recipients also [register a Starknet account](https://strk20.starknet.io/docs/sdk/register). Payers use [ECDH channels](https://strk20.starknet.io/docs/channels-and-subchannels). | The pool [checks a screening signature](https://strk20.starknet.io/docs/compliance) on every deposit. Registration encrypts the user's viewing key for an auditor who can recover it on lawful request. |
| **Privacy Pools v2** | Pay an EVM address. A new recipient can [register and claim via a link](https://0xbow.io/blog/privacy-pools-v2-is-live). | Private spending requires [approval of the deposit label](https://docs.privacypools.com/protocol/asp/attestation-flow) by an Association Set Provider. The provider can [revoke approval](https://0xbow.io/blog/privacy-pools-v2-is-live). There is no global viewing key. |
| **RAILGUN** | A private [`0zk` address](https://docs.railgun.org/wiki/learn/wallets-and-keys) encodes public spending and viewing keys. Users can share a viewing key. | [Private Proofs of Innocence](https://docs.railgun.org/wiki/assurance/private-proofs-of-innocence) are optional and separate from the core contracts. During standby, supporting wallets allow only a return to the original shielding address. |

For example, suppose you receive **80 final units and 20 still under review**
in one Templar payment. If the reviewer flags the pending deposit in time,
you can still withdraw the 80. The other 20 stay with you and cannot move to
another holder. If the cutoff passes without a flag, those 20 still need
explicit approval before withdrawal.

## Wallet integration

The pool requires no particular wallet or account implementation. To support
private payments, a wallet implements the [wallet formats](docs/wallet-formats-spec.md)
for key derivation, registration, encrypted delivery and recovery. It also
needs to track notes and [generate spend proofs](#how-proving-works). The
[reference code and test vectors](bench/wallet-formats/README.md) let wallet
developers check compatibility.

## Agent payments

Suppose you give a purchasing agent a budget of 100 units until Friday.
After it pays 60, it can spend at most 40 more, even from a different note.
If two payments use the same starting balance, only the first can settle.
You can revoke the grant and recover unspent funds without the agent's help.

The pool checks the agent account named in the grant. The account decides
which signers can act for it. For example, the [Outis 0.6.0 integration](bench/b2s/f2/README.md)
restricts a session key to calling `agent_pay`. The pool verifies a
proof of each debit without publishing the cap, remaining balance or payment
amount. The accounts, grant ID and expiry are public, so observers can link
payments under the same grant. The agent can choose any payee, including itself.
Fund the grant only with final notes whose review labels have been removed.

## What Templar offers

The following capabilities describe standard Pool V4. The [screened modes](#screening-and-privacy)
use separate single-token pools with narrower features.

- **Private payments to Starknet addresses.** A recipient registers their account once. Payers
  then send private notes to its ordinary `0x…` address, and the recipient can be offline when
  they arrive.
- **Private spending.** A spend proves that its notes exist in the pool's commitment tree and
  belong to the spender, without revealing which notes. Nullifiers stop double spends. An
  ordinary in-pool transfer hides the amount, asset and real note counts. Two same-asset notes
  from separate deposits can become one spendable note and a zero-value dummy.
- **ERC20, ERC721 and ERC1155.** One pool holds fungible tokens and NFTs as private notes. NFTs
  are deposited by a safe transfer to the pool, with no approval, and can move privately or be
  locked in escrow.
- **Seed recovery and viewing.** A wallet rebuilds its notes from its seed plus public encrypted
  history. An *incoming* viewing key reveals external receipts. A *full* viewing key also
  reveals change and ordinary spent status. Neither can spend. Copies cannot be revoked.
- **DeFi composability.** Open notes route private funds through public contracts (swaps,
  vaults) and return the proceeds as notes in the same transaction. The operation and funding
  amounts are public. Shadow accounts hold persistent positions under a pseudonym.
- **Rule-governed assets.** Policy notes restrict funds to outcomes committed in advance.
  After the deadline, the committed refund can settle without the controller's approval. They
  cover escrow, vesting and conditional payments.
- **Voluntary disclosure.** The [wallet reference](bench/wallet-formats/README.md#disclosing-one-output)
  can reveal one output's asset and amount without sharing an account viewing key. This alone
  cannot establish who paid whom or the origin of merged funds.

## Screening and privacy

A new pool selects one mode at initialization. Each credits an accepted deposit
immediately. Both screened modes support one ERC20 and disable NFTs and external calls.

| Mode | Admission | What happens after a deposit |
|---|---|---|
| Standard V4 | No screening | Ordinary notes can move and exit immediately. |
| [Admission only](docs/deposit-spigot.md) | Expiring approval and shared funding limits | Review releases capacity. It cannot freeze an issued note. |
| [Provisional funds (F1)](docs/provisional.md) | Same limits and approvals | Pending amounts can move privately with their original deadlines. Only final value can exit. |

**The deposit spigot** counts gross funding across addresses. The request that
crosses an ordinary limit already needs a second endorsement. Hard hourly, daily
and unresolved limits still apply. Splitting deposits across addresses does not
reset these counters.

**Limited retroactive exclusion** follows the amount from each deposit through
splits and merges. A reviewer can flag that amount through its cutoff, inclusive.
The flagged amount then stays with its current holders. A flag does not
restrict other deposits in the same note. The window is set per pool. **Time alone never finalizes funds.** An
unflagged deposit needs a positive decision after its cutoff. A reviewer outage
can leave it restricted indefinitely.

The reference wallet credits final value by default. A recipient can set a
maximum pending amount per invoice and a maximum time to each cutoff. This policy
controls what they count as payment, even if someone sends unsolicited notes.
Recipients can link pending portions to public deposits. Reviewers receive no
decryption key.

[ADR-0031](docs/adr/0031-screening-and-mergeable-notes.md) describes admission at entry.
[ADR-0028](docs/adr/0028-deposit-admission-and-screening.md) proposes a separate pending deposit path.

## Note types

| Note | What it is | Spent by | Typical use |
|---|---|---|---|
| **Ordinary note** | A private claim on an amount of one asset (ERC20, ERC1155, or an ERC721 NFT), owned by a receiving key | The owner's spending key | Payments, change, withdrawals |
| **Open note** | A destination for the proceeds of an external call, funded in the same transaction; becomes an ordinary note | (becomes ordinary once funded) | Swaps and other DeFi, returned privately |
| **Provisional note (F1 pool only)** | A final balance and up to two labeled portions from deposits under review | The owner's spending key, subject to the current decisions | Private transfers during review and partial withdrawals of final value |
| **Policy note** | A note spent with a per-note *capability*, only into one of up to four outcomes committed at creation | Anyone holding the capability, only as the policy allows | Escrow, vesting tranches, conditional payments, arbitration |

**Ordinary notes.** Every note is a leaf in a depth-32 append-only commitment tree:

```text
receiver   = H(OWNER, H(AUTH, sk) ‖ H(NK, sk))       // the owner's receiving identity
inner      = H(INNER, receiver ‖ rho)                // rho: fresh randomness
commitment = H(NOTE, chain ‖ pool ‖ asset ‖ amount ‖ inner)
nullifier  = H(NF, nk ‖ commitment ‖ leaf position)
```

`H` is BLAKE2s-256 (RFC 7693). Each domain sits in the personalisation field, and the tree level
in the salt. `AUTH`, `NK` and `NF` run in keyed mode, with the secret as the key. Digests keep all
256 bits.

A spend proves membership of its inputs under a known root, derives their nullifiers, and
creates outputs whose values balance the inputs, as exact integers. Each output carries a
310-byte encrypted payload that its recipient decrypts.

The asset is an ERC20 address or a hash of an NFT's standard, contract and token id. It stays
private in an ordinary transfer. Deposits, withdrawals and DeFi calls expose the asset.
Every R0 spend shows two nullifiers and two ordinary outputs. Zero-value dummy notes fill in for a
single input or missing outputs. Public timing and amounts can still correlate transactions.
[Guide: assets & hidden transfers](docs/guide/src/pages/architecture/assets.mdx).

**Open notes.** The spend's proof binds an *execution intent*: the adapter, the exact call, the
input budget, an expiry and each destination's owner and minimum amount. The pool pays the budget
and calls the adapter. It then pulls the proceeds, checks its actual balance increase, and
appends each funded note, with its commitment computed on chain from the real amount. Adapters
use upstream's interface (`privacy_invoke` returning `OpenNoteDeposit`), so upstream's Ekubo and
Vesu anonymizers work unchanged.

*Shadow accounts* reuse upstream's shadow-account anonymizer. The spender proves a pseudonymous
identity handle that only they can produce, and the anonymizer runs calls through an account
keyed by it. That account can hold a lending position or an LP share across transactions.
[Guide: open notes](docs/guide/src/pages/architecture/open-notes.mdx).

**Policy notes.** A policy note's receiver commits to a capability and a *policy*: a controller
contract (with its class hash pinned), a deadline, and up to four outcomes. An outcome is a fixed
set of outputs and a withdrawal, or a split whose amount is chosen at settlement. Settlement
proves one committed outcome. Before the deadline the controller must approve it; after the
deadline only the refund settles, with no controller involved. The depositor can hand the note's
opening to an executor, go offline, and still refund from their seed alone. Pool V4 implements
[P1 settlement and a reference escrow](docs/policy-note-b2s-spec.md).
[Guide: policy notes](docs/guide/src/pages/architecture/policy-notes.mdx).

## How proving works

The wallet runs a Cairo statement account locally and proves its execution.
Private note data stays on the device. Starknet receives a proof and the public
inputs needed to settle the payment.

```text
wallet (aimed at phones and browsers)                                       Starknet
─────────────────────────────────────                                       ────────
notes, keys, paths
     │
R0Statement / P1Statement / F1Statement / F2Statement
     │
virtual OS ─► small proof ─────────────────────────────────────────────────► native verify
                                                                               routing adapter:
                                                                               check the message
                                                                               pool V4: rebuild the
                                                                               binding, compare
```

Notes are hashed with Cairo's native Blake2s opcode, so there is no separate circuit to verify. The wallet
proves that execution on Starknet's small proof path, the way STRK20 wallets prove their
transactions. On chain, a routing adapter checks that the proof facts carry the account's message,
from the pinned account and class. Pool V4 then recomputes the binding from the transaction's own
data.

| Relation | Proves |
|---|---|
| **R0** | Ordinary spends with two input and two output slots, optional withdrawal, open-note intent and shadow-account handle |
| **P1** | Settlement of one committed outcome of a policy note |
| **F1** | Two input slots and three outputs, origin and deadline preservation, decision checks, same-owner retention of restricted value and final-only withdrawals |
| **F2** | One grant note, a payment and exact change. Agent payments prove the private budget update. Controller recovery preserves the budget. |

### Desktop proving measurements

On 13 December 2026 we ran a recorded Outis STRK20 payment and a synthetic F1
payment through the same Outis prover on an Intel Core i9-10980XE. Each result
is the median of three fresh processes using 16 CPU threads.

| Desktop measurement | STRK20 payment | Templar F1 payment |
|---|---:|---:|
| Proof time, default x86-64 | 10.52 s | 10.37 s |
| Proof time, optimized for this CPU | 6.18 s | 5.73 s |
| Peak process memory, optimized | 2.30 GiB | 2.27 GiB |

The optimized F1 proof took 7.3% less time than STRK20 on these fixtures. The timer starts
with a prepared virtual OS execution and stops before verification. It excludes
wallet preparation, network requests, submission and confirmation. Browser and
phone performance remain unmeasured for Templar. See the [comparison and raw
results](docs/reviews/f1-payment-benchmark.md) and [earlier R0 measurements](bench/b2s/README.md#proving).

## Implementation status

- The [agent extension](bench/b2s/f2/README.md) runs in a separate local copy
  of the provisional pool. Seven native proofs verified against one synthetic
  block. Nine targeted tests covered the pool and Outis 0.6.0, including a
  session-signed payment. Network submission and wallet integration remain open.
- [Pool V4 and the Cairo statements](bench/b2s/README.md) run locally. The pool
  suite covers 311 cases across ordinary, policy, admission and provisional flows.
  Live settlement for standard V4 remains pending.
- The [offline checks](docs/reviews/f1-qualification.md) verified four synthetic
  F1 proofs per compiler profile. Selected equations from the Sierra 1.10 build
  matched the Lean definitions. On both profiles Cairo and Lean agreed on 53
  accepts and 79 rejections. An additional 9,344 synthetic spends agreed on the
  newer profile.
- The [F1 storage and routing proofs](docs/reviews/f1-storage-routing.md)
  connect the pinned adapter's checks to the statement witness and show how
  both tree storage modes preserve settlement state. The result assumes
  genuine proof facts, correct execution and local hash binding.
- The [F1 lifetime proof](docs/reviews/f1-lifetime.md) links deposit grants,
  reviews, live notes and withdrawals in one Lean model. It proves that live
  claims equal the reserve and that a flag preserves each holder's share.
  Approval releases deposit capacity once. A later spend converts approved
  value.
- The [F1 entry-point checks](docs/reviews/f1-correspondence.md) connect
  Pool V4's grant, deposit and review logic to that proof. Lean checks
  acceptance, rejection and the resulting logical storage. Both compiler
  profiles replay 50 attempts in each storage mode, including a failed
  token pull and a successful retry. The proof relies on the source
  translation and covers selected compiled operations.
- The [wallet reference](bench/wallet-formats/README.md) covers key derivation,
  contacts, encrypted delivery and [recovery from seed and chain history](docs/reviews/f1-sepolia.md).
  The [V4 contracts](docs/pool-v4-spec.md)
  implement registration, contact records, 310-byte notes and history accumulators.
- [Next milestones](TODO.md#next-milestones) include verifying event history
  and checkpoints, authenticating wallet recovery, calibrating
  review capacity and measuring payments in Outis on browsers and Android.

## Repository map

| Path | What is there |
|---|---|
| [`bench/b2s/`](bench/b2s/README.md) | R0, P1, F1 and F2 Cairo statements, Pool V4, routing adapter, checks and measured results |
| [`formal/lean/`](formal/lean/README.md) | Lean models, extracted Sierra equations and proofs of the modeled rules |
| [`bench/provenance/`](bench/provenance/README.md) | Experiments on deposit limits, review windows and merging funds |
| [`bench/wallet-formats/`](bench/wallet-formats/README.md) | The wallet formats reference: post-quantum keys, registry, contacts and notes in Python, with checks and test vectors |
| [`docs/guide/`](docs/guide/README.md) | **Developer guide** (Vocs site): architecture, note types, receiving and recovery, privacy, status, code map |
| [`docs/zk-guide/`](docs/zk-guide/README.md) | ZK fundamentals course: fields to STARKs, with runnable checks |
| `docs/*-spec.md` | Specifications: [pool V4](docs/pool-v4-spec.md), [wallet formats](docs/wallet-formats-spec.md), [push payments](docs/push-payment-spec.md), [open notes](docs/open-note-spec.md), [policy notes](docs/policy-note-spec.md), [hidden assets and NFTs](docs/hidden-asset-spec.md) |
| [`docs/adr/`](docs/adr/README.md) | Architecture decision records |
| [`TODO.md`](TODO.md) | Current priorities and open items |

The `sdk/` and `server/` directories document earlier implementations. The V4 proof
harness still uses the virtual OS runner from `server/os-runner/`.

## Getting started

**Toolchain.** Scarb 2.18.0 and Starknet Foundry 0.63.0 (`.tool-versions`), and Python 3.

```bash
# The R0 relation against the independent hashlib reference
python3 -I bench/b2s/check.py

# Pool V4 and the routing adapter
(cd bench/b2s/pool && snforge test)

# Pool V4's warm-pool gas benchmarks
(cd bench/b2s/pool && snforge test gas_b2s)

# The wallet formats reference (needs the cryptography package)
python3 -I bench/wallet-formats/check.py

# Provisional payments (requires the pinned Lean toolchain)
(cd formal/lean && lake build && lake test)
python3 -I -B bench/b2s/check_f1.py
python3 -I -B bench/wallet-formats/check_provisional.py

# Developer guide, locally
(cd docs/guide && npm ci && npm run dev)
```

See the [F1 verification instructions](docs/f1-native.md) for the pinned toolchains,
Sierra checks and offline verification of the saved proofs.

## Relation to Starknet Privacy

Templar derives from StarkWare's [Starknet Privacy](https://github.com/starkware-libs/starknet-privacy)
and keeps its adapter interface for open notes and shadow accounts. The
[source comparison](docs/guide/src/pages/comparison.mdx) covers the upstream
implementation behind STRK20. The [protocol comparison](#how-templar-compares)
above covers payment delivery and screening.

| Area | Starknet Privacy (upstream) | Templar's standard pool |
|---|---|---|
| Note storage | The prover reads notes from a contract map. | The wallet proves membership in a depth-32 commitment tree. |
| Assets | ERC20. One transaction can move several tokens. | ERC20, ERC721 and ERC1155. Each ordinary spend moves one private asset. |
| Proving | Users can run their own prover or use a proving service. | The wallet generates a proof locally without uploading private inputs. |
| DeFi | Open notes, external calls and general `privacy_compute`. | Open notes and shadow accounts through compatible adapters. General `privacy_compute` is outside the design. |

## Security and limitations

- **No audit.** The relation and the contracts have had an internal Math Reviewer pass
  ([`bench/b2s`](bench/b2s/README.md#review)), not an external audit.
- **Device-side proofs** carry the spend's witness in the Cairo trace the wallet proves. Its
  privacy in the proof that leaves the device rests on StarkWare's recursion blinding, as it does
  for a STRK20 transaction proved locally.
- **Wallet keys.** Wallets derive Templar keys from a root secret independent of
  account signatures. The reference tests use fixture keys.
- **Device coverage.** Phone and browser runs remain pending.
- **Public metadata.** Submission, gas funding, RPC access and timing can still correlate
  activity. An open note hides which inputs funded the swap. Its proceeds are public.
- **Operator trust.** Standard V4 allows timelocked verifier, route and shadow-class
  changes. Provisional mode fixes its verifier and adapter route at initialization.
  Screening quality, reviewer availability and the initial configuration remain
  trust assumptions.

## License

Derived code in `bench/` is Apache-2.0, from `starkware-libs/starknet-privacy`.
