# Templar

Templar is a private token pool for Starknet. Users hold tokens as private **notes**. They pay
each other by pushing notes to reusable receiving addresses, recover everything from a seed, and
can use public DeFi without revealing which notes they spend. Spending is proved on the user's
device, so no operator, auditor or screening service ever sees private data.

Templar is derived from StarkWare's
[`starkware-libs/starknet-privacy`](https://github.com/starkware-libs/starknet-privacy) and stays
compatible with its adapter interface. It makes different choices about privacy boundaries and
proving ([below](#relation-to-starknet-privacy)).

> **Status: experimental.** Everything here runs locally, and nothing is deployed. Nothing has
> had an independent security audit. Do not use it with real value.

## What Templar offers

- **Private payments to Starknet addresses.** A recipient registers their account once. Payers
  then send private notes to its ordinary `0x…` address, and the recipient can be offline when
  they arrive. Receiving is not implemented yet.
- **Private spending.** A spend proves that its notes exist in the pool's commitment tree and
  belong to the spender, without revealing which notes. Nullifiers stop double spends. An
  in-pool transfer hides the amount, the asset and how many notes it really moves; every spend
  has the same public shape.
- **ERC20, ERC721 and ERC1155.** One pool holds fungible tokens and NFTs as private notes. NFTs
  are deposited by a safe transfer to the pool, with no approval, and can move privately or be
  locked in escrow.
- **Seed recovery and viewing.** A wallet rebuilds its notes from its seed plus public encrypted
  history. It can grant an *incoming* viewing key (sees received notes) or a *full* viewing key
  (also sees which are spent). Neither can spend.
- **DeFi composability.** Open notes route private funds through public contracts (swaps,
  vaults) and return the proceeds as private notes in the same transaction. They go through
  reviewed adapters that cap proceeds at fair value, so no outside value enters unscreened.
  Shadow accounts hold persistent positions under a pseudonym.
- **Rule-governed assets.** Policy notes hold funds that can only move into outcomes committed in
  advance, approved by an on-chain controller, with a guaranteed refund after a deadline. They
  cover escrow, vesting and conditional payments.
- **Screened deposits.** A deposit is admitted into the pool after sanctions screening and a
  short hold, which is longer for large deposits. Until then the depositor can take it back.
  Notes already in the pool are never delayed.
- **No auditor key.** There is no global auditor and no proving operator that sees private
  inputs. Users can share viewing keys voluntarily, for example to show an exchange where their
  funds came from.

## Note types

| Note | What it is | Spent by | Typical use |
|---|---|---|---|
| **Ordinary note** | A private claim on an amount of one asset (ERC20, ERC1155, or an ERC721 NFT), owned by a receiving key | The owner's spending key | Payments, change, withdrawals |
| **Open note** | A destination for the proceeds of an external call, funded in the same transaction; becomes an ordinary note | (becomes ordinary once funded) | Swaps and other DeFi, returned privately |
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
304-byte encrypted payload that its recipient decrypts.

The asset is an ERC20 address or a hash of an NFT's standard, contract and token id. It stays
private in the proof and is published only when value leaves the pool (a withdrawal or a DeFi
call). Every spend shows two nullifiers and two outputs: zero-value dummy notes fill in for a
single input or missing outputs. So an in-pool transfer, of any asset, hides among every note in
the pool. [Guide: assets & hidden transfers](docs/guide/src/pages/architecture/assets.mdx).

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
opening to an executor, go offline, and still refund from their seed alone. A reference escrow
controller is included in the specification. Policy notes are not implemented yet.
[Guide: policy notes](docs/guide/src/pages/architecture/policy-notes.mdx).

## How proving works

Every spend needs a zero-knowledge proof that Starknet can verify natively. The wallet proves the
whole spend on the user's device. No server takes part, and the witness never leaves the device.

```text
wallet (aimed at phones and browsers)                                       Starknet
─────────────────────────────────────                                       ────────
notes, keys, paths
     │
R0Statement: the spend rules run in a Cairo account
     │
virtual OS ─► small proof ─────────────────────────────────────────────────► native verify
                                                                               routing adapter:
                                                                               check the message
                                                                               pool V4: rebuild the
                                                                               binding, compare
```

The wallet runs the spend rules directly in a Cairo statement account, `R0Statement`. Notes are
hashed with Cairo's native Blake2s opcode, so there is no separate circuit to verify. The wallet
proves that execution on Starknet's small proof path, the way STRK20 wallets prove their
transactions. On chain, a routing adapter checks that the proof facts carry the account's message,
from the pinned account and class. Pool V4 then recomputes the binding from the transaction's own
data.

| Relation | Proves |
|---|---|
| **R0** | Ordinary spends: 1–2 inputs and 0–2 outputs, padded with dummies to two of each; one withdrawal; one private asset, published only on exit; plus an open-note intent and a shadow-account handle |
| **P1** | Policy-note settlement: one committed outcome of one policy note (not implemented yet) |

| Measured on a desktop (Outis prover) | Result |
|---|---|
| Largest trace component | 2¹⁸ rows, for every spend shape |
| Peak memory and time, 18 threads | 2.12 GiB, 5.2 s |
| Peak memory and time, 8 threads | 2.08 GiB, 6.7 s |
| A STRK20 transaction on the same prover | 2.11 GiB |

Status:
- R0 and pool V4 are implemented, in [`bench/b2s`](bench/b2s/README.md). 47 standalone checks run
  against an independent `hashlib` reference, and 204 pool tests pass. They cover every spend
  shape from deposit to spend, open notes, shadow accounts and NFT deposits.
- An independent Math Reviewer found no Critical, High or Medium issues.
- Post-quantum receiving is specified in [the wallet formats spec](docs/wallet-formats-spec.md).
  It covers root-derived keys, the registry, contacts, notes, recovery and viewing keys. A Python
  reference with 45 checks is in [`bench/wallet-formats`](bench/wallet-formats/README.md). Pool V4
  implements the registry, contact records, the 310-byte notes and the running accumulators, tested
  against that reference ([pool V4 spec](docs/pool-v4-spec.md)).
- Not done yet: policy notes, a client SDK, a run on a phone or in a browser, and a deployment.

## Repository map

| Path | What is there |
|---|---|
| [`bench/b2s/`](bench/b2s/README.md) | **The implementation**: the R0 relation and `R0Statement` in Cairo, pool V4 with its routing adapter, the Python reference and the standalone checks |
| [`bench/wallet-formats/`](bench/wallet-formats/README.md) | The wallet formats reference: post-quantum keys, registry, contacts and notes in Python, with checks and test vectors |
| [`docs/guide/`](docs/guide/README.md) | **Developer guide** (Vocs site): architecture, note types, receiving and recovery, privacy, status, code map |
| [`docs/zk-guide/`](docs/zk-guide/README.md) | ZK fundamentals course: fields to STARKs, with runnable checks |
| `docs/*-spec.md` | Specifications: [pool V4](docs/pool-v4-spec.md), [wallet formats](docs/wallet-formats-spec.md), [push payments](docs/push-payment-spec.md), [open notes](docs/open-note-spec.md), [policy notes](docs/policy-note-spec.md), [hidden assets and NFTs](docs/hidden-asset-spec.md) |
| [`docs/adr/`](docs/adr/README.md) | Architecture decision records |
| [`TODO.md`](TODO.md) | Current priorities and open items |

The other directories, including `sdk/`, `server/` and most of `bench/`, hold earlier
implementations and measurement records. Each has a README.

## Getting started

**Toolchain.** Scarb 2.18.0 and Starknet Foundry 0.63.0 (`.tool-versions`), and Python 3.

```bash
# The R0 relation against the independent hashlib reference
python3 -I bench/b2s/check.py

# Pool V4 and the routing adapter
cd bench/b2s/pool && snforge test

# Pool V4's warm-pool gas benchmarks
cd bench/b2s/pool && snforge test gas_b2s

# The wallet formats reference (needs the cryptography package)
python3 -I bench/wallet-formats/check.py

# Developer guide, locally
cd docs/guide && npm ci && npm run dev
```

How the proof was measured on the Outis prover is in
[`bench/b2s`](bench/b2s/README.md#proving).

## Relation to Starknet Privacy

| | Starknet Privacy (upstream) | Templar |
|---|---|---|
| Receiving | Registered viewing keys, sender/recipient channels | A registered post-quantum key per account and sender/recipient contacts; payer pushes encrypted notes |
| Note storage | Notes in a contract map, read during proving | Commitments in a depth-32 tree; private membership proofs |
| Assets | ERC20; encrypted notes hide their token | ERC20, ERC721 and ERC1155; in-pool transfers hide the asset and their note counts |
| Oversight | Auditor viewing-key path; deposit screening | Deposit screening before admission; no auditor key; voluntary viewing keys |
| Proving | User or proving service runs the client actions | The wallet proves the whole spend on its device; no service sees the witness |
| DeFi | Open notes, external invokes, `ComputeAndInvoke` / `privacy_compute` | Open notes and shadow accounts through the same adapter interface; no general `privacy_compute` |
| Governed assets | No equivalent | Policy notes with an on-chain controller and deadline refund |

The [comparison page](docs/guide/src/pages/comparison.mdx) in the guide goes into detail.

## Security and limitations

- **No audit.** The relation and the contracts have had an internal Math Reviewer pass
  ([`bench/b2s`](bench/b2s/README.md#review)), not an external audit.
- **Device-side proofs** carry the spend's witness in the Cairo trace the wallet proves. Its
  privacy in the proof that leaves the device rests on StarkWare's recursion blinding, as it does
  for a STRK20 transaction proved locally.
- **Wallet keys.** The wallet formats spec defines how keys come from the wallet's root secret.
  No wallet implements it yet, and the keys in the tests are fixtures.
- **Not yet run on target devices.** The proof has been measured on a desktop only.
- **Public metadata:** submission, gas funding, RPC access and timing can still correlate
  activity. An open note makes funding private; it does not make the swap itself private.
- **Operator trust:** pool owners can change verifiers and allowlists behind a timelock. The
  deposit list provider decides admission; a pending deposit can always be refunded to its
  sender.

## License

Derived code in `bench/` is Apache-2.0, from `starkware-libs/starknet-privacy`.
