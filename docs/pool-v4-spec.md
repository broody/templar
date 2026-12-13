# Pool V4: the Blake2s pool with post-quantum delivery

Status: **draft, revision 3.** This is TODO A3, under
[ADR-0029](adr/0029-blake2s-notes-proven-on-the-device.md) and
[ADR-0030](adr/0030-post-quantum-delivery-and-root-derived-keys.md) (both proposed).
- Revision 1 had a Math Reviewer and a protocol review on 2026-12-11. Both gave CONDITIONAL GO,
  with no Critical or High finding. The [review record](reviews/pool-v4-adr-0030-review.md) lists
  every finding and what changed.
- Revision 2 applied those fixes and the owner's decisions of 2026-12-11. The pool no longer
  refuses a `receiver` registered elsewhere (§7.1). It stores checkpoints of every accumulator
  (§7.5). It specifies the routing adapter (§9.4).
- Revision 3 applies both reviewers' delta check of revision 2 (CONDITIONAL GO from each). Every
  checkpoint is now triggered by the event's own position (§7.5), and route admission is
  specified (§9.5).
- **B1 is built and reviewed** in `bench/b2s` (2026-12-11), as §11 lists. The code follows this
  spec's names, field orders and formulas with no deviation. Where a §12 test had to adapt to
  snforge or Starknet limits, §12 says how.
- **B2 is experimental.** Section 5.4 describes the P1 settlement path. Section 11.1 lists its
  changes. The [implementation notes](../bench/b2s/README.md) cover the local checks and review.
- **Optional single-token pilots.** The [deposit spigot](deposit-spigot.md) and
  [provisional payments](provisional.md) supplements describe the alternative initializers.
  Deployment and live proof routing remain pending.

This spec has two layers:
- **As built.** Pool V4 and its routing adapter as they stand in [`bench/b2s/pool`](../bench/b2s/pool),
  after phase 1. Each rule cites the file it comes from.
- **Added by B1.** The changes that post-quantum delivery needs, from
  [the wallet formats spec](wallet-formats-spec.md): the recipient registry, contact records,
  the 310-byte note payload, five running accumulators and their checkpoints. Section 11 lists
  them as one change set, and section 12 lists the tests B1 must add.

Out of scope:
- **The R0 relation and `R0Statement`.** They are specified in
  [`bench/b2s/README.md`](../bench/b2s/README.md) and don't change. The relation sees only
  delivery digests, never the bytes behind them.
- **The P1 relation and wallet.** The policy relation and wallet formats are specified in
  [policy-note-b2s-spec.md](policy-note-b2s-spec.md). Section 5.4 covers their pool interface.
- **Deposit admission and screening** ([ADR-0028](adr/0028-deposit-admission-and-screening.md)).
  This document describes the default `initialize` path. The [spigot supplement](deposit-spigot.md)
  specifies the experimental `initialize_gated` path. It leaves all five wallet streams unchanged.
- **Provisional funds.** The [F1 supplement](provisional.md) covers `initialize_provisional`,
  its separate note format, decision history and exclusive spend route.
- **The M31 pool V3.** It stays deployed on Sepolia, and [pool-v3-spec.md](pool-v3-spec.md)
  remains its record.

## 1. Code map

| File | What it holds |
|---|---|
| `pool_v4.cairo` | `PoolV4`: deposits, spends, executions, governance, events and views |
| `spend.cairo` | The `Spend` struct, the delivery digest and the spend binding |
| `open_note.cairo` | Execution intents, open-note destinations and shadow identity commitments |
| `policy.cairo` | The P1 settlement statement, its binding and controller authorization |
| `policy_escrow.cairo` | The immutable reference escrow controller |
| `assets.cairo` | Asset standards and NFT asset identifiers |
| `tree.cairo` | The depth-32 Blake2s tree and its root window |
| `digest.cairo` | Digest encoding and the note commitment |
| `routing_adapter.cairo` | Routing adapters for the pool's R0 and P1 verifier slots |

All paths are under `bench/b2s/pool/src/`.

## 2. Conventions

- **Digests.** Every Blake2s digest (a root, nullifier, commitment, `inner`, `receiver` or
  identity handle) travels as two felts. The low `u128` half comes first, then the high half.
  Each half must be below `2^128`. The pool stores digests as `u256`. This is the formats spec's
  `digest_to_felts` (§1.3).
- **Byte payloads.** Note ciphertexts, registry keys and contact records travel as 31-byte
  big-endian words, as the formats spec's `bytes_to_felts` packs them (§1.3). Every full word
  must be below `2^248`. A shorter final word has its own bound.
- **Poseidon** means Starknet's `poseidon_hash_span` over felts. Tags such as `'TMPL_REG_V1'` are
  Cairo short strings.

## 3. Storage and events

The storage variables and events that wallets read are part of the wallet interface:
- a storage slot's address comes from its variable's name and key;
- an event's selector comes from its name, and its keys and data come from its fields.

Renaming a variable or an event, or reordering an event's fields, breaks every wallet.

### 3.1 As built

| Variable | Type | Purpose | Wallets prove it |
|---|---|---|---|
| `owner`, `pending_owner` | `ContractAddress` | Two-step ownership | |
| `verifiers` | `Map<felt252, ContractAddress>` | The R0 and P1 verifiers (kinds `'R0'` and `'P1'`) | |
| `pending_values`, `pending_etas` | `Map<felt252, …>` | Timelocked proposals | |
| `expiry_window`, `quantum`, `timelock` | `u64` | `E`, `Q` and `T` | |
| `nullifiers` | `Map<u256, bool>` | Spent nullifiers | |
| `delivery_digests` | `Map<u64, felt252>` | Each leaf's delivery digest | |
| `shadow_classes` | `Map<ClassHash, bool>` | Allowed shadow-account classes | |
| `locked` | `bool` | Reentrancy lock | |
| `assets` | `Map<felt252, AssetInfo>` | Registered NFT assets | |
| `contract_standard` | `Map<ContractAddress, u16>` | Each token contract's standard | |
| `held` | `Map<felt252, u256>` | The pool's balance of each asset | |
| `tree_count` | `u64` | Number of leaves | Yes |
| `tree_root` | `u256` | Current root (two slots) | Yes |
| `store_nodes`, `nodes`, `frontier`, `superseded_at`, `root_window` | | Tree internals (`tree.cairo`) | |

The tree's variables come from `tree_v4_component`, embedded with `#[substorage(v0)]`, so they
keep their own names at the contract's top level.

The formats spec calls two of these by other names:
- its `leaf_count` is `tree_count`;
- its `merkle_root` is `tree_root`.

### 3.2 Added by B1

| Variable | Type | Purpose | Wallets prove it |
|---|---|---|---|
| `registry_commitments` | `Map<ContractAddress, felt252>` | Each registered address's entry commitment. Zero means unregistered. | Yes |
| `registration_contact_counts` | `Map<ContractAddress, u64>` | `contact_count` when the address registered | Yes, for account index 0 |
| `contact_count` | `u64` | Number of contact records | Yes |
| `nullifier_count`, `open_funded_count`, `asset_count` | `u64` | Number of events in each of those streams | Yes |
| `contact_accumulator`, `note_accumulator`, `nullifier_accumulator`, `open_funded_accumulator`, `asset_accumulator` | `felt252` | Running hashes of the five event streams (§7.3) | Yes |
| `checkpoint_values` | `Map<(felt252, u64), felt252>` | An accumulator's value at each checkpoint (§7.5) | Yes |
| `checkpoint_blocks` | `Map<(felt252, u64), u64>` | The block in which each checkpoint was written | Yes |

All of them start at zero. No entry point decreases a count, rewrites an accumulator out of
turn, or changes a registry entry or a checkpoint. That includes the owner's entry points.

### 3.3 Storage addresses

Starknet derives a storage address from the variable's name and its keys:
- a plain variable is at `sn_keccak(name)`;
- a map entry is at `pedersen(sn_keccak(name), key)`, with one Pedersen step per key felt, in
  order;
- a `u256` key contributes its low half, then its high half;
- the result is reduced into the storage address range;
- a `u256` value takes two consecutive slots, low half first.

B1 must confirm each rule against the compiled contract. It publishes, in a vectors file:
- the address of each plain variable that wallets prove;
- the base address of each provable map, with the addresses of sample keys (including a
  two-felt key for `checkpoint_values`);
- the selector, keys and data layout of every event in §3.4.

Wallets derive map addresses with this derivation and check it against the published vectors.

### 3.4 Events

As built, unchanged: `NotePublished { index, commitment, digest, ciphertext }`,
`Deposited`, `Withdrawn`, `ShadowClassSet`, `VerifierChanged`, `Proposed`, `Cancelled`,
`OwnershipTransferStarted`, `OwnershipTransferred`, and the tree's events.

Changed or added by B1:

```text
NullifierSpent      { position: u64, nullifier: u256 }
OpenNoteFunded      { position: u64, note_id: felt252, index: u64, token: ContractAddress, amount: u128 }
AssetRegistered     { position: u64, asset: felt252, standard: u16, contract: ContractAddress, id: u256 }
RecipientRegistered { #[key] address: ContractAddress, contact_count: u64, commitment: felt252,
                      receiver: u256, pk_kem: Span<felt252> }
ContactPublished    { contact_index: u64, record: Span<felt252> }
```

B2 adds `PolicySettled`:

```text
PolicySettled { nullifier: felt252, controller: ContractAddress, handle: felt252,
                policy_id: felt252, outcome: u8, x: u128, first_index: u64,
                by_controller: bool }
```

Its nullifier and policy identifier are the Poseidon keys defined in §5.4. `first_index` is the
leaf count before the settlement. It is the first published note's index if the settlement
publishes a note. It does not designate a leaf for a withdrawal-only settlement. Indexers read
the event from the pool's address only.

- `position` is the event's 0-based place in its own stream. Notes and contacts already carry
  theirs (`index` and `contact_index`).
- `address` is a key, so a payer can fetch one entry by address with `starknet_getEvents`.
- `RecipientRegistered` has 117 data felts and `ContactPublished` 186, both under Starknet's
  300-felt event data limit. snforge 0.63 enforces that limit (an event with 301 data felts
  stops the run), and B1's tests pass under it. The target Starknet version's own constants are
  still to check before deployment.

## 4. Deposits (as built)

### 4.1 ERC20

`deposit(token, amount, inner, ciphertext)`:
1. Takes the initialization gate and the reentrancy lock (§9.1).
2. Requires a nonzero `token`, a nonzero `amount` and a nonzero canonical `inner` (2 felts).
3. Refuses a `token` registered as an NFT asset, and records the contract as ERC20.
4. Computes the delivery digest of `ciphertext` (§6).
5. Pulls `amount` from the caller and checks the exact balance change on both sides (F17).
6. Adds `amount` to `held`.
7. Appends the note `cm = NOTE(chain, pool, token, amount, inner)` and emits `NotePublished` and
   `Deposited`.

### 4.2 ERC721 and ERC1155

The pool receives NFTs by safe transfer, with no approval. The hooks `on_erc721_received` and
`on_erc1155_received` take `data = inner (2 felts) ‖ ciphertext (10 felts)`, 12 felts in all.
- The first deposit of a token id registers its asset identifier
  `Poseidon('TEMPLAR_ASSET_V1', standard, contract, id.low, id.high)` and emits
  `AssetRegistered`. Registration requires that the identifier is below `2^251`, that no contract
  is deployed at it, and that the token contract answers SRC5 for its standard.
- A repeat deposit of a registered token id emits no `AssetRegistered`.
- An ERC721 deposit requires that the pool now owns the token and held none of it before.
- An ERC1155 deposit requires a nonzero `u128` amount and a pool balance that covers the new
  `held`.
- Batch ERC1155 deposits are refused.

## 5. Spends (as built)

### 5.1 Checks on every spend

`verify_spend` (in `pool_v4.cairo`) runs these checks for both R0 spend entry points:
1. The spend's chain is the transaction's chain, and its pool is this contract.
2. `valid_until` is nonzero, not in the past, a multiple of `Q`, and at most `E + Q` blocks
   ahead.
3. A withdrawal has a recipient exactly when it has an amount.
4. The asset is nonzero exactly when the spend exits the pool (a withdrawal or an intent), and
   it is below `2^251`.
5. The binding recomputes to the spend's `binding`:
   `Poseidon('TMR0_BIND_B2S', chain, pool, asset, root, nf0, nf1, cm0, d0, cm1, d1, recipient,
   amount, intent, identity, valid_until)`, with each digest as two felts. `d0` and `d1` are the
   outputs' delivery digests (§6).
6. The identity handle is canonical.
7. The R0 verifier accepts `[chain, pool, binding]`.
8. The root is valid (§8).
9. Each of the two nullifiers is nonzero and unspent. The pool marks each one spent and emits
   `NullifierSpent`, in input order. Two equal nullifiers fail on the second.

### 5.2 Ordinary spends

`apply_spend(spend, proof)` takes the gate and the lock, and requires a zero `intent` and an
inactive identity. After `verify_spend`, it appends both outputs and emits a `NotePublished` for
each. It then pays a withdrawal, if there is one, and emits `Withdrawn`.

### 5.3 Spends with an execution

`apply_spend_with_invoke(spend, intent, proof)` runs one external call and funds open notes from
its proceeds ([open-note-spec.md](open-note-spec.md)). The rules, from `pool_v4.cairo` and
`open_note.cairo`, are:
- The spend's `intent` is nonzero and equals
  `Poseidon('OPEN_EXEC_V1', chain, pool, asset, kind, adapter, nonce, budget recipient, budget
  amount, expiry, selector, |calldata|, calldata, |destinations|, destinations)`. Each
  destination contributes `note_id, token, minimum, inner_lo, inner_hi, delivery digest`.
- The intent's nonce is zero, it has at most 64 calldata felts, and it has 1 or 2 destinations.
  Each destination has a nonzero `note_id` (unique within the intent), a nonzero token, a nonzero
  minimum and a nonzero `inner`.
- The execution hasn't expired, and its adapter is nonzero and isn't the pool.
- `COMPUTE` requires an active identity and an adapter whose class is an allowed shadow class.
- `INVOKE` refuses an active identity, and refuses an adapter whose class is a shadow class (F18).
- The spent asset and every destination token are ERC20.
- The spend's two outputs and the funded notes come to at most 4 notes.
- The budget goes to the recipient the intent names, before the call.
- The pool calls `privacy_invoke` or `privacy_invoke_with_computation`. `COMPUTE` puts the
  identity commitment before the calldata. Each returned deposit must match its destination's
  `note_id` and token, with a nonzero amount at least the destination's minimum. The pool pulls
  each amount from the adapter with exact balance checks.
- The pool appends the spend's two outputs and then the funded notes, emitting `NotePublished`
  for each in leaf order. It then emits one `OpenNoteFunded` per funded note.

The nullifiers are marked and emitted before the external call. The notes are appended after it.

### 5.4 Policy spends (B2)

`apply_policy_spend(spend, data, ciphertexts, proof)` settles one P1 policy note. Its relation,
outcome rules and Blake2s encodings are in [policy-note-b2s-spec.md](policy-note-b2s-spec.md).
The pool takes the gate and lock before checking the settlement. The lock remains held across
the controller call, note publication and payout.

The statement's token is the asset identifier and is nonzero even when there is no withdrawal.
The chain must equal the transaction chain. The pool must be this contract. The token must be
below `2^251`. The root, nullifier, both commitments and policy identifier use the two-felt
digest encoding of §2. The public binding is:

```text
Poseidon('TMP1_BIND_B2S', chain, pool, token, root, nullifier, commitment0, commitment1,
         delivery0, delivery1, withdrawal_recipient, withdrawal_amount, controller,
         controller_class, handle, policy_id, deadline, not_before, index, kind, x, data_hash)
```

Each digest contributes its low half then its high half. Every other value contributes one
felt. This order matches the P1 relation. The pool checks the binding against the supplied
binding and asks the P1 verifier to accept `[chain, pool, binding]`. The root must be valid under
§8. The nullifier must be nonzero and unspent in the shared R0 and P1 nullifier map.

The call supplies exactly two ciphertext slots. An inactive commitment has an empty ciphertext
and zero delivery. An active commitment has a nonzero delivery equal to the digest of its
ten-word ciphertext. The controller data has at most 256 felts. `data_hash` must equal
`Poseidon(data)`. The outcome index is below 4. The kind is 1 for fixed or 2 for split. `x` is
zero exactly for a fixed outcome. A withdrawal has both a recipient and an amount or neither.

The current block must be at least `not_before`. At or before `deadline`, the controller address
must be nonzero and different from the pool. Its live class hash must equal the nonzero pinned
class. The pool calls `templar_apply_policy` with the authorization and `data`. A revert or a
response other than exactly `['TEMPLAR_POLICY_OK']` reverts the settlement. After `deadline`,
only index 0 is allowed and the pool does not call or inspect the controller. In either window,
index 0 must be fixed, have a first output and have no withdrawal.

The controller authorization is:

```text
['TEMPLAR_POLICY_V1', chain, pool, token, key(policy_id), handle, index, kind, x,
 key(nullifier), not_before, deadline, key_or_zero(commitment0), key_or_zero(commitment1),
 withdrawal_recipient, withdrawal_amount]
```

`key(d)` is `poseidon_hash_span([d.low, d.high])`. `key_or_zero` returns zero for an inactive commitment and
`key(d)` otherwise. Controllers authorize on the policy identifier, not the handle alone. They
must pin the index and any split amount or data they rely on.

The pool uses `spend_nullifier` for the nullifier and `append_notes` for the active outputs.
Those helpers fold the accumulators, advance counts, write due checkpoints and emit the existing
events in §7.4. The pool pays a withdrawal with `pay_out`, including the held-balance and
exact-transfer checks for the asset standard. It then emits `PolicySettled`. A settlement with
neither notes nor withdrawal fails. Any failure reverts the nullifier, controller state, notes,
accumulators and payout atomically.

The reference `PolicyEscrow` serves one immutable pool. The note's handle identifies the arbiter.
The arbiter approves index 0 or 1 once per `(arbiter, policy_id)`. The controller stores the
approval as index plus one, so an unset approval cannot match index 0. It accepts only its pool's
call, checks the authorization's tag, chain, pool and fixed kind, and consumes the matching
approval once. It relies on the policy identifier to bind the token. The deadline refund does
not need the escrow.

## 6. Note payloads

Every note on chain carries a ciphertext of exactly `PAYLOAD_LENGTH = 10` felts. Deposits,
spend outputs and open-note destinations all use the same length, so no kind of note stands out.

**As built.** The ciphertext is a 304-byte X25519 sealed box. `delivery_digest` (in
`spend.cairo`) is `Poseidon('CTRL_DELIVERY_V1', 304, w0, …, w9)`. Words 0 to 8 must be below
`2^248`, and word 9 below `2^200`.

**Changed by B1.** The ciphertext is the formats spec's 310-byte symmetric note (§6.1):
`tag (16 B) ‖ nonce (24 B) ‖ XChaCha20-Poly1305 output (270 B)`.
- `delivery_digest(words) = Poseidon('CTRL_DELIVERY_V1', 310, w0, …, w9)`.
- All ten words must be below `2^248`.
- `PAYLOAD_LENGTH` stays 10. The hook data stays 12 felts.
- The byte length in the hash keeps the new digests apart from the old 304-byte ones.

The pool never reads a ciphertext's bytes. It checks the length and the word bounds, hashes the
words into the binding (or the intent), and publishes them in `NotePublished`.

## 7. Post-quantum delivery (added by B1)

### 7.1 Registering a recipient

`register(receiver: Span<felt252>, pk_kem: Span<felt252>)` registers the caller's own address
(formats spec §3):
1. Takes the initialization gate and the reentrancy lock.
2. Requires a nonzero caller with no entry yet (`registry_commitments[caller] == 0`).
3. Requires a canonical, nonzero `receiver` (2 felts, each below `2^128`).
4. Requires `pk_kem` to have exactly 112 felts, words 0 to 110 below `2^248`, word 111 below
   `2^128`, and not all zero.
5. Computes the commitment:

   ```text
   registry_commitment = Poseidon('TMPL_REG_V1', caller, 3489,
                                  receiver_lo, receiver_hi, pk_kem_0, …, pk_kem_111)
   ```

6. Refuses a zero commitment.
7. Writes `registry_commitments[caller]` and `registration_contact_counts[caller] = contact_count`.
8. Emits `RecipientRegistered`.

**The pool doesn't refuse a `receiver` registered under another address** (decided 2026-12-11,
ADR-0030). Refusing it let anyone who saw a pending registration register its `receiver` first
and burn the owner's account index. Wallets still never register one account index under two of
their own addresses. Anyone can register a copy of a public entry under their own address, and
the copy gets its own address-bound commitment:
- an exact copy sends payments to the original owner, whose keys it holds;
- a copy that pairs someone's `receiver` with other keys sends payments that nobody can both
  find and spend, so it harms only payers who use it.

**Every Templar account registers before it pays** (decided 2026-12-11, ADR-0030), so the pool
sees payers' registrations too. The pool doesn't enforce this. It is the wallet rule that lets a
new device skip contact records from before the user joined (formats spec §7.1).

The pool can't check that `pk_kem` holds valid X-Wing and HQC-1 keys. That would cost far too
much on chain. Wallets validate the keys before registering and again before using them (formats
spec §3.3). A malformed entry only harms the address that registered it.

Entries are write-once. No entry point changes or deletes one, the owner's included, and the pool
has no upgrade path (§10). So a future quantum forger of an account's Stark key can't redirect
payments that the account has already registered for.

Only the account itself can register, because the pool uses `get_caller_address()`. A paymaster
can still sponsor it. With outside execution (SNIP-9), the account makes the call, so the caller
is still the account.

### 7.2 Publishing a contact record

`publish_contact(record: Span<felt252>)` lets anyone publish a contact record (formats spec §5):
1. Takes the initialization gate and the reentrancy lock.
2. Requires exactly 184 felts, words 0 to 182 below `2^248`, and word 183 below `2^64`.
3. Uses `contact_index = contact_count`, then increments `contact_count`.
4. Folds the record into `contact_accumulator` (§7.3), and writes a checkpoint when one is due
   (§7.5).
5. Emits `ContactPublished`.

The pool doesn't check that a record is meaningful, and it can't. A record names nobody, and
only its recipient can tell that it's real. The pool charges no fee for it (decided 2026-12-11).
Gas is the spammer's cost, and checkpoints let wallets skip records published before they
registered (formats spec §7.1 and §10.3).

### 7.3 Running accumulators

Each accumulator binds the content and order of one event stream, so a wallet can prove its sync
is complete (formats spec §7.1). The formulas are the formats spec's:

```text
contact_digest          = Poseidon('TMPL_CNT_V1', 5681, record_0, …, record_183)
contact_accumulator     = Poseidon('TMPL_ACC_CNT_V1', contact_accumulator, contact_index, contact_digest)
note_accumulator        = Poseidon('TMPL_ACC_NOTE_V1', note_accumulator, index, cm_lo, cm_hi, delivery_digest)
nullifier_accumulator   = Poseidon('TMPL_ACC_NF_V1', nullifier_accumulator, nf_lo, nf_hi)
open_funded_accumulator = Poseidon('TMPL_ACC_OPEN_V1', open_funded_accumulator, note_id, index, token, amount)
asset_accumulator       = Poseidon('TMPL_ACC_ASSET_V1', asset_accumulator, asset, standard, contract, id_lo, id_hi)
```

`cm_lo`, `cm_hi`, `nf_lo` and `nf_hi` are the digest halves, as in `NotePublished` and
`NullifierSpent`. `delivery_digest` is the value the pool computed (§6). The `position` fields
of §3.4 are not hashed. A wallet uses them only to pick where to start, and a wrong position
fails the fold.

### 7.4 Where each accumulator folds

Each accumulator folds in the same step as its event is emitted, with the same values, in the
same order:

| Accumulator | Folds in | Order |
|---|---|---|
| `note_accumulator` | `publish`, and the event loop of `append_notes` | Leaf index. The fold belongs with the event, not in the tree's `insert_two`, which has no delivery digests. |
| `nullifier_accumulator` | `verify_spend` | Input order, before any external call |
| `open_funded_accumulator` | `apply_spend_with_invoke` | Destination order, after the notes are appended |
| `asset_accumulator` | `register_asset` (the asset helper, renamed by B1 from `register`) | Only on an asset's first registration |
| `contact_accumulator` | `publish_contact` | Contact index |

**The rule for every later entry point**, P1 included: any code that emits `NotePublished`,
`NullifierSpent`, `OpenNoteFunded`, `AssetRegistered` or `ContactPublished` must fold the matching
accumulator, advance the stream's count (except `tree_count`, which the tree advances) and write any due checkpoint
from the event's own position, in the same step. B1 puts
these in one helper per stream and emits those events nowhere else. B1's tests check that each
accumulator equals the fold of its events (§12).

### 7.5 Checkpoints

Every stream gets a checkpoint every `CHECKPOINT_INTERVAL = 1024` events. The trigger is the
folded event's own position `p` in its stream: `index` for notes, `contact_index` for contacts,
and `position` for the other three. When `p + 1` is a multiple of 1024, the pool writes, right
after that event's fold:

```text
checkpoint_values[(stream, (p + 1) / 1024)] = the accumulator after that fold
checkpoint_blocks[(stream, (p + 1) / 1024)] = the current block number
```

`stream` is the accumulator's tag (`'TMPL_ACC_CNT_V1'`, `'TMPL_ACC_NOTE_V1'` and so on).

The trigger must not read a stream's stored count. The note stream's count, `tree_count`, is
advanced by the tree inserts before `append_notes` folds any of the notes. A pair of notes at
leaves 1023 and 1024 would then skip checkpoint 1, and a longer append would write one several
times. With the position rule, every checkpoint is written exactly once, with the right value.

Checkpoint `k = 0` is never written. Its slots read as value 0 and block 0, which is the right
start for a fold from the beginning.

A wallet that starts stream `s` at checkpoint `k` proves `checkpoint_values[(s, k)]` and
`checkpoint_blocks[(s, k)]`, fetches the stream's events from that block on, and folds those at
position `k * 1024` and above, starting from the checkpoint value. The result must equal the
proven accumulator. Today wallets start only the contact stream late (formats spec §7.1). The
other streams' checkpoints are there for the compact scan (TODO F1), because the pool can't gain
them later.

## 8. The tree (as built)

`tree.cairo` holds a depth-32 append-only Merkle tree over Blake2s digests:
- A root stays valid while it's current, or for `W` blocks after it was replaced.
  `superseded_at[R]` stores the replacing block plus one, so zero means "never replaced".
- `insert_two` appends a spend's two outputs in one pass. The root between them is never
  recorded.
- The constructor chooses one of two storage modes. Nodes mode stores every node. Frontier mode
  stores only complete left nodes. Both give the same roots.
- The tree holds at most `2^32` leaves.

## 9. Governance (as built)

### 9.1 Gate and lock

Every state-changing entry point except governance takes `start()`:
- the pool must be initialized (an R0 verifier set);
- the reentrancy lock must be free, and is held until the entry point ends.

B1's `register` and `publish_contact` take it too. Neither makes an external call. The lock still
keeps them out of an execution's callback, so event streams never interleave inside one spend.

### 9.2 Parameters

The constructor takes the owner, the tree's storage mode, and `E`, `Q`, `W` (blocks) and `T`
(seconds). It requires:
- a nonzero owner;
- `0 < Q ≤ 2^32 − 1` and `E ≤ 2^32 − 1`;
- `W ≥ E + Q`, so a root read at the latest block stays valid until the spend's `valid_until`;
- `0 < W ≤ 2^32 − 1` and `T > 0`.

### 9.3 Owner powers

- `initialize(r0_verifier, p1_verifier, shadow_classes)` runs once, before any deposit. Both
  verifier addresses must be nonzero. It emits a `VerifierChanged` event for each kind.
- `propose`, `apply` and `cancel` change either verifier or a shadow class. A proposal applies
  only within `[eta, eta + T]`, where `eta` is `T` seconds after the proposal.
- The routing adapter's routes change under the same owner and the same `T` (§9.4).
- `transfer_ownership` and `accept_ownership` move ownership in two steps, **with no timelock**.
  The new owner takes over every lever above, including the adapter's routes.

The pool charges no fees and doesn't restrict who submits a spend.

### 9.4 The routing adapter (as built)

`routing_adapter.cairo` serves one pool and one verifier kind, either `R0` or `P1`. Each adapter
holds up to 4 statement routes,
so a new statement (an OS rotation or a new device route) can be added without swapping the
pool's verifier. Pool V3's routing adapter ([pool-v3-spec.md](pool-v3-spec.md) §6) is the model.
V4's R0 statement uses message tag `'TMPZR0_DIRECT_B2S'` and binding `TMR0_BIND_B2S`. Its P1
statement uses message tag `'TMPZP1_DIRECT_B2S'` and binding `TMP1_BIND_B2S`. A route is admitted
only under the requirements for its verifier kind in §9.5. The adapter matches the tag stored in
the route. It does not itself check that the stored tag is the required tag for that kind.

**A route** pins eight fields: the statement address, its class hash, its message tag, the OS
program, the proof version, the proof variant, the output version and a maximum proof age.

**`verify(proof, public_inputs)`:**
1. The `proof` argument is empty, because the proof travels in the transaction's proof facts.
2. The caller is the pool, and `public_inputs` is `[chain, pool, binding]` for this chain and
   pool.
3. The proof facts have 9 felts, with exactly one L2-to-L1 message (`facts[7] == 1`).
4. One active route matches the facts' proof version, variant, OS program and output version, and
   the OS-enforced message hash
   `facts[8] == Poseidon(statement, 0, 5, statement_class, account_tag, chain, pool, binding)`.
5. The statement's live class hash still equals the route's.
6. The proof's base block is in the past, and at most the route's maximum age old.

**Route changes:**
- `propose_route`, `apply_route` and `cancel_route` use the pool's owner and the pool's `T`, with
  the same `[eta, eta + T]` window.
- Proposing and applying require the adapter to be the pool's active verifier for its kind.
- At most 2 proposals can be pending.
- A new route needs every field nonzero, a maximum age of at most `E + Q`, a statement that isn't
  the pool or the adapter, and a matching live class hash.
- A removed statement is retired for good, and the last route can't be removed.
- Lapsed proposals still count toward the 2 pending until they're cancelled.

**Adding a route has the power of a verifier swap.** The new statement decides which spends the
pool accepts.

### 9.5 Route admission (normative)

The adapter checks a route's class hash when the route applies and at every spend. It can't check
what that class does. So every route proposal must pass this review before anyone applies it.
The rules are pool V3's ([pool-v3-spec.md](pool-v3-spec.md) §6.5), carried over to Blake2s.

**A routed statement class:**
- has no constructor arguments, reads no storage and makes no external calls, so its class hash
  fixes its relation;
- never calls `replace_class`, and never makes a `library_call` into code that can change. The
  adapter can't enforce this after a route applies, because its class check sees only the class
  at the moment of each spend;
- sends exactly one L2-to-L1 message, only from `__execute__` behind the caller-0 guard. An R0
  route's payload is `[runtime class, 'TMPZR0_DIRECT_B2S', chain, pool, binding]`, where
  `binding` is `TMR0_BIND_B2S` as in §5.1. A P1 route's payload is
  `[runtime class, 'TMPZP1_DIRECT_B2S', chain, pool, binding]`, where `binding` is
  `TMP1_BIND_B2S` as in §5.4;
- has a `PROVE_ONLY` `__validate__`, and no `is_valid_signature`.

`R0Statement` as built (`bench/b2s/cairo/statement`) meets every rule: empty storage, no
constructor, no external call, and one message. `P1Statement` uses the same account gates and
has the same restrictions.

**A routed R0 relation** accepts only spends that R0 itself would accept, over the same Blake2s
domains (`bench/b2s/README.md`): `OWNER` receivers, nullifiers `NF(nk, cm ‖ position)`, an
identity handle over the spender's own `ak`, and `TMR0_BIND_B2S` semantics. Each note then has
exactly one nullifier any route can publish.

**A routed P1 relation** accepts only spends that P1 itself would accept, over the policy Blake2s
domains and constraints in [policy-note-b2s-spec.md](policy-note-b2s-spec.md). It binds the exact
P1 public fields in §5.4. Its capability-derived nullifier and the pool's shared nullifier map
make every committed outcome of a note mutually exclusive. P1 routes cannot admit R0 facts,
and R0 routes cannot admit P1 facts.

**Review:**
- A Math Review may be skipped only when the class hash is one already signed off and the change
  is a new OS program or proof version. Any other new relation needs one.
- A new `os_program` must equal the hash in the pinned StarkWare virtual-OS release.
- P1 is defined by this pool version. A further relation with new public fields needs a new pool.

## 10. The owner and what it can't do

**The owner must be an all-SLH-DSA account.** That means OutisAccount 0.6.0 with an SLH-DSA owner
and an SLH-DSA guardian (TODO E1). The owner can swap the verifier or add a route, so a quantum
forger of a Stark-key owner could take the pool's funds.

The contract can't enforce this rule. Signer types live in the account's storage, which the pool
can't read. It is a deployment rule:
- The deployer checks the owner account's class and signers before deployment.
- The owner checks a new owner's class and signers before `transfer_ownership`.

**What the owner can't do:**
- It can't write the registry, the counts, the accumulators or the checkpoints. It has no entry
  point that touches them.
- It can't upgrade the pool or the adapter. Neither `PoolV4` nor `RoutingAdapter` calls
  `replace_class`. The write-once registry and the fixed note size both depend on this.

**What the owner can do to delivery:** a malicious verifier or route could accept false spends
and drain the pool. It still couldn't rewrite registry entries, past events or the accumulators.

**Wallets must watch for changes.** The timelock `T` lets users leave before a verifier swap or a
new route applies, but only if their wallets notice. At every sync a wallet reads the pool's
pending proposals (`get_proposal`) and the adapter's (`get_route_proposals`), and warns the user
about any that would apply. An ownership transfer has no timelock, so wallets also warn when
`get_pending_owner` is set.

## 11. B1 change list

Against `bench/b2s/pool` as built:

1. **`spend.cairo`.** `delivery_digest` hashes the byte length 310, and word 9's bound becomes
   `2^248` (§6). Regenerate every test vector that contains a delivery digest.
2. **Storage.** Add the variables in §3.2, under exactly those names.
3. **Rename** the internal asset helper `register` to `register_asset`, so it doesn't clash with
   the new entry point.
4. **`register`.** Add it to `IPoolV4` as in §7.1.
5. **`publish_contact`.** Add it to `IPoolV4` as in §7.2.
6. **Events.** Change and add the events as in §3.4.
7. **Accumulators, counts and checkpoints.** One helper per stream folds the accumulator,
   advances the count, writes any due checkpoint and emits the event (§7.4, §7.5).
8. **Views.** Add `get_registry_commitment(address)`, `get_registration_contact_count(address)`,
   `get_counts()`, `get_accumulators()` and `get_checkpoint(stream, k)`. Wallets must not trust
   these views for completeness or authentication. They exist for tests, tools and indexers.

The routing adapter, the tree and the R0 statement don't change.

### 11.1 B2 change list

1. Add the P1 verifier kind to initialization, governance and the routing adapter. Keep R0 and P1
   in separate verifier slots and bind their distinct statement tags.
2. Add `apply_policy_spend` and `PolicySettled` with the rules in §5.4. Reuse the B1 note and
   nullifier helpers for every policy settlement.
3. Add the P1 statement binding and controller authorization in `policy.cairo`. Add the reference
   controller in `policy_escrow.cairo`.
4. Admit P1 statement routes under §9.5. Keep the R0 admission rules and the shared nullifier map.

These changes are experimental. The separate policy and wallet specifications define the
relation and recovery rules.

## 12. B1 required tests

Every refusal test asserts the exact panic reason, so a test can't pass for the wrong reason (for
example `REENTRANCY` instead of the refusal it means to check).

**Registration:**
- registers and stores the commitment that `bench/wallet-formats/vectors.json` gives for its
  registry entry, with the pool deployed at the vectors' pool address and the vectors' chain id;
- registers a second address successfully, and stores `registration_contact_counts` for each;
- accepts a copy of the same entry under a second address, with its own commitment, and leaves
  the first entry unchanged;
- refuses a second registration from the same address, with the same entry or a different one;
- refuses a zero `receiver`, a `receiver` half at `2^128`, a `pk_kem` of 111 or 113 felts, a full
  word at `2^248`, word 111 at `2^128`, and an all-zero `pk_kem`;
- refuses a call before `initialize`, and a call from inside an execution's callback.

**Contact records:**
- publishes, increments `contact_count`, and matches the vectors' contact accumulator;
- refuses 183 or 185 felts, a full word at `2^248`, and word 183 at `2^64`;
- refuses a call before `initialize`, and a call from inside an execution's callback.

**Events:**
- checks the exact keys and data of every changed or added event, including that
  `RecipientRegistered` and `ContactPublished` stay under the event data limit.

**Note payloads:**
- the delivery digest matches the vectors' digest for every note in `vectors.json`;
- word 9 at `2^200` is now accepted, and at `2^248` refused.

**Accumulators (a differential test):**
- Run one scripted history through the Cairo pool and through the Python reference's
  `SimulatedPool` (`bench/wallet-formats/reference/recovery.py`). The history covers:
  - registrations, including a copied entry;
  - an ERC20 deposit, and an ERC721 and an ERC1155 deposit, including a repeat of one token id;
  - an ordinary spend;
  - a spend with one funded open note (3 notes, so `insert_two` then `insert_leaf`);
  - a spend with two funded open notes;
  - three contact records.
- All five accumulators, all five counts, `tree_root` and `registration_contact_counts` must
  match.
- Each accumulator must equal the fold of the events the pool emitted.
- Change one byte of one event's input and show the test fails, then put it back.
- If Starknet lets a caller catch a failed inner call, show that a caught pool revert leaves the
  accumulators and the emitted events consistent. As built, a spend that fails in `pay_out`, after
  its nullifiers and notes were folded and across a checkpoint boundary, leaves every
  accumulator, count and checkpoint unchanged. Events can't be checked in snforge, whose spy
  records events of a call that later reverts.

**Checkpoints:**
- Lower the interval in a test build, or publish enough events, so each stream writes at least
  two checkpoints. At least one stream also runs at the production interval of 1,024, for example
  1,024 contact records. As built, the contact test starts at record 1,000 with the reference's
  accumulator, because Starknet allows at most 1,000 events per transaction and a test is one
  transaction. It then publishes records 1,000 to 1,024 across the real boundary. Every stream is
  tested at k = 1 and k = 2, by presetting its count and accumulator with `store`.
- For the note stream, put a checkpoint boundary in the middle of an `insert_two`, of a 3-note
  append and of a 4-note append. Each checkpoint must be written exactly once, with the
  accumulator after the boundary note.
- Each checkpoint value equals the reference's accumulator after that many events, and its block
  is the block of the event that completed it.
- A fold from each checkpoint over the later events equals the live accumulator.

**Storage addresses:**
- For each provable variable in §3, read the slot at its derived address with snforge's `load`,
  and compare it with the value the view returns. Include sample map keys and the two-felt
  checkpoint key.
- Publish the addresses and event layouts as vectors (§3.3).

**Existing behaviour:** all 181 existing pool tests pass after their vectors are regenerated. As
built, 13 event assertions gained `position`, and one payload test now refuses word 9 at `2^248`
instead of `2^200`.

**Measurements:** add `register`, `publish_contact` and a spend with the accumulators to the
warm-pool gas table in `bench/b2s/README.md`.

## 13. Open questions

1. **Keep `delivery_digests`?** The pool stores each leaf's delivery digest, at one storage write
   per note. `note_accumulator` now authenticates the same digests for wallets, and the formats
   spec forbids per-note views. Nothing else in V4 reads the map. Removing it would save that
   write, if P1 (B2) doesn't need it. The default is to keep it until B1 has measured its cost and
   B2 has settled its needs.
2. **Deposit admission (ADR-0028).** Admission changes `deposit` and the hooks, and adds a stream
   of pending deposits. Wallets would need to sync that stream completely too, so it would need a
   sixth accumulator, count and checkpoints under the §7.4 rule.
3. **Registry lookups.** A payer fetches one entry by address. Section 3.4 keys
   `RecipientRegistered` by address for that. Whether payers query an RPC over OHTTP or an indexer
   is a wallet question (D1), not a pool one.
