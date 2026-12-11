# Pool V4: the Blake2s pool with post-quantum delivery

Status: **draft, not reviewed.** This is TODO A3, under
[ADR-0029](adr/0029-blake2s-notes-proven-on-the-device.md) (proposed).

This spec has two layers:
- **As built.** Pool V4 and its routing adapter as they stand in [`bench/b2s/pool`](../bench/b2s/pool),
  after phase 1. Each rule cites the file it comes from.
- **Added by B1.** The changes that post-quantum delivery needs, from
  [the wallet formats spec](wallet-formats-spec.md): the recipient registry, contact records,
  the 310-byte note payload and five running accumulators. Section 11 lists them as one change
  set, and section 12 lists the tests B1 must add.

Out of scope:
- **The R0 relation and `R0Statement`.** They are specified in
  [`bench/b2s/README.md`](../bench/b2s/README.md) and don't change. The relation sees only
  delivery digests, never the bytes behind them.
- **Policy notes (P1).** B2 adds `apply_policy_spend` and amends this spec. Section 7.4 states the
  rule P1 must follow.
- **Deposit admission and screening** ([ADR-0028](adr/0028-deposit-admission-and-screening.md)).
  This spec covers deposits as built in `bench/b2s`. Section 13 notes what admission changes for
  the accumulators.
- **The M31 pool V3.** It stays deployed on Sepolia, and [pool-v3-spec.md](pool-v3-spec.md)
  remains its record.

## 1. Code map

| File | What it holds |
|---|---|
| `pool_v4.cairo` | `PoolV4`: deposits, spends, executions, governance, events and views |
| `spend.cairo` | The `Spend` struct, the delivery digest and the spend binding |
| `open_note.cairo` | Execution intents, open-note destinations and shadow identity commitments |
| `assets.cairo` | Asset standards and NFT asset identifiers |
| `tree.cairo` | The depth-32 Blake2s tree and its root window |
| `digest.cairo` | Digest encoding and the note commitment |
| `routing_adapter.cairo` | The routing adapter in the pool's R0 verifier slot |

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

## 3. Storage

The tables list every storage variable. Wallets read some of them through
`starknet_getStorageProof` (formats spec §3.4 and §7.1). Those variable names are part of the
wallet interface, because a storage slot's address comes from its name. Renaming one breaks
every wallet.

### 3.1 As built

| Variable | Type | Purpose | Wallets prove it |
|---|---|---|---|
| `owner`, `pending_owner` | `ContractAddress` | Two-step ownership | |
| `verifiers` | `Map<felt252, ContractAddress>` | The R0 verifier (kind `'R0'`) | |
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
| `tree_root` | `u256` | Current root | Yes |
| `store_nodes`, `nodes`, `frontier`, `superseded_at`, `root_window` | | Tree internals (`tree.cairo`) | |

The tree's variables come from `tree_v4_component`, embedded with `#[substorage(v0)]`.

The formats spec calls two of these by other names:
- its `leaf_count` is `tree_count`;
- its `merkle_root` is `tree_root`.

### 3.2 Added by B1

| Variable | Type | Purpose | Wallets prove it |
|---|---|---|---|
| `registry_commitments` | `Map<ContractAddress, felt252>` | Each registered address's entry commitment. Zero means unregistered. | Yes |
| `registered_receivers` | `Map<u256, ContractAddress>` | The address each `receiver` is registered under. Zero means free. | Only for the wallet's own account |
| `contact_count` | `u64` | Number of contact records | Yes |
| `contact_accumulator` | `felt252` | Running hash of contact records | Yes |
| `note_accumulator` | `felt252` | Running hash of note deliveries | Yes |
| `nullifier_accumulator` | `felt252` | Running hash of spent nullifiers | Yes |
| `open_funded_accumulator` | `felt252` | Running hash of open-note fundings | Yes |
| `asset_accumulator` | `felt252` | Running hash of NFT asset registrations | Yes |

All of them start at zero. No entry point decreases a count, rewrites an accumulator out of
turn, or changes a registry entry. That includes the owner's entry points.

B1 pins each provable variable's storage address in a test and publishes the addresses as
vectors (§12). Wallets use those vectors, not addresses they derive themselves.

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
  `AssetRegistered`. Registration requires that no contract is deployed at that identifier and
  that the token contract answers SRC5 for its standard.
- An ERC721 deposit requires that the pool now owns the token and held none of it before.
- An ERC1155 deposit requires a nonzero `u128` amount and a pool balance that covers the new
  `held`.
- Batch ERC1155 deposits are refused.

## 5. Spends (as built)

### 5.1 Checks on every spend

`verify_spend` (in `pool_v4.cairo`) runs these checks for both spend entry points:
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

`apply_spend_with_invoke(spend, intent, proof)` runs one external call and funds up to two open
notes from its proceeds ([open-note-spec.md](open-note-spec.md)). The rules, from
`pool_v4.cairo` and `open_note.cairo`, are:
- The spend's `intent` is nonzero and equals
  `Poseidon('OPEN_EXEC_V1', chain, pool, asset, kind, adapter, nonce, budget recipient, budget
  amount, expiry, selector, calldata, destinations)`. The intent's nonce must be zero.
- The execution hasn't expired, and its adapter is nonzero and isn't the pool.
- `COMPUTE` requires an active identity and an allowed shadow class. `INVOKE` requires neither
  (F18).
- The spent asset and every destination token are ERC20.
- At most 2 destinations, 64 calldata felts, and 4 notes in all.
- The budget goes to the recipient the intent names, before the call.
- The pool calls `privacy_invoke` or `privacy_invoke_with_computation`. Each returned deposit
  must match its destination's `note_id` and token, with a nonzero amount at least the
  destination's minimum. The pool pulls each amount from the adapter with exact balance checks.
- The pool appends the spend's two outputs and then the funded notes, emitting `NotePublished`
  for each in leaf order. It then emits one `OpenNoteFunded` per funded note.

The nullifiers are marked and emitted before the external call. The notes are appended after it.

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
3. Requires a canonical, nonzero `receiver` (2 felts, each below `2^128`) that no address has
   registered (`registered_receivers[receiver] == 0`).
4. Requires `pk_kem` to have exactly 112 felts, words 0 to 110 below `2^248`, word 111 below
   `2^128`, and not all zero.
5. Computes the commitment:

   ```text
   registry_commitment = Poseidon('TMPL_REG_V1', caller, 3489,
                                  receiver_lo, receiver_hi, pk_kem_0, …, pk_kem_111)
   ```

6. Refuses a zero commitment.
7. Writes `registry_commitments[caller]` and `registered_receivers[receiver] = caller`.
8. Emits `RecipientRegistered`.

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
4. Folds the record into `contact_accumulator` (§7.3).
5. Emits `ContactPublished`.

The pool doesn't check that a record is meaningful, and it can't. A record names nobody, and
only its recipient can tell that it's real. Spam records cost their sender gas, and they cost
each recipient two decapsulations (formats spec §10.3).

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
`NullifierSpent`. `delivery_digest` is the value the pool computed (§6).

### 7.4 Where each accumulator folds

Each accumulator folds in the same place as its event is emitted, with the same values, in the
same order:

| Accumulator | Folds in | Order |
|---|---|---|
| `note_accumulator` | `publish` and `append_notes` | Leaf index. `insert_two` folds both leaves in order. |
| `nullifier_accumulator` | `verify_spend` | Input order, before any external call |
| `open_funded_accumulator` | `apply_spend_with_invoke` | Destination order, after the notes are appended |
| `asset_accumulator` | `register` (the asset helper) | Only on an asset's first registration, never on a repeat deposit |
| `contact_accumulator` | `publish_contact` | Contact index |

**The rule for every later entry point**, P1 included: any code that emits `NotePublished`,
`NullifierSpent`, `OpenNoteFunded`, `AssetRegistered` or `ContactPublished` must fold the matching
accumulator in the same step. The safe way to do this is to put both in one helper and emit those
events nowhere else. B1's tests check that each accumulator equals the fold of its events (§12).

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

- `initialize(r0_verifier, shadow_classes)` runs once, before any deposit.
- `propose`, `apply` and `cancel` change the R0 verifier or a shadow class. A proposal applies
  only within `[eta, eta + T]`, where `eta` is `T` seconds after the proposal.
- `transfer_ownership` and `accept_ownership` move ownership in two steps.

The pool charges no fees and doesn't restrict who submits a spend.

## 10. The owner and what it can't do

**The owner must be an all-SLH-DSA account.** That means OutisAccount 0.6.0 with an SLH-DSA owner
and an SLH-DSA guardian (TODO E1). The owner can swap the verifier, so a quantum forger of a
Stark-key owner could take the pool's funds.

The contract can't enforce this rule. Signer types live in the account's storage, which the pool
can't read. It is a deployment rule:
- The deployer checks the owner account's class and signers before deployment.
- The owner checks a new owner's class and signers before `transfer_ownership`.

**What the owner can't do:**
- It can't write the registry, the contact count or any accumulator. It has no entry point that
  touches them.
- It can't upgrade the pool. Neither `PoolV4` nor `RoutingAdapter` calls `replace_class`. The
  write-once registry and the fixed note size both depend on this.

**What the owner can do to delivery:** a malicious verifier could accept false spends and drain
the pool. It still couldn't rewrite registry entries or past events. The timelock `T` gives users
time to leave first.

## 11. B1 change list

Against `bench/b2s/pool` as built:

1. **`spend.cairo`.** `delivery_digest` hashes the byte length 310, and word 9's bound becomes
   `2^248` (§6). Regenerate every test vector that contains a delivery digest.
2. **Storage.** Add the eight variables in §3.2, under exactly those names.
3. **`register`.** Add it to `IPoolV4` as in §7.1.
4. **`publish_contact`.** Add it to `IPoolV4` as in §7.2.
5. **Events.** Add these two:

   ```text
   RecipientRegistered { #[key] address: ContractAddress, commitment: felt252,
                         receiver: u256, pk_kem: Span<felt252> }
   ContactPublished    { contact_index: u64, record: Span<felt252> }
   ```

   `address` is a key, so a payer can fetch one entry by address with `starknet_getEvents`.
6. **Accumulators.** Fold all five where §7.4 says. Put each fold and its event emission in one
   helper.
7. **Views.** Add `get_registry_commitment(address)`, `get_registered_address(receiver)`,
   `get_contact_count()` and `get_accumulators()`. Wallets must not trust these views for
   completeness or authentication. They exist for tests, tools and indexers.

The routing adapter, the tree and the R0 statement don't change.

## 12. B1 required tests

**Registration:**
- registers and stores the commitment that `bench/wallet-formats/vectors.json` gives for its
  registry entry;
- refuses a second registration from the same address, with the same entry or a different one;
- refuses a `receiver` already registered under another address;
- refuses a zero `receiver`, a `receiver` half at `2^128`, a `pk_kem` of 111 or 113 felts, a full
  word at `2^248`, word 111 at `2^128`, and an all-zero `pk_kem`;
- refuses a call before `initialize`, and a call from inside an execution's callback.

**Contact records:**
- publishes, increments `contact_count`, and matches the vectors' contact accumulator;
- refuses 183 or 185 felts, a full word at `2^248`, and word 183 at `2^64`.

**Note payloads:**
- the delivery digest matches the vectors' digest for every note in `vectors.json`;
- word 9 at `2^200` is now accepted, and at `2^248` refused.

**Accumulators (a differential test):**
- Run one scripted history through the Cairo pool and through the Python reference's
  `SimulatedPool` (`bench/wallet-formats/reference/recovery.py`). The history covers an ERC20
  deposit, an ERC721 and an ERC1155 deposit (including a repeat of one token id), an ordinary
  spend, a spend with two funded open notes, and three contact records.
- All five accumulators, `contact_count`, `tree_count` and `tree_root` must match.
- Also check that each accumulator equals the fold of the events the pool emitted.
- Change one byte of one event's input and show the test fails, then put it back.

**Storage addresses:**
- For each provable variable in §3, read the slot at its computed address with snforge's `load`
  and compare it with the value the view returns.
- Publish the addresses in a vectors file for wallets.

**Existing behaviour:** all 181 existing pool tests pass after their vectors are regenerated.

**Measurements:** add `register`, `publish_contact` and a spend with the accumulators to the
warm-pool gas table in `bench/b2s/README.md`.

## 13. Open questions

1. **Keep `delivery_digests`?** The pool stores each leaf's delivery digest, at one storage write
   per note. `note_accumulator` now authenticates the same digests for wallets, and the formats
   spec forbids per-note views. Nothing else in V4 reads the map. Removing it would save that
   write, if P1 (B2) doesn't need it. The default is to keep it until B1 has measured its cost and
   B2 has settled its needs.
2. **A fee or stamp on `publish_contact`?** The default is none. The formats spec suggests one only
   if contact spam ever becomes cheap enough to matter (§10.3).
3. **Deposit admission (ADR-0028).** Admission changes `deposit` and the hooks, and adds a stream
   of pending deposits. Wallets would need to sync that stream completely too, so it would need a
   sixth accumulator under the §7.4 rule.
4. **Registry lookups.** A payer fetches one entry by address. Section 11 keys `RecipientRegistered`
   by address for that. Whether payers query an RPC over OHTTP or an indexer is a wallet question
   (D1), not a pool one.
