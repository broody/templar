# Templar R0 Spend and Pool V4 over Blake2s Notes

This directory holds Templar's phase-1 Blake2s implementation of the R0 spend relation, the R0 statement account, the Python reference and standalone checks, and Pool V4 with its routing adapter and tests.

The R0 and P1 spends run directly inside Cairo using Starknet's native Blake2s opcode instead of a stacked Poseidon2-M31 circuit. Pool V4 settles P1 spends through a separate verifier route.

A proposed P1 port is documented in [the Blake2s policy draft](../../docs/policy-note-b2s-spec.md).
`reference.py` implements the P1 reference and `check.py` compares it with the Cairo executable.
The P1 relation, statement account and pool settlement have an independent math review. The
wallet-format reference implements policy backups, refunds and outcome recovery.

## Layout

| Path | Contents |
|---|---|
| `cairo/relation` | The Blake2s suite, R0 and P1 relations, and their `r0` and `p1` executables. |
| `cairo/statement` | The `R0Statement` and `P1Statement` virtual-execution accounts. |
| `pool` | Package `templar_b2s_pool` with `PoolV4`, `TreeV4`, `open_note`, `assets`, `spend`, `digest`, `zeros`, `RoutingAdapter`, test contracts, ten snforge test modules, and the generated B1 vectors (`src/tests/delivery_vectors.cairo`). |
| `reference.py` | Independent Python reference built on `hashlib.blake2s` (RFC 7693) and `bench/adr8/ref_poseidon.py`. |
| `check.py` | Standalone runner for the R0 and P1 executables and their generated vectors. |

## Formats and hashing

### Blake2s note suite

All note and tree hashing uses RFC 7693 BLAKE2s-256 through Cairo's `blake2s_compress` and `blake2s_finalize` opcodes. Both `R0Statement` and `PoolV4` call `templar_b2s_relation::blake`, so the prover and the chain cannot disagree.

- Every 256-bit digest is represented internally as eight little-endian `u32` words (`Box<[u32; 8]>`).
- Digests travel in calldata and events as two felts, the low `u128` half followed by the high `u128` half. Each half must stay below `2^128`.
- Pool storage stores digests as `u256` directly.
- Each domain sits in the 8-byte personalisation field. The salt holds `TMV1` in its first four bytes and the little-endian `u32` tree level in its last four bytes (zero for non-node domains).
- Fixed-width little-endian byte encodings are used for every input. Felts and digests take 32 bytes, amounts take 16 bytes, and leaf positions take 4 bytes.

| Domain | Personalisation | Mode | Inputs |
|---|---|---|---|
| `AUTH` | `TMPLAUTH` | Keyed (`key = sk`) | Empty message (`0` bytes) |
| `NK` | `TMPLNK__` | Keyed (`key = sk`) | Empty message (`0` bytes) |
| `OWNER` | `TMPLOWNR` | Unkeyed | `ak \|\| nk` (`64` bytes) |
| `IDENTITY` | `TMPLIDNT` | Keyed (`key = ak`) | `scope` (`32` bytes) |
| `INNER` | `TMPLINNR` | Unkeyed | `receiver \|\| rho` (`64` bytes) |
| `NOTE` | `TMPLNOTE` | Unkeyed | `chain \|\| pool \|\| token \|\| amount \|\| inner` (`144` bytes) |
| `NODE` | `TMPLNODE` | Unkeyed (`salt = TMV1 \|\| level`) | `left \|\| right` (`64` bytes) |
| `NF` | `TMPLNF__` | Keyed (`key = nk`) | `cm \|\| position` (`36` bytes) |

### Public-side Poseidon hashes

Public hashes stay felt252 Poseidon, matching Pool V3.

- **Spend binding** uses `Poseidon('TMR0_BIND_B2S', chain, pool, asset, root_lo, root_hi, nf0_lo, nf0_hi, nf1_lo, nf1_hi, cm0_lo, cm0_hi, d0, cm1_lo, cm1_hi, d1, recipient, amount, intent, id_lo, id_hi, valid_until)`.
- **Asset identifiers** use the token address for ERC20 and `Poseidon('TEMPLAR_ASSET_V1', standard, contract, id.low, id.high)` for ERC721 and ERC1155.
- **Delivery digests** hash the ten words of a 310-byte note ciphertext with `Poseidon('CTRL_DELIVERY_V1', 310, w0, ..., w9)`. Every word must be below `2^248` (B1 changed this from the 304-byte sealed box, whose word 9 was below `2^200`).
- **Execution intents** hash `OPEN_EXEC_V1`, spend context, adapter, zero nonce, expiry, selector, calldata, and ordered destinations (each with a 2-felt Blake2s `inner`).
- **Shadow identity commitments** compute `partial = Poseidon('TEMPLAR_IDENTITY_V1', id_lo, id_hi)` and `identity_commitment = Poseidon(partial, 0)`.

### Calldata layouts

- **R0 relation calldata** has 162 felts. The order is `pool`, `delivery0`, `delivery1`, `recipient`, `withdrawal`, `intent`, `valid_until`, `token`, `dummy`, `id_active`, `scope` (2 felts), two inputs (`sk`, `rho`, `amount`, `position`, 32 siblings of 2 felts each), and two outputs (`receiver`, `rho`, `amount`).
- **P1 relation calldata** has 109 felts. The order is `pool`, `token`, `controller`, `controller_class`, `handle`, `deadline`, `index`, `kind`, `not_before`, `x`, `data_hash`, withdrawal recipient and amount, `cap`, input `rho`, input amount, position, salt, four outcome slots, `orest`, two output preimages and 32 siblings. Each digest takes two felts. Each output preimage is `active`, receiver, `rho`, amount and delivery.
- **ERC721 and ERC1155 push-deposit hook data** has 12 felts. The order is `inner` (2 felts) followed by the 10-felt ciphertext.

## The R0 statement

`templar_b2s_relation::spend::spend` checks every R0 V6 rule and returns `[chain, pool, binding]`.

- `chain`, `pool`, and `token` must be nonzero. `pool`, `token`, and `recipient` must sit below `2^251`.
- `valid_until` must be nonzero and below `2^56`. Both delivery digests must be nonzero.
- `recipient` and `withdrawal` must be nonzero together or zero together.
- `id_active` requires a nonzero `intent`.
- Both inputs have nonzero `sk` and `rho`, and input 0 has a nonzero amount. Input 1 is either a zero-value dummy whose path is unchecked or a real note opening to the same depth-32 root as input 0.
- The two nullifiers must differ.
- Both output notes have nonzero `receiver` and `rho`.
- Conservation requires `in0 + in1 == out0 + out1 + withdrawal`.
- The public `token_out` equals `token` when `withdrawal != 0` or `intent != 0`, and zero otherwise.

`R0Statement` wraps `spend` as a virtual-execution account contract.

- `__validate__` requires transaction version 3, zero `max_fee`, zero tip, and zero max resource prices (`PROVE_ONLY`), so the account cannot pay for a real transaction.
- `__execute__` checks that the caller is address 0 (`OS_ONLY`) before running `spend` against the transaction chain id and sending one L2-to-L1 message `[class_hash, 'TMPZR0_DIRECT_B2S', chain, pool, binding]` to address 0.
- Compiled size stays at 4,692 felts to keep the proven virtual-OS run under the 3,276 Blake compression ceiling for phone-sized proofs.

## Pool V4 and the routing adapter

`PoolV4` carries Pool V3's behaviour onto Blake2s notes for R0 spends.

- **Tree (`tree.cairo`).** Depth-32 append-only Merkle tree over `u256` digests with `insert_leaf` and `insert_two`. Roots remain valid while current or within `W` blocks of replacement (`superseded_at` stores replacing block plus one). Frontier mode writes a frontier slot only when a left subtree is complete (`complete`), cutting storage writes without changing any root.
- **Deposits and payouts.** Supports ERC20 pull deposits (`deposit`) and ERC721/ERC1155 push deposits (`on_erc721_received`, `on_erc1155_received`, rejecting batch deposits). Every ERC20 pull and payout checks exact balance deltas (F17).
- **Spends and open notes.** `apply_spend` and `apply_spend_with_invoke` enforce expiry (`E` and `Q`), root windows (`W`), nullifier uniqueness, `TMR0_BIND_B2S` binding, `MAX_NOTES = 4`, ERC20-only executions, and shadow-class separation (`COMPUTE` requires an active identity and allowlisted shadow class; `INVOKE` forbids both, rule F18).
- **Governance.** Uses one-time `initialize(r0_verifier, p1_verifier, shadow_classes)`, timelocked `propose`/`apply`/`cancel` with lapse window `[eta, eta + T]`, two-step ownership, and no fees or caller gating.
- **Post-quantum delivery (B1, [pool V4 spec](../../docs/pool-v4-spec.md) §7).**
  - `register(receiver, pk_kem)` stores a write-once Poseidon commitment per address, and the contact count at registration. It doesn't refuse a `receiver` registered under another address.
  - `publish_contact(record)` appends a 184-felt contact record.
  - Five running accumulators (contacts, notes, nullifiers, open-note fundings, NFT asset registrations) fold in the same step as their events, with a count per stream.
  - Every 1,024 events of a stream, the pool writes a checkpoint of its accumulator and the block. The trigger is the event's own position.
  - `NullifierSpent`, `OpenNoteFunded` and `AssetRegistered` carry their `position` in the stream. `RecipientRegistered` is keyed by address.
  - Wallets prove storage slots by name. Their addresses and the event layouts are in [`pool/vectors/storage-and-events.json`](pool/vectors/storage-and-events.json).
- **Routing adapter (`routing_adapter.cairo`).** Pins up to `MAX_ROUTES = 4` statement routes and `MAX_PENDING = 2` proposals for its R0 or P1 verifier kind. It reads owner, timelock and active verifier status from `PoolV4`, verifies 9-felt proof facts against `Poseidon(statement, 0, 5, statement_class, account_tag, chain, pool, binding)`, re-checks the statement's live class hash, and enforces per-route proof age.

## Building and running tests

Run the following commands from the repository root.

### Standalone relation and statement

Build the relation executable and `R0Statement`:

```sh
(cd bench/b2s/cairo && scarb build -p templar_b2s_relation && scarb --profile contract build -p templar_b2s_statement)
```

Run the standalone checks. They cover the existing R0 vectors, the policy hash encodings, P1
outcome shapes, binding changes and invalid P1 witnesses:

```sh
python3 -I bench/b2s/check.py
```

Regenerate or inspect the Blake2s initial states, 33 empty-subtree digests, and statement test vectors with `reference.py`:

```sh
python3 -I bench/b2s/reference.py consts
python3 -I bench/b2s/reference.py zeros
python3 -I bench/b2s/reference.py statement-vectors
```

### Pool V4 and routing adapter

Build `PoolV4`, `RoutingAdapter`, and the test contracts:

```sh
(cd bench/b2s/pool && scarb build)
```

The toolchain is pinned in `bench/b2s/.tool-versions` (Scarb 2.18.0, Starknet Foundry 0.63.0). `bench/.tool-versions` pins an older Scarb that can't build this package.

Run the full pool test suite:

```sh
(cd bench/b2s/pool && snforge test)
```

Run the warm-pool L2 gas benchmarks (`deposit`, `nft_deposit`, `transfer`, `withdrawal`, `invoke`, `register`, `publish_contact`, `path32`, and policy refund):

```sh
(cd bench/b2s/pool && snforge test gas_b2s)
```

The B1 tests compare the contract against the Python reference in `bench/wallet-formats`. Their vectors are generated, and this check confirms the checked-in file is current (about 15 seconds):

```sh
python3 -I bench/wallet-formats/check.py pool_vectors
```

## Measured sizes and gas

The P1 statement compiles to 6,267 CASM felts with Scarb 2.18, down from 8,330. A static count of the relation's
Blake2s calls is 54 to 62 compressions across the tested shapes. This excludes the virtual OS,
bootloader and account bytecode hashing. It cannot establish whether a complete run meets the
3,276-compression cap. The worktree does not contain the executables needed for that measurement.

Measured with Scarb 2.18 and Starknet Foundry 0.63.0 on a warm pool (mock verifier, four ERC20 deposits, one NFT deposit, and one transfer beforehand).

| Contract | Compiled size (felts) | Limit / budget |
|---|---:|---:|
| `R0Statement` | 4,692 | 6,500 budget (4,697 prototype) |
| `P1Statement` | 6,267 | 6,500 budget |
| `PoolV4` | 47,347 (41,800 after B1) | 81,920 limit (80,052 M31 Pool V3) |
| `RoutingAdapter` | 12,367 | 81,920 limit |
| `PolicyEscrow` | 2,804 | 81,920 limit |

| Operation (warm pool, mock verifier) | Pool V4 frontier L2 gas | Pool V4 nodes L2 gas | Frontier before B1 |
|---|---:|---:|---:|
| ERC20 deposit | 3,859,547 | 7,956,707 | 3,770,473 |
| ERC721 NFT deposit (new token id) | 4,004,594 | 8,097,274 | 3,722,986 |
| Transfer (2 in, 2 out) | 3,638,521 | 7,864,231 | 3,073,067 |
| ERC20 withdrawal | 4,866,728 | 9,223,448 | 4,301,174 |
| Open-note invoke (1 funded open note) | 9,682,722 | 18,010,072 | 8,840,050 |
| Policy refund (one output) | 3,001,327 | 7,098,487 | — |
| Registration (114-felt entry) | 1,585,929 | 1,585,929 | — |
| Contact record (184 felts) | 2,170,357 | 2,170,357 | — |
| One 32-level path (hashing only) | 430,524 | 430,524 | 430,524 |

B1's accumulators, counts and checkpoints add about 89,000 L2 gas to a deposit and 565,000 to a transfer. Each note's `delivery_digests` write costs about 66,700 L2 gas, 133,000 for a two-output spend (pool V4 spec §13, question 1). These figures are Cairo execution gas from `get_available_gas`, as before B1. They leave out calldata, event data and data availability.

Deposits and withdrawals cost more than in the measurement pool of `bench/direct-statement`. That pool had no exact-balance checks, no `held` bookkeeping and no asset registry.

## Proving

`R0Statement` was run through the virtual OS for all ten valid vectors, then proved on the Outis prover. Every run emitted exactly the expected message. All numbers are in `results/summary.json`.

| | Result |
|---|---|
| Largest small-path component | 2^18 for every shape |
| Blake compressions in the proven run | 2,676 to 2,678 |
| Base trace cells | 78.9M |
| Standalone relation steps | 19,583 to 19,729 |

The phone-sized limit is 3,276 Blake compressions, so there are about 600 to spare. Most of the Blake work is the bootloader and the OS hashing the statement's bytecode, not the relation's own hashing.

| Outis proof (`outis-v0.3.1`) | Peak memory | Prove time |
|---|---|---|
| `shadow`, 18 threads | 2.12 GiB | 5.2 s |
| `transfer`, 18 threads | 2.10 GiB | 5.2 s |
| `shadow`, 8 threads | 2.08 GiB | 6.7 s |

Each proof verified. A flipped byte, a truncated proof and a changed output were each rejected. These figures match a STRK20 transaction on the same prover (2.11 GiB).

### Method

- **Virtual OS:** `server/os-runner` at sequencer `625929ac`, on a synthetic one-contract state from `bench/m31-small-path/state-fixture`, through `bench/direct-statement/os_direct.py`. The vectors come from `reference.py vectors`.
- **Component sizes:** `prove-small trace` (proving `b54ed94f`).
- **Proving:** `bench/m31-small-path/prove-outis`, which calls `privacy_recursive_prove_once` and then `verify_recursive_circuit`. Thread counts were set with `RAYON_NUM_THREADS`. Peak memory is `/usr/bin/time`'s maximum resident set size, under a 32 GiB cgroup cap with no swap, on the i9-10980XE development host.

## Review

- **Math Reviewer.** An independent reviewer checked the Blake2s constructions against RFC 7693, the relation against R0 V6 (`payment6.rs`), the binding, the statement account and the pool's side of the binding. It found no Critical, High or Medium issues. Its Low findings are fixed, and it signed off on the final statement.
  - It recomputed all eight chaining-state constants.
  - It matched 480 digests from the Cairo code against `hashlib`, including edge values.
  - It broke the relation 44 ways, and `check.py` caught 41. The three it missed were untested rules, and they now have negative cases.
  - It tested the frontier rule with randomized `insert_leaf` and `insert_two` runs, up to leaf index 2^32 − 1.
- **Pool mutations.** The pool's own code was broken 15 ways: the binding's fields, each spend check, the payout check and the adapter's class check. The pool tests caught every one.
- **B1 review (2026-12-11).** An independent reviewer checked B1 against the [pool V4 spec](../../docs/pool-v4-spec.md) and found no defect in the contract code. Its verdict was CONDITIONAL GO, for gaps in the tests:
  - Checkpoints were tested only for three streams and only at k = 1. Every stream is now tested at k = 1 and k = 2, with blocks and the live accumulator.
  - The test digests had equal low and high halves, so swapping a nullifier's halves went unnoticed. The digests are now asymmetric.
  - No test used real `vectors.json` values, and no contact record had large words. `vectors_json_values_match` now registers the file's entry and publishes its record, with the pool at the file's address.
  - The revert test now also crosses a checkpoint boundary.
  - B1 mutations: the pool was broken 8 ways, including the reviewer's 4 that had survived. The tests catch every one. They are: a checkpoint keyed on `tree_count`, a checkpoint under the wrong tag, a checkpoint with the value before the fold, the note or nullifier halves swapped, a fold skipped in `publish`, a fold on a repeat NFT deposit, and a halved record word bound.
  - Two things can't be checked in snforge. Its event spy records events of a call that later reverts, so event-level consistency on a revert is untested (storage is). It enforces the 300-felt event data limit as a VM error that `should_panic` can't catch, so only the accepted side is a test.

## Limits

- **Scarb 2.18 only.** These sources were built with Scarb 2.18 (Sierra 1.8). Sepolia's gateway is moving to Sierra 1.10, and the Scarb 2.22 build has not been repeated here.
- **The transaction version.** `__validate__` accepts only version 3. That was proven with the harness's own INVOKE v3 transaction and with snforge cheats. Whether a real client's proving path sends exactly version 3 is still to check.
- **Mock verifiers in the pool tests.** The pool tests set proof facts with snforge cheats. No spend has landed on a network.
- **September's OS.** The runs used the virtual OS at `625929ac`. Starknet 0.14.5 will change the OS again.
- **One desktop, natively.** No phone or browser has run these proofs.
- **Not yet built.** A production wallet, SDK integration and the prover server are later phases.
- **snforge's limits.** A test is one transaction, so it can emit at most 1,000 events. The checkpoint tests preset counts and accumulators with `store` to reach the boundaries.

