# The R0 spend proven directly in Cairo

2026-12-09. The question was what Templar's spend costs to prove on the user's device if its notes
use a hash Cairo has natively, instead of Poseidon2-M31. Two prototypes run the R0 V6 relation
directly in a Cairo statement account, one with Blake2s notes and one with felt252 Poseidon
notes. There is no M31 client circuit and no Cairo verifier of one.

**Both cost what a STRK20 transaction costs.** On the Outis striped prover (`outis-v0.3.1`, the
small path Sepolia verifies), the Blake2s statement proves in 5.0 s at 2.09 GiB. The Poseidon one
proves in 5.2 s at 2.11 GiB. StarkWare's sample STRK20 transaction takes 5.1 s and 2.11 GiB on the
same prover, the same day. The M31 stacked route measured 15.7 s and 7.95 GiB
([`bench/m31-small-path`](../m31-small-path/README.md)).

All results are in [results/summary.json](results/summary.json). The prototypes are measurement
builds, and they were never reviewed.

**What came next.** Templar chose Blake2s notes. The Blake2s prototype became Templar's R0
statement and pool V4 in [`bench/b2s`](../b2s/README.md). There the relation and the hash
constructions had a Math Reviewer pass, and the statement proves at 2.12 GiB.

## Result

Virtual-OS runs of the `shadow` shape, the one with the most hashing (an intent and an identity
handle). "Largest component" is the biggest Cairo component on the small path, whose limit is 2^20.

| | Direct, Blake2s | Direct, felt252 Poseidon | STRK20 sample | M31 stacked (V6) |
|---|---:|---:|---:|---:|
| Calldata felts | 163 | 90 | — | 8,942 |
| OS steps | 109,307 | 66,787 | — | 3,466,072 |
| Steps with the bootloader | 308,707 | 266,187 | 275,861 | 3,665,472 |
| Blake compressions | 2,680 | 2,363 | 2,346 | 13,024 |
| Poseidon instances | 126 | 184 | 78 | 4,537 |
| Largest component | 2^18 | 2^18 | 2^18 | 2^20 |
| Base trace cells | 78.9M | 76.9M | 73.2M | 570M |
| Account CASM felts (Scarb 2.18) | 4,697 | 3,141 | — | 55,003 |

Proving with `prove-outis` (outis-wallet/proving `outis-v0.3.1`), on the i9-10980XE desktop,
natively. Every proof verified, and the verifier refused a flipped byte, a truncated proof and a
changed output.

| PIE | Threads | Prove time | Peak memory | Proof bytes |
|---|---:|---:|---:|---:|
| Direct, Blake2s | 18 | 4.99 s | 2.09 GiB | 237,220 |
| Direct, Blake2s | 8 | 6.23 s | 2.03 GiB | 237,220 |
| Direct, felt252 Poseidon | 18 | 5.23 s | 2.11 GiB | 230,110 |
| Direct, felt252 Poseidon | 8 | 6.88 s | 2.12 GiB | 230,110 |
| StarkWare sample transaction | 18 | 5.11 s | 2.11 GiB | 234,916 |

### Every shape has the same shape

All eight shapes (transfer, single, one-out, partial, full, invoke, shadow, nft) give one identical
set of component sizes and identical trace cells in each suite. OS steps vary by at most 0.13%. Each run
emits exactly one message, `[class, tag, chain, pool, binding]`, with the binding `reference.py`
computes.

### Where the Blake compressions come from

| Source | Blake2s statement | Poseidon statement |
|---|---:|---:|
| Bootloader, hashing the OS program | 1,914 | 1,914 |
| OS, almost all hashing the account's visited bytecode | 674 | 449 |
| The relation's own note hashing | 92 | 0 |
| **Total** | **2,680** | **2,363** |

The OS hashes the whole bytecode of every function the transaction visits: 4,555 felts for the
Blake2s account and 3,009 for the Poseidon one. `blake_g` and `blake_round` move up a size at
3,276 compressions. That leaves the Blake2s statement 596 compressions of headroom at 2^18, and the
Poseidon statement 913.

The relation's own hashing is small, as predicted. Its cost is set by the bootloader and by how much
code the statement runs. With Blake2s, the relation is 92 compressions: 64 Merkle nodes, 12 for the
four note commitments, and 16 for the keys, inner digests, nullifiers and identity handle.

## Pool gas

`pool/` holds two measurement pools, `BlakePool` and `PoseidonPool`, written once over the same
suites (`pool/src/common.cairo`), so their trees match the statements by construction. Each mirrors
the M31 measurement pools' work:
- a depth-32 frontier tree, with a batched two-leaf append for a spend's outputs;
- roots accepted while current or replaced within 4,096 blocks;
- the nullifier set, delivery digests, token transfers and events;
- the binding recomputed from the spend data, and a verifier call (a mock that accepts).

A deposit computes its note commitment on chain and appends one leaf. Every spend appends both
outputs, as V6 spends always publish two. Blake2s digests are stored as a u256, in two slots.

Per call on a warm pool (four deposits and a spend first). L2 gas is read in-test around the call,
the `bench/m31-pool` method. STRK is at mainnet prices read from the local node at block
19,219,056 (L2 gas 19.49 gwei-fri, L1 data gas 15.86 gwei-fri). It covers the pool call only, not
account validation or the proof.

| Operation | felt252 Poseidon pool | Blake2s pool | Blake2s premium | Sept. felt252 reference | Sept. M31 pool |
|---|---:|---:|---:|---:|---:|
| Deposit | 1.94M · 0.038 STRK | 2.65M · 0.052 STRK | +0.014 STRK | 6.27M | 57.70M |
| Transfer (2 in, 2 out) | 2.04M · 0.040 STRK | 3.12M · 0.061 STRK | +0.021 STRK | 11.53M | 53.34M |
| Withdrawal (2 in, 2 out, paid out) | 2.51M · 0.049 STRK | 3.52M · 0.069 STRK | +0.020 STRK | 6.75M | 52.03M |
| One 32-level path, hashing only | 0.14M | 0.43M | | 0.45M | ~46M |

**The frontier rule matters more than the hash.** The pools store a frontier slot only for a
complete left node. A left node's slot is read only by appends into its right sibling, which all
come after it is complete, and the append that completes it writes it. `tree_v3.cairo`, which
September's pools used, writes a slot at every left node on the path: about 30 writes for a small
index. The first run used that rule and cost 3.78M / 3.95M / 4.35M (Poseidon) and 7.08M / 7.69M /
7.95M (Blake2s). The complete-node rule cut those by 42–49% and 56–63%, with every root unchanged. A
negative control shows the root tests depend on the writes: with no frontier writes, both fail.

**Reading it:**
- **A Blake2s node costs about 3.1 times a Poseidon node**, about 13,500 L2 gas against 4,300. Over
  one path that is 0.29M more.
- **Hashing is under half of the Blake2s premium**: about 40% of the deposit's 0.71M gap and 28% of
  the transfer's 1.07M. The rest comes with the 256-bit digest: two storage slots, map keys over a
  u256, wider events and binding, and the word conversions. That part was not broken down further.
- **Both pools are far below the M31 pool**: 15× to 22× less for Blake2s, 21× to 30× for Poseidon,
  against September's M31 numbers. The September columns come from other pool code. Its felt252
  reference also stored every node and hashed each with `poseidon_hash_span([l, r])`, two
  permutations.
- **L1 data gas looks small** at these prices. The twin tests give 192, 576 and 672 per call
  (Poseidon) and 192, 672 and 768 (Blake2s), about 0.00001 STRK. But a test total counts each slot
  once, so the twins count only slots a call writes for the first time, not slots it rewrites. That
  undercounts and does not establish how the two pools compare on L1 data gas.

All 16 pool tests pass:
- both pools' roots equal a naive recomputation over 36 leaves (deposits and spends, subtrees
  completing at levels 0 to 5, batched appends from odd and even indices);
- both zero tables match the suites' node hash;
- a replayed nullifier and a wrong binding are refused;
- plus the gas and twin tests.

## What the statement does

`cairo/relation/src/spend.cairo` holds R0 V6's rules (`client-port/src/payment6.rs`), with the R0 V6
bridge's checks, written once over a hash suite:
- For each of the two inputs, it computes `ak` and `nk` from `sk`, the receiver from them, `inner`,
  the note commitment, the depth-32 Merkle root and the nullifier. Input 1 may be a dummy, whose
  amount must be zero and whose path is not checked. Otherwise both roots must match.
- It computes both output commitments. Receivers and `rho` must be nonzero.
- It enforces conservation (inputs equal outputs plus the withdrawal) and the exit rule (the asset is
  published exactly when value leaves). It also checks that a recipient and a withdrawal amount come
  together, that an identity handle comes only with an intent, that nullifiers differ, and that
  deliveries are nonzero.
- It checks addresses and the asset are below 2^251, and that `valid_until` is nonzero and below 2^56.
- It returns `[chain, pool, binding]`. `binding` is a felt252 Poseidon hash of the public statement,
  which a pool would recompute from its spend data.

`cairo/account` wraps it in one statement account per suite. Each runs in the virtual OS only, as
the R0 V6 account does, and emits its message to the proof facts.

The hash suites:
- **Blake2s** (`blake.cairo`): RFC 7693 BLAKE2s-256 through Cairo's Blake opcode.
  - The domain is in the personalisation field, and the version (`TMV1`) and tree level in the
    salt. So each domain starts from its own chaining state, and the level XORs into word 5.
  - `ak`, `nk`, the identity handle and the nullifier use keyed mode.
  - Values are encoded little-endian at fixed width. Digests are 256 bits and travel in calldata as
    two felts.
- **felt252 Poseidon** (`poseidon.cairo`): one Hades permutation per two-input hash, with the domain
  in the capacity element. The note commitment and the nullifier use `poseidon_hash_span`.

## Checks

`check.py` runs both executables on `reference.py`'s vectors with `scarb execute`. `reference.py`
computes Blake2s with Python's `hashlib` (RFC 7693), independently of the Cairo code.
- **All eight shapes** return exactly the reference's `[chain, pool, binding]` in both suites.
- **All negative cases behave as expected:** 16 for Blake2s and 15 for Poseidon.
  - These panic, and the check matches the panic's quoted reason:
    - conservation, roots that differ, a dummy carrying value, a zero first input;
    - an identity without an intent, a recipient without an amount;
    - `valid_until` of 0 and of 2^56, a zero delivery, a pool at 2^251, a duplicate nullifier;
    - trailing and missing calldata, and a digest half of 2^128 or more (Blake2s only).
  - Two path cases run on a spend whose second input is a dummy, and compare with that spend's
    honest binding:
    - changing the real input's path must change the binding;
    - changing the dummy's path must leave it equal, because the dummy's path is unchecked and
      enters nothing public.

## Method

- **Virtual OS:** `server/os-runner` at sequencer `625929ac`, on a synthetic one-contract state from
  `bench/m31-small-path/state-fixture`, through `os_direct.py`. The fixture compiles Sierra with
  Cairo 2.19.0-rc.3, so the pipeline classes are built with Scarb 2.18 (Sierra 1.8). The same
  sources also build unchanged with Scarb 2.22 (Sierra 1.10, which the release gateway requires),
  at 4,631 and 3,140 CASM felts.
- **Component sizes:** `prove-small trace` (proving `b54ed94f`).
- **Blake attribution:** `bench/m31-small-path/blake-sites`.
- **Proving:** `bench/m31-small-path/prove-outis` (`outis-v0.3.1`). Peak memory is
  `/usr/bin/time`'s maximum resident set size, under a 32 GiB cgroup cap with no swap.

## Reproduce

From the repository root, with the tools of [`bench/m31-small-path`](../m31-small-path/README.md)
built. `RUN` is `~/.local/share/templar/runs/client-side/direct`.

```sh
python3 bench/direct-statement/reference.py vectors bench/direct-statement/vectors
(cd bench/direct-statement/cairo && ~/.asdf/installs/scarb/2.18.0/bin/scarb build -p templar_direct_relation \
  && ~/.asdf/installs/scarb/2.18.0/bin/scarb --profile contract build -p templar_direct_account)
python3 bench/direct-statement/check.py bench/direct-statement/vectors RUN/../direct-check
target/m31-small-path/state-fixture-target/release/templar-state-fixture make \
  bench/direct-statement/cairo/target/contract/templar_direct_account_BlakeStatement.contract_class.json RUN/fixture/Blake.json
python3 bench/direct-statement/os_direct.py RUN/fixture/Blake.json bench/direct-statement/vectors/blake.json shadow RUN/runs/blake-shadow
target/m31-small-path/prove-outis-target/release/prove-outis RUN/runs/blake-shadow/os.pie.zip RUN/outis/blake-shadow-18
(cd bench/direct-statement/pool && PATH=~/.asdf/installs/scarb/2.18.0/bin:$PATH \
  ~/.asdf/installs/starknet-foundry/0.63.0/bin/snforge test | tee RUN/../direct-pool/snforge.log)
python3 bench/direct-statement/collect.py RUN
```

## Limits

- **Unreviewed.** The relation port, the Blake2s constructions (from the neon review) and the
  Poseidon constructions have had no Math Reviewer pass. The Poseidon constructions in particular
  are a quick choice for measuring cost, not a reviewed design.
- **Measurement pools, not the pool.** `pool/` measures the pool work with a mock verifier, no
  real proof-fact check, no intents, shadow accounts, hidden assets or policy notes (P1), and
  snforge's local VM rather than Sepolia. Its gas is for the pool call only.
- **The pool's binding is checked only against itself.** No statement vector was run through
  the pool's `compute_binding`. Both follow the same field order, but that is by inspection.
- **Gas depends on the tree's state.** The measured calls land at indices 6 to 10, and per-call
  storage costs vary with how many slots a call writes for the first time.
- **September's OS.** The runs used the virtual OS at `625929ac`. Sepolia's gateway accepts runs at
  `148de445`, whose OS program is 4 felts longer. Starknet 0.14.5 will change the OS again.
- **One desktop, natively.** No phone or browser has run these proofs. Outis's phone and browser
  figures are for the STRK20 workload, which has the same cost on the desktop.
- **The witness is in the Cairo trace.** Its privacy, in the proof that leaves the device, rests on
  StarkWare's recursion blinding, as STRK20's does when proven locally.
