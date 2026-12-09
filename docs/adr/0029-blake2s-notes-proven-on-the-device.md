# ADR-0029: Blake2s notes, proven on the device

- Status: Proposed
- Date: 2026-12-09
- Deciders: broody
- Would supersede: [ADR-0024](0024-compact-client-proofs-and-server-wrapping.md) as the target
  architecture. The M31 pool it describes stays deployed on Sepolia.
- Would amend: [ADR-0023](0023-return-notes-and-adapter-compatibility.md) (the identity handle
  becomes a 256-bit digest) and [ADR-0027](0027-one-wallet-model.md) (R0 V6's rules carry over,
  and its M31 encodings are replaced).
- Evidence: [`bench/m31-small-path`](../../bench/m31-small-path/README.md),
  [`bench/direct-statement`](../../bench/direct-statement/README.md),
  [`bench/b2s`](../../bench/b2s/README.md).

## Context

ADR-0024 split proving in two. The wallet proves the payment rules in a compact M31 circuit. A
server with no private data verifies that proof in Cairo and wraps the execution into a Starknet
large proof. The wallet's part is light (about 0.3 GiB), but every spend needs a server for about
2 minutes and 28 GiB. That server is an operated service, and an operated service was part of the
legal exposure that paused development on 2026-09-27.

Since then the Outis wallet has shown that a STRK20 transaction can be proved on a phone. It runs
the transaction in the virtual OS and proves that execution itself on Starknet's small proof path,
with StarkWare's striped prover. On a desktop that takes about 2.1 GiB.

Templar measured whether its spend could be proved the same way (2026-12-09, on the same prover,
`outis-v0.3.1`).

| Route | Trace cells | Peak memory | Evidence |
|---|---|---|---|
| M31 notes: the compact proof and its Cairo verifier, both on the device | 570M | 7.95 GiB | `bench/m31-small-path` |
| felt252 Poseidon notes, the spend run directly in Cairo | 76.9M | 2.11 GiB | `bench/direct-statement` |
| Blake2s notes, the spend run directly in Cairo | 78.9M | 2.09 GiB | `bench/direct-statement` |
| A STRK20 transaction | 73.2M | 2.11 GiB | `bench/direct-statement` |

Keeping M31 notes means verifying an M31 proof inside Cairo, and that verifier is what makes the
trace large. A hash that Cairo runs natively removes the verifier altogether. The proof's cost is
then set by fixed work: the bootloader (1,914 Blake2s compressions) and the OS hashing the
statement account's bytecode. The spend's own hashing is about 90 compressions.

## Decision

1. **Notes use BLAKE2s-256 (RFC 7693).**
   - Each domain (`AUTH`, `NK`, `OWNER`, `IDENTITY`, `INNER`, `NOTE`, `NODE`, `NF`) sits in the
     personalisation field. The salt holds `TMV1` and, for tree nodes, the level.
   - `AUTH` and `NK` are keyed by the spending secret, the identity handle by `ak`, and the
     nullifier by `nk`.
   - Inputs use fixed-width little-endian encodings: 32 bytes for felts and digests, 16 for
     amounts and 4 for leaf positions.
   - Digests keep all 256 bits. They travel as two felts (the low and the high 128 bits) and are
     stored as `u256`.
2. **The wallet proves the whole spend itself.**
   - The R0 rules run directly in a Cairo statement account, `R0Statement`. The wallet runs it in
     the virtual OS and proves that execution on the small proof path.
   - The account accepts only prove-only transactions: version 3, with no fee, tip or resource
     price. It runs only when called by the OS.
   - It emits one message, `[class_hash, 'TMPZR0_DIRECT_B2S', chain, pool, binding]`.
   - No server takes part in proving, and there is no M31 client circuit kept as a fallback.
3. **A new pool, pool V4, keeps pool V3's rules.**
   - Pool V4 is pool V3 over 256-bit digests: deposits of ERC20, ERC721 and ERC1155, spends, open
     notes, shadow accounts, expiry, roots by block height, timelocked owner levers, and no fees.
   - It hashes notes and tree nodes with the relation's own Blake2s code, so the pool and the
     statement cannot disagree.
   - Its tree stores a frontier slot only for a complete left node. That cut 42–63% of a call's
     gas against pool V3's rule, with the same roots.
   - A routing adapter accepts the statement's message only from the pinned account and its
     live class.
4. **Public-side hashes stay felt252 Poseidon.** These are the binding (`TMR0_BIND_B2S`), asset
   identifiers, execution intents and delivery digests.
5. **The statement stays small.** A proven run must use at most 3,276 Blake2s compressions, so
   that the Blake part of the trace stays at 2¹⁸ rows and the proof stays phone-sized. Every spend
   shape must give the same trace component sizes, so that the proof's shape reveals nothing
   about the spend.

## Alternatives considered

- **Keep M31 notes and server wrapping (ADR-0024).** Each spend needs about 2 minutes and 28 GiB
  on an operated server. The compact proof's hiding argument is still being qualified.
- **Keep M31 notes and wrap on the device.** It fits the small proof path after calldata packing
  and bytecode trims, but it needs 7.95 GiB. That reaches desktops, not phones or browsers.
- **Wait for native M31 arithmetic in Cairo** (the `qm31` libfuncs). They are unaudited and not
  available in contracts. A projection for a faithful R0 V6 on them is about 206M cells, roughly
  3.7 GiB, which is still above a phone's budget.
- **felt252 Poseidon notes.** They cost the same to prove (2.11 GiB) and less on chain: a
  deposit costs about 1.94M L2 gas against 2.65M with Blake2s, in the measurement pools. Blake2s
  was chosen for these reasons:
  - it is a conservative ARX design with full 128-bit collision resistance;
  - RFC 7693 gives standard keyed modes for the PRFs;
  - every platform the wallet runs on has a fast, independent implementation, which helps note
    scanning and testing.
  The Blake2s statement still fits the 2¹⁸ budget with about 600 compressions to spare.
- **A hybrid** (Blake2s notes and a felt252 Poseidon tree). It puts two hash suites under review
  and saves little gas.

## Consequences

- **No proving service for ordinary spends.** The wrapping server and its operation are no longer
  needed for them. A relayer is still needed for unlinkable submission.
- **Privacy rests on StarkWare's recursion blinding.** The witness sits in the Cairo trace that
  the device proves. As with a STRK20 transaction proved locally, its privacy in the proof that
  leaves the device rests on that blinding. Real value stays gated on it being reviewed.
- **A new anonymity set.** Pool V4 is a new deployment. Its notes do not mix with the M31 pool's,
  and the two routes are told apart by their statement accounts.
- **More gas than felt252 Poseidon, far less than M31.** Pool V4 measured 3.77M L2 gas for an
  ERC20 deposit, 3.07M for a transfer and 4.30M for a withdrawal on a warm pool, against 52–58M
  for the M31 pool.
- **Work to port.**
  - Policy notes (P1) need a Blake2s statement and pool V4 support.
  - The SDK needs the new derivations, witness building and the Outis prover.
  - The developer guide's M31 material stays for the deployed pool.
  - ADR-0027's vault window sends `Cross-Origin-Opener-Policy: unsafe-none`, so it cannot run
    threaded WebAssembly. Proving in the vault needs another origin policy or a separate window.
- **New dependencies.**
  - The small proof path and the virtual OS version that Sepolia's gateway accepts. Starknet
    0.14.5 will change the OS.
  - Sierra 1.10 for new declarations.
- **Phase 1 is done** (`bench/b2s`).
  - The R0 relation, `R0Statement`, pool V4 and the routing adapter are built.
  - 47 standalone checks run against an independent `hashlib` reference, and 181 pool tests pass.
  - An independent Math Reviewer found no Critical, High or Medium issues, and its Low findings
    are fixed.
  - All ten test spends prove at 2¹⁸ with 2,676–2,678 compressions, in 2.12 GiB.
- **Before this ADR is accepted:**
  - a phone or browser run of the proof;
  - a Sierra 1.10 build;
  - the virtual OS that Sepolia's gateway accepts;
  - P1 over Blake2s.
