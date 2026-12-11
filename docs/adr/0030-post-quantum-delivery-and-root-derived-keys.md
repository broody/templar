# ADR-0030: Post-quantum note delivery and root-derived keys

- Status: Proposed
- Date: 2026-12-11
- Deciders: broody
- Would supersede: [ADR-0021](0021-push-only-payments.md)'s reusable receiving addresses that need
  no registration, and its exclusion of persistent delivery channels.
- Would amend:
  - [ADR-0027](0027-one-wallet-model.md) decisions 4 and 5, on where the Templar keys come from;
  - [ADR-0029](0029-blake2s-notes-proven-on-the-device.md), whose pool V4 gains the registry,
    contact records and accumulators;
  - [ADR-0007](0007-public-event-minimization.md), with two new public events.
- Specifications: [the wallet formats spec](../wallet-formats-spec.md) and
  [the pool V4 spec](../pool-v4-spec.md) (draft).
- Evidence: [`bench/wallet-formats`](../../bench/wallet-formats/README.md). Its 43 checks include
  the official X-Wing vectors and all 100 HQC-1 known-answer tests. Its
  [review record](../../bench/wallet-formats/review.md) covers three Math Review rounds.

## Context

**Delivery is the part that isn't post-quantum.** Spending is hash-based: the Blake2s notes,
nullifiers and tree, a spend key that is only a hash preimage, and the STARK proofs. Notes are
delivered in X25519 sealed boxes. Anyone who stores those ciphertexts today could read them once a
quantum computer exists. The lattice results of 30 November 2026 also make it unwise to rest
delivery on ML-KEM alone.

**Keys have to follow the wallet across devices.** In Outis, a STRK20 wallet loaded on Android
brings its private data with it, because every key comes from the wallet's root. ADR-0027 gave
Templar a seed of its own, which a user would have to export to each device.

**Users like plain addresses.** STRK20 pays an ordinary `0x…` address. ADR-0021's cloaked
receiving addresses let a recipient receive with no registration. A post-quantum version of them
would carry over a kilobyte of public keys, and every note would carry a KEM ciphertext of about
189 felts.

## Decision

1. **Templar keys come from the wallet's root.**
   - Each `(chain, pool, account index)` gets its keys by HKDF from the root, under labels that
     start `templar/seed/v1` (formats spec §2).
   - In Outis the root is `HKDF-SHA256(seed, info "outis/seed/v1")` with an empty salt. This was
     checked in Outis's `wallet/packages/core/src/keys.ts`.
   - Every device that holds the root has every Templar key, with no export.
   - The root isn't derived from any Stark key. A quantum forger of an account's Stark key learns
     nothing about the root.

2. **Recipients register a plain `0x…` address once.**
   - The pool keeps a write-once registry. An entry holds the account's Templar `receiver` and its
     combined KEM public key: 3,489 bytes, or 114 felts.
   - Only the account itself can register. No one can change or delete an entry, the owner
     included.
   - Each registered address uses its own account index, and a `receiver` can be registered only
     once.
   - The pool stores a Poseidon commitment to each entry. Payers check a fetched entry against a
     storage proof of that commitment, at a state root anchored to L1 or agreed by two providers.
   - **There are no cloaked addresses.** There is one kind of address.

3. **A second receiving account is funded by a Templar withdrawal.** A user who wants to receive
   without revealing their main address uses another account from the same root:
   1. The wallet computes the new account's address.
   2. It withdraws a little STRK from the pool to that address, as an ordinary relayed spend.
   3. The new account deploys itself and registers.

   The relayer needs no new job. The wallet should suggest a delay and a common amount, so the
   withdrawal doesn't line up with the main account's activity.

4. **Delivery uses contacts.**
   - A payer opens one contact per recipient with the combined KEM, and posts a contact record of
     5,681 bytes (184 felts). The record names nobody.
   - The record includes 4 felts of sealed recovery data, so the payer's new device recovers its
     contacts with no registry lookups.
   - Every note after that is symmetric: `tag ‖ nonce ‖ XChaCha20-Poly1305`. The tag is an HMAC of
     a per-contact counter.
   - Contact records are opened ahead of payments, in their own transactions through the relayer.
   - Change notes use keys from the sender's own root, with no contact.

5. **The KEM is X-Wing (ML-KEM-768 + X25519) combined with HQC-1 v5.1.0.**
   - The two ciphertexts sit side by side. A SHA3-256 combiner joins the secrets, ciphertexts and
     public keys.
   - A contact stays confidential if any one of ML-KEM, HQC or X25519 holds. X25519 covers only
     classical attackers.
   - Hiding whom a contact is for needs both ML-KEM and HQC to hold. Nesting one ciphertext inside
     the other was considered and rejected (below).

6. **Notes are 10 felts:** 310 bytes, with a 254-byte plaintext. A policy note's 206-byte backup
   fits with 48 bytes spare, and ordinary notes keep 140 bytes for later fields such as a memo.
   On-chain size is the same as today's.

7. **Counter limits are fixed for every wallet.** Recipients look 64 tags ahead of their highest
   match. A sender keeps at most 16 pending reservations per contact, with a counter gap of at
   most 48. These are wallet rules, not pool constants, but every wallet has to use the same ones.

8. **Wallets prove that a sync is complete.** The pool keeps five running accumulators, over
   contact records, notes, nullifiers, open-note fundings and NFT asset registrations. A wallet
   reads them by storage proof and refuses balances when they don't match. A sync's state root
   must be at most 10 minutes old.

9. **Ledger accounts get Templar keys only through a Ledger derivation (phase 2 in formats spec
   §2.11).**
   - The Ledger app derives a symmetric key by SLIP-0021 from the Ledger's own seed, after the
     user confirms. The Templar root is HKDF of that key.
   - Templar won't give a Ledger user a separate Templar seed (phase 1).
   - Templar keys must never come from a signature. That includes Outis's existing Ledger root,
     `outis/ledger/root/v1`, which is derived from a Ledger signature.
   - Until a Ledger app ships that derivation, a Ledger account can still deposit into a Templar
     account held by a software root, and receive withdrawals from it. It can't hold Templar keys
     or register.

10. **The operated parts' post-quantum posture** (TODO D3, D4 and E1):
    - The pool owner, which can swap the verifier, must be an all-SLH-DSA account (OutisAccount
      0.6.0 with an SLH-DSA owner and an SLH-DSA guardian). The contract can't enforce this, so it
      is a deployment rule.
    - Depositors are not restricted. Outis makes a hybrid account with an SLH-DSA guardian its
      default.
    - The relayer stays on a Stark key with a small balance. A forged relayer can't steal notes.

## Alternatives considered

- **A KEM ciphertext in every note** (post-quantum cloaked addresses). Recipients wouldn't need to
  register, but each note would cost at least 189 felts instead of 10.
- **X-Wing alone.** It is smaller, but its post-quantum part is lattice-only. HQC is code-based, so
  it still holds if lattices fall.
- **HQC with X25519 and no ML-KEM.** That gives one post-quantum assumption, on a younger scheme.
- **Nesting one KEM ciphertext inside the other.** Hiding the recipient would then rest on the
  outer KEM alone, rather than on both. It also complicates the security proof.
- **8 or 9 felts per note.** 8 felts can't hold a policy note's backup. 9 fits it with 17 bytes
  spare. The size can't change once the pool is deployed, so 10 was chosen for headroom.
- **Dropping the payer's recovery data from contact records** would save 4 felts per record. A new
  device would then need a registry lookup per contact to recover them.
- **A Templar-only seed** (ADR-0027). It works, but each device needs an export, which the root
  makes unnecessary.
- **A separate Templar seed for Ledger users (phase 1).** It works with today's Ledger apps, but
  the user has a second backup, and a phase-1 account can never move to phase 2, because entries
  are write-once.
- **Outis's signature-derived Ledger root.** It works today with one backup. Outis signs a fixed
  message with a key that owns no account, so that key's public key never appears on chain. The
  root's secrecy would still rest on keeping a public key secret: anyone who learns it could
  recover the root with a quantum computer. It also relies on the Starknet app signing
  deterministically forever.
- **Relayer or paymaster sponsorship for second accounts.** It is smoother for users, but adds an
  operated service and needs abuse limits. Outis accounts support outside execution (SNIP-9), so
  this stays possible later.
- **Unauthenticated registry lookups.** A dishonest RPC could swap in its own key and read every
  note on that contact.

## Consequences

**Easier:**
- One backup and every device. A wallet rebuilds keys, contacts, counters and notes from the root
  and the chain.
- Plain `0x…` addresses, as STRK20 has.
- Delivery is post-quantum, with a code-based hedge against lattice attacks. Spends cost the same
  calldata as today.

**Harder, or new obligations:**
- **Recipients must register before their first payment.** Registration costs one transaction and
  puts the account on a public list of receiving accounts, as STRK20's registration does.
- **Accounts that haven't registered** can be registered first by a future quantum forger of their
  Stark key. Wallets warn payers about Stark-only recipients that haven't registered.
- **Per-contact state.** Each device rebuilds contacts and counters from the chain, and the
  reservation rules have to be implemented exactly.
- **One broken contact exposes every note in that relationship.**
- **Spam contact records** cost each recipient two decapsulations to reject.
- **Registry authentication is classical only.** Starknet's storage tries use Pedersen hashes.
- **Ledger users wait for phase 2.** Templar has to get the SLIP-0021 derivation into Ledger's
  Starknet app or ship a Templar Ledger app.
- **Wallets need constant-time libraries** for ML-KEM, X25519, HQC and the AEAD. The Python
  reference is not constant-time.
- **Two new public events** (amending ADR-0007). `RecipientRegistered` reveals which accounts
  receive. `ContactPublished` reveals that some contact was opened, but not between whom.
- **P1 has two format gaps** for B2. Its refund note needs a nonce and tag derived from the policy
  nonce. Its outcome notes need tags that don't hold contact counter reservations.

**Before this ADR is accepted:**
- a Math Reviewer and protocol review of this ADR and the pool V4 spec, including the combiner's
  quantum-random-oracle bound (formats spec §10.9, question 7);
- a check that the final NIST HQC standard (FIPS 207) and the chosen Rust or WebAssembly library
  keep HQC-1 v5.1.0's sizes and even weights;
- B1 built, with the differential test against the Python reference (pool V4 spec §12).
