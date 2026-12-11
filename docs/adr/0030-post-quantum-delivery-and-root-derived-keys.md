# ADR-0030: Post-quantum note delivery and root-derived keys

- Status: Proposed
- Date: 2026-12-11 (revision 3, after the review and its delta check)
- Deciders: broody
- Would supersede: [ADR-0021](0021-push-only-payments.md)'s reusable receiving addresses that need
  no registration, and its exclusion of persistent delivery channels.
- Would amend:
  - [ADR-0027](0027-one-wallet-model.md) decisions 4 and 5, on where the Templar keys come from;
  - ADR-0027 decision 3. The relayer also submits contact records, and registry lookups need
    OHTTP again;
  - [ADR-0029](0029-blake2s-notes-proven-on-the-device.md), whose pool V4 gains the registry,
    contact records, accumulators and checkpoints;
  - [ADR-0007](0007-public-event-minimization.md), with two new public events.
- Specifications: [the wallet formats spec](../wallet-formats-spec.md) and
  [the pool V4 spec](../pool-v4-spec.md) (draft).
- Evidence: [`bench/wallet-formats`](../../bench/wallet-formats/README.md). Its 43 checks include
  the official X-Wing vectors and all 100 HQC-1 known-answer tests. Its
  [review record](../../bench/wallet-formats/review.md) covers three Math Review rounds.
- Review: a Math Reviewer and a protocol review of revision 1 and the pool V4 spec, then a delta
  check of revision 2. Each gave CONDITIONAL GO, and revision 3 applies their conditions
  ([record](../reviews/pool-v4-adr-0030-review.md)).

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
   - Each `(chain, pool, account index)` gets its keys by HKDF from the root, under the labels in
     formats spec §2.10 (`templar/wallet/v1`, `templar/account/v1` and the per-purpose labels).
   - In Outis the root is `HKDF-SHA256(seed, info "outis/seed/v1")` with an empty salt. This was
     checked in Outis's `wallet/packages/core/src/keys.ts`.
   - Every device that holds the root has every Templar key, with no export.
   - The root isn't derived from any Stark key. A quantum forger of an account's Stark key learns
     nothing about the root.
   - **Outis seeds are 16 bytes,** so every Templar key in Outis has at most 128 bits of entropy.
     That is NIST level 1 against a quantum attacker, the same level as HQC-1. A Grover search
     over seeds would take about `2^64` sequential steps.

2. **Every account registers a plain `0x…` address once,** payers included, and index 0 first
   (decided 2026-12-11).
   - The pool keeps a write-once registry. An entry holds the account's Templar `receiver` and its
     combined KEM public key: 3,489 bytes, or 114 felts.
   - Only the account itself can register. No one can change or delete an entry, the owner
     included.
   - The pool doesn't refuse a `receiver` that another address registered. Refusing it would let
     anyone who saw a pending registration squat the `receiver` and burn the owner's account index.
     Wallets still never register one account index under two of their own addresses.
   - The pool stores a Poseidon commitment to each entry. Payers check a fetched entry against a
     storage proof of that commitment, at a state root that two independent providers agree on.
     The storage tries use Pedersen hashes, so against a quantum attacker the proven value itself
     must also come from two providers.
   - Each account index's address is a function of the root and the index alone. A wallet checks
     the registry for that one address before registering a new index.
   - **There are no cloaked addresses.** There is one kind of address.

3. **A second receiving account is funded by a Templar withdrawal.** A user who wants to receive
   without revealing their main address uses another account from the same root.
   1. The wallet computes the new account's address from its account index.
   2. It withdraws enough STRK from the pool to that address to deploy and register at a high gas
      price, as an ordinary relayed spend. If the user holds no STRK notes, the wallet first swaps
      into STRK inside the pool, through an open note, never by depositing from the main account.
   3. The new account deploys itself and registers.

   The new account must share nothing on chain with the main account: no owner key, guardian,
   session key or recovery setting. It must never transact with the main account. The wallet
   should suggest a delay and a common amount for the withdrawal. A new device finds the account
   by scanning account indexes, as it finds the main one. The relayer needs no new job for this
   flow.

   Index 0 registers first (decision 4). So a user who wants only a hidden receiving account
   still registers index 0, usually their main address, or makes index 0 the hidden account.

4. **Delivery uses contacts.**
   - A payer opens one contact per recipient with the combined KEM, and posts a contact record of
     5,681 bytes (184 felts). The record names nobody.
   - The record includes 4 felts of sealed recovery data, so the payer's new device recovers its
     contacts with no registry lookups.
   - Every note after that is symmetric: `tag ‖ nonce ‖ XChaCha20-Poly1305`. The tag is an HMAC of
     a per-contact counter.
   - Contact records are opened ahead of payments, in their own transactions through the relayer.
     The relayer accepts them under the same payment rule as spends (blind tickets, TODO D3), so
     it can't be drained by free records.
   - Change notes use keys from the sender's own root, with no contact.
   - A wallet registers an account before opening any contact from it, registers its account
     indexes in increasing order, and registers an account before its entry becomes public any
     other way, such as through an exported viewing key. Decision 8 relies on all three rules.

5. **The KEM is X-Wing (ML-KEM-768 + X25519) combined with HQC-1 v5.1.0.**
   - The two ciphertexts sit side by side. A SHA3-256 combiner joins the secrets, ciphertexts and
     public keys.
   - A contact stays confidential if any one of ML-KEM, HQC or X25519 holds. X25519 covers only
     classical attackers.
   - Hiding whom a contact is for needs both ML-KEM and HQC to hold. Nesting one ciphertext inside
     the other was considered and rejected (below).

6. **Notes are 10 felts:** 310 bytes, with a 254-byte plaintext.
   - A policy note's 206-byte backup fits with 48 bytes spare.
   - Ordinary notes keep a 140-byte extension region. Version 1 wallets accept any bytes there and
     ignore them, so a later field such as a memo still reaches older wallets.
   - On-chain size is the same as today's.

7. **Counter limits are fixed for every wallet.** Recipients look 64 tags ahead of their highest
   match. A sender keeps at most 16 pending reservations per contact, with a counter gap of at
   most 48. These are wallet rules, not pool constants, but every wallet has to use the same ones.

8. **Wallets prove that a sync is complete.**
   - The pool keeps five running accumulators, over contact records, notes, nullifiers, open-note
     fundings and NFT asset registrations. A wallet reads them by storage proof and refuses
     balances when they don't match.
   - The pool stores a checkpoint of each accumulator every 1,024 events, and each address's
     contact count when it registered. A new device starts the contact stream at the checkpoint
     before account index 0 registered, so contact spam from before then costs it nothing. It
     reads those values once, over OHTTP, because they name the user's address. The other
     streams' checkpoints are kept for the compact scan (TODO F1), because the pool can't gain
     them later.
   - A sync's state root must be at most 10 minutes old, by a timestamp the providers agree on.

9. **Ledger accounts get Templar keys only through a Ledger derivation (phase 2 in formats spec
   §2.11).**
   - The Ledger app derives a symmetric key by SLIP-0021 from the Ledger's own seed, after the
     user confirms. The Templar root is HKDF of that key.
   - The root goes to the host, which proves spends. So the Ledger protects the Templar keys at
     rest, through its seed, but not while the wallet is in use.
   - Templar won't give a Ledger user a separate Templar seed (phase 1).
   - Templar keys must never come from a signature. That includes Outis's existing Ledger root,
     `outis/ledger/root/v1`, which is derived from a Ledger signature.
   - Until a Ledger app ships that derivation, a Ledger address can't receive private payments.
     It can still deposit into a Templar account held by a software root, and receive
     withdrawals from it.

10. **The operated parts' post-quantum posture** (TODO D3, D4 and E1):
    - The pool owner, which can swap the verifier or add a route, must be an all-SLH-DSA account
      (OutisAccount 0.6.0 with an SLH-DSA owner and an SLH-DSA guardian). So must the deposit
      list provider (ADR-0028), if it's built. The contract can't enforce this, so it is a
      deployment rule.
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
- **Strict zero padding in version 1.** Any later field would then need every wallet to upgrade
  first, or older wallets would silently miss the notes.
- **Dropping the payer's recovery data from contact records** would save 4 felts per record. A new
  device would then need a registry lookup per contact to recover them.
- **The pool refusing a `receiver` registered elsewhere.** It stops a user's own wallet from
  linking two addresses by mistake, but lets anyone squat a `receiver` from a pending
  registration.
- **Commit-then-reveal registration.** It stops squatting too, but takes two transactions and a
  more complex pool.
- **Only recipients register.** Payers would stay off the public list, but a new device would
  have to download every contact record ever published to find its own outgoing contacts.
- **A fee per contact record.** It would add a fee path to a pool that has none. Checkpoints
  bound what spam costs a new device, and gas is the spammer's cost.
- **A Templar-only seed** (ADR-0027). It works, but each device needs an export, which the root
  makes unnecessary.
- **24-word seeds for Templar wallets in Outis.** They would reach level 3, matching ML-KEM-768.
  But HQC-1 is level 1 anyway, and existing 12-word wallets would need a new seed.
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
- **Unauthenticated registry lookups.** A dishonest RPC could substitute its own `receiver` and
  keys, and every payment on that contact would go to it.

## Consequences

**Easier:**
- One backup and every device. A wallet rebuilds keys, contacts, counters and notes from the root
  and the chain.
- Plain `0x…` addresses, as STRK20 has.
- Delivery is post-quantum, with a code-based hedge against lattice attacks. Spends cost the same
  calldata as today.

**Harder, or new obligations:**
- **Every account must register before it pays or receives.** Registration costs one transaction
  and puts the account on a public list of Templar accounts, payers included, as STRK20's
  registration of senders and recipients does.
- **Registration is a phishing target.** A malicious dApp call or session key could register an
  attacker's keys for the user's address, for good. Outis signs `register` only for a call it
  built from its own root, and session-key policies exclude `register`.
- **Anyone can copy a public registry entry** to another address. Payments to an exact copy reach
  the original owner, and a copy proves no link between the two addresses.
- **A viewing key proves only that it matches an address's entry,** not that the address's owner
  holds it, because entries can be copied. Attributing a viewing key to an address also needs a
  signature by that account.
- **Accounts that haven't registered** can be registered first by a future quantum forger of their
  Stark key, and a payer can't tell that registration from the owner's. Wallets show payers when a
  recipient's account has only a Stark signer, so they can confirm the address another way.
- **Per-contact state.** Each device rebuilds contacts and counters from the chain, and the
  reservation rules have to be implemented exactly.
- **Two uncoordinated devices** can rarely pick the same counter, which links those two notes
  publicly. It never breaks confidentiality.
- **One broken contact exposes every note in that relationship.**
- **Spam contact records** published after a wallet's registration still cost it two
  decapsulations per scanned account index to reject.
- **Registry authentication is classical only** unless the proven value comes from two
  providers. Starknet's storage tries use Pedersen hashes.
- **Payers look up registry entries over OHTTP.** ADR-0027 had made OHTTP optional.
- **Ledger users wait for phase 2.** Templar has to get the SLIP-0021 derivation into Ledger's
  Starknet app or ship a Templar Ledger app (TODO D5).
- **Wallets need constant-time libraries** for ML-KEM, X25519, HQC and the AEAD. The Python
  reference is not constant-time.
- **Two new public events** (amending ADR-0007). `RecipientRegistered` reveals which accounts
  receive. `ContactPublished` reveals that some contact was opened, but not between whom.
- **P1 has four format gaps** for B2 (formats spec §10.9, question 3). Its refund note needs a
  nonce and a tag derived from the policy nonce, with its own HMAC label, and a fixed counter field
  in its associated data. Its outcome notes need tags that don't hold contact counter
  reservations.

**Before this ADR is accepted:**
- a check that the final NIST HQC standard (FIPS 207) and the chosen Rust or WebAssembly library
  keep HQC-1 v5.1.0's sizes and even weights;
- the Python reference modelling checkpoints and the late start of the contact stream;
- B1 built, with the differential test against the Python reference (pool V4 spec §12).
