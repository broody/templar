# Context: the decisions the wallet formats spec builds on

Templar is a private token pool on Starknet. Its notes are hashed with BLAKE2s-256, and the wallet
proves each spend on the user's own device as a native Starknet small proof (ADR-0029,
`bench/b2s`). The owner made the decisions below on 2026-12-09. They are inputs to the spec, not
open questions. If one of them looks wrong, say so in PROGRESS.md and keep going with the rest.

## 1. Post-quantum security

No Templar secret and no note payload may depend on elliptic curves alone. Spending is already
hash-based:
- the notes, nullifiers and tree use Blake2s;
- the spend key `sk` is only a hash preimage;
- the proofs are STARKs.

The gap is note delivery. Today it uses X25519 sealed boxes (`sdk/core/src/sealbox.rs`), and
anyone who stores those ciphertexts can read them once a quantum computer exists.

## 2. Keys come from the wallet's root secret

- The wallet (Outis) has a seed. Its words are only an encoding of it. Outis computes
  `root = HKDF-SHA256(seed, info "outis/seed/v1")` and derives each account's Stark key from the
  root. Passkey wallets keep a random seed sealed under the passkey's WebAuthn PRF output.
- Templar derives all of its keys from that root, per chain, pool and account index, with
  HKDF-SHA256 and `templar/…` labels. That way every device that loads the wallet has the same
  Templar keys, with no export.
- Templar keys are **never** derived from the account's Stark private key. A quantum attacker can
  recover that key from its public key on chain. HKDF means the Stark key doesn't lead back to the
  root.
- Ledger accounts have no extractable root. Their fallback is an open question: say what you'd do.
- The spend key relation is fixed by `bench/b2s/cairo/relation/src/blake.cairo` and must not
  change. `sk` is 32 bytes, `ak = AUTH(sk)`, `nk = NK(sk)` and `receiver = OWNER(ak ‖ nk)`, each a
  keyed or unkeyed BLAKE2s-256 as that file defines.

## 3. Receiving: plain Starknet addresses, through a registry

- A recipient registers once, from their own Starknet account, in a registry in the pool. The
  entry is keyed by the account's address. It holds their Templar `receiver` (32 bytes) and their
  combined KEM public key (§5).
- Entries are **write-once**: nobody, the account included, can overwrite one. A quantum forger
  of a Stark key could otherwise redirect payments.
- Only recipients register. Payers don't. **Changed 2026-12-11 (ADR-0030):** every account registers
  before it pays or receives, so a new device can skip contact records from before the user joined.
- There are **no cloaked addresses**. To receive without revealing their main account, a user
  registers a second account.
- A payer looks up one entry directly over OHTTP, once, when they open the contact (§4).
  Downloading buckets of the registry, or PIR, may come later.

## 4. Delivery: STRK20-style contacts

- **One KEM per payer→recipient pair, never per note.**
  - The payer encapsulates to the recipient's registered key and posts a **contact record**: the
    KEM ciphertexts and a 16-byte check value.
  - The record names nobody.
  - The recipient finds it by trial-decapsulating new contact records.
  - Both sides derive an encryption key `k_enc` and a tag key `k_tag` from the shared secret.
  - Contacts are directional. B paying A uses a separate contact.
- **Contact records are opened ahead of payments**, in their own transaction through the
  relayer. An observer then can't mark a payment as someone's first payment to a new contact.
- **Notes are symmetric only:** `tag ‖ nonce ‖ AEAD(k_enc, plaintext)`.
  - The i-th note to a contact carries `tag = PRF(k_tag, i)`.
  - Every note has the same size.
  - Nonces are random, so two devices that reuse a counter at the same moment only duplicate a
    tag. They never reuse a nonce.
- **Change** (notes to oneself) uses a symmetric key derived from the sender's own root, with no
  contact.
- **Across devices:**
  - The KEM key pair comes from the root.
  - The payer derives the encapsulation randomness from its root and the recipient's key, so any
    of its devices can recompute the shared secret.
  - Counters are rebuilt from the chain.
  - Nothing may need syncing between devices. Every contact, on both sides, must be rebuildable
    from the root and public chain data alone. Payer-side recovery is the hard part: after losing
    every device, how does the payer learn which contacts it opened?
- **Dummy outputs** carry a note-shaped ciphertext that must be indistinguishable from a real
  one.
- **The sticky dummy input** is the dummy a single-input note reuses once a statement naming it
  has left the wallet (`docs/sdk-spec.md` §3.3). It is derived from the root and the note's
  commitment, so every device picks the same one.
- **The later compact scan** must be possible on top of these formats. A recipient decapsulates
  only contact records, then matches each known contact's notes by precomputed tags, with no
  public-key work per note.

## 5. The KEM: X-Wing combined with HQC-128

- **X-Wing** is ML-KEM-768 combined with X25519: draft-connolly-cfrg-xwing-kem, version 06. Its
  public key is 1,216 bytes, its ciphertext 1,120 bytes, and its decapsulation key a 32-byte seed.
  The three official test vectors are in `vendor/x-wing-draft06/test-vectors.json` (from the
  RustCrypto `x-wing` 0.1.1 crate).
- **HQC-128** is a code-based KEM, NIST's 2025 backup to ML-KEM. It is here because of the
  lattice results published on 2026-11-30, which are asymptotic and impractical, but are lattice
  results all the same. Its public key is about 2.2 KB and its ciphertext about 4.4–4.5 KB. Pin
  the exact HQC specification version in the spec. Nothing in this environment implements HQC.
  Treat it as an interface with byte-string inputs and outputs, and say what has to be checked
  once an implementation is pinned.
- **X25519 stays** inside X-Wing. It costs 32 bytes and covers a classical break or an
  implementation bug in the young post-quantum schemes until quantum computers exist.
- **We design the combiner** that merges X-Wing's and HQC's shared secrets. It must stay secure
  if either one holds. Follow X-Wing's own style: hash the shared secrets together with the
  ciphertexts and the public keys they depend on, under a domain label. It needs a math review,
  so state its security argument.

## 6. The pool and the proof

- The R0 relation and `R0Statement` see only the **delivery digest** of each output's
  ciphertext: `Poseidon('CTRL_DELIVERY_V1', length, words…)`, computed by the pool
  (`bench/b2s/pool/src/spend.cairo`). They don't change.
- The pool's fixed ciphertext length (`PAYLOAD_LENGTH`, 10 felts today) changes to the new note
  size. Felt encoding follows today's rule: 31-byte big-endian words, then a shorter last word.
- The pool gains a contact-record entry point and the registry. The pool spec is a separate,
  later task. This spec defines the bytes and the felts the pool must accept, not the Cairo.

## Out of scope

- Policy-note (P1) plaintexts, the Cairo code, the SDK code and the pool spec.
- Keep a plaintext type field, so a policy-note type can be added later.
