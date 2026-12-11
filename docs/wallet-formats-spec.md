# Templar Post-Quantum Wallet Formats Specification

Status: **Complete Draft (Sections 1–10)**, ready for review by Claude and the Math Reviewer before implementation.

## 1. Scope and Conventions

This specification defines Templar's post-quantum wallet formats for Pool V4 over BLAKE2s-256 notes (`bench/b2s`, ADR-0029). Two independent implementations that follow this specification must agree byte for byte on every derived key, wire encoding, felt sequence, and validation verdict.

This specification covers key derivation, the recipient registry entry, the combined KEM, contact records, encrypted notes including P1 plaintexts, receiving and recovery, viewing keys, object sizes, and security considerations. Cairo contracts, SDK architecture, and pool contract logic are out of scope.

### 1.1 Validation Rule

Every derivation and decoder validates all input lengths, integer bounds, canonical encodings, and nonzero constraints before hashing or running cryptographic operations. Any invalid input must return an error. Implementations must never panic or silently reduce out-of-range integers.

### 1.2 Scalar and Byte Encodings

The Starknet prime field modulus is:

```text
P_STARK = 2^251 + 17 * 2^192 + 1
        = 0x0800000000000011000000000000000000000000000000000000000000000001
```

Addresses, chain identifiers, pool identifiers, and asset identifiers must lie strictly below `ADDRESS_BOUND = 2^251` and must be nonzero.

| Notation | Byte length | Meaning |
| --- | --- | --- |
| `u32_be(x)` | 4 | Unsigned 32-bit integer `0 <= x < 2^32`, big-endian |
| `u32_le(x)` | 4 | Unsigned 32-bit integer `0 <= x < 2^32`, little-endian |
| `u64_be(x)` | 8 | Unsigned 64-bit integer `0 <= x < 2^64`, big-endian |
| `u128_be(x)` | 16 | Unsigned 128-bit integer `0 <= x < 2^128`, big-endian |
| `u128_le(x)` | 16 | Unsigned 128-bit integer `0 <= x < 2^128`, little-endian |
| `felt32_be(x)` | 32 | Starknet felt `0 <= x < P_STARK`, big-endian (used in HKDF contexts, registry keys, and plaintexts) |
| `felt32_le(x)` | 32 | Starknet felt `0 <= x < P_STARK`, little-endian (used in BLAKE2s note hashing, matching `blake.cairo`) |
| `a \|\| b` | `len(a) + len(b)` | Byte-string concatenation |
| `0x00^n` | `n` | `n` zero bytes |

### 1.3 Digest and Felt Conversions

Every BLAKE2s-256 value (`sk`, `ak`, `nk`, `receiver`, `rho`, `scope`, `inner`, `cm`, `nf`, `identity`) is canonically represented as 32 raw bytes `d[0..32]`. That order matches RFC 7693 BLAKE2s-256 output bytes and the eight little-endian `u32` words in `bench/b2s/cairo/relation/src/blake.cairo`.

A 32-byte digest `d` converts to two Starknet calldata felts as follows.

```text
digest_to_felts(d) = [u128_le(d[0..16]), u128_le(d[16..32])]
```

The inverse `felts_to_digest([lo, hi])` rejects any span whose length is not 2, or any felt not in `[0, 2^128)`. It returns `u128_le(lo) || u128_le(hi)`.

Arbitrary fixed-length byte arrays of `N > 0` bytes convert to Starknet calldata felts using 31-byte big-endian words, matching `bench/b2s/pool/src/spend.cairo` and `sdk/core/src/sealbox.rs`. Let `q = N // 31` and `r = N % 31`. The felt count is `ceil(N / 31)`.

- Each full word `w_k` for `0 <= k < q` encodes `b[31*k .. 31*k + 31]` as an unsigned big-endian integer strictly below `2^248`.
- If `r > 0`, the final word `w_q` encodes `b[31*q .. N]` as an unsigned big-endian integer strictly below `2^(8*r)`.

The inverse `felts_to_bytes(words, N)` rejects any span whose length differs from `ceil(N / 31)`, any full word not in `[0, 2^248)`, and any final word not in `[0, 2^(8*r))`.

### 1.4 Cryptographic Primitives

This specification uses the following fixed primitives.

- **HKDF-SHA256** (RFC 5869) over SHA-256 (FIPS 180-4). `HKDF-Extract(salt, ikm)` returns a 32-byte pseudorandom key (`PRK`). `HKDF-Expand(prk, info, L)` returns `L` bytes for `1 <= L <= 8160`.
- **SHA-256** (FIPS 180-4) and **HMAC-SHA256** (RFC 2104).
- **SHA3-256**, **SHA3-512**, and **SHAKE256** (FIPS 202), used by X-Wing, HQC-1, and the KEM combiner.
- **BLAKE2s-256** (RFC 7693), with the exact domain parameters in `bench/b2s/cairo/relation/src/blake.cairo`.
- **X-Wing** (`draft-connolly-cfrg-xwing-kem-06`), combining FIPS 203 ML-KEM-768 and RFC 7748 X25519. Public key: 1,216 bytes. Ciphertext: 1,120 bytes. Decapsulation key seed: 32 bytes. Encapsulation seed: 64 bytes. Shared secret: 32 bytes.
- **HQC-1** (v5.1.0, `gitlab.com/pqc-hqc/hqc` tag `v5.1.0` dated `2026-10-26`, specification PDF dated `2026-11-09`; 128-bit level, formerly HQC-128). Public key: 2,241 bytes. Decapsulation key (compressed seed): 32 bytes. Ciphertext: 4,433 bytes. Encapsulation seed: 32 bytes. Shared secret: 32 bytes.
- **XChaCha20-Poly1305** (`draft-irtf-cfrg-xchacha-03` with RFC 8439 ChaCha20-Poly1305). Key: 32 bytes. Nonce: 24 bytes. Authentication tag: 16 bytes.
- **Starknet Poseidon** (`poseidon_hash_span` over `P_STARK`), used only for public-side hashes (`CTRL_DELIVERY_V1`, `TEMPLAR_ASSET_V1`, `TMR0_BIND_B2S`, `OPEN_EXEC_V1`, `TEMPLAR_IDENTITY_V1`).

---

## 2. Keys and Derivations

Every Templar secret derives from a single 32-byte wallet root secret `root` through HKDF-SHA256. No Templar key may ever depend on an elliptic-curve private key or an elliptic-curve signature.

### 2.1 Wallet Root Secret

The host wallet supplies a 32-byte high-entropy secret `root`.

- In **Outis**, the wallet holds a seed encoded as mnemonic words (or a random seed sealed under a WebAuthn PRF passkey). Outis computes `root = HKDF-SHA256(salt = empty, IKM = seed, info = "outis/seed/v1", L = 32)` and derives Stark account keys separately from `root`. Because HKDF-SHA256 is one-way, recovering an account's Stark private key with a quantum computer does not reveal `root` or any Templar key.
- In a **standalone Templar wallet**, `root` is 32 fresh bytes from a CSPRNG, backed up as a 24-word BIP-39 English mnemonic (using the 32 bytes directly as BIP-39 entropy, without PBKDF2 or a passphrase).

**Entropy.** `root` is always 32 bytes, but its entropy is the seed's. Outis seeds are 16 bytes (12 words, `SEED_LENGTH = 16`), so in Outis every Templar key has at most 128 bits of entropy. That is NIST level 1 against a quantum attacker. A Grover search over seeds takes about `2^64` sequential steps, each checked against a public value derived from the root, such as the account's Stark public key or its registered `pk_kem`. HQC-1 is also level 1, so the seed is not the weakest part. A standalone wallet's 32-byte root has 256 bits (decided 2026-12-11, ADR-0030).

**Rejection rules for `root`:**

- Reject if `len(root) != 32`.
- Reject if `root == 0x00^32`.

Templar must never read or accept an account's Stark private key as input to any derivation.

### 2.2 Domain Separation, Contexts, and Account Gap Limit

Every `HKDF-Expand` `info` string in this specification begins with an ASCII domain label of the form `templar/<purpose>/v1` followed by a single `0x00` terminator byte. Labels use only printable ASCII bytes (`0x21..0x7E`), so no `label || 0x00` prefix can ever collide with another label. Every context field that follows `0x00` has a fixed byte length.

Account keys are scoped by `(chain, pool, account_index)`.

- `chain` must be an integer satisfying `0 < chain < 2^251`.
- `pool` must be an integer satisfying `0 < pool < 2^251`.
- `account_index` (`i`) must be an integer satisfying `0 <= i < 2^32`.

All context integers in HKDF `info` strings are encoded big-endian (`felt32_be` for `chain` and `pool`, `u32_be` for `account_index`).

**Account index gap limit (`ACCOUNT_GAP_LIMIT = 3`) and unified activity definition.** Index `0` is the default account. Each registered Starknet address must use its own distinct `account_index` (Section 3.1). Let `u` be the highest account index with confirmed on-chain activity at least 10 blocks deep in a complete sync. An account index `i` has **activity** on `(chain, pool)` if any of the following holds:

- Account `i` has a credited note or a policy creation backup whose reconstructed commitment matches its leaf. A policy backup represents locked value, not an ordinary spendable balance.
- Account `i` has at least one detected incoming contact record (`ContactPublished`).
- Account `i` has at least one recovered outgoing contact record (`ContactPublished`).

This exact three-condition definition governs both live derivation limits and fresh-device recovery (Section 7.4). Every condition is decided from data the wallet already scans in bulk.

Registration is deliberately **not** part of activity. Checking it would mean reading the registry for every scanned index, and those reads would show a server all of a user's registered addresses at once. Separate addresses exist precisely so they cannot be linked (Section 3.1). Leaving registration out loses nothing: a wallet never registers an index above `u + 3`, so recovery scans every registered index anyway.

- If no account has activity yet, a wallet may derive indexes `0..=3` and must reject `i > 3`.
- Once `u` exists, a wallet must refuse to derive or register any index `i > min(u + 3, 2^32 - 1)`.
- Recovery scans indexes `0..=3` first. Whenever activity is found at an index `j` above the current `u`, recovery updates `u = j` and extends the scan through `min(u + 3, 2^32 - 1)`. Recovery stops only when the three consecutive indexes above `u` have no activity.

### 2.3 Wallet, Pool, and Account PRKs

Templar uses a two-level HKDF-SHA256 hierarchy. The first level binds `root` to Templar. The second level isolates each `(chain, pool, account_index)` tuple.

```text
PRK_wallet = HKDF-Extract(salt = "templar/wallet/v1", IKM = root)            # 32 bytes

pool_ctx   = felt32_be(chain) || felt32_be(pool)                              # 64 bytes
k_store    = HKDF-Expand(PRK_wallet, "templar/store/v1\x00"    || pool_ctx, 32)
k_store_id = HKDF-Expand(PRK_wallet, "templar/store-id/v1\x00" || pool_ctx, 32)

acct_ctx   = felt32_be(chain) || felt32_be(pool) || u32_be(i)                 # 68 bytes
acct_ikm   = HKDF-Expand(PRK_wallet, "templar/account/v1\x00"  || acct_ctx, 32)
PRK_acct   = HKDF-Extract(salt = "templar/account/v1", IKM = acct_ikm)        # 32 bytes
```

- `k_store` encrypts the wallet's local database for `(chain, pool)`.
- `k_store_id` derives opaque local store record identifiers, separated from `k_store`.
- The label prefix `templar/policy/v1` is used for P1 policy notes (Section 6.4).

**Rejection rules:**

- Reject invalid `root`, `chain`, `pool`, or `i`.
- Reject if `k_store == 0x00^32`, `k_store_id == 0x00^32`, or `acct_ikm == 0x00^32`.

### 2.4 Spend Keys and BLAKE2s Relation Digests

Each account's spending secret `sk` is a 32-byte uniform hash preimage.

```text
sk       = HKDF-Expand(PRK_acct, "templar/spend/v1\x00", 32)                  # 32 bytes
ak       = BLAKE2s-256(msg = "",       key = sk, salt = "TMV1\x00\x00\x00\x00", person = "TMPLAUTH")
nk       = BLAKE2s-256(msg = "",       key = sk, salt = "TMV1\x00\x00\x00\x00", person = "TMPLNK__")
receiver = BLAKE2s-256(msg = ak || nk, key = "", salt = "TMV1\x00\x00\x00\x00", person = "TMPLOWNR")
```

**Rejection rules:**

- Reject if `sk == 0x00^32`, `ak == 0x00^32`, `nk == 0x00^32`, or `receiver == 0x00^32`.

This relation is fixed by `bench/b2s/cairo/relation/src/blake.cairo` and `spend.cairo`. For completeness, every BLAKE2s-256 domain used by Pool V4 and the R0 relation is listed below. All domains output 32 bytes and use the 8-byte salt `"TMV1" || u32_le(level)` with `level = 0` except for `NODE`.

| Domain | Personalization (8 B) | Mode | Key (32 B) | Message layout |
| --- | --- | --- | --- | --- |
| `AUTH` | `TMPLAUTH` | Keyed | `sk` | empty (0 B) |
| `NK` | `TMPLNK__` | Keyed | `sk` | empty (0 B) |
| `OWNER` | `TMPLOWNR` | Unkeyed | none | `ak (32 B) \|\| nk (32 B)` (64 B) |
| `IDENTITY` | `TMPLIDNT` | Keyed | `ak` | `scope (32 B)` (32 B) |
| `INNER` | `TMPLINNR` | Unkeyed | none | `receiver (32 B) \|\| rho (32 B)` (64 B) |
| `NOTE` | `TMPLNOTE` | Unkeyed | none | `felt32_le(chain) \|\| felt32_le(pool) \|\| felt32_le(asset) \|\| u128_le(amount) \|\| inner (32 B)` (144 B) |
| `NODE` | `TMPLNODE` | Unkeyed | none | `left (32 B) \|\| right (32 B)` (64 B); salt `"TMV1" \|\| u32_le(level)` |
| `NF` | `TMPLNF__` | Keyed | `nk` | `cm (32 B) \|\| u32_le(position)` (36 B) |

### 2.5 Combined KEM Key Pair Seeds

Each account derives two independent 32-byte decapsulation key seeds, one for X-Wing and one for HQC-1.

```text
dk_xwing = HKDF-Expand(PRK_acct, "templar/kem/xwing/v1\x00", 32)             # 32 bytes
dk_hqc   = HKDF-Expand(PRK_acct, "templar/kem/hqc1/v1\x00",  32)             # 32 bytes
```

- `dk_xwing` is passed directly to X-Wing `GenerateKeyPairDerand(dk_xwing)` to produce `(pk_xwing, dk_xwing)`, where `pk_xwing` is 1,216 bytes.
- `dk_hqc` is passed directly to HQC-1 `KeyGenDerand(dk_hqc)` (Section 4.2) to produce `(pk_hqc, dk_hqc)`, where `pk_hqc` is 2,241 bytes and `dk_hqc` is the 32-byte compressed HQC-1 decapsulation key (`seed_kem`).

Separating the two seeds ensures that an implementation bug or key leak in one KEM does not reveal the seed of the other KEM.

**Rejection rules:**

- Reject if `dk_xwing == 0x00^32` or `dk_hqc == 0x00^32`.
- Reject if the resulting public keys fail the KEM public-key validation rules in Section 4.

### 2.6 Change (Self-Note) Keys

Notes sent to oneself (spend change, self-deposits, and open-note destinations addressed to the sender's own account) do not open a contact. They use a symmetric channel derived from the account's `PRK_acct`.

```text
k_change     = HKDF-Expand(PRK_acct, "templar/change/v1\x00", 32)             # 32 bytes

self_ctx     = felt32_be(chain) || felt32_be(pool) || receiver                # 96 bytes
PRK_change   = HKDF-Extract(salt = "templar/change-keys/v1", IKM = k_change)  # 32 bytes
k_change_enc = HKDF-Expand(PRK_change, "templar/change-enc/v1\x00" || self_ctx, 32)
k_change_tag = HKDF-Expand(PRK_change, "templar/change-tag/v1\x00" || self_ctx, 32)
```

Deriving `k_change_enc` and `k_change_tag` from the single 32-byte `k_change` lets a full viewing key carry `k_change` compactly. Keeping `k_change` separate from `dk_xwing` and `dk_hqc` keeps change notes hidden from an incoming viewing key.

**Rejection rules:**

- Reject if `len(k_change) != 32`, `k_change == 0x00^32`, `len(receiver) != 32`, or `receiver == 0x00^32`.
- Reject invalid `chain` or `pool`.
- Reject if `k_change_enc == 0x00^32` or `k_change_tag == 0x00^32`.

### 2.7 Payer Keys and Per-Contact Derivations

Each account derives two independent payer keys for opening and recovering outgoing contacts.

```text
k_payer      = HKDF-Expand(PRK_acct, "templar/payer/v1\x00",      32)          # 32 bytes
k_payer_hint = HKDF-Expand(PRK_acct, "templar/payer-hint/v1\x00", 32)          # 32 bytes
```

- `k_payer` derives deterministic encapsulation randomness for each recipient.
- `k_payer_hint` is the XChaCha20-Poly1305 AEAD key that seals the 112-byte `payer_hint` (`recipient_address || receiver || ss_combined`) inside each outgoing contact record so a fresh device can recover every opened contact and its symmetric keys with zero registry lookups and zero KEM work. Because `payer_hint` seals `ss_combined`, a leaked `k_payer_hint` exposes every published outgoing contact (recipient address, `receiver`, `ss_combined`, and all notes sent on those contacts), matching `k_payer`'s exposure on already-published contacts without requiring a registry scan (Section 10.4). Both `k_payer` and `k_payer_hint` are excluded from IVK and FVK.

**Rejection rules:**

- Reject if `k_payer == 0x00^32` or `k_payer_hint == 0x00^32`.

#### 2.7.1 Derandomized Encapsulation Seeds

To open or recompute a contact to a recipient registered at `recipient_address` with `(receiver, pk_xwing, pk_hqc)`, the payer first validates all fields and computes the 32-byte registry entry digest.

| Field | Offset | Length (B) | Validation |
| --- | --- | --- | --- |
| `"templar/registry-entry/v1\x00"` | 0 | 26 | Fixed ASCII label with `0x00` |
| `felt32_be(chain)` | 26 | 32 | `0 < chain < 2^251` |
| `felt32_be(pool)` | 58 | 32 | `0 < pool < 2^251` |
| `felt32_be(recipient_address)` | 90 | 32 | `0 < recipient_address < 2^251` |
| `receiver` | 122 | 32 | Nonzero 32 bytes |
| `pk_xwing` | 154 | 1,216 | Exact length and valid X-Wing key (Section 4) |
| `pk_hqc` | 1,370 | 2,241 | Exact length and valid HQC-1 key (Section 4.2) |

Total preimage length is 3,611 bytes.

```text
entry_digest = SHA-256(
    "templar/registry-entry/v1\x00"
    || felt32_be(chain)
    || felt32_be(pool)
    || felt32_be(recipient_address)
    || receiver
    || pk_xwing
    || pk_hqc
)                                                                             # 32 bytes

PRK_payer   = HKDF-Extract(salt = "templar/payer/v1", IKM = k_payer)          # 32 bytes
eseed_xwing = HKDF-Expand(PRK_payer, "templar/contact-encaps/xwing/v1\x00" || entry_digest, 64)
eseed_hqc   = HKDF-Expand(PRK_payer, "templar/contact-encaps/hqc1/v1\x00"  || entry_digest, 32)
```

Binding `recipient_address` into `entry_digest` guarantees that two distinct Starknet accounts registering identical KEM public keys still receive distinct encapsulation seeds, distinct X-Wing ephemeral public keys, and distinct `payer_hint` nonces. Binding `receiver`, `pk_xwing`, and `pk_hqc` ties the seeds to the full write-once registry entry.

**Rejection rules:**

- Reject if `len(k_payer) != 32` or `k_payer == 0x00^32`.
- Reject any field failing the table validation above.
- Reject if `eseed_xwing == 0x00^64` or `eseed_hqc == 0x00^32`.

#### 2.7.2 Per-Contact Symmetric Keys

Once both sides hold the 32-byte combined KEM shared secret `ss_combined` (defined in Section 4), both derive the contact's encryption key, tag key, and check key using the recipient's `receiver` and the pool context.

```text
contact_ctx = felt32_be(chain) || felt32_be(pool) || receiver                 # 96 bytes
PRK_contact = HKDF-Extract(salt = "templar/contact/v1", IKM = ss_combined)    # 32 bytes

k_enc       = HKDF-Expand(PRK_contact, "templar/contact-enc/v1\x00"   || contact_ctx, 32)
k_tag       = HKDF-Expand(PRK_contact, "templar/contact-tag/v1\x00"   || contact_ctx, 32)
k_check     = HKDF-Expand(PRK_contact, "templar/contact-check/v1\x00" || contact_ctx, 32)
```

- `k_enc` is the 32-byte XChaCha20-Poly1305 key for notes sent over this contact.
- `k_tag` is the 32-byte PRF key for note tags over this contact.
- `k_check` is the 32-byte MAC key that authenticates the contact record's 16-byte check value.

Binding `chain`, `pool`, and `receiver` into `contact_ctx` blocks cross-chain replay, cross-pool replay, and rogue-key registrations where a third party copies another user's KEM public key alongside a different `receiver`.

**Rejection rules:**

- Reject if `len(ss_combined) != 32` or `ss_combined == 0x00^32`.
- Reject invalid `chain`, `pool`, or `receiver` (wrong length or all-zero).
- Reject if `k_enc == 0x00^32`, `k_tag == 0x00^32`, or `k_check == 0x00^32`.

### 2.8 Sticky Dummy Input Derivation

A single-input R0 spend pairs its real input note at slot 0 with a zero-value dummy input at slot 1. Once a statement naming a real note leaves the wallet, its dummy companion must remain fixed across all retries and across all devices of the same wallet (`docs/sdk-spec.md` §3.3). Otherwise, two attempts for the same real note would publish the same real nullifier alongside two different dummy nullifiers, singling out the real one.

Given `PRK_acct`, the real note's 32-byte commitment `cm`, and its Merkle leaf `position`, every device derives the identical sticky dummy witness.

```text
sticky_ctx     = cm || u32_be(position)                                       # 36 bytes
sk_dummy       = HKDF-Expand(PRK_acct, "templar/sticky-dummy/sk/v1\x00"  || sticky_ctx, 32)
rho_dummy      = HKDF-Expand(PRK_acct, "templar/sticky-dummy/rho/v1\x00" || sticky_ctx, 32)
pos_dummy      = u32_be(HKDF-Expand(PRK_acct, "templar/sticky-dummy/pos/v1\x00" || sticky_ctx, 4))

ak_dummy       = AUTH(sk_dummy)
nk_dummy       = NK(sk_dummy)
receiver_dummy = OWNER(ak_dummy || nk_dummy)
```

Including `position` alongside `cm` ensures that two leaves with identical commitments at different positions (for example, if an external payer reuses `rho`) still receive distinct sticky dummies and cannot collide on `nf_dummy`.

For a spend of asset `token`, the dummy input uses `amount = 0`. It computes `inner_dummy = INNER(receiver_dummy || rho_dummy)`, `cm_dummy = NOTE(chain, pool, token, 0, inner_dummy)`, and `nf_dummy = NF(nk_dummy, cm_dummy, pos_dummy)`. The 32 Merkle siblings of a dummy input are unchecked by `spend.cairo` when `dummy = true` and enter no public output. Wallets may supply 32 zero digests or 32 fresh random digests.

**Rejection and pre-prove rules:**

- Reject if `len(cm) != 32` or `cm == 0x00^32`.
- Reject if `position` is not an integer in `[0, 2^32)`.
- Reject if `sk_dummy == 0x00^32`, `rho_dummy == 0x00^32`, `ak_dummy == 0x00^32`, `nk_dummy == 0x00^32`, `receiver_dummy == 0x00^32`, or `inner_dummy == 0x00^32`.
- Note that `pos_dummy == 0` is a valid leaf position and is accepted.
- Before proving, the wallet must confirm that `nf_dummy != nf_real` and that `nf_dummy` is absent from the synced `NullifierSpent` set.

### 2.9 Shadow-Account Scope Derivation

A `COMPUTE` open-note spend proves a shadow-account identity handle `identity = IDENTITY(ak, scope)` using `bench/b2s/cairo/relation/src/blake.cairo`. Each account derives its 32-byte `scope` per anonymizer contract, dApp identifier, and scope index from `PRK_acct`.

```text
scope_ctx = felt32_be(anonymizer) || felt32_be(dapp) || u32_be(scope_index)   # 68 bytes
scope     = HKDF-Expand(PRK_acct, "templar/shadow-scope/v1\x00" || scope_ctx, 32)
```

**Rejection rules:**

- Reject if `anonymizer` or `dapp` is not an integer in `(0, 2^251)`.
- Reject if `scope_index` is not an integer in `[0, 2^32)`.
- Reject if `scope == 0x00^32` or `IDENTITY(ak, scope) == 0x00^32`.

### 2.10 Complete Derivation Summary

| Output | Parent PRK | HKDF `info` prefix (incl. `0x00`) | Context suffix | Length (B) |
| --- | --- | --- | --- | --- |
| `PRK_wallet` | `HKDF-Extract("templar/wallet/v1", root)` | — | — | 32 |
| `k_store` | `PRK_wallet` | `"templar/store/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool)` | 32 |
| `k_store_id` | `PRK_wallet` | `"templar/store-id/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool)` | 32 |
| `acct_ikm` | `PRK_wallet` | `"templar/account/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool) \|\| u32_be(i)` | 32 |
| `PRK_acct` | `HKDF-Extract("templar/account/v1", acct_ikm)` | — | — | 32 |
| `sk` | `PRK_acct` | `"templar/spend/v1\x00"` | none | 32 |
| `dk_xwing` | `PRK_acct` | `"templar/kem/xwing/v1\x00"` | none | 32 |
| `dk_hqc` | `PRK_acct` | `"templar/kem/hqc1/v1\x00"` | none | 32 |
| `k_change` | `PRK_acct` | `"templar/change/v1\x00"` | none | 32 |
| `PRK_change` | `HKDF-Extract("templar/change-keys/v1", k_change)` | — | — | 32 |
| `k_change_enc` | `PRK_change` | `"templar/change-enc/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool) \|\| receiver` | 32 |
| `k_change_tag` | `PRK_change` | `"templar/change-tag/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool) \|\| receiver` | 32 |
| `k_payer` | `PRK_acct` | `"templar/payer/v1\x00"` | none | 32 |
| `k_payer_hint` | `PRK_acct` | `"templar/payer-hint/v1\x00"` | none | 32 |
| `PRK_payer` | `HKDF-Extract("templar/payer/v1", k_payer)` | — | — | 32 |
| `eseed_xwing` | `PRK_payer` | `"templar/contact-encaps/xwing/v1\x00"` | `entry_digest` (32 B) | 64 |
| `eseed_hqc` | `PRK_payer` | `"templar/contact-encaps/hqc1/v1\x00"` | `entry_digest` (32 B) | 32 |
| `PRK_contact` | `HKDF-Extract("templar/contact/v1", ss_combined)` | — | — | 32 |
| `k_enc` | `PRK_contact` | `"templar/contact-enc/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool) \|\| receiver` | 32 |
| `k_tag` | `PRK_contact` | `"templar/contact-tag/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool) \|\| receiver` | 32 |
| `k_check` | `PRK_contact` | `"templar/contact-check/v1\x00"` | `felt32_be(chain) \|\| felt32_be(pool) \|\| receiver` | 32 |
| `sk_dummy` | `PRK_acct` | `"templar/sticky-dummy/sk/v1\x00"` | `cm \|\| u32_be(position)` | 32 |
| `rho_dummy` | `PRK_acct` | `"templar/sticky-dummy/rho/v1\x00"` | `cm \|\| u32_be(position)` | 32 |
| `pos_dummy` | `PRK_acct` | `"templar/sticky-dummy/pos/v1\x00"` | `cm \|\| u32_be(position)` | 4 |
| `scope` | `PRK_acct` | `"templar/shadow-scope/v1\x00"` | `felt32_be(anonymizer) \|\| felt32_be(dapp) \|\| u32_be(scope_index)` | 32 |

### 2.11 Ledger Hardware Wallets

Ledger devices do not export a raw root secret through the standard Starknet application. **Decided 2026-12-11 (ADR-0030): Ledger accounts get Templar keys only through Phase 2 below.** Phase 1 is kept here as the rejected alternative. Until a Ledger app ships the Phase 2 derivation, a Ledger account can deposit into, and receive withdrawals from, a Templar account held by a software root, but it cannot hold Templar keys or register.

#### Forbidden Approach: Deterministic ECDSA Signature Derivation

Wallets must **not** derive `root` from a Stark-curve or secp256k1 signature returned by a Ledger. That approach fails for two reasons.

1. **Quantum break.** A Ledger account's Stark public key is public on chain. A quantum attacker running Shor's algorithm recovers the Stark private key, recomputes the deterministic RFC 6979 signature over the fixed challenge message, and recovers `root`, every KEM decapsulation key, and every historical note plaintext.
2. **Recovery fragility.** Firmware updates that adopt hedged nonces break deterministic recovery without warning.

A dedicated signing key that owns no account (as Outis's `outis/ledger/root/v1` uses) avoids publishing its public key on chain, but it does not remove the problem. The root's secrecy would then rest on that public key never leaking, because a quantum attacker who learns it recovers the private key and recomputes the signature. Templar keys must not come from Outis's Ledger root either.

#### Phase 1 Fallback (Rejected)

For existing Ledger devices and firmware, Templar follows ADR-0027's one-wallet model.

- The wallet generates a standalone 32-byte CSPRNG `root`, backed up as a 24-word BIP-39 mnemonic and sealed locally under a WebAuthn PRF passkey or Argon2id password.
- The Ledger acts strictly as the external Starknet account for deposits, withdrawals, and the one-time write-once registry call `register(receiver, pk_kem)`.
- Because the registry entry is write-once, a future quantum forger of the Ledger's Stark key cannot redirect incoming payments once registered. Because `root` is independent of the Ledger's Stark key, breaking the Ledger's Stark key reveals zero Templar secrets.

The trade-off is that a Ledger user backs up a second 24-word seed for Templar.

#### Phase 2 Native Path (Requires a Ledger App Update)

To restore Templar keys from the Ledger's own 24-word seed without breaking post-quantum security, the Starknet Ledger application (or a dedicated Templar Ledger application) should expose a user-confirmed symmetric derivation APDU built on SLIP-0021 (`os_perso_derive_node_with_seed_key` in BOLOS).

1. The device derives the SLIP-0021 symmetric key at path `m/"templar"/"v1"` using HMAC-SHA512 directly from the Ledger's BIP-39 seed.
2. The device displays an explicit confirmation prompt (`"Export Templar root"`) and returns the 32-byte `slip21_key` only after physical approval.
3. The host wallet computes the 32-byte Templar root with domain separation:

```text
PRK_ledger = HKDF-Extract(salt = "templar/ledger-slip21/v1", IKM = slip21_key)
root       = HKDF-Expand(PRK_ledger, "templar/root/v1\x00", 32)
```

Reject if `len(slip21_key) != 32`, `slip21_key == 0x00^32`, or `root == 0x00^32`.

This path is post-quantum because SLIP-0021 uses HMAC-SHA512 directly from the seed and never touches an elliptic curve. Recovering the Ledger's on-chain Stark private key gives no path back to the BIP-39 seed or to `slip21_key`. Note that client-side STARK proving already requires `sk` in host memory during proving, so returning `root` to the trusted host matches the proving boundary.

Because registry entries are write-once, an account that registers under Phase 1 cannot later switch its registered keys to Phase 2. Migrating from Phase 1 to Phase 2 requires registering a second Starknet account. Phase 2 is the only Ledger path (ADR-0030).

---

## 3. The Recipient Registry Entry

A recipient receives payments at a plain Starknet account address. Every Templar account publishes one registry entry in the pool contract before it pays or receives (decided 2026-12-11, ADR-0030). The entry is how payers find a recipient's keys. Registering payers too lets a new device skip contact records from before the user joined (Section 7.1).

### 3.1 Ownership, Write-Once Rule, and Lookup Privacy

- **Who may write.** Only the Starknet account itself (`get_caller_address()`) may register an entry under its own address. Nobody may register on behalf of another address.
- **Write-once.** Once an entry is stored for an address, nobody may overwrite or delete it. That restriction includes the account itself and the pool owner. A future quantum attacker who forges a Stark signature for that account therefore cannot redirect future payments to an attacker key.
- **One account index per registered address (L2).** Registering the same `(receiver, pk_kem)` under two of the user's own Starknet addresses would publicly link those addresses. Wallets must assign each registered Starknet address its own distinct `account_index` `i`, and never register one account index under two addresses. This is a wallet rule. Decided 2026-12-11 (ADR-0030): the pool does not refuse a `receiver` that is already registered elsewhere, because that refusal let anyone who saw a pending registration squat its `receiver` and burn the account index.
- **Copied entries.** Anyone can copy a public entry and register it under their own address. The copy gets its own address-bound commitment, and the original entry is unchanged. An exact copy sends payments to the original owner, whose keys it holds. A copy that pairs someone's `receiver` with other keys sends payments that nobody can both find and spend. A copy does not show that the two addresses share an owner, since anyone can make one.
- **Register before the entry is public.** A wallet registers an account before exporting any viewing key for it, or revealing its `receiver` or keys any other way. A copy registered earlier could receive contact records that a new device's late start skips (Section 7.1).
- **Account addresses come from the root.** Account index `i`'s Starknet address is a function of the root and `i` alone. Before registering a new index, the wallet proves `registry_commitments` for that one address. So a second device never registers an index already taken under another address, which would link the two addresses.
- **No cloaked addresses.** A user who wants to receive payments without linking them to a main Starknet account registers a second Starknet account using a fresh `account_index`. The wallet funds that account's deployment and registration with a Templar withdrawal, never from the main account (ADR-0030).
- **Lookup privacy and no bulk registry sync.** Wallets never bulk-sync the registry (Section 7.1). A payer looks up one recipient's entry directly over Oblivious HTTP (OHTTP), authenticated via Section 3.4, only when opening a new contact to that recipient. Downloading registry buckets or using Private Information Retrieval (PIR) may be added later without changing the entry format.

### 3.2 Exact Byte Layout

A canonical registry entry is exactly **3,489 bytes** (`REGISTRY_ENTRY_BYTES = 3489`).

| Field | Byte offset | Length (B) | Validation |
| --- | --- | --- | --- |
| `receiver` | 0 | 32 | Nonzero 32-byte BLAKE2s digest (`OWNER(ak \|\| nk)`) |
| `pk_xwing` | 32 | 1,216 | Valid X-Wing draft 06 public key (Section 4.1) |
| `pk_hqc` | 1,248 | 2,241 | Valid HQC-1 (`v5.1.0`) public key (Section 4.2) |

### 3.3 Starknet Felt Encoding

On chain, `register(receiver, pk_kem)` carries `receiver` and `pk_kem = pk_xwing || pk_hqc` (3,457 bytes) as **114 payload felts** (`REGISTRY_ENTRY_FELTS = 114`).

| Calldata field | Felt count | Encoding and bounds |
| --- | --- | --- |
| `receiver` | 2 | `digest_to_felts(receiver) = [u128_le(receiver[0..16]), u128_le(receiver[16..32])]`. Both felts lie in `[0, 2^128)`, and not both are zero. |
| `pk_kem` | 112 | `bytes_to_felts(pk_xwing \|\| pk_hqc)` over 3,457 bytes (`3457 = 111 * 31 + 16`). Words `0..110` lie in `[0, 2^248)`. Word `111` lies in `[0, 2^128)`. |

The flat felt sequence of a registry entry is `receiver_felts (2) || pk_kem_felts (112)`.

**On-chain checks by the pool contract.** The pool rejects `register` if the caller is zero, if an entry already exists for the caller, if `receiver` fails the 2-felt canonical nonzero check, or if `pk_kem` fails the 112-felt length, word-range, or nonzero checks. On acceptance, the pool computes the entry's Poseidon commitment (Section 3.4), rejects the registration if the commitment is zero, writes `registry_commitments[caller] = commitment`, and emits `RecipientRegistered` with the current `contact_count`.

**Client-side self-validation before registering.** Because registration is write-once and irreversible, a malformed entry permanently prevents that Starknet address from receiving private payments. Before signing or submitting `register(receiver, pk_kem)`, the wallet must encode the 114 calldata felts, unpack them back via `RegistryEntry.from_felts`, verify exact equality with the account's derived `(receiver, pk_xwing, pk_hqc)`, run full X-Wing (Section 4.1) and HQC-1 (Section 4.2) public-key validation, verify `registry_commitment(caller, entry) != 0`, and confirm a local combined-KEM encapsulation and decapsulation round-trip succeeds.

**Client-side checks by the payer.** Before encapsulating to a fetched registry entry, the payer authenticates the entry against the pool's on-chain commitment (Section 3.4), decodes all 114 felts, and runs full KEM public-key validation on `pk_xwing` (Section 4.1) and `pk_hqc` (Section 4.2). The payer refuses to open a contact to any entry that fails authentication or validation.

### 3.4 Registry Entry Commitment and Authentication

An unauthenticated registry lookup is vulnerable to key substitution. A dishonest RPC node or registry server can return the recipient's real `receiver` paired with attacker-controlled `(pk_xwing, pk_hqc)` keys. Without authentication, the payer encrypts every note on that contact to the attacker and the real recipient never detects the contact or the funds.

To block this attack, Pool V4 commits to every registered entry in contract storage, and wallets verify every fetched entry against that storage slot through a Starknet storage proof.

**Pool V4 storage requirements.** Pool V4 maintains one write-once storage mapping, `registry_commitments: Map<ContractAddress, felt252>`. Every slot starts at `0`, meaning unregistered.

When `caller` registers `(receiver, pk_kem)`, the pool asserts `registry_commitments[caller] == 0`, then computes:

```text
REGISTRY_COMMIT_TAG = short_string("TMPL_REG_V1")                     # 0x544d504c5f5245475f5631

registry_commitment(address, entry) = poseidon_hash_span([
    REGISTRY_COMMIT_TAG,
    address,                                                          # Starknet ContractAddress (< 2^251)
    3489,                                                             # REGISTRY_ENTRY_BYTES
    receiver_lo, receiver_hi,                                         # 2 felts, each < 2^128
    pk_kem_0, pk_kem_1, ..., pk_kem_111                               # 112 packed felts
])
```

The pool rejects registration if `registry_commitment(caller, entry) == 0`, writes `registry_commitments[caller] = commitment`, and emits `RecipientRegistered { address: caller, contact_count, commitment, receiver, pk_kem }`. `contact_count` is the number of contact records published before this registration. No contact record before it can be for this address, so its owner's wallet skips them (Section 7.1).

**Why Starknet felt252 Poseidon is chosen.**

- **One storage slot and one proof leaf.** Poseidon outputs a single `felt252`, so `registry_commitments[address]` uses one contract storage slot instead of 114 slots. One Starknet storage-proof leaf authenticates all 3,489 bytes of the entry.
- **Native Cairo efficiency.** Starknet provides a Poseidon builtin, so hashing 117 felts (`1 + 1 + 1 + 114`) takes 59 Hades permutations on chain, far cheaper than SHA-256 or BLAKE2s over 3,489 bytes.
- **Public data only, with an honest margin.** Registry entries hold no secrets. `poseidon_hash_span` is a sponge whose capacity is a single felt, so the generic bound for a second preimage, which is what substituting an entry for an already-committed slot needs, is about `2^125` classically and about `2^84` with quantum claw-finding. Generic collisions cost about the same. A practical forgery is harder than these generic figures suggest, for two reasons.
  - Every forged felt must pass the pool's range checks on registration.
  - A forged entry that rejoins the real one before its end keeps the victim's `pk_hqc` tail, which the attacker cannot decrypt with.

  The same hash already protects `delivery_digest` (`CTRL_DELIVERY_V1`) and `asset_id` (`TEMPLAR_ASSET_V1`) in Pool V4.
- **Injective, address-bound encoding.** `REGISTRY_COMMIT_TAG` domain-separates registry commitments from every other Poseidon hash in Pool V4. Including `address` binds the commitment to the registered Starknet address inside the hash preimage as well as in the storage map key. Including `3489` binds the byte length, and the 114 felts have canonical non-overlapping ranges.

**Client authentication procedure.** Wallets must execute these steps before accepting a registry entry for contact opening (Section 5.4) or viewing-key import (Section 8.4):

1. **Obtain an authenticated finalized state root.** Select a finalized block `N` (`latest` / `ACCEPTED_ON_L2`, never `pre_confirmed`) and obtain its `(block_number, block_hash, global_state_root)` (`new_root` in Starknet block headers) by either:
   - reading the verified Starknet state update from the Ethereum L1 Starknet Core contract, or
   - querying at least two independent Starknet RPC or light-client providers (operated by distinct entities) for block `N` and requiring identical `(block_number, block_hash, global_state_root)` from every queried provider.

   A registry entry is write-once, so it needs no freshness rule. A stale proof returns either the same commitment or zero, and zero means the payer refuses. An L1-anchored root trails Starknet by hours, and many providers serve `starknet_getStorageProof` only for recent blocks (the method can answer `STORAGE_PROOF_NOT_SUPPORTED`). So two independent providers are the practical default.

   **Against a quantum attacker,** agreement on the root is not enough. The storage tries use Pedersen hashes, so a quantum attacker who controls a proof response could forge a path to a chosen value under an authentic root, even an L1-anchored one. Under that threat model the wallet must also require the same proven `registry_commitments[address]` value from at least two independent providers (Section 10.7). A forged entry would let the attacker substitute its own `receiver` as well as its keys, so payments on that contact would go to the attacker.
2. **Fetch the storage proof.** Call `starknet_getStorageProof` (Starknet JSON-RPC 0.8) at block `N` for `contract_address = pool` and the storage key of `registry_commitments[address]`. When opening a contact to `recipient_address`, send both the candidate entry lookup and the `starknet_getStorageProof` call over OHTTP. The server still learns which address was looked up, but not who asked.
3. **Verify the Patricia-Merkle proof locally.** Recompute `global_state_root = Poseidon(short_string("STARKNET_STATE_V0"), contracts_tree_root, classes_tree_root)` from the proof's global roots and require equality with the authenticated `global_state_root`. Verify the contract trie path to `pool`'s contract leaf and the storage trie path to `registry_commitments[address]` to obtain `proven_c`.
4. **Verify the entry against `proven_c`.** Reject if `proven_c == 0` (the address is unregistered). Decode all 114 felts of the candidate entry and run full X-Wing and HQC-1 public-key validation (Sections 4.1–4.2). Recompute `expected_c = registry_commitment(address, candidate)` and require `expected_c == proven_c` in constant time. Refuse any entry that fails any step.

---

## 4. The Combined KEM

Contact establishment combines **X-Wing** (`draft-connolly-cfrg-xwing-kem-06`) and **HQC-1** (v5.1.0, formerly HQC-128). X-Wing itself combines FIPS 203 ML-KEM-768 and RFC 7748 X25519. Confidentiality holds as long as at least one of ML-KEM-768, X25519, or HQC-1 remains secure.

### 4.1 X-Wing Draft 06

Templar pins `draft-connolly-cfrg-xwing-kem-06` (matching RustCrypto `x-wing 0.1.1` and the three vectors in `bench/wallet-formats/vendor/x-wing-draft06/test-vectors.json`).

- **ML-KEM-768** follows FIPS 203 (Final, August 2024) with parameters `n = 256`, `q = 3329`, `k = 3`, `eta_1 = 2`, `eta_2 = 2`, `d_u = 10`, `d_v = 4`. Key generation hashes `G(d || 0x03)` per FIPS 203 Algorithm 13.
- **X-Wing label.** `XWingLabel = 0x5c2e2f2f5e5c` (ASCII `\.//^\`, 6 bytes).
- **X-Wing internal combiner.**

```text
ss_xwing = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)    # 32 bytes
```

- **Key generation (`GenerateKeyPairDerand`).** Input is the 32-byte seed `dk_xwing`. Expand `expanded = SHAKE256(dk_xwing, 96)`. Run `ML-KEM-768.KeyGen_internal(expanded[0..32], expanded[32..64])` to obtain `(pk_M (1,184 B), sk_M (2,400 B))`. Compute `pk_X = X25519(expanded[64..96], 9)` (32 B). Output `pk_xwing = pk_M || pk_X` (1,216 B) and `sk_xwing = dk_xwing` (32 B).
- **Derandomized encapsulation (`EncapsulateDerand`).** Input is `pk_xwing` (1,216 B) and `eseed_xwing` (64 B). Validate `pk_xwing` before hashing. Compute `ct_X = X25519(eseed_xwing[32..64], 9)` and `ss_X = X25519(eseed_xwing[32..64], pk_X)`, rejecting an all-zero `ss_X`. Run `(ss_M, ct_M) = ML-KEM-768.Encaps_internal(pk_M, eseed_xwing[0..32])`. Output `ss_xwing` (32 B) and `ct_xwing = ct_M || ct_X` (1,120 B).
- **Decapsulation (`Decapsulate`).** Input is `dk_xwing` (32 B) and `ct_xwing` (1,120 B). Expand `dk_xwing`, run `ss_M = ML-KEM-768.Decaps_internal(sk_M, ct_M)` (with implicit rejection), and compute `ss_X = X25519(sk_X, ct_X)` (returning `0x00^32` on low-order `ct_X` per draft 06 §5.4). Output `ss_xwing` (32 B).

**X-Wing validation rules in Templar:**

- **`pk_xwing` (1,216 bytes).** `pk_M = pk_xwing[0..1184]` must pass FIPS 203 §7.2 encapsulation key validation (every 12-bit unpacked coefficient is strictly below `q = 3329`). `pk_X = pk_xwing[1184..1216]` must have bit 255 clear (`pk_X[31] & 0x80 == 0`), must represent a little-endian integer strictly below `2^255 - 19`, and must not equal any of libsodium's five blocked low-order Curve25519 points (`0`, `1`, the two order-8 points, and `p - 1`, matching `sdk/core/src/sealbox.rs`).
- **`ct_xwing` (1,120 bytes) in a contact record.** `ct_X = ct_xwing[1088..1120]` must satisfy the same canonical non-low-order Curve25519 check before decapsulation. Because that check depends only on public ciphertext bytes, it leaks no secret key information.

### 4.2 HQC-1 (v5.1.0) Specification and Interface

Templar pins **HQC-1** (NIST security level 1, formerly HQC-128) from the official HQC v5.1.0 release.

**The Python reference is not constant-time.** `bench/wallet-formats/reference/hqc.py` branches on secret data in the key-generation rejection sampler, the Berlekamp–Massey and Forney steps, and the final implicit-rejection select. It exists to define and check the format. A wallet must use a constant-time HQC-1 implementation (Section 4.2's checklist).

- **Upstream release.** `gitlab.com/pqc-hqc/hqc`, git tag `v5.1.0` dated `2026-10-26`.
- **Specification document.** *Hamming Quasi-Cyclic (HQC), Version 5.1*, PDF dated `2026-11-09` (`bench/wallet-formats/vendor/hqc-v5.1.0/hqc_specifications_v5.1.txt`).
- **Known-answer tests.** `bench/wallet-formats/vendor/hqc-v5.1.0/kats/hqc-1/PQCkemKAT_32.rsp` (100 KAT vectors, SHA-256 `c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e`).

**Pinned HQC-1 parameters.**

| Parameter | Value | Role |
| --- | --- | --- |
| `n` | 17,669 | Ambient length (prime with 2 primitive modulo `n`) |
| `n_1` | 46 | Shortened Reed-Solomon code length over `GF(2^8)` |
| `k` | 16 bytes (128 bits) | Message length and RS dimension (`PARAM_K = 16`) |
| `t` | 15 | RS error-correcting capacity (`RS[46, 16, 31]`) |
| `p(x)` | `0x11B` (`x^8 + x^4 + x^3 + x + 1`), `alpha = 3` | Irreducible polynomial and primitive element of `GF(2^8)` |
| `n_2` | 384 (3 copies of `RM(1, 7)`) | Duplicated Reed-Muller code length (`n_1 * n_2 = 17,664`, `ell = 5` bits truncated) |
| `w` | 67 | Fixed Hamming weight of key vectors `x` and `y` |
| `w_r`, `w_e` | **76, 76 (must be even)** | Fixed Hamming weights of encryption vectors `r_1`, `r_2`, and `e` |
| `SEED_BYTES` | 32 | Length of `seed_kem`, `seed_pke`, `seed_dk`, `seed_ek`, and `theta` |
| `SALT_BYTES` | 16 | Length of `salt` |
| DFR | `< 2^-127` (`2^-127.9` under Model 2) | Decapsulation failure rate |

**Mandatory even-weight parameter requirement (H1).** Both encryption weights `w_r` and `w_e` **must be even**. As shown in Section 4.5, odd `w_r` leaks one bit of the recipient's public key `h` in every contact record through the weight parity of `u`. Any future NIST FIPS HQC draft adopted by Templar must keep both `w_r` and `w_e` even.

| Object | Byte length | Structure and canonical check |
| --- | --- | --- |
| `pk_hqc` (`ek_kem`) | 2,241 | `seed_ek (32 B) \|\| s (2,209 B)`. Nonzero, and `pk_hqc[2240] & 0xE0 == 0` (top 3 unused bits of `s` must be zero because `17,669 = 2,208 * 8 + 5`). |
| `dk_hqc` (`dk_kem`) | 32 | Compressed KEM master seed `seed_kem`. Nonzero. |
| `ct_hqc` (`c_kem`) | 4,433 | `u (2,209 B) \|\| v (2,208 B) \|\| salt (16 B)`. Nonzero, and `ct_hqc[2208] & 0xE0 == 0` (top 3 unused bits of `u` must be zero). |
| `ss_hqc` (`K`) | 32 | First 32 bytes of `G(H(ek_kem) \|\| m \|\| salt)` or 32-byte `J` rejection secret. |
| `eseed_hqc` | 32 | Deterministic encapsulation randomness (`m = eseed_hqc[0..16]`, `salt = eseed_hqc[16..32]`). |

**Mapping onto the HQC v5.1.0 reference API (`src-common/hqc-kem.c`).** Templar calls HQC-1 through three deterministic functions that map directly onto v5.1.0's internal functions.

1. **`KeyGenDerand(seed: 32 B) -> (pk_hqc: 2,241 B, dk_hqc: 32 B)`.** Calls `hqc_kem_keygen_internal(ek_kem, dk_kem, seed)` directly. Internally this squeezes `seed_pke = SHAKE256(seed || 0x10, 32)` (binding `PARAM_K = 16`), runs `HQC-PKE.KeyGen(seed_pke)` using `I = SHA3-512(seed_pke || 0x02)` and uniform rejection sampling `SampleFixedWeightVect$` for `(y, x)`, and outputs `ek_kem = seed_ek || s` (2,241 B) and `dk_kem = seed` (32 B). The reference's randomized `hqc_kem_keygen` simply draws 32 bytes via `randombytes` and invokes `hqc_kem_keygen_internal`.
2. **`EncapsDerand(pk_hqc: 2,241 B, eseed_hqc: 32 B) -> (ss_hqc: 32 B, ct_hqc: 4,433 B)`.** Validates `pk_hqc` before hashing, splits `m = eseed_hqc[0..16]` and `salt = eseed_hqc[16..32]`, and calls `hqc_kem_encaps_internal(K, c_kem, pk_hqc, m, salt)` directly. Internally this computes `H(ek_kem) = SHA3-256(ek_kem || 0x01)`, `(K, theta) = SHA3-512(H(ek_kem) || m || salt || 0x00)`, and `(u, v) = HQC-PKE.Encrypt(ek_kem, m, theta)` using `SampleFixedWeightVect` in order `(r_2, e, r_1)`. It validates `ct_hqc` before returning. The reference's randomized `hqc_kem_encaps` simply draws 16 bytes for `m` and 16 bytes for `salt` via two `randombytes` calls and invokes `hqc_kem_encaps_internal`.
3. **`Decaps(dk_hqc: 32 B, ct_hqc: 4,433 B) -> ss_hqc: 32 B`.** Validates `dk_hqc` and `ct_hqc` (rejecting wrong lengths, zero values, and nonzero padding bits at `ct_hqc[2208] & 0xE0`), then calls `hqc_kem_decaps_internal(K_prime, dk_hqc, ct_hqc)`. Internally this squeezes `(seed_pke (32 B), sigma (16 B)) = SHAKE256(dk_hqc || 0x10, 48)`, regenerates `(ek_pke, dk_pke)`, decodes `m'`, re-encrypts `(u', v')`, and selects `K'` on exact `(u, v) == (u', v')` or `K_bar = SHA3-256(H(ek_pke) || sigma || u || v || salt || 0x03)` otherwise. Production implementations may cache the expanded `(ek_pke, dk_pke, sigma)` derived from `dk_hqc` in volatile memory to avoid regenerating `HQC-PKE.KeyGen` on every contact record.

**Pre-freeze checklist against the final NIST FIPS HQC standard.** Our pure-Python reference (`bench/wallet-formats/reference/hqc.py`) already implements full HQC-1 v5.1.0 and reproduces all 100 official KATs. Before freezing Pool V4 mainnet constants against a final NIST FIPS HQC draft and a Rust/WASM production library, engineers and reviewers must confirm six items.

1. **Even encryption weights (`w_r` and `w_e`).** Confirm the final FIPS HQC-1 parameter set keeps both `w_r` and `w_e` even so `parity(u)` never leaks `parity(h)` (Section 4.5).
2. **Exact byte sizes.** Confirm `pk = 2,241 B`, `dk = 32 B`, `ct = 4,433 B`, and `ss = 32 B` remain unchanged. Any size change updates `REGISTRY_ENTRY_BYTES`, `CONTACT_RECORD_BYTES`, and felt counts before freeze.
3. **Deterministic seed entry points.** Confirm `KeyGen_internal(seed_kem)` and `Encaps_internal(ek_kem, m, salt)` match v5.1.0's domain separation (`PARAM_K = 0x10`, `G = 0x00`, `H = 0x01`, `I = 0x02`, `J = 0x03`).
4. **Padding-bit checks.** Confirm the production library strictly rejects `pk_hqc[2240] & 0xE0 != 0` and `ct_hqc[2208] & 0xE0 != 0` so unused bits cannot make public keys or ciphertexts malleable.
5. **DFR and constant-time decoding.** Confirm the pinned parameter set maintains DFR `< 2^-127` and executes Reed-Muller, Reed-Solomon, vector sampling, and ciphertext comparison in constant time with no failure-dependent timing leaks.
6. **KAT parity and implicit rejection.** Verify the production Rust/WASM library matches every vector in `PQCkemKAT_32.rsp` (SHA-256 pinned above) and matches `bench/wallet-formats/vectors.json` byte for byte.

### 4.3 Derandomized Combined Encapsulation

Given a validated recipient registry entry `(receiver, pk_xwing, pk_hqc)` at `recipient_address` and the payer account's `k_payer`, the payer derives `(eseed_xwing (64 B), eseed_hqc (32 B))` per Section 2.7.1, runs `XWing.EncapsulateDerand(pk_xwing, eseed_xwing) -> (ss_xwing, ct_xwing)` and `HQC.EncapsDerand(pk_hqc, eseed_hqc) -> (ss_hqc, ct_hqc)`, validates both ciphertexts, and combines the shared secrets with the combiner below.

### 4.4 The Combiner and Its Security Argument

The combiner merges `ss_xwing` and `ss_hqc` together with both ciphertexts and both public keys using `SHA3-256` under a fixed 37-byte domain label.

```text
COMBINER_LABEL = "templar/kem-combiner/xwing06-hqc1/v1\x00"           # 37 bytes

ss_combined = SHA3-256(
    COMBINER_LABEL
    || ss_xwing
    || ss_hqc
    || ct_xwing
    || ct_hqc
    || pk_xwing
    || pk_hqc
)                                                                     # 32 bytes
```

Exact byte layout of the 9,111-byte SHA3-256 preimage:

| Field | Byte offset | Length (B) |
| --- | --- | --- |
| `COMBINER_LABEL` | 0 | 37 |
| `ss_xwing` | 37 | 32 |
| `ss_hqc` | 69 | 32 |
| `ct_xwing` | 101 | 1,120 |
| `ct_hqc` | 1,221 | 4,433 |
| `pk_xwing` | 5,654 | 1,216 |
| `pk_hqc` | 6,870 | 2,241 |

**Rejection rules:**

- Reject if any input does not match its exact byte length in the table above.
- Do **not** reject `ss_xwing == 0x00^32` or `ss_hqc == 0x00^32` individually. Keeping the combiner total over individual zero secrets ensures that a catastrophic failure in one KEM cannot cause an abort or break the surviving KEM.
- Reject if `ss_combined == 0x00^32`.

#### Security Argument (IND-CCA2 Hybrid Preservation)

We model `H(·) = SHA3-256(COMBINER_LABEL || ·)` as a random oracle (ROM) or quantum random oracle (QROM). Every concatenated field has a fixed byte length, so the encoding is injective and free of parsing ambiguity.

**Claim.** The combined KEM is IND-CCA2 secure if **either** X-Wing **or** HQC-1 is IND-CCA2 secure. Combined with X-Wing's own hybrid proof (draft 06), confidentiality holds if any one of ML-KEM-768, X25519, or HQC-1 holds.

**Proof sketch (assuming X-Wing is IND-CCA2, HQC-1 completely broken).** Let a quantum adversary `A` making at most `q_H` quantum queries to random oracle `H` and `q_D` classical decapsulation queries attempt to break IND-CCA2 of the combined KEM even when given `dk_hqc`. We proceed in two game hops:

- **Game 0 (Real IND-CCA2 game).** Challenge `(pk_xwing, pk_hqc)`, `(ct_xwing*, ct_hqc*)`, and `K* = H(ss_xwing* || ss_hqc* || ct_xwing* || ct_hqc* || pk_xwing || pk_hqc)` are generated honestly. Decapsulation queries `(ct_xwing, ct_hqc) != (ct_xwing*, ct_hqc*)` are answered honestly.
- **Game 1 (Replace `ss_xwing*` with uniform `U <- {0,1}^256`).** Reduction `B` plays X-Wing's IND-CCA2 game. `B` receives `(pk_xwing, ct_xwing*, ss_xwing*_b)`, generates `(pk_hqc, dk_hqc)` honestly (handing `dk_hqc` to `A`), computes `(ss_hqc*, ct_hqc*) <- HQC.Encaps(pk_hqc)`, and sets `K* = H(ss_xwing*_b || ss_hqc* || ct_xwing* || ct_hqc* || pk_xwing || pk_hqc)`. When `A` submits a decapsulation query `(ct_xwing, ct_hqc) != (ct_xwing*, ct_hqc*)`:
  - **Case 1 (`ct_xwing != ct_xwing*`).** `B` queries X-Wing's decapsulation oracle on `ct_xwing` to get `ss_xwing`, computes `ss_hqc = HQC.Decaps(dk_hqc, ct_hqc)`, and returns `H(ss_xwing || ss_hqc || ct_xwing || ct_hqc || pk_xwing || pk_hqc)`.
  - **Case 2 (`ct_xwing == ct_xwing*` and `ct_hqc != ct_hqc*`).** `B` computes `ss_hqc = HQC.Decaps(dk_hqc, ct_hqc)` and returns `H(ss_xwing*_b || ss_hqc || ct_xwing* || ct_hqc || pk_xwing || pk_hqc)`.

  When `b = 0`, `B` simulates Game 0 exactly; when `b = 1`, `B` simulates Game 1 with `U = ss_xwing*_1` uniform in `{0,1}^256` and independent of `(pk, ct*)`. Because `B` never reprograms `H` in this hop, the reduction is direct in both ROM and QROM:

  ```text
  |Pr[Game 0] - Pr[Game 1]| <= Adv^{IND-CCA2}_{X-Wing}(B)
  ```

- **Game 2 (QROM one-way-to-hiding step: the challenger stops using `H` on prefix `U`).** In Game 1, `U` appears only as the fixed 32-byte prefix of the challenge input `x* = U || y*`, where `y* = ss_hqc* || ct_xwing* || ct_hqc* || pk_xwing || pk_hqc`, and of the Case 2 inputs `U || y` with `y = ss_hqc || ct_xwing* || ct_hqc || pk_xwing || pk_hqc`. Because `ct_hqc != ct_hqc*` sits at a fixed byte offset, every Case 2 suffix `y` differs from `y*`. Let `S = { U || y : y in {0,1}^(9042 * 8) }`.

  In Game 2, `A` keeps querying the **unmodified** oracle `H`. The challenger alone switches: it computes `K* = H_rand(y*)` and every Case 2 answer as `H_rand(y)`, where `H_rand` is an independent random oracle. Case 1 answers are unchanged.

  To apply one-way-to-hiding, look at Game 2 the other way round, which gives the same distribution. The challenger keeps using `H` on `S`, and `A` instead queries `H'`, which equals `H` outside `S` and equals `H_rand` on `S`. Games 1 and 2 then differ only in `A`'s oracle, and only on `S`. Two facts make the step go through.
  1. **`A`'s view in Game 2 does not depend on `U`.** `K*` and the Case 2 answers are values of `H` on `S`. `A`'s oracle never returns those values, so they are uniform and independent of everything `A` can query. They reveal nothing about `U`.
  2. **`A` has no advantage in Game 2.** `K*` is uniform and independent of every Case 1 answer and every Case 2 answer, because each Case 2 suffix differs from `y*`. So `Pr[Game 2] = 1/2`.

  One event breaks fact 1. A Case 1 query with `ct_xwing != ct_xwing*` could decapsulate to exactly `U`, which would give `A` a value of `H` on `S`. Over `q_D` decapsulation queries this happens with probability at most `q_D / 2^256`, so the bound below adds that term.

  By the one-way-to-hiding lemma (Ambainis–Hamburg–Unruh 2019, Theorem 3), with an extractor `B_ext` that picks `i <- {1, ..., q_H}` uniformly, runs `A` against `H'` up to query `i` and measures the `i`-th query register `X_i`:

  ```text
  |Pr[Game 1] - Pr[Game 2]| <= 2 * q_H * sqrt(Pr[X_i in S]) + q_D / 2^256
  ```

  `U` is uniform in `{0,1}^256` and independent of `A`'s view against `H'` (fact 1), so `Pr[X_i in S] = Pr[X_i[0..32] == U] = 2^-256`. Therefore:

  ```text
  |Pr[Game 1] - Pr[Game 2]| <= 2 * q_H / 2^128 + q_D / 2^256
  ```

  If the challenger computes Case 1 answers by querying the oracle, those `q_D` classical queries count toward the query depth, and `q_H` becomes `q_H + q_D` in this bound. Either way it is negligible.

Combining both hops gives the complete QROM IND-CCA2 bound (following Giacon–Heuer–Poettering 2018 and Bindel et al. 2019):

```text
Adv^{IND-CCA2}_{Comb}(A) <= Adv^{IND-CCA2}_{X-Wing}(B) + 2 * (q_H + q_D) / 2^128 + q_D / 2^256
```

**Why hashing both ciphertexts is load-bearing.** If `ct_hqc` were omitted from `H`, an adversary could find a malleable `ct_hqc' != ct_hqc*` that decapsulates to `ss_hqc*`, query `(ct_xwing*, ct_hqc')` in Case 2, and recover `K*` directly because the Case 2 preimage would collide with `x*`. Including `ct_xwing` and `ct_hqc` guarantees Case 2 preimages stay disjoint from `x*` in both directions.

**Mirror case (HQC-1 IND-CCA2, X-Wing completely broken).** The combiner is symmetric in `(ss_xwing, ct_xwing, pk_xwing)` and `(ss_hqc, ct_hqc, pk_hqc)` (with `S' = { x || U || y : len(x) = 32 }` in Game 2). The exact same reduction gives `Adv^{IND-CCA2}_{Comb}(A) <= Adv^{IND-CCA2}_{HQC-1}(B') + 2 * (q_H + q_D) / 2^128 + q_D / 2^256`.

**Key and ciphertext binding.** Hashing both `pk_xwing` and `pk_hqc` alongside both ciphertexts gives strong `MAL-BIND-K-CT` and `MAL-BIND-K-PK` binding (Cremers–Dax–Medinger 2024) without relying on HQC-1's internal hash binding.

**Derandomized encapsulation note.** Templar derives `(eseed_xwing, eseed_hqc)` from `k_payer` and `entry_digest` via HKDF-SHA256 instead of fresh randomness. Under the PRF security of HKDF-SHA256 with a uniform 256-bit `k_payer`, each distinct recipient entry receives encapsulation seeds computationally indistinguishable from fresh uniform randomness. This determinism assumes `k_payer` stays secret. If `k_payer` leaks, an attacker can recompute `(eseed_xwing, eseed_hqc)` and recover `ss_combined` for every contact opened by that payer account. A leaked `k_payer` also lets its holder enumerate the payer's outgoing contact graph against the public registry by iterating over registered `(address, entry)` pairs, recomputing each deterministic `contact_id`, and checking which ones appear in `ContactPublished` events.

### 4.5 Key Anonymity Argument

A contact record posted on chain (`ct_xwing || ct_hqc || payer_hint || check_value`) must not reveal its recipient to passive or active observers.

1. **X25519 ciphertext (`ct_X`, 32 bytes).** `ct_X = X25519(ek_X, 9)` depends only on the payer's ephemeral scalar `ek_X`. It has zero dependence on `pk_X` and is information-theoretically key-anonymous. Even a quantum attacker who breaks Curve25519 and learns `sk_X` and `ek_X` learns nothing about which recipient `ct_X` targeted.
2. **ML-KEM-768 ciphertext (`ct_M`, 1,088 bytes).** `ct_M = (Compress_10(u), Compress_4(v))` where `u = A^T y + e_1` and `v = t^T y + e_2 + Decompress_1(m)`. ML-KEM-768 ciphertexts are **not identically distributed** across recipient public keys because the small-norm noise is centered on the lattice generated by each key's `(A, t)`. Instead, they are **computationally indistinguishable** across keys under Module-LWE (`k = 3`, `eta = 2`, `q = 3329`): `(u, v)` is computationally indistinguishable from a uniform pair `(U_u, U_v)` over `R_q^3 x R_q` independent of `(A, t)`, and applying the public deterministic maps `Compress_10` and `Compress_4` preserves computational indistinguishability across keys. Under active queries, FIPS 203 FO implicit rejection (`J(z || c)`) and DFR `< 2^-164` preserve ANO-CCA security.
3. **HQC-1 ciphertext (`ct_hqc`, 4,433 bytes).** `ct_hqc = u || v || salt` must carry no public statistic that varies with `pk_hqc = (seed_ek, s)` (where `h = SampleVect(seed_ek)`). Every component and algebraic statistic is examined below.
   - **Ring homomorphism and `parity(u)` (H1, mandatory even-weight requirement).** Evaluating a polynomial in `GF(2)[X] / (X^n - 1)` at `X = 1` is a ring homomorphism onto `GF(2)` that computes the Hamming weight parity `f(1) = w(f) mod 2`. Because `u = r_1 + h * r_2` and `w(r_1) = w(r_2) = w_r`, its parity satisfies `u(1) = w_r + h(1) * w_r = w_r * (1 + h(1)) mod 2`. Under HQC Round 4 (`w_r = 75`, odd), `u(1) = 1 XOR h(1)` leaked one bit of the public polynomial `h` in every contact record, partitioning the registry in half for any observer. Under HQC-1 v5.1.0, `w_r = 76` is **even**, so `u(1) = 0` identically for every recipient regardless of `h(1)`.
   - **Uniqueness of the parity homomorphism.** Because `n = 17,669` is prime and `2` is primitive modulo `n`, `X^n - 1` factors over `GF(2)` into exactly two irreducible polynomials, `(X - 1)` and `(1 + X + ... + X^(n-1))`. No other low-degree quotient ring exists. Setting `w_r` and `w_e` even therefore eliminates every algebraic ring-homomorphic leak in `GF(2)[X] / (X^n - 1)`.
   - **Parity of `v` before truncation.** Let `v_full = (C.Encode(m) || 0^5) + (s * r_2 + e)` before dropping the last `ell = 5` bits. Every generator row of `RM(1, 7)` has even Hamming weight (64 or 128), so every codeword `C.Encode(m)` has even weight (`0 mod 2`). The noise parity before truncation is `s(1) * w_r + w_e mod 2`. Because both `w_r = 76` and `w_e = 76` are even, `v_full(1) = 0` identically for every recipient regardless of `s(1)` (even though `s(1) = 1 XOR h(1)` because `w = 67` is odd in key generation).
   - **The 5 truncated bits and `parity(v)` after truncation.** Truncating `s * r_2 + e` from `17,669` to `17,664` bits drops the last 5 coordinates `v_drop`. Since `v_full(1) = 0`, the transmitted parity satisfies `parity(v) = parity(v_drop)`. Each bit of `v_drop` (and any linear combination of them) is the inner product of a cyclic shift of `s` with the weight-76 vector `r_2` plus a coordinate of `e`. For an honestly generated key `s` (whose weight is `n / 2 +/- O(sqrt(n))`, per-bit bias `|eps_s| ~ 1 / sqrt(n) ~ 2^-7`), XORing `w_r = 76` positions yields a bias of order `|eps_s|^76 ~ 2^-532`. Thus the 5 dropped bits and `parity(v)` are statistically indistinguishable from uniform bits independent of `pk_hqc`.
   - **Unused padding bits of `u` and `v`.** The vector `u` has 17,669 bits packed into 2,209 bytes, so the top 3 bits of `u[2208]` are always `0` for every recipient (enforced by `check_hqc_ct`). The vector `v` has `17,664 = 2,208 * 8` bits with zero padding bits. Neither field carries key-dependent padding.
   - **Salt (16 bytes).** In Templar, `salt = eseed_hqc[16..32]` is derived via HKDF-SHA256 from `k_payer` and `entry_digest`. Under PRF security of HKDF-SHA256, `salt` is computationally indistinguishable from 16 uniform random bytes independent of `pk_hqc`.
   - **Pseudorandomness of `(u, v)` and sampling distribution.** Under `2-DQCSD-P` and `3-DQCSD-PT(n, w_r, b_1, b_2, b_3, ell)` with even `w_r`, the parity parameter `b_3 = w_r + b_1 * w_r mod 2 = 0` is identical for every key `(h, s)`. Thus `(u, Truncate(s * r_2 + e, 5))` is computationally indistinguishable from a uniform pair in `GF(2)_0^n x GF(2)^(n-5)`, which is the exact same target distribution for every recipient. Adding `C.Encode(m)` leaves the uniform distribution over `GF(2)^(n-5)` unchanged. The rejection-free sampler `SampleFixedWeightVect` (`r_2, e, r_1`) has a tiny recipient-independent coordinate bias (`< 0.016%`, bounded by Rényi divergence in HQC v5.1 §6.2) that depends only on `(n, w_r)` and never on `pk_hqc`.
   - **Active queries and timing.** Salted `SFO^{not-perp}_m` implicit rejection and DFR `< 2^-127` block chosen-noise attacks. Trial decapsulation runs locally on the recipient's device, so network observers cannot measure decoding timing.
4. **`payer_hint` (112 bytes).** Sealed with XChaCha20-Poly1305 under the payer's uniform 256-bit `k_payer_hint` with a unique 192-bit nonce per distinct `(payer, recipient_address)` (guaranteed because `ct_X` depends solely on `eseed_xwing[32..64]`, which binds `recipient_address` and the full registry entry). Under IND$-CPA of XChaCha20-Poly1305, `payer_hint` is indistinguishable from 112 uniform random bytes to every party except the payer, including the recipient.
5. **`check_value` (16 bytes).** Truncated `HMAC-SHA256` under `k_check`, which derives from `ss_combined`. Whenever confidentiality holds, `k_check` is pseudorandom, so `check_value` is indistinguishable from 16 uniform random bytes to every party without `ss_combined`.

**Critical distinction for reviewers (OR vs AND).** Confidentiality is an **OR** property, while contact-record recipient anonymity is an **AND** property. Recipient anonymity requires both post-quantum KEMs (ML-KEM-768 and HQC-1) to hold; see Section 10.9 (Open Question 8) for an analysis of whether nesting one ciphertext inside the other removes this limitation.

- If **X25519 alone** breaks (a quantum computer breaks Curve25519 while ML-KEM-768 and HQC-1 hold), both confidentiality and recipient anonymity remain completely intact.
- If **ML-KEM-768 breaks** while HQC-1 holds, **confidentiality of every note stays intact** because HQC-1 still protects `ss_combined`, `k_enc`, and `k_tag`. However, an attacker who recovers recipient `sk_M` from `pk_M` in the registry can run `K-PKE.Decrypt` and FO re-encryption on `ct_M` to test whether `ct_M` targeted `pk_M`. That attacker learns which recipient a contact record targeted, though not the payer and not which notes belong to that contact (since `k_tag` stays hidden by HQC-1).
- Symmetrically, if **HQC-1 breaks** while ML-KEM-768 holds, note confidentiality and note-to-contact unlinkability stay intact, while `ct_hqc` loses recipient anonymity.

---

## 5. The Contact Record

A contact record establishes one directional symmetric channel from a payer account to a recipient account. Contacts are directional. Recipient B paying payer A opens a separate contact record.

### 5.1 Exact Byte Layout and Felt Encoding

A contact record is exactly **5,681 bytes** (`CONTACT_RECORD_BYTES = 5681`).

| Field | Byte offset | Length (B) | Description |
| --- | --- | --- | --- |
| `ct_xwing` | 0 | 1,120 | X-Wing draft 06 ciphertext (`ct_M` 1,088 B \|\| `ct_X` 32 B) |
| `ct_hqc` | 1,120 | 4,433 | HQC-1 (`v5.1.0`) ciphertext (`u` 2,209 B \|\| `v` 2,208 B \|\| `salt` 16 B) |
| `payer_hint` | 5,553 | 112 | XChaCha20-Poly1305 ciphertext (96 B) \|\| Poly1305 tag (16 B) |
| `check_value` | 5,665 | 16 | Truncated HMAC-SHA256 contact check value |

**Felt encoding.** Packed with `bytes_to_felts` into exactly **184 felts** (`CONTACT_RECORD_FELTS = 184`, since `5681 = 183 * 31 + 8`).

- Words `0..182` (183 words) lie in `[0, 2^248)`.
- Word `183` (1 final word) lies in `[0, 2^64)`.

The pool's contact entry point `publish_contact(record: Span<felt252>)` validates that `record.len() == 184` and enforces those word bounds, then emits `ContactPublished(contact_index: u64, record: Span<felt252>)`. Contact records are submitted in their own standalone transaction through the relayer ahead of any payment so observers cannot correlate a contact opening with a first spend.

### 5.2 Payer Hint Construction

`payer_hint` lets a payer's fresh device recover every contact it previously opened — together with `recipient_address`, `receiver`, `ss_combined`, `k_enc`, and `k_tag` — in one symmetric AEAD trial decryption per contact record, making **zero registry lookups** and **zero KEM operations**.

```text
PAYER_HINT_NONCE_LABEL = "templar/payer-hint-nonce/v1\x00"           # 28 bytes
PAYER_HINT_AD_LABEL    = "templar/payer-hint-ad/v1\x00"              # 25 bytes

hint_plaintext = felt32_be(recipient_address) || receiver || ss_combined   # 96 bytes
hint_nonce     = SHA-256(PAYER_HINT_NONCE_LABEL || ct_xwing || ct_hqc)[0..24]
hint_ad        = PAYER_HINT_AD_LABEL || felt32_be(chain) || felt32_be(pool) || ct_xwing || ct_hqc
payer_hint     = XChaCha20-Poly1305.Encrypt(
                     key       = k_payer_hint,
                     nonce     = hint_nonce,
                     plaintext = hint_plaintext,
                     aad       = hint_ad,
                 )                                                         # 112 bytes
```

| `hint_plaintext` field | Byte offset | Length (B) | Validation |
| --- | --- | --- | --- |
| `recipient_address` | 0 | 32 | `felt32_be(recipient_address)`, `0 < recipient_address < 2^251` |
| `receiver` | 32 | 32 | Nonzero 32-byte BLAKE2s digest |
| `ss_combined` | 64 | 32 | Nonzero 32-byte combined KEM shared secret |

- `hint_ad` has fixed length `25 + 32 + 32 + 1120 + 4433 = 5,642` bytes.
- Because `ct_X` depends solely on `eseed_xwing[32..64]` and `eseed_xwing` commits to `(recipient_address, receiver, pk_xwing, pk_hqc)`, any distinct `(recipient_address, receiver, ss_combined)` produces a distinct `(ct_xwing, ct_hqc)` and a distinct `hint_nonce`.
- Because the entire contact opening is deterministic, two devices of the same payer that race to open a contact to the same recipient produce the exact same `hint_nonce`, `hint_ad`, `hint_plaintext`, and `payer_hint`. No nonce is ever reused across distinct plaintexts.
- **Compromise of `k_payer_hint`.** Because `payer_hint` seals `recipient_address || receiver || ss_combined`, a leaked `k_payer_hint` exposes every published outgoing contact of that payer account (the recipient's address, `receiver`, `ss_combined`, `(k_enc, k_tag, k_check)`, and every note sent on those contacts) directly from `ContactPublished` events, without needing to scan the registry. This matches the disclosure scope of a leaked `k_payer` on already-published contacts, while still not revealing `sk`, `nk`, incoming contacts, change notes, or the ability to open new deterministic contacts as the payer.

### 5.3 Check Value and Contact Identifier

The 16-byte `check_value` authenticates the full contact record (including `payer_hint`) under `k_check` from Section 2.7.2.

```text
CONTACT_CHECK_VAL_LABEL = "templar/contact-check-val/v1\x00"          # 29 bytes
CONTACT_ID_LABEL        = "templar/contact-id/v1\x00"                 # 22 bytes

check_value = HMAC-SHA256(
                  key = k_check,
                  msg = CONTACT_CHECK_VAL_LABEL || ct_xwing || ct_hqc || payer_hint,
              )[0..16]                                                # 16 bytes

contact_id  = SHA-256(CONTACT_ID_LABEL || ct_xwing || ct_hqc)         # 32 bytes
```

Covering `payer_hint` inside `check_value` prevents a relayer or network adversary from corrupting a payer's recovery hint while leaving the contact acceptable to the recipient. `contact_id` is a deterministic 32-byte local key used by both sides to deduplicate replayed contact records.

### 5.4 Opening a Contact (Payer)

To open a contact from payer account `A` to `recipient_address`:

1. Fetch the recipient's write-once registry entry `(receiver, pk_xwing, pk_hqc)` over OHTTP, authenticate it against `registry_commitments[recipient_address]` via `starknet_getStorageProof` over OHTTP (Section 3.4), and validate all fields (Section 3.3). This is the only time a payer queries a recipient's registry entry.
2. Derive `(eseed_xwing, eseed_hqc)` from `(k_payer, chain, pool, recipient_address, receiver, pk_xwing, pk_hqc)` (Section 2.7.1).
3. Run combined derandomized encapsulation (Section 4.3) to obtain `(ss_combined, ct_xwing, ct_hqc)`.
4. Derive `(k_enc, k_tag, k_check)` from `(ss_combined, chain, pool, receiver)` (Section 2.7.2).
5. Compute the 112-byte `payer_hint` sealing `felt32_be(recipient_address) || receiver || ss_combined` (Section 5.2) and compute `check_value` (Section 5.3).
6. Assemble the 5,681-byte `ContactRecord` and pack it into 184 felts.
7. If `contact_id` is already present in confirmed `ContactPublished` events, reuse the existing contact without posting a duplicate. Otherwise submit `publish_contact(words)` through the relayer and wait for confirmation before sending notes on it.

### 5.5 Detecting a Contact Record (Recipient)

For each new `ContactPublished` event (`record_words`) and each scanned recipient account `(chain, pool, receiver, dk_xwing, dk_hqc, pk_xwing, pk_hqc)`:

1. Unpack `record_words` via `felts_to_bytes(record_words, 5681)`. Ignore the record on error.
2. Slice `ct_xwing`, `ct_hqc`, `payer_hint`, `check_value`, and validate canonical ciphertext rules (`check_ciphertext` for X-Wing, `check_hqc_ct` for HQC-1). Ignore the record on error.
3. Trial-decapsulate `ss_xwing = XWing.Decapsulate(dk_xwing, ct_xwing)` and `ss_hqc = HQC.Decaps(dk_hqc, ct_hqc)`.
4. Compute `ss_combined = Combine(ss_xwing, ss_hqc, ct_xwing, ct_hqc, pk_xwing, pk_hqc)`. Ignore if `ss_combined == 0x00^32`.
5. Derive `(k_enc, k_tag, k_check) = derive_contact_keys(ss_combined, chain, pool, receiver)`.
6. Recompute `expected_check = compute_contact_check_value(k_check, ct_xwing, ct_hqc, payer_hint)`.
7. Compare `expected_check` and `check_value` in constant time. If they differ, ignore the record. If they match, record `(contact_id, k_enc, k_tag)` (deduplicating by `contact_id`) and start tracking its tags from counter `0`.

The false-positive probability on a random or unrelated contact record is `2^-128`.

### 5.6 Recovering an Opened Contact Record (Payer)

Payer-side recovery makes **zero registry lookups** and **zero KEM operations**. For each `ContactPublished` event (`record_words`) during payer-side recovery of account `(chain, pool, k_payer_hint)`:

1. Unpack `record_words` via `felts_to_bytes(record_words, 5681)` and run the canonical ciphertext syntax checks (`check_ciphertext`, `check_hqc_ct`). Ignore on error.
2. Compute `hint_nonce` and `hint_ad` from `(chain, pool, ct_xwing, ct_hqc)` and trial-decrypt the 112-byte `payer_hint` with `k_payer_hint`. If AEAD decryption fails or `len(plaintext) != 96`, ignore the record.
3. Parse `recipient_address = int_be(plaintext[0..32])`, `receiver = plaintext[32..64]`, and `ss_combined = plaintext[64..96]`. Validate `0 < recipient_address < 2^251`, `receiver != 0x00^32`, and `ss_combined != 0x00^32`. Ignore if any check fails.
4. Derive `(k_enc, k_tag, k_check) = derive_contact_keys(ss_combined, chain, pool, receiver)` (Section 2.7.2). Ignore on error.
5. Recompute `expected_check = compute_contact_check_value(k_check, ct_xwing, ct_hqc, payer_hint)` and compare with `check_value` in constant time. Accept `(contact_id, recipient_address, receiver, ss_combined, k_enc, k_tag)` only on an exact match.

---

## 6. Encrypted Notes

Every published note payload in Pool V4 uses one symmetric format: `tag || nonce || AEAD(k_enc, plaintext)`. Contact payments, change notes, self-deposits, dummy outputs, and open-note destinations all share the exact same byte length, felt count, and ciphertext distribution.

### 6.1 Wire Layout, Fixed Size, and Pool `PAYLOAD_LENGTH`

An encrypted note is exactly **310 bytes** (`NOTE_BYTES = 310`).

| Field | Byte offset | Length (B) | Description |
| --- | --- | --- | --- |
| `tag` | 0 | 16 | 16-byte contact or change tag (or 16 random bytes for a dummy output) |
| `nonce` | 16 | 24 | 24 fresh random bytes from the OS CSPRNG |
| `aead_ct` | 40 | 270 | XChaCha20-Poly1305 output (`254`-byte ciphertext \|\| `16`-byte Poly1305 tag) |

**Felt encoding and `PAYLOAD_LENGTH`.** Packing 310 bytes into 31-byte big-endian words gives **10 felts** with zero remainder (`310 = 10 * 31`).

- Pool V4 keeps `PAYLOAD_LENGTH = 10`, the same felt count as the legacy 304-byte X25519 sealed boxes. Its delivery digest must change from the legacy byte length `304` to `310`, and its last word bound from `2^200` to `2^248`.
- Every word `words[0..9]` must satisfy `0 <= words[i] < 2^248`.
- The delivery digest computed by Pool V4 and verified by wallets is:

```text
delivery_digest(words) = Poseidon('CTRL_DELIVERY_V1', 310, words[0], words[1], ..., words[9])
```

Including the byte length `310` preserves Pool V4's `CTRL_DELIVERY_V1` formula while separating the 310-byte post-quantum payload from the legacy 304-byte M31 payload, which has the same felt count.

### 6.2 Tag PRF and Counters

Each symmetric channel (one directional contact or one account's change channel) maintains an unsigned 64-bit note counter `counter`, starting at `0` and incrementing by `1` for each note sent on that channel.

```text
NOTE_TAG_LABEL = "templar/note-tag/v1\x00"                           # 20 bytes

tag = HMAC-SHA256(k_tag, NOTE_TAG_LABEL || u64_be(counter))[0..16]    # 16 bytes
```

- `k_tag` is the 32-byte contact tag key (Section 2.7.2) or `k_change_tag` (Section 2.6). Both already bind `(chain, pool, receiver)`.
- Using a 16-byte (128-bit) tag eliminates accidental tag collisions across large pools (even across `2^40` notes, the birthday collision bound stays below `2^-49`).
- A recipient precomputes upcoming tags for each known contact and for its change channel, then matches incoming `NotePublished` events by hash-table lookup on `tag` with no public-key work per note.

**Rejection rules:**

- Reject if `len(k_tag) != 32` or `k_tag == 0x00^32`.
- Reject if `counter` is not an integer in `[0, 2^64)`.

#### 6.2.1 Sender Counter Allocation and In-Flight Reservations

Equal 16-byte tags on chain create a **public linkage** visible to any passive observer. Two notes with the same tag prove that both outputs travel over the same symmetric channel (same directional contact or same change channel) and that both outputs are real (neither is a dummy output, whose tag is random). A single device must therefore never reuse a counter across distinct notes.

Each wallet device maintains two monotonic per-channel state variables in its encrypted local store, alongside its in-flight records (`docs/sdk-spec.md` §9.1):

- `highest_matched`: the highest counter matched by a confirmed on-chain note on that channel (`None` before any confirmed match).
- `highest_reserved`: the highest counter reserved by this device on that channel across all live in-flight records and all past attempts whose ciphertext may have left the device (`None` before any reservation).

Let `base = -1` if `highest_matched is None` else `highest_matched`, and let `res = -1` if `highest_reserved is None` else `highest_reserved`.

1. **Counter allocation rule.** Before building any new spend, deposit, or open-note transaction that emits `k >= 1` outputs on channel `ch`, the device allocates `k` strictly increasing distinct counters starting at:

```text
next = max(base, res) + 1
```

   The transaction receives `(next, next + 1, ..., next + k - 1)` atomically, updates `highest_reserved = next + k - 1`, and writes the reservation into the persistent in-flight record (`docs/sdk-spec.md` §9.1) **before** any proof, ciphertext, or transaction leaves the device.
2. **Every output in one transaction gets its own counter.** Each real output targeting channel `ch` within a single transaction consumes a distinct counter. A spend that produces both a change output and a self open-note destination consumes two consecutive change counters. A two-output spend paying the same contact twice consumes two consecutive contact counters.
3. **Never reuse an exported counter for a different note.** Once an in-flight record's ciphertext may have left the device (submitted to a relayer, RPC node, or external prover), its reserved counters are permanently burned against reuse by any *other* spend, even if the transaction reverts or the record later dies without settling (`docs/sdk-spec.md` §9.1). Reusing a reverted attempt's counter would link the new note to the earlier submitted ciphertext. Only a record aborted locally *before* any ciphertext leaves the device may release its top reservations.
4. **Re-planning keeps the record's counters.** A re-plan or re-proof of an existing live in-flight record shares the exact same input nullifiers (`docs/sdk-spec.md` §9.1), so at most one attempt of that record can ever settle on chain. Re-planning therefore **keeps** the record's already-reserved counters for every channel it continues to target. If a re-plan adds an output to a channel, only the additional output allocates a fresh counter (subject to the caps below). If a re-plan drops a channel after a ciphertext has already left the device, the dropped counter stays burned and is never reassigned to a different spend.
5. **Per-channel reservation caps (`MAX_PENDING_RESERVATIONS = 16`, `MAX_COUNTER_GAP = 48`).** Both caps sit well below `TAG_WINDOW_SIZE = 64`:
   - **Live reservation cap (`MAX_PENDING_RESERVATIONS = 16`).** At most 16 counters may be held by live (unsettled, non-dead) in-flight records on a single channel at once.
   - **Forward-gap safety cap (`MAX_COUNTER_GAP = 48`).** Every newly allocated counter `c` must satisfy `c - base <= 48`. This bounds the combined span of live reservations plus counters burned by dead attempts, preserving a 16-counter safety margin below `TAG_WINDOW_SIZE = 64` so no valid note can walk past the recipient's tag window.
   - **Behaviour at the live cap.** If allocating `k` counters would exceed `MAX_PENDING_RESERVATIONS`, the wallet refuses the allocation atomically (consuming zero counters) and returns a typed error telling the user to wait for a pending transaction on `ch` to confirm. Existing live in-flight records on `ch` may still be re-planned and resubmitted with their already-reserved counters. Other channels remain unaffected.
   - **Behaviour at the gap cap.** An allocation that would exceed `MAX_COUNTER_GAP` follows rule 6.
6. **The recovery zone, and channels that would otherwise block.** Counters from `base + MAX_COUNTER_GAP + 1` through `base + RECOVERY_ZONE_TOP` (`RECOVERY_ZONE_TOP = TAG_WINDOW_SIZE - 1 = 63`) form the **recovery zone**. They still fall inside every recipient's tag window, but ordinary allocations never use them.
   - **When the zone may be used.** An allocation past the gap cap may use the zone only while every live reservation on `ch` is itself in the zone: either there is none, or the live ones are this device's own zone reservations. While an ordinary reservation is live, the wallet waits instead (the live-cap error above).
   - **Why this is needed.** Counters burned by dead attempts that left the device can fill the gap cap with no live record left to land. Without the zone, every later allocation on that channel would be refused for good. On the change channel, that would block every spend that returns change.
   - **Fresh devices start in the zone.** A device that does not hold the wallet's complete reservation history for a channel is in **fresh mode** for it. That covers a restored, imported or additional device. Its first allocation on that channel starts at `base + MAX_COUNTER_GAP + 1`. Every other device of the wallet made its **ordinary** allocations at or below `base_then + MAX_COUNTER_GAP`, with `base_then <= base`. So a fresh device never reuses a counter another device burned in ordinary use, and never races another device's ordinary allocations. It can still meet a **zone** counter another device used, through an unblock or as another fresh device, while `base` has advanced by less than 15 since then. That produces one duplicate tag on chain, the same public linkage as a race between devices (Section 10.5). Once a fresh device has reserved on a channel, it follows the ordinary rules there.
   - **Last resort, when the zone is full too.** If the zone is exhausted and no record on `ch` is live, the wallet may reuse the lowest burned counter whose attempt was **never broadcast to the network**: it reached only the relayer or prover, and it is not in any included or reverted transaction. The relayer or prover of that dead attempt can then see a repeated tag. This keeps the tag off chain only if that relayer or prover never submits the dead attempt itself. If it does, the pool reverts it after `valid_until`, but the reverted transaction's calldata, including the tag, is public.
   - **Explicit unblock.** If every counter in the window was used by a broadcast attempt, nothing on the channel can land on its own, because no record on it is live. The wallet then refuses with a typed error and asks the user to confirm an unblock. A confirmed unblock reuses the oldest broadcast counter, which publicly links the next note to one dead, reverted attempt. Without that confirmation the channel stays refused. This needs about 63 broadcast attempts on one channel that all died with nothing landing in between, or about 32 when each attempt carries two outputs on the channel. A period in which the pool reverts every spend, followed by retries, could cause it.
   - **No funds can be stranded.** Every allocated counter stays at or below `base + 63`, inside the recipient's window of 64. This relies on `base` being the highest counter **confirmed on chain** for the channel. A device advances it only from confirmed matches, never from its own reservations. A settled record reports which of its counters actually landed, because a re-planned record may hold more counters than it used.

### 6.3 AEAD Choice and Associated Data

Notes are encrypted with **XChaCha20-Poly1305** (`draft-irtf-cfrg-xchacha-03` over RFC 8439 ChaCha20-Poly1305) using a fresh random 24-byte nonce per encryption. The deterministic policy refund uses the seed-derived nonce in Section 6.4 instead.

**Why XChaCha20-Poly1305 with random 24-byte nonces:**

1. **AEAD safety under concurrent-device counter races.** Single-device counter reservations (Section 6.2.1) prevent duplicate counters in ordinary use. Two uncoordinated devices sharing one root may still read the same chain tip and pick the same counter `i` concurrently. Equal tags on chain create a **public linkage** showing that both notes share a channel and are both real (not dummies). Random 24-byte nonces do not hide that tag linkage, but they ensure the two encryptions never reuse `(k_enc, nonce)` across distinct plaintexts, preserving confidentiality and Poly1305 authentication. Counter-derived nonces would break both confidentiality and authentication on any concurrent-device race.
2. **Negligible birthday collision probability.** Standard 96-bit nonces hit a `2^-32` collision probability after `2^32` random messages. XChaCha20's 192-bit nonce expands through HChaCha20 into a fresh per-message 256-bit subkey, pushing the `2^-32` birthday threshold beyond `2^80` messages.
3. **Post-quantum confidentiality and Poly1305 forgery bound.** Both the 256-bit master key `k_enc` and the 256-bit HChaCha20 subkey retain 128-bit confidentiality against Grover key search. Poly1305 uses a fresh one-time key per message with 106 clamped key bits, yielding an information-theoretic single-attempt forgery bound of at most `8 * ceil(L / 16) / 2^106` (Bernstein 2005), rather than 128-bit security. For a note, the Poly1305 input is the padded `note_ad`, the 254-byte ciphertext padded to 256 bytes, and the RFC 8439 length block, 384 bytes or 24 blocks in all. The bound is then `8 * 24 / 2^106`, about `2^-98.4`, and this bound holds against any quantum or classical attacker without an online forgery oracle, and every accepted note must additionally match the on-chain 256-bit BLAKE2s commitment `cm`.
4. **Constant-time software performance.** ARX operations run in constant time without hardware AES instructions across phones, browsers (WebAssembly), and desktops.
5. **Ciphertext indistinguishability.** Under IND$-CPA, both the ciphertext body and the masked Poly1305 tag are indistinguishable from uniform random bytes, making real notes, change notes, open-note destinations, and dummy outputs indistinguishable.
6. **Key commitment caveat.** Standard XChaCha20-Poly1305 is not key-committing. Templar does not rely on AEAD key commitment because every decrypted note must also pass canonical field checks and recompute the on-chain BLAKE2s-256 leaf commitment `cm` matching `NotePublished.commitment`.

**Associated data (`note_ad`, exact length 109 bytes):**

```text
NOTE_AD_LABEL = "templar/note-aead/v1\x00"                            # 21 bytes

note_ad = NOTE_AD_LABEL || felt32_be(chain) || felt32_be(pool) || u64_be(counter) || tag
```

| Field | Byte offset | Length (B) |
| --- | --- | --- |
| `NOTE_AD_LABEL` | 0 | 21 |
| `felt32_be(chain)` | 21 | 32 |
| `felt32_be(pool)` | 53 | 32 |
| `u64_be(counter)` | 85 | 8 |
| `tag` | 93 | 16 |

Binding `chain`, `pool`, `counter`, and `tag` into `note_ad` prevents cross-chain replay, cross-pool replay, counter substitution, and tag tampering on an existing `(nonce, aead_ct)` pair.

### 6.4 Plaintext Layout

Every encrypted note holds a fixed **254-byte** plaintext (`NOTE_PLAINTEXT_BYTES = 254`). The following table applies to ordinary and open-destination notes.

| Field | Byte offset | Length (B) | Rules |
| --- | --- | --- | --- |
| `version` | 0 | 1 | Must be `0x01` |
| `note_type` | 1 | 1 | `0x01` (`ORDINARY`) or `0x02` (`OPEN_DESTINATION`). |
| `asset` | 2 | 32 | `felt32_be(asset)`, `0 < asset < 2^251` |
| `receiver` | 34 | 32 | Nonzero 32-byte BLAKE2s digest |
| `rho` | 66 | 32 | Nonzero 32-byte BLAKE2s randomness (fresh CSPRNG per output) |
| `amount` | 98 | 16 | `u128_be(amount)`. Must be `> 0` for `0x01`; must be `== 0` for `0x02`. |
| `extension` | 114 | 140 | Version 1 senders write `0x00^140`. Version 1 decoders accept any bytes here and ignore them. |

The 140-byte extension region of an ordinary note is for later advisory fields, such as a memo.
Version 1 decoders accept and ignore it (ADR-0030). The AEAD authenticates these bytes. A field
that changes a note's value or spending rules needs a new note type, because version 1 wallets
credit a note without reading the extension. Holders of an IVK or FVK see the extension.

**Policy creation backup (`POLICY`, type `0x03`).** The creation account encrypts this plaintext
on its ordinary change channel with the ordinary counter rules. Every integer uses the wallet's
big-endian encoding. The full construction and field validation are in
[the Blake2s policy note specification](policy-note-b2s-spec.md#wallet-format).

| Field | Byte offset | Length (B) |
| --- | --- | --- |
| `version`, `note_type` | 0, 1 | 1 each |
| `asset` | 2 | 32 |
| `amount` | 34 | 16 |
| `controller` | 50 | 32 |
| `controller_class` | 82 | 32 |
| `handle` | 114 | 32 |
| `deadline` | 146 | 8 |
| `orest` | 154 | 32 |
| Policy nonce `nu` | 186 | 16 |
| Refund account index | 202 | 4 |
| Zero padding | 206 | 48 |

The refund account index must equal the account index that decrypted the backup. The wallet
reconstructs the deterministic refund and policy leaf and requires that leaf to match the
authenticated commitment. It skips malformed backups and continues scanning. The 206-byte
backup fits in the 254-byte plaintext with 48 bytes spare.
A full viewing key cannot verify the policy leaf. It can use a decrypted backup as a candidate
refund tag, but it reports sync incomplete when it finds such a backup. The seed holder can
verify the leaf and resolve the ambiguity. The viewing key authenticates any refund and checks
its ordinary leaf commitment before crediting it.

**Split output (`POLICY_SPLIT`, type `0x04`).** The layout through byte 113 is the ordinary
layout above. Byte 114 is `side`, which must be 0 or 1. Bytes 115 through 253 must be zero.
Side 0 stores amount zero. Side 1 stores the original policy amount. The wallet obtains a
candidate split value `x` from a `PolicySettled` event matched by `first_index`, uses `x` for
side 0 and stored amount minus `x` for side 1, and verifies the resulting note commitment against
the authenticated leaf before crediting it. The subtraction must not underflow. If the event is
missing, the wallet reports the note as found but not yet valued, marks the sync incomplete and
tries another provider. The wallet retries unresolved notes when candidate events become
available. `PolicySettled` does not need its own accumulator because the authenticated leaf
checks the candidate amount.

**Deterministic refund and outcome tags.** The wallet derives the refund rho and 24-byte nonce
from the account seed and policy nonce `nu` using the labels and context in the policy spec. The
refund is an ordinary full-amount note to the creation account. Its tag is the first 16 bytes of
HMAC-SHA256 under `k_change_tag` over `templar/policy/v1/refund-tag\x00 || nu`, and its
associated-data counter is zero. The distinct label separates its input from ordinary counter
tags, subject to a negligible truncated-tag collision probability. A non-refund outcome uses a
fresh random 24-byte nonce and the first 16 bytes of HMAC-SHA256 under the recipient contact or
change tag key over `templar/policy/v1/outcome-tag\x00 || nonce`. Its associated-data counter
is zero. Neither outcome nor refund tags reserve or advance a contact counter. The wallet reserves
each policy nonce in durable account state before using it. Devices sharing an account must use
the same atomic reservation store. Section 7.2
specifies how wallets discover outcome tags.

**Validation-first parsing rules for ordinary and open-destination notes.** After AEAD decryption succeeds, the decoder checks every rule below before computing any BLAKE2s hash:

1. `len(plaintext) == 254`.
2. `plaintext[0] == 0x01`.
3. `plaintext[1]` is `0x01` or `0x02`. An ordinary-note decoder rejects other types. A policy-aware decoder handles `0x03` and `0x04` under the rules above.
4. `0 < int_be(plaintext[2..34]) < 2^251`.
5. `plaintext[34..66] != 0x00^32` and `plaintext[66..98] != 0x00^32`.
6. If `note_type == 0x01`, `amount > 0`. If `note_type == 0x02`, `amount == 0`.

The decoder does not check `plaintext[114..254]`.

### 6.5 Change Notes and Self-Deposits

Change outputs from spends and self-deposits into one's own account do not open a contact record. The wallet encrypts an `ORDINARY` (`0x01`) plaintext using the account's change keys `(k_change_enc, k_change_tag)` (Section 2.6), its own self-channel `counter`, a fresh CSPRNG 32-byte nonzero `rho`, and a fresh CSPRNG 24-byte `nonce`.

Because `k_change_tag` and `k_change_enc` produce the exact same 310-byte (10-felt) structure and uniform distribution as a contact note, observers cannot distinguish a change output from a payment output.

### 6.6 Dummy Outputs

When a spend has fewer than two real outputs, each unused output slot holds a zero-value dummy output (`docs/hidden-asset-spec.md` §6):

1. Draw fresh CSPRNG nonzero 32-byte `receiver_dummy` and `rho_dummy`.
2. Compute `cm_dummy = NOTE(chain, pool, token, 0, INNER(receiver_dummy, rho_dummy))`.
3. Draw fresh CSPRNG bytes for `tag_dummy` (16 B), `nonce_dummy` (24 B), an ephemeral key `k_dummy` (32 B, nonzero), and `pt_dummy` (254 B).
4. Encrypt `aead_ct = XChaCha20-Poly1305.Encrypt(k_dummy, nonce_dummy, pt_dummy, note_ad(chain, pool, 0, tag_dummy))`, then immediately discard `k_dummy`.
5. Output `tag_dummy || nonce_dummy || aead_ct` (310 bytes, 10 felts) and confirm `delivery_digest(words) != 0`.

Running the same `XChaCha20-Poly1305.Encrypt` call with a discarded ephemeral key guarantees uniform code paths and IND$-CPA indistinguishability from real and change notes. The probability of `tag_dummy` colliding with any tracked tag is `2^-128` per tracked tag, and even on a collision AEAD decryption fails.

### 6.7 Open-Note Destination Ciphertexts

In `apply_spend_with_invoke` (`bench/b2s/pool/src/open_note.cairo`), each `OpenDestination` carries `{ note_id, token, minimum, inner, ciphertext }` where the final funded amount is unknown until the external adapter executes.

**Construction (sender):**

1. Choose a fresh CSPRNG nonzero 32-byte `rho` and compute `inner = INNER(receiver, rho)`.
2. Build an `OPEN_DESTINATION` (`note_type = 0x02`) plaintext carrying `asset = token`, `receiver`, `rho`, and `amount = 0`.
3. Encrypt the plaintext to 310 bytes (10 felts) using `(k_change_enc, k_change_tag)` and the self-channel counter when the destination returns funds to the sender's own account, or using a contact's `(k_enc, k_tag)` and contact counter when funding a third-party recipient.
4. Place `digest_to_felts(inner)` and the 10-felt `ciphertext` into `OpenDestination` when computing `ExecutionIntent`.

**Resolution (recipient):**

When a wallet matches `tag`, decrypts a plaintext with `note_type == 0x02`, and verifies `plaintext.receiver == account.receiver`:

1. Look up the pool's `OpenNoteFunded(note_id, index, token, amount)` event at the exact leaf `index` of `NotePublished`.
2. Reject ("not ours") if no matching event exists, if `event.token != plaintext.asset`, or if `event.amount == 0` or `event.amount >= 2^128`.
3. Recompute `cm = NOTE(chain, pool, plaintext.asset, event.amount, INNER(plaintext.receiver, plaintext.rho))` and confirm `cm == NotePublished.commitment`.
4. Credit the note with `event.amount`. Once credited, it is an ordinary spendable note with nullifier `NF(nk, cm, index)`.

---

## 7. Receiving and Recovery

Wallets reconstruct all state from public chain events and the 32-byte `root` secret. No local database, contact list, or counter file needs to sync between devices.

### 7.1 Event Sourcing and Completeness Against the Pool

A sync targets one finalized block `N` (`latest` / `ACCEPTED_ON_L2`). Data from `pre_confirmed` blocks has no block hash and is never appended to the local Merkle tree.

**Freshness of `N`.** The accumulators prove that a sync is complete up to `N`, but not that `N` is recent. A single dishonest provider could pick a genuine but old block, a second provider would confirm it, and the wallet would show notes spent since then as unspent. So:
- `N` is the latest finalized block that **every** queried provider agrees on, not a block one provider proposes.
- The block's timestamp must be authenticated too. Every queried provider must report the same timestamp for `N`, as part of the tuple they agree on, or the wallet recomputes `block_hash` from the block header and checks it. Otherwise one provider could report an old block with a recent timestamp, and a second provider would confirm the block's genuine number, hash and root.
- The wallet refuses a sync whose block timestamp is older than `STATE_MAX_AGE = 10 minutes` against the device clock, and says so instead of showing balances.
- The wallet also refuses when `N` is more than `STATE_MAX_LAG = 100` blocks below the highest block number any provider reports.
- An L1-anchored root trails Starknet by hours. It may authenticate write-once data, such as registry entries, but a spend must be built from a recent root that is still inside Pool V4's root window `W`. Use a recent block cross-checked by at least two providers for those syncs.

Wallets fetch pool events in bulk with `address = pool` and first key matching the pinned pool event selectors (`ContactPublished`, `NotePublished`, `NullifierSpent`, `OpenNoteFunded`, `AssetRegistered`, `Deposited`). **Wallets never bulk-sync the registry (`RecipientRegistered` events).** A payer looks up one recipient's registry entry directly over OHTTP (authenticated against `registry_commitments[recipient_address]` via Section 3.4) only when opening a new contact to that recipient. Wallets reject any event whose `from_address` differs from `pool` or whose selector is unexpected. Wallets never call `get_nullifier_spent` or any other per-note RPC view.

**Why counts and the Merkle root alone are insufficient.** Checking `leaf_count`, `merkle_root`, and `contact_count` alone does not authenticate event content. A dishonest RPC can keep `contact_count` unchanged while replacing a `ContactPublished` record's 184 felts with random valid felts, hiding every payment on that contact. It can keep `leaf_count` and `merkle_root` unchanged while replacing a `NotePublished` ciphertext's 10 felts and recomputing a matching `NotePublished.digest`, hiding a received note while still passing `ev.digest == delivery_digest(ev.words)`. It can also omit or forge `NullifierSpent`, `OpenNoteFunded`, or `AssetRegistered` events because those three event streams have no on-chain count at all.

**Pool V4 running accumulator requirements.** To bind the content and order of every pool event stream, Pool V4 maintains five running felt252 hash-chain accumulators in contract storage. All five start at `0` at pool deployment and update on every emitted event of their kind:

```text
CONTACT_ITEM_TAG  = short_string("TMPL_CNT_V1")       # 0x544d504c5f434e545f5631
ACC_CONTACT_TAG   = short_string("TMPL_ACC_CNT_V1")   # 0x544d504c5f4143435f434e545f5631
ACC_NOTE_TAG      = short_string("TMPL_ACC_NOTE_V1")  # 0x544d504c5f4143435f4e4f54455f5631
ACC_NF_TAG        = short_string("TMPL_ACC_NF_V1")    # 0x544d504c5f4143435f4e465f5631
ACC_OPEN_TAG      = short_string("TMPL_ACC_OPEN_V1")  # 0x544d504c5f4143435f4f50454e5f5631
ACC_ASSET_TAG     = short_string("TMPL_ACC_ASSET_V1") # 0x544d504c5f4143435f41535345545f5631
```

1. **Contact records (`contact_accumulator`).** Updated on each `ContactPublished { contact_index, record }` in ascending `contact_index` order:

   ```text
   contact_digest      = poseidon_hash_span([CONTACT_ITEM_TAG, CONTACT_RECORD_BYTES, *record])
   contact_accumulator = poseidon_hash_span([ACC_CONTACT_TAG, contact_accumulator, contact_index, contact_digest])
   ```

2. **Note deliveries (`note_accumulator`).** Updated on each `NotePublished { index, commitment, digest, ciphertext }` (deposits, spends, and open-note fundings) in ascending `index` order, where `cm_lo, cm_hi = digest_to_felts(commitment)` and `digest = delivery_digest(ciphertext)`:

   ```text
   note_accumulator = poseidon_hash_span([ACC_NOTE_TAG, note_accumulator, index, cm_lo, cm_hi, digest])
   ```

3. **Spent nullifiers (`nullifier_accumulator`).** Updated on each `NullifierSpent { nullifier }` in canonical Starknet log emission order, where `nf_lo, nf_hi = digest_to_felts(nullifier)`:

   ```text
   nullifier_accumulator = poseidon_hash_span([ACC_NF_TAG, nullifier_accumulator, nf_lo, nf_hi])
   ```

4. **Open-note fundings (`open_funded_accumulator`).** Updated on each `OpenNoteFunded { note_id, index, token, amount }` in canonical Starknet log emission order:

   ```text
   open_funded_accumulator = poseidon_hash_span([ACC_OPEN_TAG, open_funded_accumulator, note_id, index, token, amount])
   ```

5. **Asset registrations (`asset_accumulator`).** Updated on each `AssetRegistered { asset, standard, contract, id }` in canonical Starknet log emission order, where `id_lo, id_hi` are the `u128` low and high limbs of `id`:

   ```text
   asset_accumulator = poseidon_hash_span([ACC_ASSET_TAG, asset_accumulator, asset, standard, contract, id_lo, id_hi])
   ```

Pool V4's `NullifierSpent`, `OpenNoteFunded` and `AssetRegistered` events also carry a `position`, the event's place in its stream (`docs/pool-v4-spec.md` §3.4). It is not hashed. Wallets use it only to pick where to start folding from a checkpoint.

**Why `asset_accumulator` is included.** Under Section 7.3 step 7, any note whose `asset` is absent from `AssetRegistered` is classified as `ERC20` once the asset log is synced. Without `asset_accumulator`, a dishonest RPC can omit an ERC721 or ERC1155 `AssetRegistered` event while passing every other check, causing the wallet to misclassify an NFT or semi-fungible note as an ERC20 token. Including `asset_accumulator` closes that attack at a cost of four Poseidon permutations per unique NFT or ERC1155 asset ever registered.

**Authenticated pool-state read.** At target finalized block `N`, the wallet reads `leaf_count`, `merkle_root` (`u256`, two slots), `contact_count`, and all five running accumulators (`contact_accumulator`, `note_accumulator`, `nullifier_accumulator`, `open_funded_accumulator`, `asset_accumulator`) in a single batched `starknet_getStorageProof` call (JSON-RPC 0.8), verified against block `N`'s authenticated `global_state_root` using the exact Section 3.4 procedure (L1 state-update anchor or at least two independent providers). Wallets do not trust unauthenticated `starknet_call` views for completeness. The pool's storage variable names are pinned in `docs/pool-v4-spec.md` §3. There, `leaf_count` is `tree_count` and `merkle_root` is `tree_root`.

A sync at block `N` is **complete** if and only if every condition below holds:

1. The storage proof for `pool` at block `N` verifies against the authenticated `global_state_root` for `(chain, pool)`.
2. `NotePublished` leaf indexes form the contiguous range `0..leaf_count - 1` with no gaps, no conflicting duplicates, and `leaf_count` equals the storage-proven `leaf_count`.
3. The locally computed depth-32 BLAKE2s Merkle root over all leaves equals the storage-proven `merkle_root`.
4. For every leaf `0..leaf_count - 1`, the locally recomputed `computed_digest = delivery_digest(words)` over its 10 ciphertext felts is nonzero and equals `NotePublished.digest`.
5. Folding `(index, cm_lo, cm_hi, computed_digest)` in ascending `index` order — using the locally recomputed `computed_digest` from the ciphertext felts, never trusting `NotePublished.digest` alone — yields a value equal to the storage-proven `note_accumulator`.
6. `ContactPublished` indexes form the contiguous range `0..contact_count - 1` with no gaps, no conflicting duplicates, and `contact_count` equals the storage-proven `contact_count`.
7. Folding `(contact_index, contact_record_digest(words))` in ascending `contact_index` order over every contact record's 184 felts yields a value equal to the storage-proven `contact_accumulator`.
8. Folding all `NullifierSpent` events synced through block `N` in canonical Starknet log order `(block_number, tx_index, event_index)` yields a value equal to the storage-proven `nullifier_accumulator`.
9. Folding all `OpenNoteFunded` events synced through block `N` in canonical Starknet log order yields a value equal to the storage-proven `open_funded_accumulator`.
10. Folding all `AssetRegistered` events synced through block `N` in canonical Starknet log order yields a value equal to the storage-proven `asset_accumulator`.

An identical repeated event is ignored. Wallets recognise repeats by content, not by log position, because RPC 0.8 may not return an event's index. Each stream's content is unique by pool invariants: a leaf or contact index, a nullifier value, an open note's leaf index, or an asset identifier. Two conflicting events for the same leaf or contact index mark the sync incomplete and prevent crediting that leaf.

**Starting the contact stream late (decided 2026-12-11, ADR-0030).** A new device need not fetch and decapsulate every contact record ever published. Three wallet rules make the records before account index 0's registration irrelevant to the wallet:
- every account registers before it opens any contact, so payers register too;
- a wallet registers its account indexes in increasing order, so index 0 registers first;
- a wallet registers an account before its entry becomes public any other way, such as through an exported viewing key (Section 3.1).

Under these rules, every contact record that involves the wallet, as recipient or as payer, comes after account index 0 registered. A payer can only encapsulate to a published entry, and the wallet's own contacts come after its own registrations. Pool V4 stores each address's contact count at registration (`registration_contact_counts`) and a checkpoint of `contact_accumulator` every `CHECKPOINT_INTERVAL = 1024` records (`docs/pool-v4-spec.md` §7.5).

**Once per device,** over OHTTP, the wallet:
1. derives account index 0's address `addr0` from the root, never taking it from user input or a server;
2. proves `registry_commitments[addr0]` and checks that it equals the commitment of index 0's own derived entry. If index 0 hasn't registered, or on any mismatch, the wallet folds from record 0;
3. proves `registration_contact_counts[addr0]` as `c0`, sets `k = floor(c0 / 1024)`, and proves `checkpoint_values[(ACC_CONTACT_TAG, k)]` and `checkpoint_blocks[(ACC_CONTACT_TAG, k)]`;
4. caches these values. They are write-once, so they never need reading again. They name the user's own address, so they stay out of the recurring sync proof (Section 10.7).

**At each sync,** the wallet fetches `ContactPublished` events from the checkpoint's block on, keeps those with `contact_index >= k * 1024`, and folds them from the checkpoint value. The result must equal the proven `contact_accumulator`, with the records running contiguously from `k * 1024` to `contact_count - 1`. Conditions 6 and 7 then apply from `k * 1024` instead of 0. For `k = 0` the checkpoint slots read as value 0 and block 0, which is a fold from the start.

**Edge cases.**
- Records between `k * 1024` and `c0` are still fetched and scanned. So only an entry made public at least one checkpoint before `c0` can lead to a skipped record.
- If a `register` transaction reverts, its public calldata has revealed the entry before registration. The wallet then uses the contact count it read before its first attempt in place of `c0`, or folds from record 0.
- Someone could copy a pending registration and land the copy first. A payer who paid that copy in the moment before the owner's registration landed would publish a record the late start may skip. That payer chose the copier's address.

The other four streams are still folded from position 0, because they can hold the wallet's notes and nullifiers from before it registered. Pool V4 checkpoints them as well, for the compact scan (Section 10.8).

Whenever any condition above fails, the wallet flags balances as incomplete, classifies unregistered assets as `Unknown` rather than `ERC20`, and refuses to build spends. Live wallets persist their five intermediate accumulator values alongside block checkpoints (e.g., every 1,000 blocks) so incremental sync folds only new events and reorgs roll back cleanly to the latest checkpoint whose block hash still matches the chain (`docs/sdk-spec.md` §6).

### 7.2 Tag Window, Gap Rule, and Duplicate Tags

Each tracked symmetric channel (an incoming contact, an outgoing contact, or an account's change channel) maintains `highest_matched`, the highest note counter that has matched a valid note on chain (`None` before any match).

- **Forward look-ahead (`TAG_WINDOW_SIZE = 64`).** When `highest_matched` is `None`, the active tag table holds counters `0..63`. Once `highest_matched = h`, the look-ahead extends through `min(h + 64, 2^64 - 1)`. A note sent at a counter strictly above `h + 64` (or at or above `64` when `highest_matched` is `None`) lies outside the tag window and is not discovered until intervening counters advance `h`.
- **Full historical tag retention (`0..highest_matched`, L1).** Whenever `highest_matched = h`, the wallet keeps **every** tag from `0` through `h` in its active tag table alongside the forward look-ahead `[h + 1..min(h + 64, 2^64 - 1)]`, so the active tag range is always `[0..min(h + 64, 2^64 - 1)]`. Tags are never evicted once populated. Keeping all historical counters prevents late or long-delayed notes (such as a late note at counter `5` arriving after 70 subsequent notes) from ever falling out of the window. Each retained counter occupies 16 bytes of tag material (e.g., 1,000 historical notes plus 64 look-ahead tags take ~17 KB of tag bytes).
- **Duplicate tags and public linkage.** Single-device counter reservation (Section 6.2.1) prevents equal tags in ordinary use, including multiple in-flight spends and multi-output transactions on one channel. Two uncoordinated devices sharing one wallet root remain an accepted edge case when they read the same chain tip and pick the same counter `c` concurrently. Equal tags on chain are a **public linkage** (any observer learns that both outputs belong to the same symmetric channel and that neither is a dummy output). Because nonces are random 24-byte values, AEAD confidentiality and integrity still hold. Wallets must **never** evict a tag on its first match and must **never** deduplicate notes by tag. Notes are deduplicated strictly by `leaf_index`, so both raced notes still decrypt and credit cleanly.
- **Collision-safe lookup.** The tag lookup table maps each 16-byte `tag` to a list of `(channel, counter)` candidates so that a hypothetical tag collision between two channels tries every candidate.
- **Unified out-of-order re-check (live wallet and fresh-device recovery, L1).** Both live incremental wallets and fresh-device recovery must produce the exact same set of credited notes regardless of how leaves are split across sync batches. Whenever a match advances `highest_matched` on channel `ch` and adds new forward tags `[old_hi + 1 .. new_hi]`, the wallet immediately re-checks **every historical unmatched leaf** against those newly added tags, iterating to a fixed point until no channel's `highest_matched` advances further. Live wallets implement this in O(newly added tags) time by maintaining a lightweight index mapping each unmatched leaf's 16-byte `tag` to its `leaf_index` (fetching or reading the leaf's 10 ciphertext felts only when a newly added tag hits). This catches cross-batch out-of-order deliveries cleanly while still refusing to bridge a gap of 64 or more unused counters.
- **Next counter rule for senders.** A sender allocates counters according to Section 6.2.1: `next = max(highest_matched, highest_reserved) + 1` (treating `None` as `-1`), persisted in the in-flight record before any ciphertext leaves the device, with distinct counters for every output in a transaction and capped at `MAX_PENDING_RESERVATIONS = 16` live reservations and `MAX_COUNTER_GAP = 48` ahead of `highest_matched`. Rule 6 of Section 6.2.1 adds the recovery zone up to `highest_matched + 63` and fresh mode for restored or additional devices. Even if two uncoordinated established devices race on counter `c`, both converge to `c + 1` on their next sync.

**Policy outcome scan starts.** The wallet computes one outcome-tag HMAC per note per channel
in the eligible range. It never trusts an event provider's reported block as the start. For a
contact, `contact_index` is bound by `contact_accumulator`. Let
`k = floor(contact_index / 1024)`. The wallet proves the contact checkpoint `k` block `b` in
storage, then picks the latest note checkpoint `m` with a storage-proven block strictly before `b`.
It scans from leaf `m * 1024`. For `k = 0` or no such checkpoint, it starts at leaf 0. The
comparison is strict because both checkpoints can occur in one block with an outcome between
them. For a change channel, the wallet starts at leaf 0. An outcome can arrive before the
account's first ordinary counter note, so that note is not a safe lower bound. These starts may
scan earlier leaves but cannot skip outcome notes. Provider-reported block numbers cannot move
them forward. The wallet scans reconstructed refund tags separately from outcome tags
and verifies every matching ciphertext and commitment.
The wallet pins the checkpoint interval to the pool protocol. It does not take that interval from
the event provider. A matching outcome tag can collide with an ordinary counter-zero tag. In that
case the wallet credits the leaf once and treats the tag as an outcome tag. It does not advance
the ordinary counter on the ambiguous match. A validated creation backup can still advance its own
ordinary counter.

### 7.3 Note Acceptance Order

Ordinary and open-destination candidates for each `NotePublished(index, commitment, digest, words)` are evaluated in this fixed order. Any failed check means "not ours" and must never panic. Policy candidates follow the separate rules in Sections 6.4 and 7.2. A split awaiting its event is found but unvalued and makes the sync incomplete.

1. Skip the leaf if its delivery digest failed validation or its `index` had a conflicting event.
2. Unpack `words` (10 felts, each `< 2^248`) into `EncryptedNote(tag, nonce, aead_ct)`.
3. Look up `tag` in the active tag table. If no `(channel, counter)` candidate matches, skip.
4. For each candidate `(channel, counter)`, run `decrypt_note(channel.k_enc, chain, pool, counter, encrypted)`, which verifies XChaCha20-Poly1305 authentication over `note_ad(chain, pool, counter, tag)` and validates all plaintext fields before any BLAKE2s hashing (Section 6.4).
5. Require `plaintext.receiver == channel.expected_receiver`.
6. Resolve the note amount and recompute the commitment:
   - For `ORDINARY` (`0x01`), `amount = plaintext.amount` and `cm = NOTE(chain, pool, plaintext.asset, amount, INNER(plaintext.receiver, plaintext.rho))`.
   - For `OPEN_DESTINATION` (`0x02`), find `OpenNoteFunded` at exact `leaf_index` with `event.token == plaintext.asset` and `0 < event.amount < 2^128`, set `amount = event.amount`, and compute `cm` with `amount`.
   Require `cm == NotePublished.commitment`.
7. Check `plaintext.asset` against `AssetRegistered`. If registered, re-derive `asset_id(standard, contract, id)` and require it to equal `plaintext.asset`. If unregistered, classify as `ERC20` when the asset registry is synced through the note's block, or `Unknown` otherwise.
8. Advance `channel.highest_matched = max(channel.highest_matched, counter)`, update the channel's tag window, credit the note keyed by `leaf_index`, and (when `nk` is available) compute `nf = NF(nk, cm, leaf_index)` and mark the note spent if `nf` appears in `NullifierSpent`.

### 7.4 Rebuilding Everything on a Fresh Device

Given only `root` (32 bytes), `(chain, pool)`, and public chain state, a fresh device recovers both recipient and payer state with zero out-of-band sync.

1. **Account discovery loop.** Scan account indexes starting at `0` with `ACCOUNT_GAP_LIMIT = 3`, using the activity definition from Section 2.2. Initially scan `0..3`. Whenever account `i` has a credited note, a validated policy creation backup, a detected incoming contact or a recovered outgoing contact, raise `highest_used = max(highest_used, i)` and extend scanning through `min(highest_used + 3, 2^32 - 1)`. Stop when three consecutive indexes above `highest_used` (or `0..3` if none) have no activity. Recovery makes no per-index registry reads (Section 2.2).
2. **Per-account contact discovery.** For each scanned account `i`, derive `acct` and `(pk_xwing, dk_xwing, pk_hqc, dk_hqc)`. Scan all `ContactPublished` events `0..contact_count - 1`:
   - **Recipient side.** Call `detect_contact_record` (Section 5.5) on each event. Deduplicate detected incoming contacts by `contact_id`.
   - **Payer side (explicit zero-lookup solution).** Call `recover_payer_contact` (Section 5.6) on each event. Each non-matching record fails at a single 96-byte XChaCha20-Poly1305 trial decryption of `payer_hint` (microseconds). Matching records decrypt directly to `(recipient_address, receiver, ss_combined)`, derive `(k_enc, k_tag, k_check)`, and verify `check_value` in constant time — making **zero registry lookups** and **zero KEM operations**. Deduplicate recovered outgoing contacts by `contact_id` (equivalently by `recipient_address`).
3. **Note and counter scan.** Populate the tag lookup table with all detected incoming contacts, all recovered outgoing contacts, and account `i`'s self/change channel `(k_change_enc, k_change_tag)`. Run the unified fixed-point tag-window note scan (Sections 7.2–7.3) across `NotePublished` leaves `0..leaf_count - 1`:
   - Incoming contacts and the change channel recover every received note, change note, self-deposit, open-note destination, spent status via `NullifierSpent`, per-asset unspent balances, and `next_counter` for the change channel and every incoming contact.
   - Outgoing contacts recover every sent note (verified by `pt.receiver == contact.receiver` and `cm == NotePublished.commitment`) and `next_counter` for every outgoing contact.
4. **Sticky dummies.** For any unspent note `(cm, leaf_index)` later spent as a single input, the fresh device deterministically derives the exact same sticky dummy companion from `(PRK_acct, cm, leaf_index)` (Section 2.8).
5. **On-demand lazy payer check.** When paying a known `recipient_address` on a device that has not scanned all historical contacts yet, the payer can fetch and authenticate that single recipient's entry over OHTTP (Section 3.4), deterministically compute `contact_id` from `(k_payer, recipient_address, entry)`, and check whether `contact_id` is already on chain before posting a contact record.

**Why a sealed `payer_hint` is chosen over registry lookups or registry-wide re-encapsulation.** Without `payer_hint`, a fresh payer device would have to bulk-sync every registered user's 3,489-byte registry entry and run full X-Wing + HQC-1 encapsulation against every user in the pool. Sealing only `recipient_address` would still require authenticated registry lookups during recovery. Sealing `recipient_address || receiver || ss_combined` inside the 112-byte `payer_hint` lets payer recovery scan the same `ContactPublished` stream the device already downloads as a recipient, spend one symmetric AEAD call per contact record, and make zero registry lookups and zero KEM calls.

---

## 8. Viewing Keys

Viewing keys grant read-only visibility into one account on one `(chain, pool)` without granting spending authority. Exports are sensitive and non-revocable, so wallets must export them only on an explicit user call.

### 8.1 Capabilities

| Capability | Incoming Viewing Key (IVK) | Full Viewing Key (FVK) | Wallet Root |
| --- | --- | --- | --- |
| Verify match against on-chain `RegistryEntry` | Yes | Yes | Yes |
| Detect incoming contacts (`ContactPublished`) | Yes | Yes | Yes |
| Decrypt external incoming notes and deposits | Yes | Yes | Yes |
| Decrypt change notes, self-deposits, self open notes | No | Yes | Yes |
| Compute positional nullifiers (`NF`) and spent status | No | Ordinary notes only | Yes |
| Compute authoritative unspent balance | No | Only on a complete sync | Yes, on a complete sync |
| Infer total outgoing amount per spend (spent inputs minus change) | No | Ordinary inputs | Yes |
| Recover outgoing contacts and decrypt sent payment notes | No | No | Yes |
| Compute shadow-account `scope` | No | No | Yes |
| Spend notes (`sk`) | No | No | Yes |

Keeping `k_change` out of IVK implements the internal/external split noted as future work in `docs/sdk-spec.md` §4.2. A merchant or watch-only service given an IVK sees external incoming payments without seeing spend timing or change outflows. Keeping `k_payer` and `k_payer_hint` out of FVK matches `docs/push-payment-spec.md`, so an FVK auditor cannot identify outgoing contacts, recipients, or individual sent-note splits. An FVK computes ordinary input nullifiers (`nk`) and decrypts returned change (`k_change`), so it reveals ordinary spend timing and can reveal the total outgoing amount. It cannot derive a policy input's nullifier or verify a policy backup. A backup candidate makes the viewing-key sync incomplete as described in Section 6.4. An optional Outgoing Viewing Key (`type = 0x04`) can be added in a future revision if full outgoing recipient audit is ever needed.

### 8.2 Incoming Viewing Key (IVK) Layout

Post-quantum viewing keys use `version = 0x02` so legacy M31-era (`version = 0x01`) keys can never be misparsed. The account index is omitted (`SDK-M11`).

Exact payload length is **162 bytes** (`IVK_PAYLOAD_BYTES = 162`).

| Field | Byte offset | Length (B) | Validation |
| --- | --- | --- | --- |
| `version` | 0 | 1 | Must be `0x02` |
| `type` | 1 | 1 | Must be `0x02` (`INCOMING`) |
| `chain` | 2 | 32 | `felt32_be(chain)`, must match HRP (`SN_MAIN` or `SN_SEPOLIA`) |
| `pool` | 34 | 32 | `felt32_be(pool)`, `0 < pool < 2^251` |
| `receiver` | 66 | 32 | Nonzero 32-byte BLAKE2s digest |
| `dk_xwing` | 98 | 32 | Nonzero 32-byte X-Wing seed |
| `dk_hqc` | 130 | 32 | Nonzero 32-byte HQC-1 decapsulation seed |

HRPs: `"templarivk"` (`SN_MAIN`) and `"templarivksep"` (`SN_SEPOLIA`).

### 8.3 Full Viewing Key (FVK) Layout

Exact payload length is **226 bytes** (`FVK_PAYLOAD_BYTES = 226`).

| Field | Byte offset | Length (B) | Validation |
| --- | --- | --- | --- |
| `version` | 0 | 1 | Must be `0x02` |
| `type` | 1 | 1 | Must be `0x03` (`FULL`) |
| `chain` | 2 | 32 | `felt32_be(chain)`, must match HRP (`SN_MAIN` or `SN_SEPOLIA`) |
| `pool` | 34 | 32 | `felt32_be(pool)`, `0 < pool < 2^251` |
| `ak` | 66 | 32 | Nonzero 32-byte BLAKE2s auth digest |
| `nk` | 98 | 32 | Nonzero 32-byte BLAKE2s nullifier key (`OWNER(ak \|\| nk)` must be nonzero) |
| `dk_xwing` | 130 | 32 | Nonzero 32-byte X-Wing seed |
| `dk_hqc` | 162 | 32 | Nonzero 32-byte HQC-1 decapsulation seed |
| `k_change` | 194 | 32 | Nonzero 32-byte change key |

HRPs: `"templarfvk"` (`SN_MAIN`) and `"templarfvksep"` (`SN_SEPOLIA`).

### 8.4 String Encoding and Strict Import Rules

Both viewing keys use ZIP-316 F4Jumble followed by BIP-350 Bech32m, matching `docs/sdk-spec.md` §4.

```text
hrp_pad = ascii(hrp) || 0x00^(16 - len(hrp))                          # 16 bytes
jumbled = F4Jumble(payload || hrp_pad)                                # 178 B (IVK) or 242 B (FVK)
encoded = Bech32m(hrp, jumbled)
```

F4Jumble runs the 4-round ZIP-316 Feistel permutation (`G_0 -> H_0 -> G_1 -> H_1`) with BLAKE2b personalizations `"UA_F4Jumble_G" || i || u16_le(j)` (64-byte chunks truncated to `l_R`) and `"UA_F4Jumble_H" || i || 0x0000` (output length `l_L = min(64, floor(len / 2))`).

- Encoded string lengths: `302` characters (`templarivk`) or `305` characters (`templarivksep`) for IVK; `405` characters (`templarfvk`) or `408` characters (`templarfvksep`) for FVK. All lie well below the 1,023-character Bech32m limit.

**Decoding and import validation rules:**

1. Reject strings longer than 1,023 characters, mixed-case strings, invalid Bech32m checksums (including legacy Bech32), or nonzero trailing 5-bit padding bits.
2. Each decoder accepts only its own HRPs and its own `type` byte (`0x02` for IVK, `0x03` for FVK). Cross-type inputs are always rejected (`SDK-M16`).
3. Reject wrong jumbled byte lengths (`!= 178` for IVK, `!= 242` for FVK), corrupted 16-byte HRP padding blocks, unknown versions (`!= 0x02`), HRP/chain mismatches, invalid `pool`, or all-zero key fields.
4. **Mandatory registry authentication on import.** Importing an IVK or FVK requires the expected `(chain, pool)`, the account's Starknet `address`, and a `RegistryEntry` authenticated against `registry_commitments[address]` via `starknet_getStorageProof` and an authenticated finalized state root (Section 3.4). The importer derives `receiver` (directly for IVK; `OWNER(ak || nk)` for FVK), `pk_xwing = XWing.GenerateKeyPairDerand(dk_xwing).pk`, and `pk_hqc = HQC.KeyGenDerand(dk_hqc).pk`, and rejects the viewing key unless `chain`, `pool`, `receiver`, `pk_xwing`, and `pk_hqc` all match the authenticated entry in constant time. This proves that the viewing key matches the entry registered at `address`. It does not prove that the owner of `address` holds the key, because anyone can register a copy of an entry (Section 3.1). To attribute a viewing key to an address, for example for an auditor, the importer also requires a signature by that account over the viewing key.

---

## 9. Sizes and Costs

### 9.1 Object Size Table

Every protocol object has a fixed byte length and a fixed Starknet felt count.

| Object | Bytes | Payload felts | ABI felts (with `Span` lengths) | Packing rule |
| --- | --- | --- | --- | --- |
| Root secret `root` | 32 | — | — | Off-chain only |
| BLAKE2s digest (`sk`, `ak`, `nk`, `receiver`, `cm`, `nf`, `inner`, `scope`) | 32 | 2 | 3 (when `Span<felt252>`) | `[u128_le(0..16), u128_le(16..32)]` |
| X-Wing decapsulation key `dk_xwing` | 32 | — | — | Off-chain seed |
| X-Wing public key `pk_xwing` (`pk_M \|\| pk_X`) | 1,216 | — | — | Inside `pk_kem` |
| X-Wing ciphertext `ct_xwing` (`ct_M \|\| ct_X`) | 1,120 | — | — | Inside `ContactRecord` |
| HQC-1 (`v5.1.0`) decapsulation seed `dk_hqc` | 32 | — | — | Off-chain compressed `seed_kem` |
| HQC-1 public key `pk_hqc` (`seed_ek \|\| s`) | 2,241 | — | — | Inside `pk_kem` |
| HQC-1 ciphertext `ct_hqc` (`u \|\| v \|\| salt`) | 4,433 | — | — | Inside `ContactRecord` |
| Combined KEM public key `pk_kem` (`pk_xwing \|\| pk_hqc`) | 3,457 | 112 | 113 | 111 x 31 B + 1 x 16 B |
| **Registry entry** (`receiver \|\| pk_kem`) | **3,489** | **114** | 115 (`u256` + `Span`) or 116 (`Span` + `Span`) | 2 digest felts + 112 packed words |
| **Contact record** (`ct_xwing \|\| ct_hqc \|\| payer_hint \|\| check_value`) | **5,681** | **184** | **185** | 183 x 31 B + 1 x 8 B |
| Note plaintext (`ORDINARY` or `OPEN_DESTINATION`) | 254 | — | — | Encrypted inside note |
| **Encrypted note** (contact, change, dummy, or open destination) | **310** | **10** (`PAYLOAD_LENGTH`) | **11** | 10 x 31 B exact |
| **Notes per R0 spend (2 outputs)** | **620** | **20** | **22** | 2 x 10 payload felts |
| ERC721 / ERC1155 push-deposit hook `data` (`inner \|\| ciphertext`) | 342 | 12 | 13 | 2 digest felts + 10 note felts |
| Incoming Viewing Key (IVK) | 162 (178 jumbled) | — | — | 302 chars (`SN_MAIN`), 305 chars (`SN_SEPOLIA`) |
| Full Viewing Key (FVK) | 226 (242 jumbled) | — | — | 405 chars (`SN_MAIN`), 408 chars (`SN_SEPOLIA`) |

### 9.2 Calldata Comparison Against Today (Legacy X25519 Sealed Boxes)

Before B1, Pool V4 (`bench/b2s/pool/src/spend.cairo`) used legacy 304-byte X25519 sealed boxes (`PAYLOAD_LENGTH = 10` felts per note). B1 moved it to the 310-byte note in the same 10 felts. Moving public-key work to a one-time contact record keeps per-spend calldata the same while upgrading to post-quantum hybrid delivery.

| Operation | Legacy X25519 (`PAYLOAD_LENGTH = 10`) | Post-quantum (`PAYLOAD_LENGTH = 10`) | Delta |
| --- | --- | --- | --- |
| Single note ciphertext | 304 B (10 payload felts) | 310 B (10 payload felts) | +6 B (0 felts) |
| Two-output spend ciphertexts | 608 B (20 payload felts) | 620 B (20 payload felts) | +12 B (0 felts) |
| Full `Spend` struct calldata (excl. proof) | 48 felts | 48 felts | 0 |
| ERC20 deposit ciphertext | 10 payload felts | 10 payload felts | 0 |
| ERC721/ERC1155 hook `data` (`inner \|\| ct`) | 12 felts | 12 felts | 0 |
| Open-note destination ciphertext | 10 payload felts | 10 payload felts | 0 |
| One-time recipient registration | 0 (off-chain address) | 3,489 B (114 payload felts) | **+114 felts once per recipient** |
| One-time directional contact opening | 0 | 5,681 B (184 payload felts) | **+184 felts once per payer->recipient pair** |

**Amortization.** Placing X-Wing + HQC-1 directly inside every note would cost at least 189 felts per note (378 felts per spend). Amortizing the 184-felt contact record across repeated payments saves 179 felts per note after the first contact opening. Against legacy classical sealed boxes, a spend costs the same, so the one-time registration and contact records are the whole calldata cost of post-quantum delivery.

### 9.3 Client Memory and Scanning Cost

- **Contact scanning.** A recipient runs one X-Wing decapsulation and one HQC-1 decapsulation per new `ContactPublished` event (~0.5–1 ms total in native Rust/WASM when caching expanded PKE keys). A payer recovering opened contacts runs one 96-byte XChaCha20-Poly1305 trial decryption (~1–2 microseconds) per `ContactPublished` event with zero registry lookups and zero KEM operations.
- **Ordinary note scanning.** Each tracked channel (contact or change) retains all historical counters `0..highest_matched` plus `TAG_WINDOW_SIZE = 64` look-ahead tags (`(highest_matched + 65) * 16` bytes of tag material). For example, 100 active contacts averaging 100 historical notes each use ~262 KB of tag bytes (~1 MB with hash-table overhead), and even a 1,000-note channel uses ~17 KB of tag bytes. Scanning an ordinary `NotePublished` event is a single O(1) hash-table lookup on the 16-byte `tag`, with zero public-key work per note. Policy outcome scanning also costs one HMAC per note per channel from the authenticated scan start in Section 7.2.

---

## 10. Security Considerations and Open Questions

### 10.1 Post-Quantum Status of Every Component

| Component | Primitive | Classical security | Post-quantum status | Notes |
| --- | --- | --- | --- | --- |
| Key hierarchy (`root` -> all keys) | HKDF-SHA256 | 128-bit in Outis (16-byte seed); 256-bit standalone | NIST level 1 in Outis; 128-bit standalone | Never derived from Stark private keys (Section 2.1) |
| Spend keys, notes, Merkle tree, nullifiers, identity | BLAKE2s-256 (RFC 7693) | 256-bit preimage / 128-bit collision | 128-bit preimage / ~85-bit BHT collision | Fixed by `bench/b2s` |
| Spend validity proofs | Starknet STARK (small proof) | Hash-based | Post-quantum | Privacy relies on recursion blinding (ADR-0029) |
| Public digests & commitments (`delivery_digest`, `binding`, `intent`, `asset_id`, `registry_commitment`, 5 event accumulators) | Starknet felt252 Poseidon | ~125-bit collision / ~125-bit generic second-preimage (one-felt sponge capacity) | ~84-bit collision and second-preimage (quantum claw-finding) | Holds public data only; forging a substituted entry or event against a fixed storage commitment requires a second preimage |
| Storage proofs (registry commitments, counts, accumulators) | Starknet state commitment: the contracts trie and each contract's storage trie hash with **Pedersen**; only the classes trie and the top-level root use Poseidon | ~125-bit classical | **Not PQ** | Pedersen's collision resistance is the discrete log on the Stark curve. A quantum attacker who controls a proof response could compute second preimages along the path and forge `registry_commitments[addr]` or an accumulator under an authentic, even L1-anchored, root (Section 10.7). Post-quantum fallback: require the same proven values from `k >= 2` independent providers. Track Starknet's migration of its trie hashes. |
| Registry write authorization | Starknet account signature (ECDSA today) | ~125-bit | **Not PQ for unregistered accounts** | Write-once blocks overwrite once registered; unregistered accounts remain vulnerable to quantum registration hijacking until Starknet adopts PQ account signatures |
| Contact KEM (component 1a) | ML-KEM-768 (FIPS 203) | NIST Level 3 | Lattice-based PQ | Hedged against lattice advances by HQC-1 |
| Contact KEM (component 1b) | X25519 (RFC 7748) | ~128-bit | **Broken by Shor** | Classical hedge inside X-Wing (32 B); zero anonymity loss if broken |
| Contact KEM (component 2) | HQC-1 (`v5.1.0`) | NIST Level 1 | Code-based PQ (`2-DQCSD-P` / `3-DQCSD-PT`) | Independent mathematical family from lattices; even `w_r = w_e = 76` preserves anonymity |
| KEM combiner | SHA3-256 over secrets, ciphertexts, public keys | 256-bit | 128-bit | OR-IND-CCA2 (Section 4.4); AND contact anonymity (Section 4.5) |
| Contact check value & note tags | HMAC-SHA256 (128-bit truncated) | 128-bit MAC/PRF | 128-bit PRF (256-bit key) | 128-bit collision/forgery floor |
| `payer_hint` & note encryption | XChaCha20-Poly1305 | 256-bit key / ~100-bit Poly1305 | 128-bit confidentiality (Grover) / ~100-bit information-theoretic Poly1305 | Forgery bound at most `8 * ceil(L / 16) / 2^106` per attempt (about `2^-98.4` for a note); one-time key per message |
| Viewing key string encoding | ZIP-316 F4Jumble (BLAKE2b) + Bech32m | Unkeyed diffusion + error detection | Post-quantum (no secrecy assumed from encoding) | Protects against typos and cross-type confusion |
| Ledger root (Phase 2) | SLIP-0021 HMAC-SHA512 | 256-bit | 128-bit | ECDSA-signature derivation explicitly forbidden |
| OHTTP lookup encapsulation (registry & proof fetches) | HPKE with PQ hybrid KEM (e.g., X-Wing HPKE ciphersuite) | >= 128-bit | Post-quantum hybrid | Required so harvest-now-decrypt-later eavesdroppers cannot recover which recipient address a payer looked up |
| Transport to RPC nodes, relayer, and prover | TLS 1.3 with hybrid key exchange (`X25519MLKEM768`) | >= 128-bit | Post-quantum hybrid (confidentiality) | Protects event queries, transaction submission, and relayer traffic against harvest-now-decrypt-later capture |
| Cross-device passkey PRF unlock (CTAP hybrid transport) | FIDO2 / CTAP 2.2 hybrid transport (caBLEv2, classical ECDH P-256) | ~128-bit | **Not PQ (residual risk)** | Same-device platform authenticators stay local with no network ECDH, but cross-device QR/BLE passkey PRF transport uses classical ECDH and is vulnerable if a quantum adversary records the tunnel |

### 10.2 Linking Risks

- **Contact opening vs first payment.** Opening a contact right before sending a spend in the same block or transaction lets observers link the new contact to that spend and mark it as a first payment. Wallets must submit `publish_contact` in its own standalone relayer transaction ahead of payments, and ideally add a randomized delay or batch contact openings before paying.
- **Registration timing and one account index per address.** Calling `register` from a Starknet account is a public transaction linking that Starknet address to `(receiver, pk_kem)`. That link is intentional because recipients receive at plain Starknet addresses. Reusing the same `(receiver, pk_kem)` under two Starknet addresses would publicly link those two addresses on chain. Wallets must therefore assign one distinct `account_index` per registered Starknet address (Section 3.1). Users who want an unlinked receiving identity register a separate Starknet account using a fresh `account_index`, funded by a Templar withdrawal (ADR-0030).
- **Uniform sizes.** All encrypted notes (contact payments, change, self-deposits, dummies, open-note destinations) are identically 310 bytes (10 felts). All contact records are identically 5,681 bytes (184 felts). Sizes leak nothing about note type or relationship.
- **Registry lookup privacy.** Wallets never bulk-sync the registry (Section 7.1). Fetching one recipient's registry entry and storage proof directly from an RPC node reveals which recipient the payer intends to contact. Payers must send both single-entry lookups and storage proofs through OHTTP using a PQ hybrid HPKE KEM (`bench/wallet-formats/CONTEXT.md` §3). Bucket downloads or PIR can replace OHTTP lookups later with no format change.
- **Equal note tags.** Two on-chain notes carrying the same 16-byte tag publicly link those two leaves to the same symmetric channel and prove both are real (neither is a dummy output). Single-device counter reservations (Section 6.2.1) eliminate equal tags in ordinary use, across both multiple in-flight spends and multiple outputs in one transaction. Two uncoordinated devices racing on one channel before syncing remain an accepted residual linkage risk (Section 10.5).
- **RPC metadata.** Wallets must never call per-note RPC views (`get_nullifier_spent`, per-note `get_delivery_digest`, per-asset metadata lookups). All pool reads use bulk event ranges or storage-proven global accumulators over `X25519MLKEM768` TLS.

### 10.3 Spam Contact Records

Anyone can call `publish_contact` with 184 random felts (passing canonical word bounds) to create a spam contact record.

- **Economic cost to attacker.** Every spam record pays L2 gas for 184 calldata felts (~5.7 KB), the same felts again in its event, and two storage writes (`contact_count` and `contact_accumulator`). B1 measures the total.
- **Cost to recipients.** A wallet runs one X-Wing decapsulation and one HQC-1 decapsulation per spam record for each account index it scans (~0.5–1 ms per index with cached expanded PKE keys), then rejects the record at `check_value` (false-positive probability `2^-128`). Recovery scans at least four indexes. Rejected records consume zero tag-table memory and zero persistent state. Even 10,000 spam records cost only ~20–40 seconds of one-time CPU across a recovery.
- **Records before registration are skipped.** A new device starts the contact stream at account index 0's registration (Section 7.1), so spam published before then costs it nothing to download or decapsulate. Spam published after that still does.
- **Cost to payers during recovery.** Payer recovery rejects each spam record after a single 96-byte XChaCha20-Poly1305 decryption (~1–2 microseconds), so 10,000 spam records cost ~10–20 milliseconds and zero registry lookups.
- **Future mitigations.** If cheap gas ever makes high-volume contact spam practical, the relayer can require a small proof-of-work stamp or ticket per contact opening, or the pool can require a small burn/fee, without altering the contact record byte format.

### 10.4 One Broken Contact or Leaked Payer Key Exposing Relationships

Contacts use static symmetric keys `(k_enc, k_tag)` derived from `ss_combined` without per-note ratcheting. That choice is intentional so multiple uncoordinated devices and fresh-device recovery can derive every counter from the chain without synced ratchet state.

- **Blast radius of a leaked contact `(k_enc, k_tag)`.** An attacker who obtains `(k_enc, k_tag)` for one directional contact `A -> B` can compute all tags `PRF(k_tag, i)` and decrypt every past and future note sent from `A` to `B` on that contact, exposing the payment graph and amounts between `A` and `B`.
- **Blast radius of a leaked `k_payer` or `k_payer_hint`.** A leaked `k_payer` lets its holder recompute `(eseed_xwing, eseed_hqc)` and `ss_combined` for every contact opened by that account and enumerate the account's outgoing contact graph against the public registry (Section 4.4). Because `payer_hint` now seals `recipient_address || receiver || ss_combined` to eliminate registry lookups during recovery, a leaked `k_payer_hint` similarly exposes every published outgoing contact of that account — recipient addresses, `receiver` values, `ss_combined`, `(k_enc, k_tag, k_check)`, and every note sent on those contacts — directly from `ContactPublished` events without even scanning the registry, though it cannot open new deterministic contacts as the payer. Both `k_payer` and `k_payer_hint` are excluded from IVK and FVK.
- **What stays safe.** A broken contact, leaked `k_payer`, or leaked `k_payer_hint` does **not** reveal `A`'s or `B`'s `sk`, `nk`, `k_change`, incoming contacts (`B -> A`), or any other account index.
- **Mitigation.** Contact keys, `k_payer`, and `k_payer_hint` live only inside the encrypted local store (under `k_store`) and are zeroized in memory on lock. Rotating a compromised contact requires one party to register a fresh Starknet account with a fresh `account_index` (since entries are write-once and contacts are deterministic per `(payer_account, recipient_address)`).

### 10.5 Races Between Devices

- **Concurrent contact opening.** Two devices of payer `A` opening a contact to `B` at the same time derive identical `(eseed_xwing, eseed_hqc)`, identical `(ct_xwing, ct_hqc)`, identical `payer_hint`, and identical `check_value`. Even if both submit transactions and both land on chain, both sides deduplicate contacts by `contact_id`.
- **Concurrent payments to the same contact (or concurrent change).** Single-device counter reservation (Section 6.2.1) prevents duplicate counters on one device. However, two uncoordinated devices sharing one wallet root cannot share local reservations. If both read the same chain tip and spend on the same channel before syncing, they select the same counter `c` and produce two notes carrying the same `tag = PRF(k_tag, c)` with independent random 24-byte nonces. This is a **public linkage**, not a harmless event. Any observer can see that both notes belong to the same symmetric channel and that both outputs are real (neither is a dummy output). Random 24-byte nonces preserve AEAD confidentiality and Poly1305 authentication, both notes decrypt and credit cleanly (Section 7.2), and both devices converge to `c + 1` on their next sync, so no funds are lost. Users who require strict unlinkability should avoid initiating concurrent spends on the same channel from two unsynced devices. Fresh mode (Section 6.2.1, rule 6) narrows this: a restored or additional device makes its first allocations in the recovery zone, where other devices make no ordinary allocations. It can still meet a zone counter another device used for an unblock, or another fresh device, which gives the same public linkage.
- **Concurrent spends of the same input note.** Two devices attempting a single-input spend of the same note `(cm, position)` derive the exact same sticky dummy witness (Section 2.8) and therefore the exact same nullifier pair `(nf_real, nf_dummy)`. At most one transaction lands on chain, and the failed transaction reveals no second dummy nullifier. However, two devices spending *different* notes concurrently should avoid picking overlapping inputs (`docs/sdk-spec.md` §9.1).

### 10.6 Nonce Misuse

- **Encrypted notes (`nonce`, 24 bytes).** Every note encryption draws 24 fresh bytes from the OS CSPRNG (`getrandom`). Because XChaCha20-Poly1305 uses 192-bit nonces, random-nonce collisions under one `k_enc` remain negligible up to `2^64` notes. If a broken RNG ever repeats a 24-byte nonce with the same `k_enc` on two distinct plaintexts, an observer learns the XOR of the two plaintexts and can recover the one-time Poly1305 key for that nonce (forging under that nonce only), while all other nonces, contacts, and `sk` remain unaffected. Release builds must never ship with a deterministic or seeded RNG (`SDK-M13`).
- **`payer_hint` (`hint_nonce`, 24 bytes).** Derived deterministically as `SHA-256("templar/payer-hint-nonce/v1\x00" || ct_xwing || ct_hqc)[0..24]`. Because `ct_X = X25519(eseed_xwing[32..64], 9)` depends solely on `eseed_xwing`, and `eseed_xwing` commits to `(recipient_address, receiver, pk_xwing, pk_hqc)` under `k_payer`, two distinct `(recipient_address, receiver, ss_combined)` plaintexts never collide on `hint_nonce` even against adversarial registry entries. Re-encrypting for the exact same contact produces the exact same plaintext and exact same ciphertext.

### 10.7 State-Root and Storage-Proof Trust Assumptions

Registry authentication (Section 3.4) and event-accumulator completeness (Section 7.1) remove trust in any single RPC node, event indexer, or OHTTP registry server. A malicious server cannot substitute a recipient's KEM keys, swap a contact record, swap a note ciphertext even with a recomputed `delivery_digest`, or omit or forge `NullifierSpent`, `OpenNoteFunded`, or `AssetRegistered` events without breaking a storage-proven commitment.

The remaining trust assumption depends strictly on how the wallet obtains the finalized Starknet `global_state_root`:

- **Ethereum L1 state-update anchoring (strongest).** When the wallet reads Starknet's finalized `global_state_root` from Ethereum L1's Starknet Core contract (via an Ethereum light client or verified L1 anchor), authentication trusts only Ethereum L1 finality, Starknet validity proofs, and the collision and second-preimage resistance of the hashes in Starknet's state commitment. Against a classical attacker, no Starknet RPC trust is required. **This holds only classically.** The contracts trie and each contract's storage trie hash with Pedersen, whose security is the discrete log on the Stark curve. A quantum attacker who controls a proof response could forge a storage path under an authentic L1-anchored root. Once that is a practical risk, wallets must also obtain the same proven values from `k >= 2` independent providers and require them to agree, which reduces to the 1-of-`k` honest assumption below. Starknet's own migration of its trie hashes would remove this caveat.
- **Multi-provider cross-checking (`k >= 2` independent providers).** When L1 anchoring is unavailable and the wallet cross-checks finalized `(block_number, block_hash, global_state_root)` across `k >= 2` independent Starknet providers, authentication holds under a **1-of-`k` honest** assumption. Any single compromised RPC node or registry server is detected immediately because an honest provider returns the real `global_state_root`. However, an adversary who controls all `k` configured providers simultaneously (or eclipses the wallet's network connections to all of them) can serve a consistent forged state root and fake storage proofs. Wallets should prefer L1 anchoring where available, configure genuinely independent default providers over authenticated TLS, and allow users to pin their own Starknet node or L1 anchor.
- **Storage-proof query privacy.** The recurring sync proof (Section 7.1) reads only pool-wide globals shared by every wallet: `leaf_count`, the two-slot `merkle_root`, `contact_count`, the stream counts and the five accumulators. Proving them leaks no user-specific metadata. The late start's slots (`registry_commitments[addr0]`, `registration_contact_counts[addr0]` and one contact checkpoint) name the user's own address and its registration epoch. The wallet reads them once per device, over OHTTP, and caches them. For registry authentication during contact opening (Section 3.4), proving `registry_commitments[recipient_address]` names the recipient's address and must therefore be routed through OHTTP (or bucketed/PIR retrieval) alongside the entry lookup.

### 10.8 Requirements for the Future Compact Scan (`bench/wallet-formats/CONTEXT.md` §4)

These formats are explicitly shaped so a future compact-scan protocol can sync mobile and browser wallets without downloading full historical note ciphertexts:

1. **Separated contact stream.** `ContactPublished` events are indexed contiguously (`0..contact_count - 1`) and authenticated by `contact_accumulator`. A compact client downloads only new contact records (or only records since its last synced `contact_index`), verifies `contact_accumulator`, runs trial decapsulation locally (recipient) and `payer_hint` trial decryption locally (payer), and learns its small set of active `(k_enc, k_tag)` channels.
2. **Tag-indexed note stream.** Every `NotePublished` leaf begins with its 16-byte `tag` in bytes `0..16` (the high 16 bytes of `words[0]`). A compact-scan index can serve compact blocks containing `(leaf_index, commitment, digest, tag)` (96 bytes per leaf instead of 310 bytes of ciphertext, a 69% bandwidth reduction) so the client still verifies `note_accumulator` over every leaf, or support oblivious/bucketed tag matching (e.g., matching on a 2-byte or 3-byte prefix of `tag` over OHTTP or PIR).
3. **Zero public-key work per note.** Matching every incoming, change, and sent note uses only local HMAC-SHA256 tag precomputation (`0..highest_matched + 64` tags per active channel) and O(1) hash lookups. Full 310-byte ciphertexts are fetched (via bucket download or OHTTP) only for matched tags, and `delivery_digest(words) == digest` is verified on every fetched ciphertext.
4. **Completeness under compact scan.** A compact client still verifies `leaf_count`, `merkle_root`, `contact_count`, and all five running accumulators (`contact_accumulator`, `note_accumulator`, `nullifier_accumulator`, `open_funded_accumulator`, `asset_accumulator`) via `starknet_getStorageProof` against an authenticated finalized `global_state_root` (Section 3.4 and Section 7.1).
5. **Privacy constraint for compact scan.** A compact-scan client must never send raw 16-byte tags directly to an untrusted server without blinding, bucketing, or PIR, because raw tags reveal which leaves belong to the same wallet and expose contact activity counts to the server.

### 10.9 Open Questions for the Owner and the Math Reviewer

1. **HQC-1 final NIST FIPS draft alignment (Owner + Math Reviewer).** This spec pins HQC-1 v5.1.0 (`pk = 2,241 B`, `dk = 32 B`, `ct = 4,433 B`, `ss = 32 B`, `w = 67`, `w_r = w_e = 76`). Before freezing Pool V4 constants, confirm that the final published NIST FIPS HQC draft and chosen Rust/WASM crate keep these exact sizes, even `w_r` and `w_e`, deterministic internal entry points, and top-3-bit padding checks.
2. **112-byte sealed `payer_hint` in the contact record. Decided 2026-12-11: keep it.** Sealing `recipient_address || receiver || ss_combined` inside `payer_hint` (5,681 B, 184 felts vs 5,569 B, 180 felts without it, a 4-felt trade-off) lets fresh-device payer recovery run in one symmetric AEAD call per contact record with zero registry lookups and zero KEM calls. Confirm this 4-felt trade-off and the equivalent `k_payer_hint` / `k_payer` compromise scope are accepted.
3. **Note plaintext size and P1 recovery. Decided 2026-12-11:** `PAYLOAD_LENGTH = 10` gives a 254-byte plaintext, so the 206-byte creation backup fits with 48 bytes spare. P1 derives the refund nonce and a separately labelled refund tag from the policy nonce and fixes the associated-data counter to zero. Outcome tags derive from the note nonce under a separate label and do not reserve contact counters. The wallet scans them from authenticated checkpoint or leaf starts, verifies split values against the note commitment, and reports a missing settlement event as incomplete recovery. Sections 6.4 and 7.2 specify the layouts and scan rules.
4. **Ledger fallback rollout. Decided 2026-12-11: Phase 2 only (ADR-0030).** Phase 1 (a standalone Templar root, with the Ledger as an external signer) is not offered.
5. **Outis root HKDF salt. Checked 2026-12-11:** Outis's `wallet/packages/core/src/keys.ts` calls `hkdf(sha256, seed, undefined, "outis/seed/v1", 32)`, which is the empty salt. Confirm Outis computes `root = HKDF-SHA256(seed, info = "outis/seed/v1")` with RFC 5869 empty salt (32 zero bytes). Templar itself treats the 32-byte `root` as an opaque input.
6. **Pool V4 contract interface additions. Answered by `docs/pool-v4-spec.md`.** Pool V4 adds `register(receiver, pk_kem)` (write-once, caller-only, 114 payload felts, writing `registry_commitments[caller]`), `publish_contact(record)` (184 payload felts, emitting a contiguous `contact_index`), `contact_count`, the five running accumulators and their checkpoints, all readable with `starknet_getStorageProof`. Decided 2026-12-11 (ADR-0030): the pool does not refuse a `receiver` registered under another address.
7. **Combiner QROM security and derandomized encapsulation (Math Reviewer).** Review the explicit QROM O2H combiner bound (Section 4.4) and the derandomized encapsulation PRF assumption (`k_payer` -> `(eseed_xwing, eseed_hqc)`).
8. **Nesting one KEM ciphertext inside the other to address AND-anonymity. Decided 2026-12-11: keep the parallel layout.** In the parallel combiner specified here, contact-record recipient anonymity is an **AND** property requiring both ML-KEM-768 and HQC-1 to hold (Section 4.5). Can nesting one ciphertext under a key derived from the other KEM remove this limitation? **No — single nesting does not achieve symmetric OR-anonymity.** Encrypting `ct_inner` under a mask derived from `ss_outer` shields `ct_inner` if the inner KEM breaks, so recipient anonymity holds whenever the outer KEM holds, but if the outer KEM breaks, an attacker still breaks `ct_outer` directly against the public registry. Mutual nesting is impossible non-interactively because the recipient must decapsulate at least one outer ciphertext before unmasking the inner one. Single nesting therefore trades symmetric `ML-KEM AND HQC-1` anonymity for asymmetric `outer-KEM-only` anonymity (for example, hiding `ct_hqc` inside `ss_xwing` relies solely on ML-KEM-768 for anonymity, protecting against an HQC-1 break but not an ML-KEM-768 break). The wire cost of single nesting is small (0 bytes for a stream-cipher mask using `check_value` for authentication, or +16 bytes / +1 felt if an outer check tag is added to skip inner decapsulation on non-matching spam records, which would cut spam-scan CPU by ~60–70%), at the cost of breaking symmetry between ML-KEM-768 and HQC-1 and complicating the hybrid CCA2 proof. Decide whether to keep the simpler symmetric parallel layout or adopt single nesting (and if so, which KEM is outer).
9. **Tag window parameters. Decided 2026-12-11: keep 64, 16 and 48 (ADR-0030).** Confirm `TAG_WINDOW_SIZE = 64` forward look-ahead combined with full `0..highest_matched` historical tag retention and sender caps `MAX_PENDING_RESERVATIONS = 16` / `MAX_COUNTER_GAP = 48` strikes the right balance between offline/multi-device tolerance and client memory.
10. **Post-quantum protection for unregistered accounts (Owner).** Write-once registration protects a registered account against a future quantum forger of its Stark key. An account that has not registered could have a forger register first, and a payer cannot tell that registration from the owner's. Wallets show payers when a recipient's account has only a Stark signer, so the payer can confirm the address out of band. Track Starknet's native post-quantum account signatures for the long term.
