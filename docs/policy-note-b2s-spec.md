# Blake2s policy notes for Pool V4

Status: implemented and reviewed (TODO B2, 2026-12-11). The P1 relation, statement account, pool
settlement and wallet reference are built in `bench/b2s` and `bench/wallet-formats`. The integration
review passed, and the owner accepted the conservative outcome scan starts below.
The rules in [the policy note specification](policy-note-spec.md) and its review records apply
unless this document changes their encoding. In particular, P1 checks the selected outcome. It
does not prove that the unselected outcomes are well formed.

## Hashes and encodings

The construction uses BLAKE2s-256 as in `bench/b2s/README.md`. The salt is the eight bytes
`TMV1 || u32_le(0)`. Each personalisation below is exactly eight ASCII bytes. Each digest and
capability is 32 raw bytes. A felt uses its canonical integer encoded as 32 little-endian bytes.
An amount uses 16 little-endian bytes. A block number uses eight little-endian bytes. A type,
version, kind, or active flag uses one byte. Concatenation has no padding. Digest calldata uses
low then high 128-bit halves, as in R0.

| Domain | Personalisation | Mode | Message |
| --- | --- | --- | --- |
| PNK | `TMPLPNK_` | keyed by `cap` | empty |
| PRECV | `TMPLPRCV` | unkeyed | `pnk || policy` |
| POLICY | `TMPLPOLI` | unkeyed | `version || kind || controller || controller_class || handle || deadline || salt || o0 || orest` |
| OUTCOME | `TMPLOUTC` | unkeyed | `type || not_before || out0 || out1 || withdrawal_recipient || withdrawal_amount` |
| OREST | `TMPLORES` | unkeyed | `o1 || o2 || o3` |
| POLICY_ID | `TMPLPLID` | unkeyed | `chain || pool || token || amount || policy` |

Each `out` is `active || receiver || rho || amount || delivery`. Receiver and rho are digests.
Delivery is a canonical felt encoded in 32 bytes. Version and kind both equal 1. The input note
uses `recv_p = PRECV(PNK(cap), policy)`, the unchanged R0 INNER and NOTE, and the unchanged keyed
NF with `pnk` as its key. The 32-level membership path uses R0 NODE. The policy identifier is a
full 32-byte digest. These new personalisations separate policy notes from R0 and from each other.
Keyed PNK follows R0's keyed NK construction and keeps the capability out of the message.
Byte-width encoding replaces the M31 limb encoding, following the existing Blake2s note suite.

The relation checks the constraints in sections 4 and 5 of the policy note specification. Cairo
values and conversions must enforce their actual ranges. The chain is nonzero. Pool, token, and
withdrawal recipient are below 2^251, with pool and token nonzero. The controller is below 2^251.
Controller class, handle and data are canonical felts. Capability and input rho are nonzero, and
input amount is a nonzero u128. Fixed-output conservation is integer arithmetic with no wrapping.
The relation rejects a withdrawal with exactly one of recipient and amount zero. Split remainder
uses checked subtraction. It must not publish the second commitment or delivery when the remainder
is zero. Index zero selects a fixed refund with `not_before = 0`, output 0 active and no withdrawal.
Only the refund path may supply `orest` directly. Other selections recompute it from the three slots.

## Statement and settlement

The binding is the Poseidon span hash of the following felts. A digest expands to low then high
u128 halves. Deliveries and all other fields each occupy one felt.

```text
'TMP1_BIND_B2S', chain, pool, token, root, nullifier,
commitment0, commitment1, delivery0, delivery1, withdrawal_recipient,
withdrawal_amount, controller, controller_class, handle, policy_id,
deadline, not_before, outcome_index, outcome_type, x, data_hash
```

This list preserves every field in the M31 public statement and `policy_binding`, in the same
order. Only the binding tag and digest encoding change. M31 uses nine words for each digest;
Blake2s uses two u128 halves. The M31 `data` field is named `data_hash` here because it carries
the Poseidon hash of the controller data, not the data span itself. No field was dropped.

The P1 account emits exactly one message to address zero. Its payload is
`[class_hash, 'TMPZP1_DIRECT_B2S', chain, pool, binding]`. Its validation and execution gates
match R0Statement. It has no constructor, storage, external calls or class replacement. Distinct
binding and message tags prevent R0 and P1 facts from being interchanged.

Pool V4 keeps a separately governed `P1` verifier route. The routing adapter pins its P1 account
class and tag and checks the same proof-fact structure, live class and proof age as its R0 route.
`apply_policy_spend` checks the P1 binding, root, shared nullifier, ciphertexts and
`Poseidon(data) == data_hash`, with at most 256 data felts. It enforces `block >= not_before`.
At or before the deadline it calls the pinned controller under the pool lock. It requires the
exact success response and uses the authorization layout in the M31 specification. After the
deadline it accepts only the refund and does not call or inspect the controller. It independently
checks the refund has an output, is fixed and has no withdrawal. It publishes the settlement and
uses V4's existing nullifier and note helpers. Thus counts, accumulators and checkpoints include
policy settlements.

For controller authorization and `PolicySettled`, `key(d)` is
`poseidon_hash_span([d.low, d.high])`. An inactive output maps to zero instead. Controllers approve this full-digest key,
not the handle, and pin the selected index and any settlement-chosen values they rely on. The
escrow checks the caller, context, fixed type and approval, and consumes the approval atomically.
The note specification's controller, deadline, rollback, event-source and acceptance rules remain
in force. The Poseidon key replaces the M31 nine-word key because V4 digests have two limbs.

`PolicySettled` reports the nullifier key, controller, handle, policy identifier key, outcome
index, `x`, `first_index` and `by_controller`. `first_index` is the leaf count immediately before
the settlement. It does not designate a leaf for a withdrawal-only outcome. A split always
publishes output 0 at `first_index`. It publishes output 1 at `first_index + 1` only if
`x < amount`. For `x == amount` no second note is published. A recipient associates its note
with a candidate settlement through this index and verifies its amount against the note leaf.

## Wallet format

All plaintexts remain 254 bytes, and all ciphertexts remain 310 bytes. `POLICY` has version 1
and type 3. Its fixed fields are version (1), type (1), token (32), amount (16), controller (32),
controller class (32), handle (32), deadline (8), orest (32), policy nonce `nu` (16), and refund
receiver account index (4). These occupy 206 bytes. The last 48 bytes are zero. Integer fields
use the big-endian wallet encodings. Validate each field before use and recompute the policy leaf
against the actual leaf before accepting the backup. A malformed candidate is skipped.
Encrypt and discover the creation backup using the creation account's ordinary change channel
and counter rules. Its refund receiver index must equal the account index that decrypted it.
That account supplies `PRK_acct`, the refund receiver and the change keys. This keeps recovery
unambiguous and retains the M31 implementation review's PI-3 account check.

`POLICY_SPLIT` has version 1 and type 4. It has the ordinary note layout through byte 113 and a
one-byte side at byte 114. Side 0 stores amount zero and receives `x` from the pool's
`PolicySettled` event. Side 1 stores the original note amount and receives amount minus `x`.
Bytes 115 through 253 are zero. The recipient uses events emitted by the pool itself, validates
the event and side, and checks the recomputed commitment against the leaf before crediting it.

Each policy has a fresh random 16-byte nonce `nu`. A wallet must prevent reuse for the same
account. The wallet reserves the nonce in durable account state before use. Devices sharing an
account use the same atomic reservation store. From `PRK_acct`, derive 32-byte `cap`, input `rho`, `salt`, and refund `rho`, and a
24-byte refund AEAD nonce, with HKDF-Expand. Their respective info strings are
`templar/policy/v1/cap\x00`, `templar/policy/v1/rho\x00`, `templar/policy/v1/salt\x00`,
`templar/policy/v1/refund-rho\x00`, and `templar/policy/v1/refund-nonce\x00`, each followed by
`felt32_be(chain) || felt32_be(pool) || nu`. Reject all-zero derived 32-byte values and draw a
new policy nonce. Account keys are already chain and pool scoped; the explicit context makes the
recovery inputs unambiguous. The seed-derived AEAD nonce replaces M31's sealed-box ephemeral key.

The refund is an ordinary plaintext for the full input amount and the depositor's account receiver.
Its ordinary extension is all zero. The refund outcome has no withdrawal, an active first output
for that plaintext and a second output with every field zero.
Encrypt it using that receiver's change encryption key, the derived AEAD nonce, and
`note_aad(chain, pool, 0, tag)`. Its tag is the first 16 bytes of HMAC-SHA256 under that account's
change tag key over `templar/policy/v1/refund-tag\x00 || nu`. Its counter field is always zero.
The distinct label separates its PRF input from counter tags. A 128-bit truncated HMAC can still
collide by chance. The wallet verifies the reconstructed policy leaf before trusting the backup.
A full viewing key lacks the account secret needed to verify the policy leaf or reconstruct its
capability. It can decrypt the backup to find a candidate refund tag. It credits the refund only
after authenticating the refund ciphertext and matching its ordinary commitment to the leaf. A
backup candidate can advance the viewing key's change counter without proving the policy leaf.
The viewing-key sync reports incomplete when it finds one. A seed holder can verify the policy
leaf and resolve that ambiguity.

For each non-refund outcome output, draw a fresh random 24-byte AEAD nonce. The outcome tag is
the first 16 bytes of HMAC-SHA256 under the recipient's contact tag key, or the change tag key for
a self output, over
`templar/policy/v1/outcome-tag\x00 || nonce`. Encrypt with that nonce and
`note_aad(chain, pool, 0, tag)`. No contact counter is reserved. The public nonce lets a recipient
compute a candidate tag for every recovered contact and change channel and every `NotePublished` payload. The wallet
authenticates a matching ciphertext and checks its commitment before crediting it. A fresh device
rebuilds the same contacts from the seed and public contact records, then repeats the scan. The
note accumulator and checkpoints cover the note stream under the existing wallet completeness
rules. The wallet chooses the first leaf to scan from authenticated values, never from a block
number reported by the event provider.
The checkpoint interval is a pool constant and must not come from the provider.

For a contact, `contact_index` is bound by `contact_accumulator`. Let
`k = floor(contact_index / 1024)`. The wallet proves the block `b` of contact checkpoint `k` in
storage. It selects the latest note checkpoint `m` whose storage-proven block is strictly before `b`,
and scans from leaf `m * 1024`. If `k = 0` or no such checkpoint exists, it starts at leaf 0.
The strict comparison matters because the two checkpoints may occur in the same block, with an
outcome note between them. For a change channel, the wallet starts at leaf 0. An outcome may
arrive before the account's first ordinary counter note, so that note is not a safe lower bound.
These starts may scan earlier leaves but an untrusted provider cannot use a claimed block number
to skip notes. Scanning costs one HMAC per note per channel in that range. The owner accepted these
starts on 2026-12-11.

For a split, the wallet matches `PolicySettled` by `first_index` and obtains a candidate
`x`. It uses `x` for side 0 or the stored amount minus `x` for side 1, then recomputes the note
commitment and requires it to match the authenticated leaf. An incorrect candidate cannot change
the credited balance without a commitment collision. If the event is missing, the wallet reports
the note as found but not yet valued, marks the sync incomplete and tries another provider.
`PolicySettled` needs no accumulator because the candidate amount is checked against the leaf.
The nonce's random 192 bits make accidental reuse
under a contact encryption key negligible. The separate HMAC label prevents input reuse with
ordinary counter tags, subject to the negligible chance of a truncated-tag collision. This
per-note scan replaces M31 sealed-box scanning and prevents indefinite counter reservations.

Fixed-seed known-answer tests must pin all derived secrets, plaintexts, refund ciphertext and
delivery, policy identifier and leaf. Recovery tests must interleave malformed backups with valid
ones and must cover a split settlement after restoring only the seed and public chain data.
