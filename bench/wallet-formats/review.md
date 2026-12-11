# Templar post-quantum wallet formats: report after the fix round

Date: 2026-12-09 to 2026-12-11. This is the review record of the wallet formats spec, now at
`docs/wallet-formats-spec.md`. The spec was written in a separate working copy, so the paths below
are that copy's. Its `spec/` directory is now `bench/wallet-formats/`, and `spec/wallet-formats.md`
is now `docs/wallet-formats-spec.md`. The finding labels (H1, M1, N1 and so on) belong to this
review only.

After the review, on 2026-12-11, notes grew from 248 bytes (8 felts) to 310 bytes (10 felts), so
that a policy note's backup fits. The sizes below are the reviewed ones.

## Who did what

- **Neon (Gemini) wrote the spec** in five runs, then did fix steps 1–3 and most of step 4. The
  Gemini quota ran out partway through step 4.
- **Claude finished the round:**
  - fixed the one broken check (`hqc_keygen_derand_adapter` used a constant `hqc.py` hadn't
    exported);
  - audited every step-4 item against the spec and the checks;
  - untracked the committed `__pycache__`;
  - ran the deliberate breaks;
  - wrote this report.
- **An independent Math Reviewer** reviewed the first version. Its findings drove the fix round.

## The formats at a glance

| Object | Bytes | Felts | When |
|---|---:|---:|---|
| Registry entry (`receiver ‖ pk_xwing ‖ pk_hqc`) | 3,489 | 114 | Once per recipient address |
| Contact record (`ct_xwing ‖ ct_hqc ‖ payer_hint ‖ check_value`) | 5,681 | 184 | Once per payer→recipient pair |
| Encrypted note (`tag ‖ nonce ‖ AEAD`) | 248 | 8 | Every output |
| A two-output spend's ciphertexts | 496 | 16 | Every spend, against 20 felts today |

- **Keys** come from the wallet root through HKDF-SHA256. They're never derived from a Stark key.
- **The KEM** is X-Wing (draft 06: ML-KEM-768 + X25519) combined with **HQC-1 v5.1.0** through a
  SHA3-256 combiner. It stays confidential if any one of ML-KEM, X25519 or HQC holds.
- **Notes are symmetric only.** Every note, whether a payment, change, dummy or open-note
  destination, has the same size and looks uniformly random.

## The fix round

| Finding | What changed | Check that covers it |
|---|---|---|
| **H1.** An HQC ciphertext leaked one bit about its recipient (round-4 weights were odd). | Moved to HQC-1 v5.1.0, whose weights `w_r` and `w_e` are 76, which is even, so `parity(u)` is 0 for every recipient. Even weights are now a pinned requirement and on the pre-freeze checklist. §4.5 argues every other statistic of `ct_hqc` (`v`'s parity, the truncated bits, the salt, the padding). | `hqc_parity_anonymity`; `hqc_kat_first5`, plus all 100 known-answer tests under `hqc_kat_all` |
| **H2.** Equal tags linked notes in ordinary use. | Counters allow for spends in flight: `next = max(matched, reserved) + 1`, stored in the in-flight record. Every output gets its own counter, with caps of 16 pending and a gap of 48. A race between two devices is now described as a public linkage. | `counter_reservation_in_flight_and_multi_output`; `counter_reservation_cap_and_concurrent_linkage` |
| **H3.** Registry entries weren't authenticated. | The pool stores a Poseidon commitment per entry. Wallets check fetched entries with `starknet_getStorageProof` against a state root anchored to L1 or cross-checked by at least two providers. This applies to opening contacts, recovery and importing viewing keys. | `registry_entry_authentication` |
| **M1.** Completeness checks didn't cover content. | Five running Poseidon accumulators in pool storage cover contact records, notes, nullifiers, open-note fundings and asset registrations. They're read through storage proofs and recomputed from events. §7.1's overclaim is corrected. | `completeness_event_accumulators` |
| **M2.** Recovery looked up the registry. | `payer_hint` now seals `recipient_address ‖ receiver ‖ ss_combined` (112 bytes). Recovery makes no lookups and no KEM calls. Wallets never bulk-sync the registry; they look up one entry over OHTTP only when opening a contact. | `contact_record_roundtrip_and_recovery`; `contact_record_negative_cases` |
| **M3.** Transport was missing from the post-quantum table. | OHTTP must use a hybrid post-quantum HPKE KEM and TLS must use `X25519MLKEM768`. Passkey PRF over CTAP's hybrid transport is listed as a residual risk. | (spec only) |
| **L1.** Late notes could be lost. | Every tag from 0 to the highest match is kept. The live wallet and a fresh device re-check the same way. | `late_notes_and_live_recovery_parity` |
| **L2.** One identity registered under two addresses linked them. | One account index per address, the pool refuses a duplicate `receiver`, and the wallet validates its own entry before registering. | `registry_write_once_and_identity_uniqueness` |
| **L3.** Two definitions of account activity. | One definition, which also counts a matching registry entry. | `account_gap_limit_recovery` |

**Statements corrected:**
- ML-KEM anonymity is computational;
- the Poly1305 bound is about 2⁻¹⁰²;
- the quantum-random-oracle step is written out with a one-way-to-hiding bound;
- a full viewing key infers outgoing totals;
- a leaked `k_payer` reveals the contact graph;
- anonymity needs both ML-KEM and HQC, with nesting analysed as open question 8.

**Missing checks now present:**
- the sticky dummy's rule before proving (`keys_sticky_dummy`);
- an out-of-range address in a hint;
- an asset that doesn't match its registration (`asset_registration_validation`);
- write-once;
- a contact count with extra events;
- the two order-8 X25519 points;
- the real HQC `KeyGenDerand` adapter.

## Verification Claude ran independently

| Check | Result |
|---|---|
| `check.sh` (default suite) | 43 of 43 pass (after round 2) |
| All 100 official HQC-1 v5.1.0 known-answer tests (`hqc_kat_all`) | 100 of 100: pk, sk, ct, both shared secrets |
| Neon's HQC against the official C reference, built in a sandbox with a harness that feeds `randombytes` | 25 of 25 random seeds agree: pk, ct, ss, decaps and the implicit-rejection secret on tampered ciphertexts |
| Neon's ML-KEM-768 against OpenSSL 3.5 | 6 of 6 random keys agree: key generation from seed, decapsulation both ways, implicit rejection |
| The three official X-Wing draft-06 vectors | Reproduced |

## Deliberate breaks

**From round 1** (neon): seven breaks were each caught. They were the combiner, the check value, the
contact keys, tags, the note's associated data, the sticky dummy and tag retention.

**From the fix round** (Claude): each new mechanism was broken once, the suite was run, and the file
was restored.

| Break | Caught by |
|---|---|
| HQC `r2` sampled with weight 75 (odd) | `hqc_parity_anonymity`, `hqc_kat_first5` |
| Next counter ignores reservations | both counter-reservation checks |
| Registry commitment mismatch not refused | `registry_entry_authentication` |
| Contact accumulator mismatch ignored | `completeness_event_accumulators` |
| Payer recovery skips the check value | `contact_record_negative_cases` |

## Round 2: the Math Reviewer's check of the fixes

The reviewer confirmed every round-1 finding is fixed. It checked HQC against the official C on
300 more random seeds, again with no mismatches, and checked the parity argument in depth. It
found new issues in the fixes themselves, and Claude fixed each one.

| Finding | What changed | Check that covers it |
|---|---|---|
| **N1 (Medium).** Counters burned by dead attempts could fill the gap cap with no live record left, blocking a channel for good. A restored device then reused burned counters. | §6.2.1 rule 6 adds a **recovery zone**, counters `base + 49` to `base + 63`, still inside every recipient's window. It's used only when no ordinary reservation is live. **Fresh mode** makes a restored or additional device start in the zone, above anything a lost device could have reserved, so it also can't race an established device. The **last resort** reuses only counters whose attempts were never broadcast. If every counter in the window was broadcast, the channel waits for a landing. No funds can be stranded. | `counter_recovery_zone_and_fresh_device` (new), and `counter_reservation_cap_and_concurrent_linkage` (updated) |
| **N2 (Medium).** Checking registration as account activity meant reading `registered_receivers` for every scanned index, which would show a server all of a user's registered addresses at once. | Registration is no longer activity, in §2.2, §7.4, the recovery code and the live scanner. Wallets read that slot only for one account at a time. A registered index is within `u + 3` anyway. | `account_gap_limit_recovery`, which now counts registry reads during recovery and requires zero |
| **N3 (Medium).** Storage proofs rest on Pedersen, which isn't post-quantum. | A new §10.1 row and a correction to §10.7: "no RPC trust" holds only classically. The post-quantum fallback is agreement across at least two providers, and Starknet's trie-hash migration needs tracking. | (spec only) |
| **N4.** The quantum-random-oracle Game 2 was defined wrongly, though the bound was right. | Game 2 is rewritten: `A` keeps `H`, and the challenger answers from an independent `H_rand`. The bound adds `q_D / 2^256`. | (proof text) |
| **N5.** The Poseidon second-preimage margin was overstated. | Corrected to about `2^125` classically and about `2^84` quantum, with the reasons a practical forgery is harder. | (spec only) |
| **N6.** One provider could pin the wallet to an old block. | §7.1 adds a freshness rule: the latest block every provider agrees on, no older than 10 minutes. §3.4 adds a note that an L1-anchored root suits write-once data but can be too old for a spend. | (spec only) |
| **N7.** The reference let `open_contact` skip authentication. | `open_contact` now requires `auth`. Tests and vectors use a clearly named `_open_contact_unverified` helper. | `registry_entry_authentication`, which now refuses `open_contact` with no source |

Two informational notes were also added. The Python HQC is labelled "reference only, not
constant-time" in §4.2 and in `hqc.py`. And §3.1 now says to register an account before exporting
any viewing key, because a leaked `receiver` can be front-run.

**Round-2 deliberate breaks**, each caught and then restored:

| Break | Caught by |
|---|---|
| Recovery zone disabled | both counter-reservation checks |
| Fresh mode disabled | `counter_recovery_zone_and_fresh_device` |
| Last resort reuses broadcast counters | `counter_recovery_zone_and_fresh_device` |
| Recovery reads the registry per index again | `account_gap_limit_recovery` |
| `open_contact` authentication optional again | `registry_entry_authentication` |

The five fix-round breaks were rerun after these changes, and all are still caught. The suite is
43 of 43, and all 100 HQC known-answer tests still pass.

## Round 3: the final short check

The reviewer confirmed N2–N7 are fixed and that the rewritten Game 2 is correct. N1 was better but
left four Low issues, which Claude fixed.

| Finding | What changed | Check |
|---|---|---|
| **Low 1.** After about 63 broadcast attempts that died, a channel could block for good, because nothing on it was live to land. | An **explicit unblock** that the user confirms (`allow_public_reuse=True`). It reuses the oldest broadcast counter and accepts one public link to a dead, reverted attempt. The spec no longer claims a landing will clear it. | `counter_recovery_zone_and_fresh_device` |
| **Low 2.** Fresh mode could still meet a zone counter another device used. | The spec now states this correctly: one possible duplicate tag, the same linkage as a race between devices (§6.2.1 rule 6, §10.5). | (spec) |
| **Low 3.** "Never broadcast" can't be enforced, because a relayer or prover holding a dead attempt could still submit it. | The spec states that assumption. | (spec) |
| **Low 4.** The reference could move `highest_matched` to a reservation that never landed, putting a later counter outside the recipient's window. | `mark_settled` now requires the counters confirmed on chain and refuses any it didn't reserve. The reviewer's run (d) scenario is now a check: everything stays at or below `h + 63`. | `counter_recovery_zone_and_fresh_device` |
| **Nit.** In the quantum-random-oracle bound, decapsulation queries count toward the query depth if the challenger answers through the oracle. | The bound is now `2(q_H + q_D)/2^128 + q_D/2^256`. | (proof text) |

**Round-3 breaks**, each caught and then restored:
- settling moved the base from the record's reservations instead of the confirmed counter;
- the unblock happened without the user's confirmation.

All earlier breaks are still caught, 5 of 5 from each round. The suite is 43 of 43.

**Left as documented trade-offs, not defects:**
- one possible duplicate tag between a fresh device and another device's zone counter;
- the relayer or prover assumption behind the last resort;
- the unblock's one public link, which needs the user's consent.

## Open questions for the owner

These are from §10.9 of the spec.
1. **The final NIST HQC standard (FIPS 207)** may still change sizes or weights. Confirm against it
   and the chosen Rust/WASM crate before freezing.
2. **The sealed `payer_hint` costs 4 felts per contact record,** in exchange for recovery with no
   lookups. A leaked `k_payer_hint` then exposes the payer's contacts, as a leaked `k_payer`
   already did.
3. **Policy notes have 78 spare bytes in the plaintext.** Is that enough for P1, or should
   `PAYLOAD_LENGTH` grow to 9 or 10 felts before the freeze?
4. **Ledger:** phase 1 (a standalone Templar root) at launch, or require phase 2 (SLIP-0021 in the
   Ledger app)?
5. **Outis's root derivation:** confirm it uses an empty HKDF salt.
6. **The pool V4 interface** this requires: registration, `publish_contact`, `contact_count` and
   the five accumulators. These belong in TODO A3.
7. **Nesting for anonymity.** The parallel layout needs both post-quantum KEMs for anonymity.
   Nesting one ciphertext inside the other makes anonymity depend only on the outer KEM. Keep the
   parallel layout, or nest, and if so which KEM is outer?
8. **Tag window sizes and reservation caps** (64, 16, 48).
9. **Accounts that haven't registered** can be front-run by a future quantum Stark-key forger.

## What's next

- The review loop stopped after round 3. Round 3's fixes were not reviewed again.
- Next are TODO A3 (the pool V4 spec, which now has to include the registry, contact records
  and accumulators) and A4 (the ADR).
