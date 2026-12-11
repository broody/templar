# Review of the pool V4 spec and ADR-0030

Date: 2026-12-11. This records the review of [the pool V4 spec](../pool-v4-spec.md) (TODO A3) and
[ADR-0030](../adr/0030-post-quantum-delivery-and-root-derived-keys.md) (TODO A4), both at
revision 1.

## Who reviewed

Two independent reviewers, neither of whom wrote the documents, got the documents, the
[wallet formats spec](../wallet-formats-spec.md), its Python reference and the pool code. They did
not get the author's reasoning.
- **The Math Reviewer** checked soundness: the accumulators, the registry commitment, the 310-byte
  digest, the policy note's sizing, the combiner's bound and the ADR's security claims.
- **The protocol reviewer** checked the spec against the code, the B1 change list, abuse and cost,
  governance, the ADR's wallet flows and consistency with other documents.

Both gave **CONDITIONAL GO**, with no Critical or High finding. Claude verified each finding
against the code and documents before acting on it.

## Owner decisions

Four findings needed the owner's decision. All four were decided on 2026-12-11.

| Finding | Decision |
|---|---|
| PR-A1, MR-A4: anyone who sees a pending registration can squat its `receiver` | The pool no longer refuses a `receiver` registered elsewhere. Wallets still never register one account index under two addresses. |
| PR-A2: contact spam costs every new device a download and decapsulations | The pool stores a checkpoint of every accumulator every 1,024 events, and each address's contact count at registration. No fee. |
| MR-A1: Outis seeds are 16 bytes, so keys have at most 128 bits of entropy | Documented as NIST level 1, the same as HQC-1. Outis seeds don't change. |
| MR-A6: version 1 rejects nonzero spare bytes, so a later memo would make old wallets miss notes | Version 1 accepts the 140-byte extension region and ignores it. |

## Findings and what changed

### Protocol review

| ID | Severity | Finding | What changed |
|---|---|---|---|
| PR-A1 | Medium | `receiver` squatting | Owner decision above. Pool spec §7.1, formats spec §3, the reference and its checks. |
| PR-A2 | Medium | Contact spam cost understated | Owner decision above. Pool spec §3.2, §7.5; formats spec §7.1 (late start of the contact stream) and §10.3. |
| PR-A3 | Medium | Contact records are a new relayer job with no payment | ADR decision 4: the relayer accepts them under the same payment rule as spends. The ADR amends ADR-0027 decision 3. TODO D3. |
| PR-A4 | Medium | The second-account flow could still link accounts | ADR decision 3: no shared signers or settings, no transactions with the main account, a swap into STRK inside the pool, and a sized withdrawal. TODO D1. |
| PR-A5 | Medium | The routing adapter wasn't specified, and the owner's route lever was missing | Pool spec §9.3 and §9.4. Adding a route is named as a verifier-swap-level power, and the untimelocked ownership transfer is stated. |
| PR-A6 | Low | Map storage addresses can't be published as fixed values | Pool spec §3.3: the derivation, base addresses, sample-key vectors and event layouts. |
| PR-A7 | Low | Wallets must watch pending changes for the timelock to help | Pool spec §10, TODO D1. |
| PR-A8 | Low | Required tests could pass for the wrong reason | Pool spec §12: exact panic reasons and the missing cases. |
| PR-A9 | Low | INVOKE's refusals and the destination checks were understated | Pool spec §5.3. |
| PR-A10 | Low | The ADR cited a label that doesn't exist | ADR decision 1 and TODO A2 now cite the spec's §2.10. |
| PR-A11 | Low | Registration is a phishing target | ADR consequences, TODO D1. |
| PR-A12 | Low | Old-block storage proofs are often unsupported | Formats spec §3.4: two providers are the practical default. |
| PR-A13 | Low | Phase 2 hands the root to the host, and Ledger addresses can't receive until then | ADR decision 9. |
| PR-A14 | Nit | Six small inconsistencies | Fixed: OHTTP amendment recorded, TODO A1 and A2, formats §10.9 question 4, the deposit list provider in decision 10, duplicate-tag linkage in the consequences, and the `register_asset` rename. |

### Math review

| ID | Severity | Finding | What changed |
|---|---|---|---|
| MR-A1 | Medium | The root's entropy was overstated for Outis | Owner decision above. Formats spec §2.1 and §10.1, ADR decision 1 and its alternatives. |
| MR-A2 | Low | The freshness rule didn't authenticate the block timestamp | Formats spec §7.1: providers agree on the timestamp, or the wallet recomputes the block hash, and it refuses a block far behind the highest reported. |
| MR-A3 | Low | A forged registry proof allows theft of payments, not only reading | ADR decision 2 and alternatives; formats spec §3.4. |
| MR-A4 | Low | `receiver` squatting | Same as PR-A1. |
| MR-A5 | Low | P1's format gaps missed the associated data's counter and tag separation | Formats spec §10.9 question 3, ADR consequences, TODO B2. |
| MR-A6 | Low | A later memo couldn't reach version 1 wallets | Owner decision above. Formats spec §6.4, the reference and its checks. |
| MR-A7 | Nit | Numbers left over from the 248-byte note, and no vector for the asset accumulator | Formats spec §6.3, §7.2, §10.1 and §10.8. The vector history now includes an ERC721 deposit. `bench/b2s/README.md` still says 304 bytes, which is correct for the code as built until B1. |
| MR-A8 | Nit | The `templar/seed/v1` label | Same as PR-A10. |
| MR-A9 | Nit | Helper name clash, where the note fold belongs, map addresses, INVOKE rules | Pool spec §3.3, §5.3, §7.4 and §11. |
| MR-A10 | Nit | Freshness for write-once entries, and what OHTTP hides | Formats spec §3.4. |
| MR-A11 | Nit | The payer warning couldn't be acted on | ADR consequences, formats spec §10.9 question 10, TODO D1. |
| MR-A12 | Nit | Dedup by log position, and missing B1 tests | Formats spec §7.1 dedups by content. Pool spec §12 adds the tests. |

## What the reviewers found sound

- The five accumulators, with the proven counts and root, bind every stream a wallet's balance
  depends on. Each fold has its own tag and a fixed arity.
- The registry commitment is injective and bound to the address, and its range checks are exact.
- The 310-byte digest change is correct and kept apart from the legacy 304-byte one.
- The policy note's 206-byte backup is enough for a refund from the seed alone.
- The combiner's quantum-random-oracle bound holds.
- The "as built" layer matches the code. Neither the pool nor the routing adapter can be upgraded.
- The new events fit under Starknet's event data limit.

## Checks after the fixes

- `python3 -I bench/wallet-formats/check.py`: 43 of 43.
- Two deliberate breaks, each caught and then restored:
  - putting back the pool's refusal of a copied `receiver`;
  - putting back the rejection of nonzero extension bytes.

## Delta check of revision 2

Both reviewers checked only what changed in revision 2. Both gave **CONDITIONAL GO**. Every
original finding is resolved or settled by an owner decision. Revision 3 applies their conditions.

**Owner decision (2026-12-11):** every account registers before it pays or receives, payers
included (PR-B2, MR-B6). Without it, a new device would have to download every contact record ever
published to find its own outgoing contacts.

| ID | Severity | Finding | What changed |
|---|---|---|---|
| PR-B1, MR-B2 | Medium, Low | The note stream's checkpoint trigger read `tree_count`, which the tree advances before the notes are folded. Checkpoints could be skipped or rewritten. | Pool spec §7.5: every checkpoint triggers on the folded event's own position. §12 adds boundary tests inside `insert_two` and 3- and 4-note appends. |
| PR-B2, MR-B6 | Medium, Low | The late start needs payers to register, which the documents contradicted | Owner decision above. Formats spec §3 and §7.1, CONTEXT.md, ADR decisions 2, 3 and 4, consequences and alternatives, TODO. |
| PR-B3, MR-B3 | Low | The recurring sync proof would name the user's address | Formats spec §7.1 and §10.7: the late-start values are read once per device over OHTTP and cached. |
| PR-B4 | Low | Two devices could register one index under two addresses | Formats spec §3.1 and ADR decision 2: an index's address comes from the root alone, and the wallet checks the registry before registering a new index. |
| PR-B5, MR-B1 | Low | A copy made public before registration breaks the late start | Formats spec §3.1 restores "register before exporting a viewing key". §7.1 states the precondition and the edge cases, including a reverted `register`. |
| MR-B4 | Low | The late start didn't check that the address is the wallet's own index 0 | Formats spec §7.1: the address comes from the root, and its commitment must match index 0's derived entry. |
| MR-B5 | Low | A viewing key authenticates against a copied entry too | Formats spec §8.4 and ADR consequences: import proves the key matches the entry, and attribution needs an account signature. |
| PR-B6 | Low | Route admission was missing | Pool spec §9.5 carries over pool V3's admission rules for Blake2s. `R0Statement` meets them. |
| PR-B7, MR-B7 | Nit | 117 data felts, exact copies, D3's payment wording, a production-interval test, checkpoint 0, a number for "far below", advisory-only extension fields | All fixed in the pool spec, formats spec, ADR and TODO. `STATE_MAX_LAG` is 100 blocks. |

After revision 3, `python3 -I bench/wallet-formats/check.py` still passes 43 of 43.

## Acceptance

The owner accepted revision 3 of both documents on 2026-12-11 (TODO A3 and A4). ADR-0030 stays
Proposed until its own conditions are met.

## Still open

- The Python reference doesn't yet model checkpoints or the late start of the contact stream.
  B1 adds it for the differential test.
