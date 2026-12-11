"""Starknet felt252 Poseidon hash (`poseidon_hash_span`) matching Cairo corelib and Pool V4."""
from __future__ import annotations

import hashlib

from .encoding import (
    STARK_PRIME,
    check_address_felt,
    check_felt,
    check_u64,
    check_u128,
    digest_to_felts,
    short_string_to_felt,
)

_P = STARK_PRIME
_ARK = tuple(
    int(hashlib.sha256(f"Hades{idx}".encode("ascii")).hexdigest(), 16) % _P
    for idx in range(91 * 3)
)

DELIVERY_TAG = short_string_to_felt("CTRL_DELIVERY_V1")
ASSET_TAG = short_string_to_felt("TEMPLAR_ASSET_V1")
REGISTRY_COMMIT_TAG = short_string_to_felt("TMPL_REG_V1")
CONTACT_ITEM_TAG = short_string_to_felt("TMPL_CNT_V1")
ACC_CONTACT_TAG = short_string_to_felt("TMPL_ACC_CNT_V1")
ACC_NOTE_TAG = short_string_to_felt("TMPL_ACC_NOTE_V1")
ACC_NF_TAG = short_string_to_felt("TMPL_ACC_NF_V1")
ACC_OPEN_TAG = short_string_to_felt("TMPL_ACC_OPEN_V1")
ACC_ASSET_TAG = short_string_to_felt("TMPL_ACC_ASSET_V1")


def _hades(state: list[int]) -> list[int]:
    """Starknet Hades permutation: m = 3 (r = 2, c = 1), R_f = 8, R_p = 83, S-box x^3."""
    s0, s1, s2 = state[0], state[1], state[2]
    p = _P
    ark = _ARK
    ri = 0
    for _ in range(4):
        base = 3 * ri
        a = pow((s0 + ark[base]) % p, 3, p)
        b = pow((s1 + ark[base + 1]) % p, 3, p)
        c = pow((s2 + ark[base + 2]) % p, 3, p)
        s0 = (3 * a + b + c) % p
        s1 = (a - b + c) % p
        s2 = (a + b - 2 * c) % p
        ri += 1
    for _ in range(83):
        base = 3 * ri
        a = (s0 + ark[base]) % p
        b = (s1 + ark[base + 1]) % p
        c = pow((s2 + ark[base + 2]) % p, 3, p)
        s0 = (3 * a + b + c) % p
        s1 = (a - b + c) % p
        s2 = (a + b - 2 * c) % p
        ri += 1
    for _ in range(4):
        base = 3 * ri
        a = pow((s0 + ark[base]) % p, 3, p)
        b = pow((s1 + ark[base + 1]) % p, 3, p)
        c = pow((s2 + ark[base + 2]) % p, 3, p)
        s0 = (3 * a + b + c) % p
        s1 = (a - b + c) % p
        s2 = (a + b - 2 * c) % p
        ri += 1
    return [s0, s1, s2]


def poseidon_hash_span(values: list[int] | tuple[int, ...]) -> int:
    """Compute Starknet `core::poseidon::poseidon_hash_span` over canonical felts."""
    span = [check_felt(v, f"span[{i}]") for i, v in enumerate(values)]
    s0, s1, s2 = 0, 0, 0
    i = 0
    n = len(span)
    while n - i >= 2:
        s0, s1, s2 = _hades([(s0 + span[i]) % _P, (s1 + span[i + 1]) % _P, s2])
        i += 2
    if n - i == 1:
        s0, s1, s2 = _hades([(s0 + span[i]) % _P, (s1 + 1) % _P, s2])
    else:
        s0, s1, s2 = _hades([(s0 + 1) % _P, s1, s2])
    return s0


def asset_id(standard: int, contract: int, token_id: tuple[int, int] = (0, 0)) -> int:
    """Compute Pool V4 asset identifier (`ERC20` raw address, or Poseidon hash for 721/1155)."""
    c = check_address_felt(contract, "contract")
    if standard == 20:
        return c
    if standard in (721, 1155):
        lo = check_u128(token_id[0], "token_id.low")
        hi = check_u128(token_id[1], "token_id.high")
        out = poseidon_hash_span([ASSET_TAG, standard, c, lo, hi])
        return check_address_felt(out, "asset_id")
    raise ValueError("standard must be 20, 721, or 1155")


def registry_entry_commitment(
    address: int, byte_len: int, flat_felts: list[int] | tuple[int, ...]
) -> int:
    """Compute Pool V4 storage commitment for a recipient's registry entry (Section 3.4)."""
    addr = check_address_felt(address, "address")
    if isinstance(byte_len, bool) or not isinstance(byte_len, int) or byte_len <= 0:
        raise ValueError("byte_len must be a positive integer")
    out = poseidon_hash_span([REGISTRY_COMMIT_TAG, addr, byte_len, *flat_felts])
    if out == 0:
        raise ValueError("registry entry commitment must be nonzero")
    return out


def contact_record_digest(byte_len: int, record_words: list[int] | tuple[int, ...]) -> int:
    """Compute the Poseidon digest of a published contact record (Section 7.1)."""
    if isinstance(byte_len, bool) or not isinstance(byte_len, int) or byte_len <= 0:
        raise ValueError("byte_len must be a positive integer")
    return poseidon_hash_span([CONTACT_ITEM_TAG, byte_len, *record_words])


def acc_contact_step(prev_acc: int, contact_index: int, contact_digest: int) -> int:
    """Advance `contact_accumulator` by one `ContactPublished` event (Section 7.1)."""
    return poseidon_hash_span(
        [
            ACC_CONTACT_TAG,
            check_felt(prev_acc, "prev_acc"),
            check_u64(contact_index, "contact_index"),
            check_felt(contact_digest, "contact_digest"),
        ]
    )


def acc_note_step(
    prev_acc: int, leaf_index: int, commitment: bytes, delivery_digest_felt: int
) -> int:
    """Advance `note_accumulator` by one `NotePublished` event (Section 7.1)."""
    cm_lo, cm_hi = digest_to_felts(commitment)
    dig = check_felt(delivery_digest_felt, "delivery_digest")
    if dig == 0:
        raise ValueError("delivery_digest must be nonzero")
    return poseidon_hash_span(
        [
            ACC_NOTE_TAG,
            check_felt(prev_acc, "prev_acc"),
            check_u64(leaf_index, "leaf_index"),
            cm_lo,
            cm_hi,
            dig,
        ]
    )


def acc_nullifier_step(prev_acc: int, nullifier: bytes) -> int:
    """Advance `nullifier_accumulator` by one `NullifierSpent` event (Section 7.1)."""
    nf_lo, nf_hi = digest_to_felts(nullifier)
    return poseidon_hash_span(
        [
            ACC_NF_TAG,
            check_felt(prev_acc, "prev_acc"),
            nf_lo,
            nf_hi,
        ]
    )


def acc_open_funded_step(
    prev_acc: int, note_id: int, leaf_index: int, token: int, amount: int
) -> int:
    """Advance `open_funded_accumulator` by one `OpenNoteFunded` event (Section 7.1)."""
    amt = check_u128(amount, "amount")
    if amt == 0:
        raise ValueError("open-note funded amount must be nonzero")
    return poseidon_hash_span(
        [
            ACC_OPEN_TAG,
            check_felt(prev_acc, "prev_acc"),
            check_felt(note_id, "note_id"),
            check_u64(leaf_index, "leaf_index"),
            check_address_felt(token, "token"),
            amt,
        ]
    )


def acc_asset_step(
    prev_acc: int,
    asset: int,
    standard: int,
    contract: int,
    token_id: tuple[int, int] = (0, 0),
) -> int:
    """Advance `asset_accumulator` by one `AssetRegistered` event (Section 7.1)."""
    if isinstance(standard, bool) or standard not in (20, 721, 1155):
        raise ValueError("standard must be 20, 721, or 1155")
    lo = check_u128(token_id[0], "token_id.low")
    hi = check_u128(token_id[1], "token_id.high")
    return poseidon_hash_span(
        [
            ACC_ASSET_TAG,
            check_felt(prev_acc, "prev_acc"),
            check_address_felt(asset, "asset"),
            standard,
            check_address_felt(contract, "contract"),
            lo,
            hi,
        ]
    )
