"""Encrypted notes, tag PRF, plaintexts, change notes, dummy outputs, and open-note destinations.

Corresponds to Section 6 of `docs/wallet-formats-spec.md`.
- Note wire layout: `tag (16 B) || nonce (24 B) || aead_ct (270 B)` = 310 bytes.
- Pool `PAYLOAD_LENGTH = 10` felts (`10 * 31 = 310` bytes; every felt strictly below `2^248`).
- Plaintext fixed size: 254 bytes (`version`, `note_type`, `asset`, `receiver`, `rho`, `amount`, 140 B extension region that version 1 ignores).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from . import aead, blake, poseidon
from .encoding import (
    bytes_to_felts,
    check_address_felt,
    check_bytes,
    check_nonzero_bytes,
    check_u64,
    check_u128,
    felt32_be,
    felt_count_for_bytes,
    felts_to_bytes,
    u64_be,
    u128_be,
)

# Note wire constants.
NOTE_VERSION = 0x01
NOTE_TYPE_ORDINARY = 0x01
NOTE_TYPE_OPEN_DESTINATION = 0x02
NOTE_TYPE_POLICY_RESERVED = 0x03
NOTE_TYPE_POLICY_SPLIT_RESERVED = 0x04

NOTE_TAG_LEN = 16
NOTE_NONCE_LEN = aead.NONCE_LEN  # 24 bytes
NOTE_PLAINTEXT_BYTES = 254
NOTE_AEAD_CT_BYTES = NOTE_PLAINTEXT_BYTES + aead.TAG_LEN  # 270 bytes
NOTE_BYTES = NOTE_TAG_LEN + NOTE_NONCE_LEN + NOTE_AEAD_CT_BYTES  # 310 bytes
PAYLOAD_LENGTH = felt_count_for_bytes(NOTE_BYTES)  # 10 felts (10 * 31 = 310)

NOTE_PLAINTEXT_BODY_LEN = 114  # 1 + 1 + 32 + 32 + 32 + 16
NOTE_PLAINTEXT_PAD_LEN = NOTE_PLAINTEXT_BYTES - NOTE_PLAINTEXT_BODY_LEN  # 140 bytes
# The extension region (bytes 114..254). Version 1 senders write zeros there. Version 1 decoders
# accept any bytes there and ignore them, so a later memo field reaches older wallets.
NOTE_EXTENSION_LEN = NOTE_PLAINTEXT_PAD_LEN

# Domain labels (prefix-free, under "templar/" and terminated by 0x00).
NOTE_TAG_LABEL = b"templar/note-tag/v1\x00"  # 20 bytes
NOTE_AD_LABEL = b"templar/note-aead/v1\x00"  # 21 bytes


def note_tag(k_tag: bytes, counter: int) -> bytes:
    """Compute the 16-byte note tag `HMAC-SHA256(k_tag, "templar/note-tag/v1\\x00" || u64_be(counter))[0:16]`."""
    key = check_nonzero_bytes(k_tag, 32, "k_tag")
    ctr = check_u64(counter, "counter")
    return hmac.new(key, NOTE_TAG_LABEL + u64_be(ctr), hashlib.sha256).digest()[:NOTE_TAG_LEN]


def note_aad(chain: int, pool: int, counter: int, tag: bytes) -> bytes:
    """Build the 109-byte AEAD associated data binding `(chain, pool, counter, tag)`."""
    c = check_address_felt(chain, "chain")
    p = check_address_felt(pool, "pool")
    ctr = check_u64(counter, "counter")
    t = check_bytes(tag, NOTE_TAG_LEN, "tag")
    return NOTE_AD_LABEL + felt32_be(c) + felt32_be(p) + u64_be(ctr) + t


def delivery_digest(words: list[int] | tuple[int, ...]) -> int:
    """Compute Pool V4 delivery digest `Poseidon('CTRL_DELIVERY_V1', 310, words[0..10])`."""
    # Validates exact length (10 felts) and every word in `[0, 2^248)` before hashing.
    felts_to_bytes(words, NOTE_BYTES)
    return poseidon.poseidon_hash_span([poseidon.DELIVERY_TAG, NOTE_BYTES, *words])


@dataclass(frozen=True)
class NotePlaintext:
    """Validated 254-byte note plaintext (either `ORDINARY` or `OPEN_DESTINATION`)."""

    note_type: int
    asset: int
    receiver: bytes
    rho: bytes
    amount: int
    # Opaque to version 1. Carried through decoding and re-encoding, never interpreted.
    extension: bytes = bytes(NOTE_EXTENSION_LEN)

    def __post_init__(self) -> None:
        check_bytes(self.extension, NOTE_EXTENSION_LEN, "extension")
        if self.note_type not in (NOTE_TYPE_ORDINARY, NOTE_TYPE_OPEN_DESTINATION):
            raise ValueError(f"unsupported note_type: {self.note_type:#x}")
        check_address_felt(self.asset, "asset")
        check_nonzero_bytes(self.receiver, 32, "receiver")
        check_nonzero_bytes(self.rho, 32, "rho")
        amt = check_u128(self.amount, "amount")
        if self.note_type == NOTE_TYPE_ORDINARY and amt == 0:
            raise ValueError("ordinary note amount must be nonzero")
        if self.note_type == NOTE_TYPE_OPEN_DESTINATION and amt != 0:
            raise ValueError("open-note destination plaintext amount must be zero")

    def to_bytes(self) -> bytes:
        """Encode into the exact 254-byte canonical plaintext layout."""
        return (
            bytes([NOTE_VERSION, self.note_type])
            + felt32_be(self.asset)
            + self.receiver
            + self.rho
            + u128_be(self.amount)
            + self.extension
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> NotePlaintext:
        """Decode and validate a 254-byte plaintext before any hashing."""
        raw = check_bytes(data, NOTE_PLAINTEXT_BYTES, "plaintext")
        if raw[0] != NOTE_VERSION:
            raise ValueError(f"unsupported plaintext version: {raw[0]:#x}")
        note_type = raw[1]
        if note_type not in (NOTE_TYPE_ORDINARY, NOTE_TYPE_OPEN_DESTINATION):
            raise ValueError(f"unsupported note_type: {note_type:#x}")
        asset = int.from_bytes(raw[2:34], "big")
        receiver = raw[34:66]
        rho = raw[66:98]
        amount = int.from_bytes(raw[98:114], "big")
        return cls(
            note_type=note_type,
            asset=asset,
            receiver=receiver,
            rho=rho,
            amount=amount,
            extension=raw[NOTE_PLAINTEXT_BODY_LEN:],
        )

    def inner(self) -> bytes:
        """Compute `INNER(receiver || rho)`."""
        return blake.inner(self.receiver, self.rho)

    def commitment(self, chain: int, pool: int, settled_amount: int | None = None) -> bytes:
        """Compute `NOTE(chain, pool, asset, amount, inner)` using `settled_amount` for open destinations."""
        if self.note_type == NOTE_TYPE_ORDINARY:
            if settled_amount is not None:
                raise ValueError("ordinary notes do not take a separate settled_amount")
            amt = self.amount
        else:
            if settled_amount is None:
                raise ValueError("open-note destination requires settled_amount from OpenNoteFunded")
            amt = check_u128(settled_amount, "settled_amount")
            if amt == 0:
                raise ValueError("settled_amount must be nonzero")
        return blake.note(chain, pool, self.asset, amt, self.inner())


def make_ordinary_plaintext(asset: int, receiver: bytes, rho: bytes, amount: int) -> NotePlaintext:
    """Create a validated `ORDINARY` (type `0x01`) note plaintext."""
    return NotePlaintext(
        note_type=NOTE_TYPE_ORDINARY,
        asset=asset,
        receiver=receiver,
        rho=rho,
        amount=amount,
    )


def make_open_destination_plaintext(asset: int, receiver: bytes, rho: bytes) -> NotePlaintext:
    """Create a validated `OPEN_DESTINATION` (type `0x02`) plaintext with zero amount bytes."""
    return NotePlaintext(
        note_type=NOTE_TYPE_OPEN_DESTINATION,
        asset=asset,
        receiver=receiver,
        rho=rho,
        amount=0,
    )


@dataclass(frozen=True)
class EncryptedNote:
    """Fixed-size 310-byte (10-felt) encrypted note payload."""

    tag: bytes
    nonce: bytes
    aead_ct: bytes

    def __post_init__(self) -> None:
        check_bytes(self.tag, NOTE_TAG_LEN, "tag")
        check_bytes(self.nonce, NOTE_NONCE_LEN, "nonce")
        check_bytes(self.aead_ct, NOTE_AEAD_CT_BYTES, "aead_ct")

    def to_bytes(self) -> bytes:
        return self.tag + self.nonce + self.aead_ct

    @classmethod
    def from_bytes(cls, raw: bytes) -> EncryptedNote:
        data = check_bytes(raw, NOTE_BYTES, "encrypted_note")
        return cls(
            tag=data[0:NOTE_TAG_LEN],
            nonce=data[NOTE_TAG_LEN : NOTE_TAG_LEN + NOTE_NONCE_LEN],
            aead_ct=data[NOTE_TAG_LEN + NOTE_NONCE_LEN : NOTE_BYTES],
        )

    def to_felts(self) -> list[int]:
        return bytes_to_felts(self.to_bytes())

    @classmethod
    def from_felts(cls, words: list[int] | tuple[int, ...]) -> EncryptedNote:
        return cls.from_bytes(felts_to_bytes(words, NOTE_BYTES))

    def delivery_digest(self) -> int:
        return delivery_digest(self.to_felts())


def encrypt_note(
    k_enc: bytes,
    k_tag: bytes,
    chain: int,
    pool: int,
    counter: int,
    plaintext: NotePlaintext,
    nonce: bytes | None = None,
) -> EncryptedNote:
    """Encrypt a real note (contact payment, change, self-deposit, or open destination).

    In production `nonce` is omitted so 24 fresh random bytes are drawn from the OS CSPRNG.
    Passing an explicit `nonce` is supported for deterministic known-answer vectors and tests.
    """
    enc_key = check_nonzero_bytes(k_enc, 32, "k_enc")
    tag = note_tag(k_tag, counter)
    n = secrets.token_bytes(NOTE_NONCE_LEN) if nonce is None else check_bytes(nonce, NOTE_NONCE_LEN, "nonce")
    ad = note_aad(chain, pool, counter, tag)
    ct = aead.encrypt(enc_key, n, plaintext.to_bytes(), ad)
    return EncryptedNote(tag=tag, nonce=n, aead_ct=ct)


def decrypt_note(
    k_enc: bytes,
    chain: int,
    pool: int,
    counter: int,
    encrypted: EncryptedNote,
) -> NotePlaintext | None:
    """Authenticate, decrypt, and validate an `EncryptedNote`; return `None` on any failure."""
    try:
        enc_key = check_nonzero_bytes(k_enc, 32, "k_enc")
        ad = note_aad(chain, pool, counter, encrypted.tag)
        pt_bytes = aead.decrypt(enc_key, encrypted.nonce, encrypted.aead_ct, ad)
        return NotePlaintext.from_bytes(pt_bytes)
    except ValueError:
        return None


@dataclass(frozen=True)
class DummyOutput:
    """Zero-value dummy spend output indistinguishable from a real encrypted note."""

    receiver: bytes
    rho: bytes
    commitment: bytes
    encrypted: EncryptedNote


def create_dummy_output(
    chain: int,
    pool: int,
    token: int,
    *,
    receiver: bytes | None = None,
    rho: bytes | None = None,
    tag: bytes | None = None,
    nonce: bytes | None = None,
    ephemeral_key: bytes | None = None,
    dummy_plaintext: bytes | None = None,
) -> DummyOutput:
    """Create a zero-value dummy output whose 310-byte ciphertext matches real notes.

    All optional byte parameters default to fresh CSPRNG bytes; explicit values exist only
    for deterministic vectors and tests. `ephemeral_key` is discarded immediately.
    """
    c = check_address_felt(chain, "chain")
    p = check_address_felt(pool, "pool")
    t = check_address_felt(token, "token")

    def _fresh_nonzero_32() -> bytes:
        while True:
            b = secrets.token_bytes(32)
            if b != bytes(32):
                return b

    recv = _fresh_nonzero_32() if receiver is None else check_nonzero_bytes(receiver, 32, "receiver")
    r = _fresh_nonzero_32() if rho is None else check_nonzero_bytes(rho, 32, "rho")
    dummy_tag = secrets.token_bytes(NOTE_TAG_LEN) if tag is None else check_bytes(tag, NOTE_TAG_LEN, "tag")
    dummy_nonce = secrets.token_bytes(NOTE_NONCE_LEN) if nonce is None else check_bytes(nonce, NOTE_NONCE_LEN, "nonce")
    k_dummy = _fresh_nonzero_32() if ephemeral_key is None else check_nonzero_bytes(ephemeral_key, 32, "ephemeral_key")
    pt = (
        secrets.token_bytes(NOTE_PLAINTEXT_BYTES)
        if dummy_plaintext is None
        else check_bytes(dummy_plaintext, NOTE_PLAINTEXT_BYTES, "dummy_plaintext")
    )

    ad = note_aad(c, p, 0, dummy_tag)
    aead_ct = aead.encrypt(k_dummy, dummy_nonce, pt, ad)
    encrypted = EncryptedNote(tag=dummy_tag, nonce=dummy_nonce, aead_ct=aead_ct)
    cm = blake.note(c, p, t, 0, blake.inner(recv, r))
    if encrypted.delivery_digest() == 0:
        raise ValueError("dummy output produced a zero delivery digest")
    return DummyOutput(receiver=recv, rho=r, commitment=cm, encrypted=encrypted)


@dataclass(frozen=True)
class OpenNoteFundedEvent:
    """Pool V4 `OpenNoteFunded(note_id, index, token, amount)` event data."""

    note_id: int
    index: int
    token: int
    amount: int


def build_open_destination_payload(
    k_enc: bytes,
    k_tag: bytes,
    chain: int,
    pool: int,
    counter: int,
    token: int,
    receiver: bytes,
    rho: bytes,
    nonce: bytes | None = None,
) -> tuple[bytes, EncryptedNote]:
    """Build `(inner (32 B), encrypted_note (310 B))` for a Pool V4 `OpenDestination`."""
    pt = make_open_destination_plaintext(token, receiver, rho)
    encrypted = encrypt_note(k_enc, k_tag, chain, pool, counter, pt, nonce=nonce)
    return pt.inner(), encrypted


def open_destination_amount_and_commitment(
    chain: int,
    pool: int,
    leaf_index: int,
    plaintext: NotePlaintext,
    funded_events: dict[int, OpenNoteFundedEvent],
) -> tuple[int, bytes] | None:
    """Resolve `OPEN_DESTINATION` amount from `OpenNoteFunded` at `leaf_index` and compute `cm`."""
    if plaintext.note_type != NOTE_TYPE_OPEN_DESTINATION:
        return None
    ev = funded_events.get(leaf_index)
    if ev is None:
        return None
    if ev.index != leaf_index or ev.token != plaintext.asset:
        return None
    try:
        amt = check_u128(ev.amount, "amount")
        if amt == 0:
            return None
        cm = plaintext.commitment(chain, pool, settled_amount=amt)
    except ValueError:
        return None
    return amt, cm
