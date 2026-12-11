"""Incoming and full viewing keys (spec section 8): ZIP-316 F4Jumble + BIP-350 Bech32m.

Post-quantum viewing keys use format version `0x02` (distinct from legacy M31 `0x01`):
- Incoming Viewing Key (`type = 0x02`, 162-byte payload):
  `0x02 || 0x02 || felt32_be(chain) || felt32_be(pool) || receiver(32) || dk_xwing(32) || dk_hqc(32)`
  HRPs: `"templarivk"` (SN_MAIN), `"templarivksep"` (SN_SEPOLIA).
- Full Viewing Key (`type = 0x03`, 226-byte payload):
  `0x02 || 0x03 || felt32_be(chain) || felt32_be(pool) || ak(32) || nk(32) || dk_xwing(32) || dk_hqc(32) || k_change(32)`
  HRPs: `"templarfvk"` (SN_MAIN), `"templarfvksep"` (SN_SEPOLIA).
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from . import blake, hqc, kem, keys, xwing
from .encoding import (
    check_address_felt,
    check_nonzero_bytes,
    felt32_be,
    short_string_to_felt,
)

VIEWING_KEY_VERSION = 0x02
KIND_INCOMING = 0x02
KIND_FULL = 0x03

IVK_PAYLOAD_BYTES = 162
FVK_PAYLOAD_BYTES = 226
HRP_PAD_BYTES = 16
MAX_BECH32M_LEN = 1023

SN_MAIN = short_string_to_felt("SN_MAIN")
SN_SEPOLIA = short_string_to_felt("SN_SEPOLIA")

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_CHARSET_REV = {c: i for i, c in enumerate(_BECH32_CHARSET)}
_BECH32M_CONST = 0x2BC830A3
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

_HRP_MAP = {
    (KIND_INCOMING, SN_MAIN): "templarivk",
    (KIND_INCOMING, SN_SEPOLIA): "templarivksep",
    (KIND_FULL, SN_MAIN): "templarfvk",
    (KIND_FULL, SN_SEPOLIA): "templarfvksep",
}


def _hrp_for(kind: int, chain: int) -> str:
    hrp = _HRP_MAP.get((kind, chain))
    if hrp is None:
        raise ValueError("chain must be SN_MAIN or SN_SEPOLIA for viewing key encoding")
    return hrp


def _chain_for_hrp(kind: int, hrp: str) -> int:
    for (k, chain), expected_hrp in _HRP_MAP.items():
        if k == kind and expected_hrp == hrp:
            return chain
    raise ValueError(f"unexpected HRP {hrp!r} for viewing key kind {kind:#x}")


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _f4_h(i: int, u: bytes, out_len: int) -> bytes:
    person = b"UA_F4Jumble_H" + bytes([i, 0, 0])
    return hashlib.blake2b(u, digest_size=out_len, person=person).digest()


def _f4_g(i: int, u: bytes, out_len: int) -> bytes:
    chunks = bytearray()
    n_blocks = (out_len + 63) // 64
    for j in range(n_blocks):
        person = b"UA_F4Jumble_G" + bytes([i]) + j.to_bytes(2, "little")
        chunks.extend(hashlib.blake2b(u, digest_size=64, person=person).digest())
    return bytes(chunks[:out_len])


def f4jumble(message: bytes) -> bytes:
    """ZIP-316 F4Jumble unkeyed 4-round Feistel permutation."""
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("message must be bytes")
    m = bytes(message)
    length = len(m)
    if length < 48 or length > 4194368:
        raise ValueError("F4Jumble length must be in [48, 4194368]")
    l_left = min(64, length // 2)
    l_right = length - l_left
    a = m[:l_left]
    b = m[l_left:]
    b = _xor_bytes(b, _f4_g(0, a, l_right))
    a = _xor_bytes(a, _f4_h(0, b, l_left))
    b = _xor_bytes(b, _f4_g(1, a, l_right))
    a = _xor_bytes(a, _f4_h(1, b, l_left))
    return a + b


def f4jumble_inv(jumbled: bytes) -> bytes:
    """Inverse of ZIP-316 F4Jumble."""
    if not isinstance(jumbled, (bytes, bytearray)):
        raise ValueError("jumbled must be bytes")
    c = bytes(jumbled)
    length = len(c)
    if length < 48 or length > 4194368:
        raise ValueError("F4Jumble length must be in [48, 4194368]")
    l_left = min(64, length // 2)
    l_right = length - l_left
    a = c[:l_left]
    b = c[l_left:]
    a = _xor_bytes(a, _f4_h(1, b, l_left))
    b = _xor_bytes(b, _f4_g(1, a, l_right))
    a = _xor_bytes(a, _f4_h(0, b, l_left))
    b = _xor_bytes(b, _f4_g(0, a, l_right))
    return a + b


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convert_bits(data: list[int] | bytes, from_bits: int, to_bits: int, pad: bool) -> list[int]:
    acc = 0
    bits = 0
    out: list[int] = []
    maxv = (1 << to_bits) - 1
    for value in data:
        if value < 0 or (value >> from_bits):
            raise ValueError("invalid bit-group value")
        acc = (acc << from_bits) | value
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            out.append((acc >> bits) & maxv)
    if pad:
        if bits:
            out.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        raise ValueError("nonzero or excessive Bech32m padding bits")
    return out


def bech32m_encode(hrp: str, payload: bytes) -> str:
    """Encode `(hrp, payload)` as a lowercase BIP-350 Bech32m string."""
    if not hrp or any(ord(c) < 33 or ord(c) > 126 or "A" <= c <= "Z" for c in hrp):
        raise ValueError("invalid Bech32m HRP")
    data5 = _convert_bits(payload, 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data5 + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    encoded = hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data5 + checksum)
    if len(encoded) > MAX_BECH32M_LEN:
        raise ValueError("Bech32m string exceeds maximum length 1023")
    return encoded


def bech32m_decode(text: str) -> tuple[str, bytes]:
    """Decode a canonical BIP-350 Bech32m string, rejecting mixed case, Bech32, and bad padding."""
    if not isinstance(text, str) or len(text) == 0 or len(text) > MAX_BECH32M_LEN:
        raise ValueError("Bech32m string missing or exceeds 1023 characters")
    if any(ord(c) < 33 or ord(c) > 126 for c in text):
        raise ValueError("Bech32m string contains out-of-range characters")
    if text != text.lower() and text != text.upper():
        raise ValueError("Bech32m string has mixed case")
    lower = text.lower()
    sep = lower.rfind("1")
    if sep < 1 or sep + 7 > len(lower):
        raise ValueError("Bech32m separator missing or payload too short")
    hrp = lower[:sep]
    data_part = lower[sep + 1 :]
    try:
        vals = [_BECH32_CHARSET_REV[c] for c in data_part]
    except KeyError as exc:
        raise ValueError("Bech32m string contains invalid character") from exc
    if _bech32_polymod(_bech32_hrp_expand(hrp) + vals) != _BECH32M_CONST:
        raise ValueError("invalid Bech32m checksum")
    raw_bytes = bytes(_convert_bits(vals[:-6], 5, 8, pad=False))
    if bech32m_encode(hrp, raw_bytes) != lower:
        raise ValueError("non-canonical Bech32m encoding")
    return hrp, raw_bytes


def _encode_jumbled(kind: int, chain: int, body: bytes) -> str:
    hrp = _hrp_for(kind, chain)
    hrp_bytes = hrp.encode("ascii")
    if len(hrp_bytes) > HRP_PAD_BYTES:
        raise ValueError("HRP exceeds 16 bytes")
    pad = hrp_bytes + bytes(HRP_PAD_BYTES - len(hrp_bytes))
    data = bytes([VIEWING_KEY_VERSION, kind]) + body + pad
    return bech32m_encode(hrp, f4jumble(data))


def _decode_jumbled(expected_kind: int, text: str, expected_payload_len: int) -> tuple[int, bytes]:
    hrp, jumbled = bech32m_decode(text)
    expected_chain = _chain_for_hrp(expected_kind, hrp)
    if len(jumbled) != expected_payload_len + HRP_PAD_BYTES:
        raise ValueError("wrong viewing key byte length")
    unpacked = f4jumble_inv(jumbled)
    payload = unpacked[:expected_payload_len]
    pad = unpacked[expected_payload_len:]
    hrp_bytes = hrp.encode("ascii")
    expected_pad = hrp_bytes + bytes(HRP_PAD_BYTES - len(hrp_bytes))
    if not hmac.compare_digest(pad, expected_pad):
        raise ValueError("invalid viewing key HRP padding block")
    if payload[0] != VIEWING_KEY_VERSION:
        raise ValueError(f"unsupported viewing key version: {payload[0]:#x}")
    if payload[1] != expected_kind:
        raise ValueError(f"wrong viewing key type: {payload[1]:#x}")
    chain = int.from_bytes(payload[2:34], "big")
    if chain != expected_chain:
        raise ValueError("viewing key HRP does not match embedded chain")
    pool = check_address_felt(int.from_bytes(payload[34:66], "big"), "pool")
    return pool, payload[66:]


@dataclass(frozen=True)
class IncomingViewingKey:
    """Incoming viewing key: detects external contacts and incoming notes, never change or nullifiers."""

    chain: int
    pool: int
    receiver: bytes
    dk_xwing: bytes
    dk_hqc: bytes

    def __post_init__(self) -> None:
        check_address_felt(self.chain, "chain")
        check_address_felt(self.pool, "pool")
        check_nonzero_bytes(self.receiver, 32, "receiver")
        check_nonzero_bytes(self.dk_xwing, 32, "dk_xwing")
        check_nonzero_bytes(self.dk_hqc, 32, "dk_hqc")

    @classmethod
    def from_account(cls, acct: keys.AccountKeys) -> IncomingViewingKey:
        return cls(
            chain=acct.chain,
            pool=acct.pool,
            receiver=acct.receiver,
            dk_xwing=acct.dk_xwing,
            dk_hqc=acct.dk_hqc,
        )

    def derive_keypair(self) -> kem.CombinedKeyPair:
        pk_x, dk_x = xwing.generate_keypair_derand(self.dk_xwing)
        pk_h, dk_h = hqc.keygen_derand(self.dk_hqc)
        hqc.check_hqc_pk(pk_h)
        return kem.CombinedKeyPair(pk_xwing=pk_x, dk_xwing=dk_x, pk_hqc=pk_h, dk_hqc=dk_h)

    def encode(self) -> str:
        body = felt32_be(self.chain) + felt32_be(self.pool) + self.receiver + self.dk_xwing + self.dk_hqc
        return _encode_jumbled(KIND_INCOMING, self.chain, body)

    @classmethod
    def decode_unverified(cls, text: str) -> IncomingViewingKey:
        """Decode and validate structural fields without checking against an expected registry entry."""
        hrp, _ = bech32m_decode(text)
        chain = _chain_for_hrp(KIND_INCOMING, hrp)
        pool, tail = _decode_jumbled(KIND_INCOMING, text, IVK_PAYLOAD_BYTES)
        return cls(
            chain=chain,
            pool=pool,
            receiver=tail[0:32],
            dk_xwing=tail[32:64],
            dk_hqc=tail[64:96],
        )

    @classmethod
    def import_key(
        cls,
        text: str,
        expected_chain: int,
        expected_pool: int,
        expected_entry: kem.RegistryEntry,
        expected_address: int | None = None,
        auth: kem.AuthenticatedCommitmentSource | None = None,
    ) -> IncomingViewingKey:
        """Decode an IVK and verify it matches the independently authenticated registry entry."""
        if auth is not None:
            if expected_address is None:
                raise ValueError("expected_address is required when authenticating against a commitment source")
            kem.verify_authenticated_registry_entry(
                expected_chain, expected_pool, expected_address, expected_entry, auth
            )
        ivk = cls.decode_unverified(text)
        kp = ivk.derive_keypair()
        if (
            ivk.chain != expected_chain
            or ivk.pool != expected_pool
            or not hmac.compare_digest(ivk.receiver, expected_entry.receiver)
            or not hmac.compare_digest(kp.pk_xwing, expected_entry.pk_xwing)
            or not hmac.compare_digest(kp.pk_hqc, expected_entry.pk_hqc)
        ):
            raise ValueError("incoming viewing key does not match expected registry entry")
        return ivk


@dataclass(frozen=True)
class FullViewingKey:
    """Full viewing key: reads incoming notes, change notes, and nullifiers, without `sk` or `k_payer`."""

    chain: int
    pool: int
    ak: bytes
    nk: bytes
    dk_xwing: bytes
    dk_hqc: bytes
    k_change: bytes

    def __post_init__(self) -> None:
        check_address_felt(self.chain, "chain")
        check_address_felt(self.pool, "pool")
        check_nonzero_bytes(self.ak, 32, "ak")
        check_nonzero_bytes(self.nk, 32, "nk")
        check_nonzero_bytes(self.dk_xwing, 32, "dk_xwing")
        check_nonzero_bytes(self.dk_hqc, 32, "dk_hqc")
        check_nonzero_bytes(self.k_change, 32, "k_change")
        recv = blake.owner(self.ak, self.nk)
        if recv == bytes(32):
            raise ValueError("derived receiver is all zero")

    @property
    def receiver(self) -> bytes:
        return blake.owner(self.ak, self.nk)

    def change_keys(self) -> tuple[bytes, bytes]:
        return keys.derive_change_keys(self.k_change, self.chain, self.pool, self.receiver)

    def derive_keypair(self) -> kem.CombinedKeyPair:
        pk_x, dk_x = xwing.generate_keypair_derand(self.dk_xwing)
        pk_h, dk_h = hqc.keygen_derand(self.dk_hqc)
        hqc.check_hqc_pk(pk_h)
        return kem.CombinedKeyPair(pk_xwing=pk_x, dk_xwing=dk_x, pk_hqc=pk_h, dk_hqc=dk_h)

    @classmethod
    def from_account(cls, acct: keys.AccountKeys) -> FullViewingKey:
        return cls(
            chain=acct.chain,
            pool=acct.pool,
            ak=acct.ak,
            nk=acct.nk,
            dk_xwing=acct.dk_xwing,
            dk_hqc=acct.dk_hqc,
            k_change=acct.k_change,
        )

    def encode(self) -> str:
        body = (
            felt32_be(self.chain)
            + felt32_be(self.pool)
            + self.ak
            + self.nk
            + self.dk_xwing
            + self.dk_hqc
            + self.k_change
        )
        return _encode_jumbled(KIND_FULL, self.chain, body)

    @classmethod
    def decode_unverified(cls, text: str) -> FullViewingKey:
        hrp, _ = bech32m_decode(text)
        chain = _chain_for_hrp(KIND_FULL, hrp)
        pool, tail = _decode_jumbled(KIND_FULL, text, FVK_PAYLOAD_BYTES)
        return cls(
            chain=chain,
            pool=pool,
            ak=tail[0:32],
            nk=tail[32:64],
            dk_xwing=tail[64:96],
            dk_hqc=tail[96:128],
            k_change=tail[128:160],
        )

    @classmethod
    def import_key(
        cls,
        text: str,
        expected_chain: int,
        expected_pool: int,
        expected_entry: kem.RegistryEntry,
        expected_address: int | None = None,
        auth: kem.AuthenticatedCommitmentSource | None = None,
    ) -> FullViewingKey:
        """Decode an FVK and verify it matches the independently authenticated registry entry."""
        if auth is not None:
            if expected_address is None:
                raise ValueError("expected_address is required when authenticating against a commitment source")
            kem.verify_authenticated_registry_entry(
                expected_chain, expected_pool, expected_address, expected_entry, auth
            )
        fvk = cls.decode_unverified(text)
        kp = fvk.derive_keypair()
        if (
            fvk.chain != expected_chain
            or fvk.pool != expected_pool
            or not hmac.compare_digest(fvk.receiver, expected_entry.receiver)
            or not hmac.compare_digest(kp.pk_xwing, expected_entry.pk_xwing)
            or not hmac.compare_digest(kp.pk_hqc, expected_entry.pk_hqc)
        ):
            raise ValueError("full viewing key does not match expected registry entry")
        return fvk
