"""BLAKE2s-256 note and spend relation hashes matching `bench/b2s/cairo/relation/src/blake.cairo`.

Every digest is returned and accepted as 32 raw bytes in RFC 7693 output order.
"""
from __future__ import annotations

import hashlib

from .encoding import (
    check_address_felt,
    check_bytes,
    check_nonzero_bytes,
    check_u32,
    check_u128,
    felt32_le,
    u32_le,
    u128_le,
)

BLAKE_SALT_PREFIX = b"TMV1"

DOMAINS = {
    "AUTH": b"TMPLAUTH",
    "NK": b"TMPLNK__",
    "OWNER": b"TMPLOWNR",
    "IDENTITY": b"TMPLIDNT",
    "INNER": b"TMPLINNR",
    "NOTE": b"TMPLNOTE",
    "NODE": b"TMPLNODE",
    "NF": b"TMPLNF__",
}

KEYED_DOMAINS = frozenset({"AUTH", "NK", "IDENTITY", "NF"})

BLAKE2S_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)


def domain_h0(domain: str, level: int = 0) -> list[int]:
    """Compute the RFC 7693 initial chaining state (IV XOR parameter block) for `domain`."""
    if domain not in DOMAINS:
        raise ValueError(f"unknown BLAKE2s domain: {domain}")
    lvl = check_u32(level, "level")
    key_len = 32 if domain in KEYED_DOMAINS else 0
    param = bytes([32, key_len, 1, 1]) + bytes(12) + BLAKE_SALT_PREFIX + u32_le(lvl) + DOMAINS[domain]
    words = [int.from_bytes(param[4 * i : 4 * i + 4], "little") for i in range(8)]
    return [iv ^ w for iv, w in zip(BLAKE2S_IV, words)]


def _hash(domain: str, msg: bytes = b"", key: bytes = b"", level: int = 0) -> bytes:
    if domain not in DOMAINS:
        raise ValueError(f"unknown BLAKE2s domain: {domain}")
    lvl = check_u32(level, "level")
    if domain in KEYED_DOMAINS:
        key_bytes = check_bytes(key, 32, f"{domain}.key")
    else:
        if len(key) != 0:
            raise ValueError(f"{domain} is unkeyed")
        key_bytes = b""
    salt = BLAKE_SALT_PREFIX + u32_le(lvl)
    return hashlib.blake2s(
        msg,
        digest_size=32,
        key=key_bytes,
        salt=salt,
        person=DOMAINS[domain],
    ).digest()


def auth(sk: bytes) -> bytes:
    """Compute `ak = AUTH(sk)`."""
    sk_bytes = check_nonzero_bytes(sk, 32, "sk")
    return _hash("AUTH", msg=b"", key=sk_bytes)


def nk(sk: bytes) -> bytes:
    """Compute `nk = NK(sk)`."""
    sk_bytes = check_nonzero_bytes(sk, 32, "sk")
    return _hash("NK", msg=b"", key=sk_bytes)


def owner(ak_bytes: bytes, nk_bytes: bytes) -> bytes:
    """Compute `receiver = OWNER(ak || nk)`."""
    a = check_nonzero_bytes(ak_bytes, 32, "ak")
    n = check_nonzero_bytes(nk_bytes, 32, "nk")
    return _hash("OWNER", msg=a + n)


def identity(ak_bytes: bytes, scope: bytes) -> bytes:
    """Compute shadow-account handle `IDENTITY(ak, scope)`."""
    a = check_nonzero_bytes(ak_bytes, 32, "ak")
    s = check_nonzero_bytes(scope, 32, "scope")
    return _hash("IDENTITY", msg=s, key=a)


def inner(receiver: bytes, rho: bytes) -> bytes:
    """Compute `inner = INNER(receiver || rho)`."""
    r = check_nonzero_bytes(receiver, 32, "receiver")
    p = check_nonzero_bytes(rho, 32, "rho")
    return _hash("INNER", msg=r + p)


def note(chain: int, pool: int, token: int, amount: int, inner_digest: bytes) -> bytes:
    """Compute note commitment `NOTE(chain || pool || token || amount || inner)`."""
    c = check_address_felt(chain, "chain")
    p = check_address_felt(pool, "pool")
    t = check_address_felt(token, "token")
    amt = check_u128(amount, "amount")
    inn = check_nonzero_bytes(inner_digest, 32, "inner")
    msg = felt32_le(c) + felt32_le(p) + felt32_le(t) + u128_le(amt) + inn
    return _hash("NOTE", msg=msg)


def node(level: int, left: bytes, right: bytes) -> bytes:
    """Compute Merkle tree node `NODE(level, left || right)`."""
    lvl = check_u32(level, "level")
    if lvl >= 32:
        raise ValueError("tree level must be in [0, 32)")
    l_bytes = check_bytes(left, 32, "left")
    r_bytes = check_bytes(right, 32, "right")
    return _hash("NODE", msg=l_bytes + r_bytes, level=lvl)


def nullifier(nk_bytes: bytes, cm: bytes, position: int) -> bytes:
    """Compute positional nullifier `NF(nk, cm || position)`."""
    n = check_nonzero_bytes(nk_bytes, 32, "nk")
    c = check_nonzero_bytes(cm, 32, "cm")
    pos = check_u32(position, "position")
    return _hash("NF", msg=c + u32_le(pos), key=n)
