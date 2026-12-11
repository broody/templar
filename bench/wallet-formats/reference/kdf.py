"""RFC 5869 HKDF-SHA256 and SLIP-0021 symmetric key derivation using only stdlib."""
from __future__ import annotations

import hashlib
import hmac

HASH_LEN = 32
MAX_EXPAND_LEN = 255 * HASH_LEN


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """Compute RFC 5869 `HKDF-Extract(salt, IKM)` over SHA-256."""
    if not isinstance(salt, (bytes, bytearray)):
        raise ValueError("salt must be bytes")
    if not isinstance(ikm, (bytes, bytearray)):
        raise ValueError("ikm must be bytes")
    actual_salt = bytes(HASH_LEN) if len(salt) == 0 else bytes(salt)
    return hmac.new(actual_salt, bytes(ikm), hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """Compute RFC 5869 `HKDF-Expand(PRK, info, L)` over SHA-256."""
    if not isinstance(prk, (bytes, bytearray)):
        raise ValueError("prk must be bytes")
    if not isinstance(info, (bytes, bytearray)):
        raise ValueError("info must be bytes")
    prk_bytes = bytes(prk)
    if len(prk_bytes) < HASH_LEN:
        raise ValueError(f"prk must be at least {HASH_LEN} bytes")
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("length must be an integer")
    if length < 1 or length > MAX_EXPAND_LEN:
        raise ValueError(f"length must be in [1, {MAX_EXPAND_LEN}]")
    info_bytes = bytes(info)
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk_bytes, prev + info_bytes + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    """One-shot RFC 5869 HKDF-SHA256."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def slip21_master(seed: bytes) -> tuple[bytes, bytes]:
    """Derive the SLIP-0021 master node `(chain_code, key)` from a BIP-39 seed."""
    if not isinstance(seed, (bytes, bytearray)):
        raise ValueError("seed must be bytes")
    raw = bytes(seed)
    if len(raw) < 16 or len(raw) > 64:
        raise ValueError("seed must be between 16 and 64 bytes")
    if raw == bytes(len(raw)):
        raise ValueError("seed must not be all zero")
    digest = hmac.new(b"Symmetric key seed", raw, hashlib.sha512).digest()
    return digest[0:32], digest[32:64]


def slip21_child(chain_code: bytes, label: str) -> tuple[bytes, bytes]:
    """Derive a SLIP-0021 child node `(chain_code, key)` for an ASCII label."""
    if not isinstance(chain_code, (bytes, bytearray)) or len(chain_code) != 32:
        raise ValueError("chain_code must be 32 bytes")
    if not isinstance(label, str) or len(label) == 0:
        raise ValueError("label must be a non-empty string")
    try:
        label_bytes = label.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("label must be ASCII") from exc
    digest = hmac.new(bytes(chain_code), b"\x00" + label_bytes, hashlib.sha512).digest()
    return digest[0:32], digest[32:64]


def slip21_derive_path(seed: bytes, labels: list[str] | tuple[str, ...]) -> bytes:
    """Derive the 32-byte SLIP-0021 symmetric key for `m/label_0/label_1/...`."""
    chain_code, key = slip21_master(seed)
    for label in labels:
        chain_code, key = slip21_child(chain_code, label)
    return key
