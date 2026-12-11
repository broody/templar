"""X-Wing KEM (draft-connolly-cfrg-xwing-kem-06) over FIPS 203 ML-KEM-768 and RFC 7748 X25519."""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

from . import mlkem768

XWING_LABEL = bytes([0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C])  # \.//^\
XWING_SEED_LEN = 32
XWING_ESEED_LEN = 64
XWING_PK_LEN = mlkem768.EK_LEN + 32  # 1,216 bytes
XWING_CT_LEN = mlkem768.CT_LEN + 32  # 1,120 bytes
XWING_SS_LEN = 32

# Libsodium's blocked low-order Curve25519 u-coordinates below p = 2^255 - 19 (little-endian).
_X25519_BLOCKED = frozenset(
    {
        bytes(32),
        bytes([1]) + bytes(31),
        bytes.fromhex(
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
        ),
        bytes.fromhex(
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"
        ),
        bytes.fromhex(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        ),
    }
)
_CURVE25519_P = (1 << 255) - 19


def check_x25519_point(pk_x: bytes, name: str = "pk_X") -> bytes:
    """Validate a canonical, non-low-order X25519 u-coordinate (matching `sdk/core/src/sealbox.rs`)."""
    if not isinstance(pk_x, (bytes, bytearray)) or len(pk_x) != 32:
        raise ValueError(f"{name} must be 32 bytes")
    raw = bytes(pk_x)
    if raw[31] & 0x80 != 0:
        raise ValueError(f"{name} has bit 255 set")
    if int.from_bytes(raw, "little") >= _CURVE25519_P:
        raise ValueError(f"{name} is >= 2^255 - 19")
    if raw in _X25519_BLOCKED:
        raise ValueError(f"{name} is a blocked low-order Curve25519 point")
    return raw


def check_public_key(pk: bytes) -> None:
    """Validate an X-Wing public key (exact length, ML-KEM-768 modulus check, X25519 point check)."""
    if not isinstance(pk, (bytes, bytearray)) or len(pk) != XWING_PK_LEN:
        raise ValueError(f"X-Wing pk must be {XWING_PK_LEN} bytes")
    raw = bytes(pk)
    mlkem768.check_encapsulation_key(raw[: mlkem768.EK_LEN])
    check_x25519_point(raw[mlkem768.EK_LEN :], "pk_X")


def check_ciphertext(ct: bytes) -> None:
    """Validate canonical structure of an X-Wing ciphertext used in a Templar contact record."""
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != XWING_CT_LEN:
        raise ValueError(f"X-Wing ct must be {XWING_CT_LEN} bytes")
    raw = bytes(ct)
    check_x25519_point(raw[mlkem768.CT_LEN :], "ct_X")


def _x25519_base(scalar: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(scalar).public_key().public_bytes_raw()


def _x25519_dh(scalar: bytes, peer: bytes, allow_zero: bool) -> bytes:
    priv = X25519PrivateKey.from_private_bytes(scalar)
    pub = X25519PublicKey.from_public_bytes(peer)
    try:
        shared = priv.exchange(pub)
    except ValueError:
        if allow_zero:
            return bytes(32)
        raise ValueError("X25519 exchange yielded an all-zero shared secret")
    if not allow_zero and shared == bytes(32):
        raise ValueError("X25519 exchange yielded an all-zero shared secret")
    return shared


def _combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def expand_decapsulation_key(sk: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Expand a 32-byte X-Wing seed into `(sk_M, sk_X, pk_M, pk_X)`."""
    if not isinstance(sk, (bytes, bytearray)) or len(sk) != XWING_SEED_LEN:
        raise ValueError(f"X-Wing sk must be {XWING_SEED_LEN} bytes")
    expanded = hashlib.shake_256(bytes(sk)).digest(96)
    pk_m, sk_m = mlkem768.keygen_internal(expanded[0:32], expanded[32:64])
    sk_x = expanded[64:96]
    pk_x = _x25519_base(sk_x)
    return sk_m, sk_x, pk_m, pk_x


def generate_keypair_derand(seed: bytes) -> tuple[bytes, bytes]:
    """Derive `(pk (1,216 B), sk (32 B))` from a 32-byte X-Wing seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != XWING_SEED_LEN:
        raise ValueError(f"X-Wing seed must be {XWING_SEED_LEN} bytes")
    sk = bytes(seed)
    _, _, pk_m, pk_x = expand_decapsulation_key(sk)
    pk = pk_m + pk_x
    check_public_key(pk)
    return pk, sk


def encapsulate_derand(pk: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """Derandomized X-Wing draft 06 encapsulation returning `(ss (32 B), ct (1,120 B))`."""
    check_public_key(pk)
    if not isinstance(eseed, (bytes, bytearray)) or len(eseed) != XWING_ESEED_LEN:
        raise ValueError(f"X-Wing eseed must be {XWING_ESEED_LEN} bytes")
    pk_bytes = bytes(pk)
    eseed_bytes = bytes(eseed)
    pk_m = pk_bytes[: mlkem768.EK_LEN]
    pk_x = pk_bytes[mlkem768.EK_LEN :]

    ek_x = eseed_bytes[32:64]
    ct_x = _x25519_base(ek_x)
    ss_x = _x25519_dh(ek_x, pk_x, allow_zero=False)
    ss_m, ct_m = mlkem768.encaps_internal(pk_m, eseed_bytes[0:32])

    ss = _combiner(ss_m, ss_x, ct_x, pk_x)
    ct = ct_m + ct_x
    return ss, ct


def decapsulate(sk: bytes, ct: bytes) -> bytes:
    """X-Wing draft 06 decapsulation returning `ss (32 B)` with RFC 7748 implicit behavior."""
    if not isinstance(sk, (bytes, bytearray)) or len(sk) != XWING_SEED_LEN:
        raise ValueError(f"X-Wing sk must be {XWING_SEED_LEN} bytes")
    if not isinstance(ct, (bytes, bytearray)) or len(ct) != XWING_CT_LEN:
        raise ValueError(f"X-Wing ct must be {XWING_CT_LEN} bytes")
    ct_bytes = bytes(ct)
    sk_m, sk_x, _, pk_x = expand_decapsulation_key(bytes(sk))
    ct_m = ct_bytes[: mlkem768.CT_LEN]
    ct_x = ct_bytes[mlkem768.CT_LEN :]

    ss_m = mlkem768.decaps_internal(sk_m, ct_m)
    ss_x = _x25519_dh(sk_x, ct_x, allow_zero=True)
    return _combiner(ss_m, ss_x, ct_x, pk_x)
