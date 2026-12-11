"""XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03) over HChaCha20 and RFC 8439 ChaCha20-Poly1305."""
from __future__ import annotations

import struct

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .encoding import check_bytes, check_nonzero_bytes

KEY_LEN = 32
NONCE_LEN = 24
TAG_LEN = 16

_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter_round(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """Compute the 32-byte HChaCha20 subkey (draft-irtf-cfrg-xchacha-03 §2.2)."""
    k = check_bytes(key, KEY_LEN, "key")
    n = check_bytes(nonce16, 16, "nonce16")
    state = list(_SIGMA)
    state.extend(struct.unpack("<8I", k))
    state.extend(struct.unpack("<4I", n))
    for _ in range(10):
        # Column rounds.
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        # Diagonal rounds.
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *(state[0:4] + state[12:16]))


def encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt and authenticate `plaintext` with XChaCha20-Poly1305, returning `ct || tag`."""
    k = check_nonzero_bytes(key, KEY_LEN, "key")
    n = check_bytes(nonce, NONCE_LEN, "nonce")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError("plaintext must be bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise ValueError("aad must be bytes")
    subkey = hchacha20(k, n[:16])
    chacha_nonce = b"\x00\x00\x00\x00" + n[16:24]
    return ChaCha20Poly1305(subkey).encrypt(chacha_nonce, bytes(plaintext), bytes(aad))


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Authenticate and decrypt `ct || tag` with XChaCha20-Poly1305."""
    k = check_nonzero_bytes(key, KEY_LEN, "key")
    n = check_bytes(nonce, NONCE_LEN, "nonce")
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) < TAG_LEN:
        raise ValueError("ciphertext must be bytes of at least 16 bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise ValueError("aad must be bytes")
    subkey = hchacha20(k, n[:16])
    chacha_nonce = b"\x00\x00\x00\x00" + n[16:24]
    try:
        return ChaCha20Poly1305(subkey).decrypt(chacha_nonce, bytes(ciphertext), bytes(aad))
    except Exception as exc:
        raise ValueError("XChaCha20-Poly1305 authentication failed") from exc
