"""Scalar, felt, digest, and word encodings for Templar wallet formats.

Every encoder and decoder validates bounds, types, and canonical lengths before
converting. Booleans are rejected wherever integers are required.
"""
from __future__ import annotations

STARK_PRIME = (1 << 251) + 17 * (1 << 192) + 1
ADDRESS_BOUND = 1 << 251
U32_BOUND = 1 << 32
U64_BOUND = 1 << 64
U128_BOUND = 1 << 128
WORD_BYTES = 31
WORD_BOUND = 1 << (8 * WORD_BYTES)


def _check_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return value


def check_bytes(value: object, expected_len: int, name: str) -> bytes:
    """Validate that `value` is bytes-like with exact length `expected_len`."""
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError(f"{name} must be bytes")
    raw = bytes(value)
    if len(raw) != expected_len:
        raise ValueError(f"{name} must be {expected_len} bytes, got {len(raw)}")
    return raw


def check_nonzero_bytes(value: object, expected_len: int, name: str) -> bytes:
    """Validate exact byte length and reject an all-zero byte string."""
    raw = check_bytes(value, expected_len, name)
    if raw == bytes(expected_len):
        raise ValueError(f"{name} must not be all zero")
    return raw


def check_u32(value: object, name: str) -> int:
    """Validate an unsigned 32-bit integer."""
    v = _check_int(value, name)
    if v < 0 or v >= U32_BOUND:
        raise ValueError(f"{name} out of u32 range")
    return v


def check_u64(value: object, name: str) -> int:
    """Validate an unsigned 64-bit integer."""
    v = _check_int(value, name)
    if v < 0 or v >= U64_BOUND:
        raise ValueError(f"{name} out of u64 range")
    return v


def check_u128(value: object, name: str) -> int:
    """Validate an unsigned 128-bit integer."""
    v = _check_int(value, name)
    if v < 0 or v >= U128_BOUND:
        raise ValueError(f"{name} out of u128 range")
    return v


def check_felt(value: object, name: str) -> int:
    """Validate a canonical Starknet felt in `[0, P_STARK)`."""
    v = _check_int(value, name)
    if v < 0 or v >= STARK_PRIME:
        raise ValueError(f"{name} out of felt252 range")
    return v


def check_address_felt(value: object, name: str) -> int:
    """Validate a nonzero Starknet address, chain, pool, or asset felt below `2^251`."""
    v = _check_int(value, name)
    if v <= 0 or v >= ADDRESS_BOUND:
        raise ValueError(f"{name} must be nonzero and below 2^251")
    return v


def u32_be(value: int, name: str = "u32") -> bytes:
    return check_u32(value, name).to_bytes(4, "big")


def u32_le(value: int, name: str = "u32") -> bytes:
    return check_u32(value, name).to_bytes(4, "little")


def u64_be(value: int, name: str = "u64") -> bytes:
    return check_u64(value, name).to_bytes(8, "big")


def u128_be(value: int, name: str = "u128") -> bytes:
    return check_u128(value, name).to_bytes(16, "big")


def u128_le(value: int, name: str = "u128") -> bytes:
    return check_u128(value, name).to_bytes(16, "little")


def felt32_be(value: int, name: str = "felt") -> bytes:
    return check_felt(value, name).to_bytes(32, "big")


def felt32_le(value: int, name: str = "felt") -> bytes:
    return check_felt(value, name).to_bytes(32, "little")


def short_string_to_felt(text: str) -> int:
    """Encode an ASCII short string (1..31 bytes) as a Starknet felt."""
    if not isinstance(text, str) or len(text) == 0 or len(text) > 31:
        raise ValueError("short string must have 1 to 31 ASCII characters")
    try:
        raw = text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("short string must be ASCII") from exc
    return check_address_felt(int.from_bytes(raw, "big"), "short_string")


def digest_to_felts(digest: bytes) -> list[int]:
    """Encode a 32-byte BLAKE2s digest as `[low_u128, high_u128]`."""
    raw = check_bytes(digest, 32, "digest")
    lo = int.from_bytes(raw[0:16], "little")
    hi = int.from_bytes(raw[16:32], "little")
    return [lo, hi]


def felts_to_digest(words: list[int] | tuple[int, ...]) -> bytes:
    """Decode `[low_u128, high_u128]` back into a 32-byte BLAKE2s digest."""
    if not isinstance(words, (list, tuple)) or len(words) != 2:
        raise ValueError("digest must be exactly 2 felts")
    lo = check_u128(words[0], "digest.low")
    hi = check_u128(words[1], "digest.high")
    return lo.to_bytes(16, "little") + hi.to_bytes(16, "little")


def felt_count_for_bytes(byte_len: int) -> int:
    """Return `ceil(byte_len / 31)` for a positive byte length."""
    n = _check_int(byte_len, "byte_len")
    if n <= 0:
        raise ValueError("byte_len must be positive")
    return (n + WORD_BYTES - 1) // WORD_BYTES


def bytes_to_felts(data: bytes) -> list[int]:
    """Pack a non-empty byte string into 31-byte big-endian felts plus a shorter final word."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("data must be bytes")
    raw = bytes(data)
    if len(raw) == 0:
        raise ValueError("data must not be empty")
    out: list[int] = []
    for offset in range(0, len(raw), WORD_BYTES):
        chunk = raw[offset : offset + WORD_BYTES]
        out.append(int.from_bytes(chunk, "big"))
    return out


def felts_to_bytes(words: list[int] | tuple[int, ...], byte_len: int) -> bytes:
    """Unpack 31-byte big-endian felts into `byte_len` bytes, rejecting out-of-range words."""
    expected_words = felt_count_for_bytes(byte_len)
    if not isinstance(words, (list, tuple)) or len(words) != expected_words:
        raise ValueError(f"expected {expected_words} felts for {byte_len} bytes")
    full_count, rem = divmod(byte_len, WORD_BYTES)
    out = bytearray()
    for idx in range(full_count):
        w = _check_int(words[idx], f"words[{idx}]")
        if w < 0 or w >= WORD_BOUND:
            raise ValueError(f"words[{idx}] out of 31-byte range")
        out.extend(w.to_bytes(WORD_BYTES, "big"))
    if rem > 0:
        last = _check_int(words[full_count], f"words[{full_count}]")
        limit = 1 << (8 * rem)
        if last < 0 or last >= limit:
            raise ValueError(f"final word out of {rem}-byte range")
        out.extend(last.to_bytes(rem, "big"))
    return bytes(out)
