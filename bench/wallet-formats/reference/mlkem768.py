"""Pure-Python FIPS 203 ML-KEM-768 implementation using only stdlib (`hashlib`, `hmac`).

Parameters (FIPS 203 Table 2, ML-KEM-768):
- n = 256, q = 3329, k = 3, eta_1 = 2, eta_2 = 2, d_u = 10, d_v = 4.
- Encapsulation key: 1,184 bytes.
- Decapsulation key: 2,400 bytes.
- Ciphertext: 1,088 bytes.
- Shared secret: 32 bytes.
"""
from __future__ import annotations

import hashlib
import hmac

N = 256
Q = 3329
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4
ZETA = 17
INV_128_MOD_Q = 3303  # 128 * 3303 = 422784 = 127 * 3329 + 1

EK_LEN = 384 * K + 32  # 1,184 bytes
DK_PKE_LEN = 384 * K  # 1,152 bytes
DK_LEN = 768 * K + 96  # 2,400 bytes
CT_LEN = 32 * (DU * K + DV)  # 1,088 bytes
SS_LEN = 32


def _bitrev7(x: int) -> int:
    out = 0
    for i in range(7):
        out = (out << 1) | ((x >> i) & 1)
    return out


_ZETAS_NTT = tuple(pow(ZETA, _bitrev7(i), Q) for i in range(128))
_ZETAS_MUL = tuple(pow(ZETA, 2 * _bitrev7(i) + 1, Q) for i in range(128))


def _g_hash(data: bytes) -> tuple[bytes, bytes]:
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def _h_hash(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def _j_hash(data: bytes) -> bytes:
    return hashlib.shake_256(data).digest(32)


def _prf_2(seed: bytes, nonce: int) -> bytes:
    return hashlib.shake_256(seed + bytes([nonce])).digest(64 * 2)


def _compress(x: int, d: int) -> int:
    return (((x << d) + 1664) // Q) & ((1 << d) - 1)


def _decompress(y: int, d: int) -> int:
    return ((Q * y) + (1 << (d - 1))) >> d


def _byte_encode(coeffs: list[int], d: int) -> bytes:
    acc = 0
    shift = 0
    for c in coeffs:
        acc |= c << shift
        shift += d
    return acc.to_bytes(32 * d, "little")


def _byte_decode(data: bytes, d: int) -> list[int]:
    acc = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    if d == 12:
        return [((acc >> (i * 12)) & mask) % Q for i in range(N)]
    return [(acc >> (i * d)) & mask for i in range(N)]


def _byte_decode_12_strict(data: bytes) -> list[int]:
    """Decode 256 12-bit integers and reject any value at or above `q = 3329` (FIPS 203 §7.2)."""
    acc = int.from_bytes(data, "little")
    out = [0] * N
    for i in range(N):
        v = (acc >> (i * 12)) & 0xFFF
        if v >= Q:
            raise ValueError("ML-KEM-768 encapsulation key coefficient >= q")
        out[i] = v
    return out


def _sample_ntt(rho: bytes, col: int, row: int) -> list[int]:
    """FIPS 203 Algorithm 7: SampleNTT over SHAKE128(rho || col || row)."""
    xof = hashlib.shake_128(rho + bytes([col, row]))
    # 840 bytes (280 triples = 560 candidates) suffices with overwhelming probability; grow if needed.
    buf_len = 840
    while True:
        buf = xof.digest(buf_len)
        a: list[int] = []
        pos = 0
        limit = len(buf) - 2
        while len(a) < N and pos < limit:
            b0 = buf[pos]
            b1 = buf[pos + 1]
            b2 = buf[pos + 2]
            pos += 3
            d1 = b0 | ((b1 & 0x0F) << 8)
            d2 = (b1 >> 4) | (b2 << 4)
            if d1 < Q:
                a.append(d1)
            if d2 < Q and len(a) < N:
                a.append(d2)
        if len(a) == N:
            return a
        buf_len += 252


def _sample_poly_cbd_2(data: bytes) -> list[int]:
    """FIPS 203 Algorithm 8: SamplePolyCBD for eta = 2 (128 input bytes)."""
    out = [0] * N
    for i in range(N):
        byte = data[i >> 1]
        nibble = (byte >> 4) if (i & 1) else (byte & 0x0F)
        x = (nibble & 1) + ((nibble >> 1) & 1)
        y = ((nibble >> 2) & 1) + ((nibble >> 3) & 1)
        out[i] = (x - y) % Q
    return out


def _ntt(f: list[int]) -> list[int]:
    """FIPS 203 Algorithm 9: Number-Theoretic Transform."""
    a = list(f)
    idx = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS_NTT[idx]
            idx += 1
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length >>= 1
    return a


def _inv_ntt(f_hat: list[int]) -> list[int]:
    """FIPS 203 Algorithm 10: Inverse Number-Theoretic Transform."""
    a = list(f_hat)
    idx = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = _ZETAS_NTT[idx]
            idx -= 1
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (zeta * (a[j + length] - t)) % Q
        length <<= 1
    return [(c * INV_128_MOD_Q) % Q for c in a]


def _mul_ntt(f_hat: list[int], g_hat: list[int]) -> list[int]:
    """FIPS 203 Algorithms 11 and 12: Multiplication in NTT domain."""
    h = [0] * N
    for i in range(128):
        j = 2 * i
        a0, a1 = f_hat[j], f_hat[j + 1]
        b0, b1 = g_hat[j], g_hat[j + 1]
        gamma = _ZETAS_MUL[i]
        h[j] = (a0 * b0 + a1 * b1 * gamma) % Q
        h[j + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _poly_add(a: list[int], b: list[int]) -> list[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: list[int], b: list[int]) -> list[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _vec_dot_ntt(u_hat: list[list[int]], v_hat: list[list[int]]) -> list[int]:
    acc = [0] * N
    for a, b in zip(u_hat, v_hat):
        prod = _mul_ntt(a, b)
        for i in range(N):
            acc[i] = (acc[i] + prod[i]) % Q
    return acc


def check_encapsulation_key(ek: bytes) -> None:
    """Validate an ML-KEM-768 encapsulation key per FIPS 203 §7.2."""
    if not isinstance(ek, (bytes, bytearray)) or len(ek) != EK_LEN:
        raise ValueError(f"ML-KEM-768 ek must be {EK_LEN} bytes")
    raw = bytes(ek)
    for i in range(K):
        _byte_decode_12_strict(raw[384 * i : 384 * (i + 1)])


def _kpke_keygen(d: bytes) -> tuple[bytes, bytes]:
    rho, sigma = _g_hash(d + bytes([K]))
    a_hat = [[_sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]
    nonce = 0
    s: list[list[int]] = []
    for _ in range(K):
        s.append(_sample_poly_cbd_2(_prf_2(sigma, nonce)))
        nonce += 1
    e: list[list[int]] = []
    for _ in range(K):
        e.append(_sample_poly_cbd_2(_prf_2(sigma, nonce)))
        nonce += 1
    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]
    t_hat = [_poly_add(_vec_dot_ntt(a_hat[i], s_hat), e_hat[i]) for i in range(K)]
    ek_pke = b"".join(_byte_encode(t_hat[i], 12) for i in range(K)) + rho
    dk_pke = b"".join(_byte_encode(s_hat[i], 12) for i in range(K))
    return ek_pke, dk_pke


def _kpke_encrypt(ek_pke: bytes, m: bytes, r: bytes) -> bytes:
    t_hat = [_byte_decode_12_strict(ek_pke[384 * i : 384 * (i + 1)]) for i in range(K)]
    rho = ek_pke[DK_PKE_LEN:EK_LEN]
    # Transpose A_hat: (A^T)[i][j] = A[j][i] = SampleNTT(rho, i, j).
    a_hat_t = [[_sample_ntt(rho, i, j) for j in range(K)] for i in range(K)]
    nonce = 0
    y: list[list[int]] = []
    for _ in range(K):
        y.append(_sample_poly_cbd_2(_prf_2(r, nonce)))
        nonce += 1
    e1: list[list[int]] = []
    for _ in range(K):
        e1.append(_sample_poly_cbd_2(_prf_2(r, nonce)))
        nonce += 1
    e2 = _sample_poly_cbd_2(_prf_2(r, nonce))
    y_hat = [_ntt(p) for p in y]
    u = [_poly_add(_inv_ntt(_vec_dot_ntt(a_hat_t[i], y_hat)), e1[i]) for i in range(K)]
    mu = [_decompress(bit, 1) for bit in _byte_decode(m, 1)]
    v = _poly_add(_poly_add(_inv_ntt(_vec_dot_ntt(t_hat, y_hat)), e2), mu)
    c1 = b"".join(_byte_encode([_compress(c, DU) for c in u[i]], DU) for i in range(K))
    c2 = _byte_encode([_compress(c, DV) for c in v], DV)
    return c1 + c2


def _kpke_decrypt(dk_pke: bytes, c: bytes) -> bytes:
    u_step = 32 * DU  # 320 bytes
    u = [
        [_decompress(x, DU) for x in _byte_decode(c[u_step * i : u_step * (i + 1)], DU)]
        for i in range(K)
    ]
    v = [_decompress(x, DV) for x in _byte_decode(c[u_step * K : CT_LEN], DV)]
    s_hat = [_byte_decode(dk_pke[384 * i : 384 * (i + 1)], 12) for i in range(K)]
    u_hat = [_ntt(p) for p in u]
    w = _poly_sub(v, _inv_ntt(_vec_dot_ntt(s_hat, u_hat)))
    return _byte_encode([_compress(c_val, 1) for c_val in w], 1)


def keygen_internal(d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z)` returning `(ek, dk)`."""
    if not isinstance(d, (bytes, bytearray)) or len(d) != 32:
        raise ValueError("d must be 32 bytes")
    if not isinstance(z, (bytes, bytearray)) or len(z) != 32:
        raise ValueError("z must be 32 bytes")
    ek_pke, dk_pke = _kpke_keygen(bytes(d))
    dk = dk_pke + ek_pke + _h_hash(ek_pke) + bytes(z)
    return ek_pke, dk


def encaps_internal(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)` returning `(K, ct)`."""
    check_encapsulation_key(ek)
    if not isinstance(m, (bytes, bytearray)) or len(m) != 32:
        raise ValueError("m must be 32 bytes")
    ek_bytes = bytes(ek)
    m_bytes = bytes(m)
    shared_secret, rand = _g_hash(m_bytes + _h_hash(ek_bytes))
    ct = _kpke_encrypt(ek_bytes, m_bytes, rand)
    return shared_secret, ct


def decaps_internal(dk: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 18: `ML-KEM.Decaps_internal(dk, c)` returning `K`."""
    if not isinstance(dk, (bytes, bytearray)) or len(dk) != DK_LEN:
        raise ValueError(f"ML-KEM-768 dk must be {DK_LEN} bytes")
    if not isinstance(c, (bytes, bytearray)) or len(c) != CT_LEN:
        raise ValueError(f"ML-KEM-768 ct must be {CT_LEN} bytes")
    dk_bytes = bytes(dk)
    c_bytes = bytes(c)
    dk_pke = dk_bytes[0:DK_PKE_LEN]
    ek_pke = dk_bytes[DK_PKE_LEN : DK_PKE_LEN + EK_LEN]
    h_ek = dk_bytes[DK_PKE_LEN + EK_LEN : DK_PKE_LEN + EK_LEN + 32]
    z = dk_bytes[DK_PKE_LEN + EK_LEN + 32 : DK_LEN]
    if not hmac.compare_digest(_h_hash(ek_pke), h_ek):
        raise ValueError("ML-KEM-768 dk hash check failed")
    m_prime = _kpke_decrypt(dk_pke, c_bytes)
    k_prime, r_prime = _g_hash(m_prime + h_ek)
    k_bar = _j_hash(z + c_bytes)
    c_prime = _kpke_encrypt(ek_pke, m_prime, r_prime)
    if hmac.compare_digest(c_bytes, c_prime):
        return k_prime
    return k_bar
