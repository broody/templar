"""Pure-Python HQC-1 (v5.1.0) KEM implementation.

REFERENCE ONLY, NOT CONSTANT-TIME. It branches on secret data (the key-generation rejection sampler,
Berlekamp-Massey, Forney and the final implicit-rejection select). It exists to define and check the
wallet formats. Wallets must use a constant-time HQC-1 implementation.

Pinned specification:
- Git repository: gitlab.com/pqc-hqc/hqc, tag `v5.1.0` (2026-10-26)
- Specification PDF: Hamming Quasi-Cyclic (HQC), Version 5.1 (2026-11-09)
- Known-answer tests: `vendor/hqc-v5.1.0/kats/hqc-1/PQCkemKAT_32.rsp`

Parameters (HQC-1, NIST security level 1, formerly HQC-128):
- Ambient length `n = 17,669` (prime, 2 is primitive mod n)
- Shortened Reed-Solomon code `[n1 = 46, k = 16, d = 31]` over `GF(2^8)` with
  irreducible polynomial `0x11B` (`x^8 + x^4 + x^3 + x + 1`) and primitive element `alpha = 3`
- Duplicated Reed-Muller code `[n2 = 384, 8, 192]` (3 copies of `RM(1, 7)`)
- Concatenated code length `n1 * n2 = 17,664` (last `ell = 5` bits truncated)
- Key weight `w = 67`; encryption weights `w_r = w_e = 76` (even, required for anonymity)
- Public key `ek_kem`: 2,241 bytes (`seed_ek` 32 B || `s` 2,209 B; `pk[2240] & 0xE0 == 0`)
- Decapsulation key `dk_kem`: 32 bytes (compressed `seed_kem`)
- Ciphertext `c_kem`: 4,433 bytes (`u` 2,209 B || `v` 2,208 B || `salt` 16 B; `ct[2208] & 0xE0 == 0`)
- Shared secret `K`: 32 bytes
"""
from __future__ import annotations

import hashlib
import hmac
import struct

from .encoding import check_bytes, check_nonzero_bytes

HQC_ALGNAME = "HQC-1"
HQC_GIT_TAG = "v5.1.0"
HQC_TAG_DATE = "2026-10-26"
HQC_SPEC_DATE = "2026-11-09"
HQC_SPEC_VERSION = "HQC-1-v5.1.0-2026-11-09"
HQC_KAT_RSP_SHA256 = "c3f6ce304a00685e3aa356ef7cd81dbb35d985a1ff7123610bed9582e3638c1e"

PARAM_N = 17669
PARAM_N1 = 46
PARAM_N2 = 384
PARAM_N1N2 = 17664
PARAM_MULTIPLICITY = PARAM_N2 // 128  # 3
PARAM_OMEGA = 67
PARAM_OMEGA_R = 76
PARAM_OMEGA_E = 76
PARAM_K = 16
PARAM_T = 15
PARAM_G = 31  # 2 * PARAM_T + 1
PARAM_M = 8
PARAM_GF_POLY = 0x11B
PARAM_GF_ALPHA = 0x03
PARAM_GF_MUL_ORDER = 255

SEED_BYTES = 32
SALT_BYTES = 16
VEC_N_SIZE_BYTES = (PARAM_N + 7) // 8  # 2,209
VEC_N1N2_SIZE_BYTES = PARAM_N1N2 // 8  # 2,208

HQC_PK_LEN = SEED_BYTES + VEC_N_SIZE_BYTES  # 2,241
HQC_DK_LEN = SEED_BYTES  # 32
HQC_CT_LEN = VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES + SALT_BYTES  # 4,433
HQC_SS_LEN = 32
HQC_ESEED_LEN = PARAM_K + SALT_BYTES  # 32

HQC_PK_PAD_OFFSET = HQC_PK_LEN - 1  # 2,240: final byte of s; top 3 bits must be 0.
HQC_CT_PAD_OFFSET = VEC_N_SIZE_BYTES - 1  # 2,208: final byte of u; top 3 bits must be 0.
HQC_PAD_MASK = 0xE0  # Top 3 unused bits because 17,669 = 2,208 * 8 + 5.

UTILS_REJECTION_THRESHOLD = 16767881  # floor(2^24 / 17669) * 17669

# Domain bytes of HQC v5.1.0's hash functions G, H, I and J (`symmetric.h`, HQC_*_FCT_DOMAIN).
G_FCT_DOMAIN = 0
H_FCT_DOMAIN = 1
I_FCT_DOMAIN = 2
J_FCT_DOMAIN = 3
_G_FCT_DOMAIN = bytes([G_FCT_DOMAIN])
_H_FCT_DOMAIN = bytes([H_FCT_DOMAIN])
_I_FCT_DOMAIN = bytes([I_FCT_DOMAIN])
_J_FCT_DOMAIN = bytes([J_FCT_DOMAIN])

_MASK_N = (1 << PARAM_N) - 1
_MASK_N1N2 = (1 << PARAM_N1N2) - 1

_RS_POLY_COEFS: tuple[int, ...] = (
    74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242,
    97, 199, 87, 113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
)

# Assert pinned parity-anonymity parameter invariant at import time (spec §4.2, §4.5).
assert PARAM_OMEGA_R % 2 == 0 and PARAM_OMEGA_E % 2 == 0


# ---------------------------------------------------------------------------
# GF(2^8) arithmetic modulo x^8 + x^4 + x^3 + x + 1 (0x11B), primitive alpha = 3
# ---------------------------------------------------------------------------

def _gf_mul_raw(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def _build_gf_tables() -> tuple[
    tuple[int, ...],
    tuple[int, ...],
    tuple[int, ...],
    tuple[tuple[int, ...], ...],
]:
    exp = [0] * (2 * PARAM_GF_MUL_ORDER + 3)
    log = [0] * 256
    elt = 1
    for i in range(PARAM_GF_MUL_ORDER):
        exp[i] = elt
        exp[i + PARAM_GF_MUL_ORDER] = elt
        log[elt] = i
        elt = _gf_mul_raw(elt, PARAM_GF_ALPHA)
    exp[2 * PARAM_GF_MUL_ORDER] = 1
    exp[2 * PARAM_GF_MUL_ORDER + 1] = PARAM_GF_ALPHA
    exp[2 * PARAM_GF_MUL_ORDER + 2] = _gf_mul_raw(PARAM_GF_ALPHA, PARAM_GF_ALPHA)

    inv = [0] * 256
    for a in range(1, 256):
        inv[a] = exp[PARAM_GF_MUL_ORDER - log[a]]

    mul = tuple(
        tuple(0 if (a == 0 or b == 0) else exp[log[a] + log[b]] for b in range(256))
        for a in range(256)
    )
    return tuple(exp), tuple(log), tuple(inv), mul


_GF_EXP, _GF_LOG, _GF_INV, _GF_MUL = _build_gf_tables()

# Precomputed Reed-Solomon syndrome powers: alpha^((i + 1) * (j + 1)) for i in 0..29, j in 0..44.
_ALPHA_IJ_POW: tuple[tuple[int, ...], ...] = tuple(
    tuple(_GF_EXP[((i + 1) * (j + 1)) % PARAM_GF_MUL_ORDER] for j in range(PARAM_N1 - 1))
    for i in range(2 * PARAM_T)
)

# Precomputed Chien/Forney powers at message positions pos = 30 + i_msg:
# beta = alpha^(-pos mod 255), powers beta^1 .. beta^t.
_EVAL_ALPHA_POW: tuple[tuple[int, ...], ...] = tuple(
    tuple(
        _GF_EXP[(((PARAM_GF_MUL_ORDER - ((PARAM_N1 - PARAM_K) + i_msg)) * j) % PARAM_GF_MUL_ORDER)]
        for j in range(1, PARAM_T + 1)
    )
    for i_msg in range(PARAM_K)
)


# ---------------------------------------------------------------------------
# Duplicated Reed-Muller RM(1, 7) codec (multiplicity 3 -> [384, 8, 192])
# ---------------------------------------------------------------------------

def _rm_encode_single_byte(message: int) -> bytes:
    def bmask(bit: int) -> int:
        return 0xFFFFFFFF if (bit & 1) else 0

    w = bmask(message >> 7)
    w ^= bmask(message >> 0) & 0x55555555
    w ^= bmask(message >> 1) & 0x33333333
    w ^= bmask(message >> 2) & 0x0F0F0F0F
    w ^= bmask(message >> 3) & 0xFF00FF00
    w ^= bmask(message >> 4) & 0xFFFF0000
    u0 = w
    w ^= bmask(message >> 5)
    u1 = w
    w ^= bmask(message >> 6)
    u3 = w
    w ^= bmask(message >> 5)
    u2 = w
    return struct.pack("<4I", u0, u1, u2, u3)


_RM_ENCODE_TRIPLE: tuple[bytes, ...] = tuple(
    _rm_encode_single_byte(b) * PARAM_MULTIPLICITY for b in range(256)
)
_BYTE_MSB_BITS: tuple[tuple[int, ...], ...] = tuple(
    tuple((b >> (7 - k)) & 1 for k in range(8)) for b in range(256)
)


def _reed_muller_encode(rs_cdw: bytes) -> bytes:
    return b"".join(_RM_ENCODE_TRIPLE[b] for b in rs_cdw)


def _reed_muller_decode(cdw_bytes: bytes) -> bytes:
    out = bytearray(PARAM_N1)
    byte_bits = _BYTE_MSB_BITS
    for i in range(PARAM_N1):
        base = i * 48
        # Expand and sum 3 repeated 16-byte codewords into 128 signed integers.
        # Matches `src[copy].u32[part] >> (bit ^ 7) & 1` (MSB-first within each byte).
        src = [0] * 128
        for byte_idx in range(16):
            b0 = byte_bits[cdw_bytes[base + byte_idx]]
            b1 = byte_bits[cdw_bytes[base + 16 + byte_idx]]
            b2 = byte_bits[cdw_bytes[base + 32 + byte_idx]]
            off = byte_idx * 8
            src[off] = b0[0] + b1[0] + b2[0]
            src[off + 1] = b0[1] + b1[1] + b2[1]
            src[off + 2] = b0[2] + b1[2] + b2[2]
            src[off + 3] = b0[3] + b1[3] + b2[3]
            src[off + 4] = b0[4] + b1[4] + b2[4]
            src[off + 5] = b0[5] + b1[5] + b2[5]
            src[off + 6] = b0[6] + b1[6] + b2[6]
            src[off + 7] = b0[7] + b1[7] + b2[7]

        # 7-pass fast Hadamard transform.
        dst = [0] * 128
        for _ in range(7):
            for j in range(64):
                a = src[2 * j]
                b = src[2 * j + 1]
                dst[j] = a + b
                dst[j + 64] = a - b
            src, dst = dst, src

        # Adjust DC term to recover half Hadamard transform.
        src[0] -= 64 * PARAM_MULTIPLICITY

        # Find peak (strict `>` preserves lowest index on ties, matching `find_peaks`).
        peak_abs = 0
        peak_val = 0
        peak_pos = 0
        for pos in range(128):
            t = src[pos]
            ab = t if t >= 0 else -t
            if ab > peak_abs:
                peak_abs = ab
                peak_val = t
                peak_pos = pos
        if peak_val > 0:
            peak_pos |= 128
        out[i] = peak_pos
    return bytes(out)


# ---------------------------------------------------------------------------
# Shortened Reed-Solomon [46, 16, 31] codec over GF(2^8)
# ---------------------------------------------------------------------------

def _reed_solomon_encode(msg: bytes) -> bytes:
    cdw = [0] * PARAM_N1
    gf_mul = _GF_MUL
    coefs = _RS_POLY_COEFS
    parity_len = PARAM_N1 - PARAM_K  # 30
    for i in range(PARAM_K):
        gate = msg[PARAM_K - 1 - i] ^ cdw[parity_len - 1]
        row = gf_mul[gate]
        for k in range(parity_len - 1, 0, -1):
            cdw[k] = cdw[k - 1] ^ row[coefs[k]]
        cdw[0] = row[coefs[0]]
    cdw[parity_len:PARAM_N1] = msg
    return bytes(cdw)


def _reed_solomon_decode(cdw_bytes: bytes) -> bytes:
    gf_mul = _GF_MUL
    gf_inv = _GF_INV

    # 1. Compute 2 * PARAM_T = 30 syndromes.
    syndromes = [0] * (2 * PARAM_T)
    c0 = cdw_bytes[0]
    for i in range(2 * PARAM_T):
        acc = c0
        row_pow = _ALPHA_IJ_POW[i]
        for j in range(1, PARAM_N1):
            acc ^= gf_mul[cdw_bytes[j]][row_pow[j - 1]]
        syndromes[i] = acc

    # 2. Berlekamp-Massey error-locator polynomial sigma(x).
    sigma = [0] * (PARAM_T + 1)
    sigma[0] = 1
    deg_sigma = 0
    x_sigma_rho = [0] * (PARAM_T + 1)
    x_sigma_rho[1] = 1
    deg_sigma_rho = 0
    rho = -1
    d_rho = 1
    d_mu = syndromes[0]

    for mu in range(2 * PARAM_T):
        sigma_mu = sigma.copy()
        deg_sigma_mu = deg_sigma

        d_mu_over_d_rho = gf_mul[d_mu][gf_inv[d_rho]]
        mul_row = gf_mul[d_mu_over_d_rho]
        limit = min(mu + 1, PARAM_T)
        for i in range(1, limit + 1):
            sigma[i] ^= mul_row[x_sigma_rho[i]]

        deg_x_sigma_rho = (mu - rho) + deg_sigma_rho
        if d_mu != 0 and deg_sigma_mu < deg_x_sigma_rho:
            deg_sigma = deg_x_sigma_rho
            x_sigma_rho = [0] + sigma_mu[:PARAM_T]
            deg_sigma_rho = deg_sigma_mu
            rho = mu
            d_rho = d_mu
        else:
            x_sigma_rho = [0] + x_sigma_rho[:PARAM_T]

        if mu + 1 < 2 * PARAM_T:
            d_next = syndromes[mu + 1]
            for i in range(1, limit + 1):
                d_next ^= gf_mul[sigma[i]][syndromes[mu + 1 - i]]
            d_mu = d_next

    # 3. Auxiliary polynomial Z(x) and formal derivative sigma_odd(x).
    z = [0] * (PARAM_T + 1)
    z[0] = 1
    for i in range(PARAM_T):
        val = syndromes[i] ^ sigma[i + 1]
        for j in range(i):
            val ^= gf_mul[sigma[j + 1]][syndromes[i - 1 - j]]
        z[i + 1] = val

    sigma_odd = [sigma[i] if (i & 1) else 0 for i in range(PARAM_T + 1)]

    # 4. Chien search and Forney error correction over the PARAM_K message positions.
    msg = bytearray(PARAM_K)
    parity_len = PARAM_N1 - PARAM_K
    for i in range(PARAM_K):
        pows = _EVAL_ALPHA_POW[i]
        # Evaluate sigma(beta_i), Z(beta_i), and sigma_odd(beta_i).
        s_val = sigma[0]
        z_val = z[0]
        d_val = 0  # sigma_odd[0] == 0
        for j in range(1, PARAM_T + 1):
            bp = pows[j - 1]
            s_val ^= gf_mul[sigma[j]][bp]
            z_val ^= gf_mul[z[j]][bp]
            if j & 1:
                d_val ^= gf_mul[sigma_odd[j]][bp]
        corr = gf_mul[z_val][gf_inv[d_val]] if (s_val == 0 and d_val != 0) else 0
        msg[i] = cdw_bytes[parity_len + i] ^ corr

    return bytes(msg)


def _code_encode_int(msg: bytes) -> int:
    rs_cdw = _reed_solomon_encode(msg)
    rm_cdw = _reed_muller_encode(rs_cdw)
    return int.from_bytes(rm_cdw, "little")


def _code_decode_bytes(cdw_bytes: bytes) -> bytes:
    rm_msg = _reed_muller_decode(cdw_bytes)
    return _reed_solomon_decode(rm_msg)


# ---------------------------------------------------------------------------
# SHAKE256 XOF stream, HQC hash functions, vector sampling, and GF(2)[X]/(X^n - 1)
# ---------------------------------------------------------------------------

class _Shake256Stream:
    """Continuous byte-level reader over a SHAKE256 XOF stream."""

    def __init__(self, absorbed: bytes, initial_chunk: int = 512) -> None:
        self._h = hashlib.shake_256(absorbed)
        self._buf = self._h.digest(initial_chunk)
        self._pos = 0

    def read(self, n: int) -> bytes:
        end = self._pos + n
        if end > len(self._buf):
            new_len = max(end, len(self._buf) * 2)
            self._buf = self._h.digest(new_len)
        out = self._buf[self._pos : end]
        self._pos = end
        return out


def _sample_support1(xof: _Shake256Stream, weight: int) -> list[int]:
    """Uniform rejection sampler `SampleFixedWeightVect$` used in `HQC-PKE.KeyGen`."""
    support: list[int] = []
    seen: set[int] = set()
    while len(support) < weight:
        b = xof.read(3)
        cand = b[0] | (b[1] << 8) | (b[2] << 16)
        if cand >= UTILS_REJECTION_THRESHOLD:
            continue
        idx = cand % PARAM_N
        if idx in seen:
            continue
        seen.add(idx)
        support.append(idx)
    return support


def _sample_support2(xof: _Shake256Stream, weight: int) -> list[int]:
    """Rejection-free sampler `SampleFixedWeightVect` used in `HQC-PKE.Encrypt`."""
    raw = xof.read(4 * weight)
    rand_u32 = struct.unpack(f"<{weight}I", raw)
    support = [i + ((rand_u32[i] * (PARAM_N - i)) >> 32) for i in range(weight)]
    for i in range(weight - 2, -1, -1):
        val = support[i]
        for j in range(i + 1, weight):
            if support[j] == val:
                support[i] = i
                break
    return support


def _poly_from_support(support: list[int]) -> int:
    v = 0
    for pos in support:
        v |= 1 << pos
    return v


def _poly_mul_sparse(support: list[int], dense: int) -> int:
    """Multiply a fixed-weight binary polynomial (by support) with `dense` mod (X^n - 1)."""
    acc = 0
    for pos in support:
        acc ^= dense << pos
    return (acc & _MASK_N) ^ (acc >> PARAM_N)


def _sample_vect_h(seed_ek: bytes) -> int:
    raw = hashlib.shake_256(seed_ek).digest(VEC_N_SIZE_BYTES)
    return int.from_bytes(raw, "little") & _MASK_N


def _hash_g(hash_ek: bytes, m: bytes, salt: bytes) -> tuple[bytes, bytes]:
    out = hashlib.sha3_512(hash_ek + m + salt + _G_FCT_DOMAIN).digest()
    return out[:HQC_SS_LEN], out[HQC_SS_LEN:]


def _hash_h(ek_kem: bytes) -> bytes:
    return hashlib.sha3_256(ek_kem + _H_FCT_DOMAIN).digest()


def _hash_i(seed_pke: bytes) -> tuple[bytes, bytes]:
    out = hashlib.sha3_512(seed_pke + _I_FCT_DOMAIN).digest()
    return out[:SEED_BYTES], out[SEED_BYTES:]


def _hash_j(hash_ek: bytes, sigma: bytes, u_bytes: bytes, v_bytes: bytes, salt: bytes) -> bytes:
    return hashlib.sha3_256(hash_ek + sigma + u_bytes + v_bytes + salt + _J_FCT_DOMAIN).digest()


# ---------------------------------------------------------------------------
# HQC-PKE internal algorithms
# ---------------------------------------------------------------------------

def _pke_keygen(seed_pke: bytes) -> tuple[bytes, bytes, int, int, list[int]]:
    """Run `HQC-PKE.KeyGen(seed_pke)` returning `(ek_pke, dk_pke, h, s, y_support)`."""
    seed_dk, seed_ek = _hash_i(seed_pke)
    dk_xof = _Shake256Stream(seed_dk, initial_chunk=512)
    y_supp = _sample_support1(dk_xof, PARAM_OMEGA)
    x_supp = _sample_support1(dk_xof, PARAM_OMEGA)

    h = _sample_vect_h(seed_ek)
    s = _poly_from_support(x_supp) ^ _poly_mul_sparse(y_supp, h)
    s_bytes = s.to_bytes(VEC_N_SIZE_BYTES, "little")
    ek_pke = seed_ek + s_bytes
    return ek_pke, seed_dk, h, s, y_supp


def _pke_encrypt(h: int, s: int, m: bytes, theta: bytes) -> tuple[bytes, bytes]:
    """Run `HQC-PKE.Encrypt` returning serialized `(u_bytes (2,209 B), v_bytes (2,208 B))`."""
    theta_xof = _Shake256Stream(theta, initial_chunk=3 * 4 * PARAM_OMEGA_R)
    r2_supp = _sample_support2(theta_xof, PARAM_OMEGA_R)
    e_supp = _sample_support2(theta_xof, PARAM_OMEGA_E)
    r1_supp = _sample_support2(theta_xof, PARAM_OMEGA_R)

    u = _poly_from_support(r1_supp) ^ _poly_mul_sparse(r2_supp, h)
    v_noise = (_poly_from_support(e_supp) ^ _poly_mul_sparse(r2_supp, s)) & _MASK_N1N2
    v = _code_encode_int(m) ^ v_noise
    return (
        u.to_bytes(VEC_N_SIZE_BYTES, "little"),
        v.to_bytes(VEC_N1N2_SIZE_BYTES, "little"),
    )


def _pke_decrypt(y_supp: list[int], u_bytes: bytes, v_bytes: bytes) -> bytes:
    """Run `HQC-PKE.Decrypt` returning the 16-byte candidate message `m'`."""
    u = int.from_bytes(u_bytes, "little")
    v = int.from_bytes(v_bytes, "little")
    uy_trunc = _poly_mul_sparse(y_supp, u) & _MASK_N1N2
    diff_bytes = (v ^ uy_trunc).to_bytes(VEC_N1N2_SIZE_BYTES, "little")
    return _code_decode_bytes(diff_bytes)


# ---------------------------------------------------------------------------
# Public validation and KEM API
# ---------------------------------------------------------------------------

def check_hqc_pk(pk: bytes) -> bytes:
    """Validate canonical length (2,241 B), nonzero value, and zero top 3 padding bits of `pk_hqc`."""
    raw = check_nonzero_bytes(pk, HQC_PK_LEN, "pk_hqc")
    if raw[HQC_PK_PAD_OFFSET] & HQC_PAD_MASK != 0:
        raise ValueError("pk_hqc has nonzero unused top 3 bits at byte 2240")
    return raw


def check_hqc_dk(dk: bytes) -> bytes:
    """Validate exact length (32 B) and nonzero value of an HQC-1 decapsulation seed `dk_hqc`."""
    return check_nonzero_bytes(dk, HQC_DK_LEN, "dk_hqc")


def check_hqc_ct(ct: bytes) -> bytes:
    """Validate canonical length (4,433 B), nonzero value, and zero top 3 padding bits of `ct_hqc`."""
    raw = check_nonzero_bytes(ct, HQC_CT_LEN, "ct_hqc")
    if raw[HQC_CT_PAD_OFFSET] & HQC_PAD_MASK != 0:
        raise ValueError("ct_hqc has nonzero unused top 3 bits at byte 2208")
    return raw


def check_hqc_ss(ss: bytes) -> bytes:
    """Validate exact byte length (32 B) of an HQC-1 shared secret."""
    return check_bytes(ss, HQC_SS_LEN, "ss_hqc")


def expand_public_h(pk_hqc: bytes) -> int:
    """Expand the public polynomial `h` in GF(2)[X]/(X^n - 1) from a validated `pk_hqc`."""
    pk = check_hqc_pk(pk_hqc)
    return _sample_vect_h(pk[:SEED_BYTES])


def poly_parity(vec_bytes: bytes) -> int:
    """Compute the Hamming weight parity (evaluation at X = 1) of a little-endian bit vector."""
    if not isinstance(vec_bytes, (bytes, bytearray)):
        raise ValueError("vec_bytes must be bytes")
    return int.from_bytes(vec_bytes, "little").bit_count() & 1


def keygen_derand(seed: bytes) -> tuple[bytes, bytes]:
    """Deterministic HQC-1 key generation matching `hqc_kem_keygen_internal(seed_kem)`.

    Input: 32-byte nonzero `seed` (`dk_hqc`).
    Output: `(pk_hqc (2,241 B), dk_hqc (32 B))`.
    """
    seed_kem = check_hqc_dk(seed)
    seed_pke = hashlib.shake_256(seed_kem + bytes([PARAM_K])).digest(SEED_BYTES)
    ek_pke, _, _, _, _ = _pke_keygen(seed_pke)
    pk = check_hqc_pk(ek_pke)
    return pk, seed_kem


def encaps_derand(pk_hqc: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """Deterministic HQC-1 encapsulation matching `hqc_kem_encaps_internal(ek_kem, m, salt)`.

    Input: validated `pk_hqc` (2,241 B) and 32-byte `eseed` (`m = eseed[0..16]`, `salt = eseed[16..32]`).
    Output: `(ss_hqc (32 B), ct_hqc (4,433 B))`.
    """
    ek_kem = check_hqc_pk(pk_hqc)
    es = check_bytes(eseed, HQC_ESEED_LEN, "eseed_hqc")
    m = es[:PARAM_K]
    salt = es[PARAM_K:]

    hash_ek = _hash_h(ek_kem)
    k_ss, theta = _hash_g(hash_ek, m, salt)
    h = _sample_vect_h(ek_kem[:SEED_BYTES])
    s = int.from_bytes(ek_kem[SEED_BYTES:], "little")
    u_bytes, v_bytes = _pke_encrypt(h, s, m, theta)
    ct = check_hqc_ct(u_bytes + v_bytes + salt)
    return check_hqc_ss(k_ss), ct


def decaps(dk_hqc: bytes, ct_hqc: bytes) -> bytes:
    """HQC-1 decapsulation matching `hqc_kem_decaps_internal(dk_kem, c_kem)`.

    Rejects structurally malformed `dk_hqc` or `ct_hqc` (including nonzero padding bits at
    `ct_hqc[2208] & 0xE0`). Validly encoded ciphertexts that fail re-encryption return the
    salted implicit-rejection secret `J(H(ek_pke) || sigma || u || v || salt)`.
    """
    dk_kem = check_bytes(dk_hqc, HQC_DK_LEN, "dk_hqc")
    c_kem = check_hqc_ct(ct_hqc)

    kem_xof = hashlib.shake_256(dk_kem + bytes([PARAM_K])).digest(SEED_BYTES + PARAM_K)
    seed_pke = kem_xof[:SEED_BYTES]
    sigma = kem_xof[SEED_BYTES:]

    ek_pke, _, h, s, y_supp = _pke_keygen(seed_pke)

    u_bytes = c_kem[:VEC_N_SIZE_BYTES]
    v_bytes = c_kem[VEC_N_SIZE_BYTES : VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES]
    salt = c_kem[VEC_N_SIZE_BYTES + VEC_N1N2_SIZE_BYTES :]

    m_prime = _pke_decrypt(y_supp, u_bytes, v_bytes)
    hash_ek = _hash_h(ek_pke)
    k_prime, theta_prime = _hash_g(hash_ek, m_prime, salt)
    u_prime, v_prime = _pke_encrypt(h, s, m_prime, theta_prime)
    k_bar = _hash_j(hash_ek, sigma, u_bytes, v_bytes, salt)

    match = hmac.compare_digest(u_bytes, u_prime) & hmac.compare_digest(v_bytes, v_prime)
    return k_prime if match else k_bar
