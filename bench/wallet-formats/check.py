"""Verification suite for Templar's post-quantum wallet formats specification.

Run from the repository root:
    python3 -I bench/wallet-formats/check.py [filter]
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
from dataclasses import asdict, replace
from pathlib import Path
from typing import Callable
from unittest.mock import patch

sys.dont_write_bytecode = True

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SPEC_DIR = Path(__file__).resolve().parent
if str(SPEC_DIR) not in sys.path:
    sys.path.insert(0, str(SPEC_DIR))

from reference import (  # noqa: E402
    aead,
    blake,
    disclosure,
    encoding,
    hqc,
    kdf,
    kem,
    keys,
    mlkem768,
    notes,
    policy,
    poseidon,
    recovery,
    vectors,
    viewing,
    xwing,
)

SN_MAIN = encoding.short_string_to_felt("SN_MAIN")
SN_SEPOLIA = encoding.short_string_to_felt("SN_SEPOLIA")
SAMPLE_POOL = 0x02DA0011F775D73885CF86C5145FEB4CB9149D007F8546959CCE32B51B5F37B9
SAMPLE_POOL_2 = 0x02DA0011F775D73885CF86C5145FEB4CB9149D007F8546959CCE32B51B5F37BA
SAMPLE_TOKEN = 0x049D36570D4E46F48E99674BD3FCC84644DDD6B96F7C741B1562B82F9E004DC7
SAMPLE_ADDR_A = 0x0111111111111111111111111111111111111111111111111111111111111111
SAMPLE_ADDR_B = 0x0222222222222222222222222222222222222222222222222222222222222222
SAMPLE_ANON = 0x0333333333333333333333333333333333333333333333333333333333333333
SAMPLE_DAPP = 0x0444444444444444444444444444444444444444444444444444444444444444

ROOT_A = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
ROOT_B = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2e")


def expect_error(fn: Callable[[], object], label: str) -> None:
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(f"expected ValueError for {label}")


def test_rfc5869_hkdf_vectors() -> None:
    # RFC 5869 Appendix A.1 (Test Case 1).
    ikm1 = bytes.fromhex("0b" * 22)
    salt1 = bytes.fromhex("000102030405060708090a0b0c")
    info1 = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    prk1 = bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    okm1 = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    assert kdf.hkdf_extract(salt1, ikm1) == prk1
    assert kdf.hkdf_expand(prk1, info1, 42) == okm1
    assert kdf.hkdf_sha256(salt1, ikm1, info1, 42) == okm1

    # RFC 5869 Appendix A.2 (Test Case 2: longer inputs and 82-byte output).
    ikm2 = bytes(range(0x00, 0x50))
    salt2 = bytes(range(0x60, 0xB0))
    info2 = bytes(range(0xB0, 0x100))
    prk2 = bytes.fromhex("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244")
    okm2 = bytes.fromhex(
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87"
    )
    assert kdf.hkdf_extract(salt2, ikm2) == prk2
    assert kdf.hkdf_expand(prk2, info2, 82) == okm2

    # RFC 5869 Appendix A.3 (Test Case 3: empty salt and empty info).
    prk3 = bytes.fromhex("19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
    okm3 = bytes.fromhex(
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8"
    )
    assert kdf.hkdf_extract(b"", ikm1) == prk3
    assert kdf.hkdf_expand(prk3, b"", 42) == okm3

    # HKDF rejection cases.
    expect_error(lambda: kdf.hkdf_expand(b"\x01" * 31, b"x", 32), "short prk")
    expect_error(lambda: kdf.hkdf_expand(prk1, b"x", 0), "zero length")
    expect_error(lambda: kdf.hkdf_expand(prk1, b"x", 255 * 32 + 1), "length > 8160")
    expect_error(lambda: kdf.hkdf_expand(prk1, b"x", True), "bool length")


def test_blake2s_relation_matches_cairo() -> None:
    # Exact initial chaining states from `bench/b2s/cairo/relation/src/blake.cairo`.
    expected_h0 = {
        "AUTH": [0x6B08C647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x13B49858],
        "NK": [0x6B08C647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x04BF8657],
        "OWNER": [0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x09AE9A56],
        "IDENTITY": [0x6B08C647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x0FAE8950],
        "INNER": [0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x09AE8350],
        "NOTE": [0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x1EB48257],
        "NODE": [0x6B08E647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x1EA48257],
        "NF": [0x6B08C647, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x60581F2B, 0x9B05688C, 0x53D394FF, 0x04BF8B57],
    }
    for name, words in expected_h0.items():
        assert blake.domain_h0(name) == words, f"h0 mismatch for {name}"

    sk = bytes(range(1, 33))
    ak = blake.auth(sk)
    nk = blake.nk(sk)
    recv = blake.owner(ak, nk)
    rho = bytes(range(33, 65))
    inn = blake.inner(recv, rho)
    cm = blake.note(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, 123456789, inn)
    nf = blake.nullifier(nk, cm, 42)
    scope = bytes(range(65, 97))
    ident = blake.identity(ak, scope)
    parent = blake.node(5, cm, bytes(32))

    # Cross-check directly against independent `hashlib.blake2s` calls.
    salt0 = b"TMV1\x00\x00\x00\x00"
    assert ak == hashlib.blake2s(b"", digest_size=32, key=sk, salt=salt0, person=b"TMPLAUTH").digest()
    assert nk == hashlib.blake2s(b"", digest_size=32, key=sk, salt=salt0, person=b"TMPLNK__").digest()
    assert recv == hashlib.blake2s(ak + nk, digest_size=32, salt=salt0, person=b"TMPLOWNR").digest()
    assert inn == hashlib.blake2s(recv + rho, digest_size=32, salt=salt0, person=b"TMPLINNR").digest()
    note_msg = (
        SN_SEPOLIA.to_bytes(32, "little")
        + SAMPLE_POOL.to_bytes(32, "little")
        + SAMPLE_TOKEN.to_bytes(32, "little")
        + (123456789).to_bytes(16, "little")
        + inn
    )
    assert cm == hashlib.blake2s(note_msg, digest_size=32, salt=salt0, person=b"TMPLNOTE").digest()
    assert nf == hashlib.blake2s(cm + (42).to_bytes(4, "little"), digest_size=32, key=nk, salt=salt0, person=b"TMPLNF__").digest()
    assert ident == hashlib.blake2s(scope, digest_size=32, key=ak, salt=salt0, person=b"TMPLIDNT").digest()
    assert parent == hashlib.blake2s(cm + bytes(32), digest_size=32, salt=b"TMV1\x05\x00\x00\x00", person=b"TMPLNODE").digest()

    # Negative checks on Blake2s helpers.
    expect_error(lambda: blake.auth(bytes(32)), "zero sk")
    expect_error(lambda: blake.nk(bytes(31)), "short sk")
    expect_error(lambda: blake.owner(bytes(32), nk), "zero ak")
    expect_error(lambda: blake.owner(ak, bytes(32)), "zero nk")
    expect_error(lambda: blake.inner(recv, bytes(32)), "zero rho")
    expect_error(lambda: blake.identity(ak, bytes(32)), "zero scope")
    expect_error(lambda: blake.node(32, cm, cm), "tree level 32")
    expect_error(lambda: blake.nullifier(nk, bytes(32), 0), "zero cm")
    expect_error(lambda: blake.nullifier(nk, cm, 1 << 32), "position out of range")


def test_encoding_roundtrips_and_rejections() -> None:
    # Digest <-> felts.
    d = bytes(range(1, 33))
    felts = encoding.digest_to_felts(d)
    assert len(felts) == 2
    assert felts[0] == int.from_bytes(d[0:16], "little")
    assert felts[1] == int.from_bytes(d[16:32], "little")
    assert encoding.felts_to_digest(felts) == d

    # Bytes <-> 31-byte big-endian felts (exact multiple and partial last word).
    for n in (1, 31, 32, 62, 304, 1216, 4433):
        raw = bytes((i * 37 + 13) & 0xFF for i in range(n))
        words = encoding.bytes_to_felts(raw)
        assert len(words) == encoding.felt_count_for_bytes(n)
        assert encoding.felts_to_bytes(words, n) == raw

    # Boundary address felts.
    assert encoding.check_address_felt(1, "a") == 1
    assert encoding.check_address_felt((1 << 251) - 1, "a") == (1 << 251) - 1
    assert encoding.check_felt(encoding.STARK_PRIME - 1, "f") == encoding.STARK_PRIME - 1

    # Negative encoding checks.
    expect_error(lambda: encoding.check_address_felt(0, "a"), "zero address")
    expect_error(lambda: encoding.check_address_felt(1 << 251, "a"), "address at 2^251")
    expect_error(lambda: encoding.check_address_felt(-1, "a"), "negative address")
    expect_error(lambda: encoding.check_address_felt(True, "a"), "bool address")
    expect_error(lambda: encoding.check_felt(encoding.STARK_PRIME, "f"), "felt at P_STARK")
    expect_error(lambda: encoding.check_felt(-1, "f"), "negative felt")
    expect_error(lambda: encoding.check_u32(1 << 32, "u"), "u32 overflow")
    expect_error(lambda: encoding.check_u32(False, "u"), "bool u32")
    expect_error(lambda: encoding.felts_to_digest([0]), "1-felt digest")
    expect_error(lambda: encoding.felts_to_digest([0, 0, 0]), "3-felt digest")
    expect_error(lambda: encoding.felts_to_digest([1 << 128, 0]), "digest low >= 2^128")
    expect_error(lambda: encoding.felts_to_digest([0, 1 << 128]), "digest high >= 2^128")
    expect_error(lambda: encoding.bytes_to_felts(b""), "empty bytes_to_felts")

    # Out-of-range word in felts_to_bytes (full word >= 2^248, final 25-byte word >= 2^200).
    words_304 = encoding.bytes_to_felts(bytes(304))
    assert len(words_304) == 10
    bad_full = list(words_304)
    bad_full[0] = 1 << 248
    expect_error(lambda: encoding.felts_to_bytes(bad_full, 304), "full word at 2^248")
    bad_last = list(words_304)
    bad_last[9] = 1 << 200
    expect_error(lambda: encoding.felts_to_bytes(bad_last, 304), "final word at 2^200")
    expect_error(lambda: encoding.felts_to_bytes(words_304[:-1], 304), "short word list")
    expect_error(lambda: encoding.felts_to_bytes(words_304 + [0], 304), "long word list")
    bad_neg = list(words_304)
    bad_neg[2] = -1
    expect_error(lambda: encoding.felts_to_bytes(bad_neg, 304), "negative word")


def test_keys_root_and_outis_rejections() -> None:
    # Outis root derivation from a 32-byte seed.
    seed = bytes(range(1, 33))
    outis_root = keys.outis_root_from_seed(seed)
    assert len(outis_root) == 32
    assert outis_root == kdf.hkdf_sha256(b"", seed, b"outis/seed/v1", 32)
    assert keys.WalletRoot(outis_root).prk_wallet == kdf.hkdf_extract(b"templar/wallet/v1", outis_root)

    # Reject malformed roots and seeds.
    expect_error(lambda: keys.WalletRoot(b""), "empty root")
    expect_error(lambda: keys.WalletRoot(b"\x01" * 31), "31-byte root")
    expect_error(lambda: keys.WalletRoot(b"\x01" * 33), "33-byte root")
    expect_error(lambda: keys.WalletRoot(bytes(32)), "all-zero root")
    expect_error(lambda: keys.WalletRoot("not-bytes"), "str root")  # type: ignore[arg-type]
    expect_error(lambda: keys.outis_root_from_seed(b"\x01" * 15), "short seed")
    expect_error(lambda: keys.outis_root_from_seed(b"\x01" * 65), "long seed")
    expect_error(lambda: keys.outis_root_from_seed(bytes(32)), "all-zero seed")


def test_keys_context_and_gap_limit() -> None:
    wallet = keys.WalletRoot(ROOT_A)

    # Context rejections.
    expect_error(lambda: wallet.account(0, SAMPLE_POOL, 0), "zero chain")
    expect_error(lambda: wallet.account(1 << 251, SAMPLE_POOL, 0), "chain >= 2^251")
    expect_error(lambda: wallet.account(True, SAMPLE_POOL, 0), "bool chain")
    expect_error(lambda: wallet.account(SN_SEPOLIA, 0, 0), "zero pool")
    expect_error(lambda: wallet.account(SN_SEPOLIA, 1 << 251, 0), "pool >= 2^251")
    expect_error(lambda: wallet.account(SN_SEPOLIA, SAMPLE_POOL, -1), "negative account index")
    expect_error(lambda: wallet.account(SN_SEPOLIA, SAMPLE_POOL, 1 << 32), "account index 2^32")
    expect_error(lambda: wallet.account(SN_SEPOLIA, SAMPLE_POOL, False), "bool account index")
    expect_error(lambda: wallet.store_keys(0, SAMPLE_POOL), "store zero chain")
    expect_error(lambda: wallet.store_keys(SN_SEPOLIA, 0), "store zero pool")

    # Gap limit rules (ACCOUNT_GAP_LIMIT = 3).
    assert keys.ACCOUNT_GAP_LIMIT == 3
    for i in range(4):
        keys.check_account_index(i, None)
        keys.check_account_index(i, 0)
    expect_error(lambda: keys.check_account_index(4, None), "index 4 with no activity")
    expect_error(lambda: keys.check_account_index(4, 0), "index 4 with highest_used=0")

    keys.check_account_index(8, 5)
    expect_error(lambda: keys.check_account_index(9, 5), "index 9 with highest_used=5")

    # Near u32 max boundary: saturates at 2^32 - 1 without overflowing into invalid indexes.
    keys.check_account_index((1 << 32) - 1, (1 << 32) - 2)
    expect_error(lambda: keys.check_account_index(1 << 32, (1 << 32) - 2), "index 2^32 near max")


def test_keys_domain_separation_and_determinism() -> None:
    w1 = keys.WalletRoot(ROOT_A)
    w1_copy = keys.WalletRoot(ROOT_A)
    w2 = keys.WalletRoot(ROOT_B)

    a0 = w1.account(SN_SEPOLIA, SAMPLE_POOL, 0)
    a0_copy = w1_copy.account(SN_SEPOLIA, SAMPLE_POOL, 0)
    assert a0 == a0_copy

    store0 = w1.store_keys(SN_SEPOLIA, SAMPLE_POOL)
    assert store0 == w1_copy.store_keys(SN_SEPOLIA, SAMPLE_POOL)
    assert store0.k_store != store0.k_store_id

    # Verify Blake2s relation and change-key consistency.
    assert a0.ak == blake.auth(a0.sk)
    assert a0.nk == blake.nk(a0.sk)
    assert a0.receiver == blake.owner(a0.ak, a0.nk)
    assert keys.derive_change_keys(a0.k_change, SN_SEPOLIA, SAMPLE_POOL, a0.receiver) == (
        a0.k_change_enc,
        a0.k_change_tag,
    )

    # Every 32-byte key in one account (plus store keys) must be pairwise distinct and nonzero.
    all_keys = [
        a0.prk_acct,
        a0.sk,
        a0.ak,
        a0.nk,
        a0.receiver,
        a0.dk_xwing,
        a0.dk_hqc,
        a0.k_change,
        a0.k_change_enc,
        a0.k_change_tag,
        a0.k_payer,
        a0.k_payer_hint,
        store0.k_store,
        store0.k_store_id,
    ]
    for item in all_keys:
        assert len(item) == 32 and item != bytes(32)
    assert len(set(all_keys)) == len(all_keys)

    # Changing root, chain, pool, or account index must change every account key.
    variants = [
        w2.account(SN_SEPOLIA, SAMPLE_POOL, 0),
        w1.account(SN_MAIN, SAMPLE_POOL, 0),
        w1.account(SN_SEPOLIA, SAMPLE_POOL_2, 0),
        w1.account(SN_SEPOLIA, SAMPLE_POOL, 1),
    ]
    fields = (
        "prk_acct",
        "sk",
        "ak",
        "nk",
        "receiver",
        "dk_xwing",
        "dk_hqc",
        "k_change",
        "k_change_enc",
        "k_change_tag",
        "k_payer",
        "k_payer_hint",
    )
    for other in variants:
        for field in fields:
            assert getattr(a0, field) != getattr(other, field), f"collision on {field}"

    # Pool-scoped store keys vary across root, chain, and pool.
    assert store0 != w2.store_keys(SN_SEPOLIA, SAMPLE_POOL)
    assert store0 != w1.store_keys(SN_MAIN, SAMPLE_POOL)
    assert store0 != w1.store_keys(SN_SEPOLIA, SAMPLE_POOL_2)

    # Change key derivation rejections.
    expect_error(lambda: keys.derive_change_keys(bytes(32), SN_SEPOLIA, SAMPLE_POOL, a0.receiver), "zero k_change")
    expect_error(lambda: keys.derive_change_keys(b"\x01" * 31, SN_SEPOLIA, SAMPLE_POOL, a0.receiver), "short k_change")
    expect_error(lambda: keys.derive_change_keys(a0.k_change, SN_SEPOLIA, SAMPLE_POOL, bytes(32)), "zero receiver")


def test_keys_contact_encaps_seeds() -> None:
    payer = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    recip = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    pk_xwing = bytes((i * 17 + 1) & 0xFF for i in range(keys.XWING_PK_LEN))
    pk_hqc = bytes((i * 23 + 3) & 0xFF for i in range(keys.HQC_PK_LEN))

    es_x, es_h = payer.contact_encaps_seeds(SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc)
    assert len(es_x) == 64 and es_x != bytes(64)
    assert len(es_h) == 32 and es_h != bytes(32)
    assert es_x[:32] != es_h and es_x[32:] != es_h

    # Determinism across devices.
    payer_copy = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    assert payer_copy.contact_encaps_seeds(SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc) == (es_x, es_h)

    # Rogue-registry check: same (receiver, pk_xwing, pk_hqc) under a different address must differ.
    es_x_addr2, es_h_addr2 = payer.contact_encaps_seeds(SAMPLE_ADDR_A, recip.receiver, pk_xwing, pk_hqc)
    assert es_x_addr2 != es_x and es_h_addr2 != es_h

    # Sensitivity to every input field (1-bit flip in receiver, pk_xwing, pk_hqc, chain, pool, k_payer).
    recv_flip = bytes([recip.receiver[0] ^ 1]) + recip.receiver[1:]
    pk_x_flip = bytes([pk_xwing[0] ^ 1]) + pk_xwing[1:]
    pk_h_flip = bytes([pk_hqc[0] ^ 1]) + pk_hqc[1:]
    kp_flip = bytes([payer.k_payer[0] ^ 1]) + payer.k_payer[1:]
    for args in (
        (payer.k_payer, SN_MAIN, SAMPLE_POOL, SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc),
        (payer.k_payer, SN_SEPOLIA, SAMPLE_POOL_2, SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc),
        (payer.k_payer, SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, recv_flip, pk_xwing, pk_hqc),
        (payer.k_payer, SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, recip.receiver, pk_x_flip, pk_hqc),
        (payer.k_payer, SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_h_flip),
        (kp_flip, SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc),
    ):
        ox, oh = keys.derive_contact_encaps_seeds(*args)
        assert ox != es_x and oh != es_h

    # Rejection cases.
    expect_error(lambda: keys.derive_contact_encaps_seeds(bytes(32), SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc), "zero k_payer")
    expect_error(lambda: payer.contact_encaps_seeds(0, recip.receiver, pk_xwing, pk_hqc), "zero recipient_address")
    expect_error(lambda: payer.contact_encaps_seeds(1 << 251, recip.receiver, pk_xwing, pk_hqc), "recipient_address >= 2^251")
    expect_error(lambda: payer.contact_encaps_seeds(SAMPLE_ADDR_B, bytes(32), pk_xwing, pk_hqc), "zero receiver")
    expect_error(lambda: payer.contact_encaps_seeds(SAMPLE_ADDR_B, recip.receiver, pk_xwing[:-1], pk_hqc), "short pk_xwing")
    expect_error(lambda: payer.contact_encaps_seeds(SAMPLE_ADDR_B, recip.receiver, pk_xwing + b"\x00", pk_hqc), "long pk_xwing")
    expect_error(lambda: payer.contact_encaps_seeds(SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc[:-1]), "short pk_hqc")
    expect_error(lambda: payer.contact_encaps_seeds(SAMPLE_ADDR_B, recip.receiver, pk_xwing, pk_hqc + b"\x00"), "long pk_hqc")


def test_keys_contact_symmetric_keys() -> None:
    recip = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    ss = bytes.fromhex("a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0")

    k_enc, k_tag, k_check = keys.derive_contact_keys(ss, SN_SEPOLIA, SAMPLE_POOL, recip.receiver)
    assert len({k_enc, k_tag, k_check}) == 3
    for k in (k_enc, k_tag, k_check):
        assert len(k) == 32 and k != bytes(32)

    # Domain separation from change keys even if `k_change == ss`.
    c_enc, c_tag = keys.derive_change_keys(ss, SN_SEPOLIA, SAMPLE_POOL, recip.receiver)
    assert len({k_enc, k_tag, k_check, c_enc, c_tag}) == 5

    # Sensitivity to ss, chain, pool, receiver.
    ss_flip = bytes([ss[0] ^ 1]) + ss[1:]
    recv_flip = bytes([recip.receiver[0] ^ 1]) + recip.receiver[1:]
    for args in (
        (ss_flip, SN_SEPOLIA, SAMPLE_POOL, recip.receiver),
        (ss, SN_MAIN, SAMPLE_POOL, recip.receiver),
        (ss, SN_SEPOLIA, SAMPLE_POOL_2, recip.receiver),
        (ss, SN_SEPOLIA, SAMPLE_POOL, recv_flip),
    ):
        o_enc, o_tag, o_chk = keys.derive_contact_keys(*args)
        assert o_enc != k_enc and o_tag != k_tag and o_chk != k_check

    # Rejections.
    expect_error(lambda: keys.derive_contact_keys(bytes(32), SN_SEPOLIA, SAMPLE_POOL, recip.receiver), "zero ss")
    expect_error(lambda: keys.derive_contact_keys(ss[:-1], SN_SEPOLIA, SAMPLE_POOL, recip.receiver), "short ss")
    expect_error(lambda: keys.derive_contact_keys(ss, 0, SAMPLE_POOL, recip.receiver), "zero chain")
    expect_error(lambda: keys.derive_contact_keys(ss, SN_SEPOLIA, 0, recip.receiver), "zero pool")
    expect_error(lambda: keys.derive_contact_keys(ss, SN_SEPOLIA, SAMPLE_POOL, bytes(32)), "zero receiver")


def test_keys_sticky_dummy() -> None:
    acct = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    rho = bytes.fromhex("55" * 32)
    cm = blake.note(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, 1000, blake.inner(acct.receiver, rho))

    d1 = acct.sticky_dummy(cm, 7)
    # Second device derives the exact same companion.
    acct_copy = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    assert acct_copy.sticky_dummy(cm, 7) == d1

    assert d1.sk != acct.sk and d1.receiver != acct.receiver
    assert d1.ak == blake.auth(d1.sk)
    assert d1.nk == blake.nk(d1.sk)
    assert d1.receiver == blake.owner(d1.ak, d1.nk)
    assert 0 <= d1.position < (1 << 32)

    nf_real = blake.nullifier(acct.nk, cm, 7)
    nf_dummy = d1.nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN)
    assert nf_dummy != nf_real and nf_dummy != bytes(32)

    # Section 2.8 pre-prove rules: nf_dummy != nf_real and nf_dummy not in NullifierSpent.
    assert d1.check_before_proving(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, nf_real, set()) == nf_dummy
    expect_error(
        lambda: d1.check_before_proving(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, nf_dummy, set()),
        "nf_dummy == nf_real",
    )
    expect_error(
        lambda: d1.check_before_proving(
            SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, nf_real, {nf_dummy}
        ),
        "nf_dummy already spent",
    )

    # Same commitment at a different leaf position gets a distinct sticky dummy.
    d_pos8 = acct.sticky_dummy(cm, 8)
    assert d_pos8.sk != d1.sk and d_pos8.rho != d1.rho
    assert d_pos8.nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN) != nf_dummy

    # Different commitment or account gets a distinct sticky dummy.
    cm2 = blake.note(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, 1001, blake.inner(acct.receiver, rho))
    assert acct.sticky_dummy(cm2, 7) != d1
    acct1 = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 1)
    assert acct1.sticky_dummy(cm, 7) != d1

    # Rejections.
    expect_error(lambda: acct.sticky_dummy(bytes(32), 7), "zero cm")
    expect_error(lambda: acct.sticky_dummy(cm[:-1], 7), "short cm")
    expect_error(lambda: acct.sticky_dummy(cm, -1), "negative position")
    expect_error(lambda: acct.sticky_dummy(cm, 1 << 32), "position 2^32")
    expect_error(lambda: acct.sticky_dummy(cm, True), "bool position")


def test_keys_shadow_scope() -> None:
    acct = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    s0 = acct.shadow_scope(SAMPLE_ANON, SAMPLE_DAPP, 0)
    id0 = acct.shadow_identity(SAMPLE_ANON, SAMPLE_DAPP, 0)
    assert len(s0) == 32 and s0 != bytes(32)
    assert id0 == blake.identity(acct.ak, s0)

    # Determinism and scoping.
    assert keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0).shadow_scope(SAMPLE_ANON, SAMPLE_DAPP, 0) == s0
    assert acct.shadow_scope(SAMPLE_ANON, SAMPLE_DAPP, 1) != s0
    assert acct.shadow_scope(SAMPLE_ANON + 1, SAMPLE_DAPP, 0) != s0
    assert acct.shadow_scope(SAMPLE_ANON, SAMPLE_DAPP + 1, 0) != s0
    assert keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 1).shadow_scope(SAMPLE_ANON, SAMPLE_DAPP, 0) != s0

    # Rejections.
    expect_error(lambda: acct.shadow_scope(0, SAMPLE_DAPP, 0), "zero anonymizer")
    expect_error(lambda: acct.shadow_scope(1 << 251, SAMPLE_DAPP, 0), "anonymizer >= 2^251")
    expect_error(lambda: acct.shadow_scope(SAMPLE_ANON, 0, 0), "zero dapp")
    expect_error(lambda: acct.shadow_scope(SAMPLE_ANON, SAMPLE_DAPP, 1 << 32), "scope_index 2^32")
    expect_error(lambda: acct.shadow_scope(SAMPLE_ANON, SAMPLE_DAPP, False), "bool scope_index")


def test_keys_ledger_slip21_fallback() -> None:
    # Verify SLIP-0021 master and child against direct HMAC-SHA512 definition.
    seed = bytes.fromhex(
        "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f"
        "74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8"
    )
    master_digest = hmac.new(b"Symmetric key seed", seed, hashlib.sha512).digest()
    child1 = hmac.new(master_digest[:32], b"\x00templar", hashlib.sha512).digest()
    child2 = hmac.new(child1[:32], b"\x00v1", hashlib.sha512).digest()
    expected_slip21_key = child2[32:]
    assert kdf.slip21_derive_path(seed, ("templar", "v1")) == expected_slip21_key

    ledger_root = keys.ledger_root_from_seed(seed)
    assert ledger_root == keys.ledger_slip21_key_to_root(expected_slip21_key)
    assert len(ledger_root) == 32 and ledger_root != bytes(32)
    # Domain-separated from Outis root for the same seed bytes.
    assert ledger_root != keys.outis_root_from_seed(seed)

    # Ledger root feeds cleanly into WalletRoot.
    acct = keys.WalletRoot(ledger_root).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    assert acct.receiver == blake.owner(acct.ak, acct.nk)

    # Rejections.
    expect_error(lambda: keys.ledger_slip21_key_to_root(bytes(32)), "zero slip21 key")
    expect_error(lambda: keys.ledger_slip21_key_to_root(b"\x01" * 31), "short slip21 key")
    expect_error(lambda: keys.ledger_root_from_seed(bytes(64)), "zero seed")
    expect_error(lambda: keys.ledger_root_from_seed(b"\x01" * 15), "short seed")
    expect_error(lambda: kdf.slip21_child(b"\x01" * 31, "templar"), "short chain_code")
    expect_error(lambda: kdf.slip21_child(b"\x01" * 32, ""), "empty slip21 label")


def test_keys_zero_output_rejection() -> None:
    expect_error(lambda: keys._reject_all_zero(bytes(32), "test"), "all-zero 32B")
    expect_error(lambda: keys._reject_all_zero(bytes(64), "test"), "all-zero 64B")
    assert keys._reject_all_zero(b"\x00" * 31 + b"\x01", "test") == b"\x00" * 31 + b"\x01"


def test_keys_labels_prefix_free() -> None:
    salts = [
        keys.SALT_WALLET,
        keys.SALT_ACCOUNT,
        keys.SALT_CHANGE_KEYS,
        keys.SALT_PAYER,
        keys.SALT_CONTACT,
        keys.SALT_LEDGER_SLIP21,
    ]
    assert len(set(salts)) == len(salts), "duplicate HKDF salt"

    infos = [
        keys.INFO_STORE,
        keys.INFO_STORE_ID,
        keys.INFO_ACCOUNT,
        keys.INFO_SPEND,
        keys.INFO_KEM_XWING,
        keys.INFO_KEM_HQC,
        keys.INFO_CHANGE,
        keys.INFO_CHANGE_ENC,
        keys.INFO_CHANGE_TAG,
        keys.INFO_PAYER,
        keys.INFO_PAYER_HINT,
        keys.INFO_CONTACT_ENCAPS_XWING,
        keys.INFO_CONTACT_ENCAPS_HQC,
        keys.INFO_CONTACT_ENC,
        keys.INFO_CONTACT_TAG,
        keys.INFO_CONTACT_CHECK,
        keys.INFO_STICKY_SK,
        keys.INFO_STICKY_RHO,
        keys.INFO_STICKY_POS,
        keys.INFO_SHADOW_SCOPE,
        keys.INFO_REGISTRY_ENTRY,
        keys.INFO_LEDGER_ROOT,
        kem.COMBINER_LABEL,
        kem.PAYER_HINT_NONCE_LABEL,
        kem.PAYER_HINT_AD_LABEL,
        kem.CONTACT_CHECK_VAL_LABEL,
        kem.CONTACT_ID_LABEL,
        notes.NOTE_TAG_LABEL,
        notes.NOTE_AD_LABEL,
    ]
    assert len(set(infos)) == len(infos), "duplicate info prefix"
    for a in infos:
        assert a.endswith(b"\x00"), f"missing 0x00 terminator: {a!r}"
        assert b"\x00" not in a[:-1], f"interior 0x00 in {a!r}"
        assert a.startswith(b"templar/"), f"missing templar/ namespace: {a!r}"
        for b in infos:
            if a != b:
                assert not b.startswith(a), f"{a!r} is a prefix of {b!r}"


def test_xwing_official_vectors() -> None:
    vec_path = SPEC_DIR / "vendor" / "x-wing-draft06" / "test-vectors.json"
    vectors = json.loads(vec_path.read_text(encoding="utf-8"))
    assert len(vectors) == 3

    for idx, v in enumerate(vectors):
        seed = bytes.fromhex(v["seed"])
        eseed = bytes.fromhex(v["eseed"])
        exp_sk = bytes.fromhex(v["sk"])
        exp_pk = bytes.fromhex(v["pk"])
        exp_ct = bytes.fromhex(v["ct"])
        exp_ss = bytes.fromhex(v["ss"])

        pk, sk = xwing.generate_keypair_derand(seed)
        assert sk == exp_sk, f"vector {idx}: sk mismatch"
        assert pk == exp_pk, f"vector {idx}: pk mismatch"
        assert len(pk) == xwing.XWING_PK_LEN

        ss_enc, ct = xwing.encapsulate_derand(pk, eseed)
        assert ct == exp_ct, f"vector {idx}: ct mismatch"
        assert ss_enc == exp_ss, f"vector {idx}: encaps ss mismatch"
        assert len(ct) == xwing.XWING_CT_LEN

        ss_dec = xwing.decapsulate(sk, ct)
        assert ss_dec == exp_ss, f"vector {idx}: decaps ss mismatch"

    # Negative ML-KEM-768 and X-Wing checks.
    v0 = vectors[0]
    pk0 = bytes.fromhex(v0["pk"])
    sk0 = bytes.fromhex(v0["sk"])
    ct0 = bytes.fromhex(v0["ct"])
    ss0 = bytes.fromhex(v0["ss"])
    eseed0 = bytes.fromhex(v0["eseed"])

    # Non-canonical 12-bit coefficient >= 3329 in pk_M must be rejected (0xFFF = 4095 >= 3329).
    bad_pk_m = bytearray(pk0)
    bad_pk_m[0] = 0xFF
    bad_pk_m[1] |= 0x0F
    expect_error(lambda: xwing.check_public_key(bytes(bad_pk_m)), "non-canonical ML-KEM pk_M")
    expect_error(lambda: xwing.encapsulate_derand(bytes(bad_pk_m), eseed0), "encaps non-canonical pk_M")

    # All 5 blocked low-order X25519 points (including both order-8 points), bit 255 set,
    # and u >= 2^255 - 19 must be rejected in pk_X and ct_X.
    order8_a = bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
    order8_b = bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")
    for bad_x in (
        bytes(32),
        bytes([1]) + bytes(31),
        order8_a,
        order8_b,
        bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("00" * 31 + "80"),
    ):
        bad_pk = pk0[: mlkem768.EK_LEN] + bad_x
        expect_error(lambda p=bad_pk: xwing.check_public_key(p), "invalid pk_X")
        expect_error(lambda p=bad_pk: xwing.encapsulate_derand(p, eseed0), "encaps invalid pk_X")
        bad_ct = ct0[: mlkem768.CT_LEN] + bad_x
        expect_error(lambda c=bad_ct: xwing.check_ciphertext(c), "invalid ct_X")

    # X-Wing decapsulate follows draft-06 implicit behavior even on low-order/order-8 ct_X or tampered ct_M.
    tampered_ct_m = bytes([ct0[0] ^ 1]) + ct0[1:]
    assert xwing.decapsulate(sk0, tampered_ct_m) != ss0
    for low_pt in (bytes(32), order8_a, order8_b):
        low_order_ct = ct0[: mlkem768.CT_LEN] + low_pt
        ss_low = xwing.decapsulate(sk0, low_order_ct)
        assert len(ss_low) == 32 and ss_low != ss0

    # Wrong sk returns a different shared secret (implicit rejection).
    sk1 = bytes.fromhex(vectors[1]["sk"])
    assert xwing.decapsulate(sk1, ct0) != ss0

    # Tampered ML-KEM dk hash check must raise.
    ek_m, dk_m = mlkem768.keygen_internal(b"\x01" * 32, b"\x02" * 32)
    bad_dk_m = bytearray(dk_m)
    bad_dk_m[mlkem768.DK_PKE_LEN + mlkem768.EK_LEN] ^= 1
    expect_error(lambda: mlkem768.decaps_internal(bytes(bad_dk_m), ct0[: mlkem768.CT_LEN]), "bad dk_M hash")


def test_xchacha20_poly1305_vectors() -> None:
    # draft-irtf-cfrg-xchacha-03 section 2.2.1 HChaCha20 test vector.
    k = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    n16 = bytes.fromhex("000000090000004a0000000031415927")
    exp_subkey = bytes.fromhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    assert aead.hchacha20(k, n16) == exp_subkey

    # Round-trip and tamper checks for XChaCha20-Poly1305.
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("404142434445464748494a4b4c4d4e4f5051525354555657")
    aad = b"templar-test-aad"
    pt = b"post-quantum note delivery payload"
    ct = aead.encrypt(key, nonce, pt, aad)
    assert len(ct) == len(pt) + aead.TAG_LEN
    assert aead.decrypt(key, nonce, ct, aad) == pt

    # Tampering key, nonce, aad, ciphertext, or tag must fail.
    expect_error(lambda: aead.decrypt(bytes([key[0] ^ 1]) + key[1:], nonce, ct, aad), "wrong key")
    expect_error(lambda: aead.decrypt(key, bytes([nonce[0] ^ 1]) + nonce[1:], ct, aad), "wrong nonce")
    expect_error(lambda: aead.decrypt(key, nonce, ct, aad + b"!"), "wrong aad")
    expect_error(lambda: aead.decrypt(key, nonce, bytes([ct[0] ^ 1]) + ct[1:], aad), "tampered ct")
    expect_error(lambda: aead.decrypt(key, nonce, ct[:-1] + bytes([ct[-1] ^ 1]), aad), "tampered tag")
    expect_error(lambda: aead.encrypt(bytes(32), nonce, pt, aad), "zero key")
    expect_error(lambda: aead.encrypt(key, nonce[:-1], pt, aad), "short nonce")
    expect_error(lambda: aead.decrypt(key, nonce, ct[:15], aad), "short ct")


class _NistAes256CtrDrbg:
    """NIST AES-256 CTR DRBG matching `vendor/hqc-v5.1.0/lib/nist-rng/rng.c`.

    `cryptography`'s AES primitive is used strictly here to reproduce HQC-1 KATs.
    """

    def __init__(self, entropy_input: bytes, personalization: bytes | None = None) -> None:
        if len(entropy_input) != 48:
            raise ValueError("entropy_input must be 48 bytes")
        seed_material = bytearray(entropy_input)
        if personalization is not None:
            if len(personalization) != 48:
                raise ValueError("personalization must be 48 bytes")
            for i in range(48):
                seed_material[i] ^= personalization[i]
        self._key = bytes(32)
        self._v = bytearray(16)
        self._update(bytes(seed_material))

    @staticmethod
    def _aes256_ecb(key: bytes, block: bytes) -> bytes:
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return enc.update(block) + enc.finalize()

    def _inc_v(self) -> None:
        for j in range(15, -1, -1):
            if self._v[j] == 0xFF:
                self._v[j] = 0x00
            else:
                self._v[j] += 1
                break

    def _update(self, provided_data: bytes | None) -> None:
        temp = bytearray()
        for _ in range(3):
            self._inc_v()
            temp.extend(self._aes256_ecb(self._key, bytes(self._v)))
        if provided_data is not None:
            for i in range(48):
                temp[i] ^= provided_data[i]
        self._key = bytes(temp[:32])
        self._v = bytearray(temp[32:48])

    def randombytes(self, xlen: int) -> bytes:
        out = bytearray()
        rem = xlen
        while rem > 0:
            self._inc_v()
            block = self._aes256_ecb(self._key, bytes(self._v))
            take = 16 if rem > 15 else rem
            out.extend(block[:take])
            rem -= take
        self._update(None)
        return bytes(out)


def _load_hqc_kats(limit: int | None = None) -> list[dict[str, object]]:
    rsp_path = SPEC_DIR / "vendor" / "hqc-v5.1.0" / "kats" / "hqc-1" / "PQCkemKAT_32.rsp"
    entries: list[dict[str, object]] = []
    cur: dict[str, object] = {}
    for raw_line in rsp_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        k, v = [p.strip() for p in line.split("=", 1)]
        if k == "count":
            if cur:
                entries.append(cur)
                if limit is not None and len(entries) >= limit:
                    return entries
                cur = {}
            cur["count"] = int(v)
        else:
            cur[k] = bytes.fromhex(v)
    if cur and (limit is None or len(entries) < limit):
        entries.append(cur)
    return entries


def _run_hqc_kats(limit: int | None) -> None:
    kats = _load_hqc_kats(limit)
    expected_len = 100 if limit is None else limit
    assert len(kats) == expected_len, f"expected {expected_len} HQC-1 KATs, got {len(kats)}"
    for entry in kats:
        count = entry["count"]
        seed = entry["seed"]
        exp_pk = entry["pk"]
        exp_sk = entry["sk"]
        exp_ct = entry["ct"]
        exp_ss = entry["ss"]
        assert isinstance(seed, bytes) and isinstance(exp_pk, bytes) and isinstance(exp_sk, bytes)
        assert isinstance(exp_ct, bytes) and isinstance(exp_ss, bytes)

        drbg = _NistAes256CtrDrbg(seed)
        seed_kem = drbg.randombytes(hqc.SEED_BYTES)
        m = drbg.randombytes(hqc.PARAM_K)
        salt = drbg.randombytes(hqc.SALT_BYTES)

        pk, sk = hqc.keygen_derand(seed_kem)
        assert sk == exp_sk, f"HQC-1 KAT {count}: sk mismatch"
        assert pk == exp_pk, f"HQC-1 KAT {count}: pk mismatch"
        assert len(pk) == hqc.HQC_PK_LEN == 2241
        assert len(sk) == hqc.HQC_DK_LEN == 32

        ss_enc, ct = hqc.encaps_derand(pk, m + salt)
        assert ct == exp_ct, f"HQC-1 KAT {count}: ct mismatch"
        assert ss_enc == exp_ss, f"HQC-1 KAT {count}: encaps ss mismatch"
        assert len(ct) == hqc.HQC_CT_LEN == 4433
        assert len(ss_enc) == hqc.HQC_SS_LEN == 32

        ss_dec = hqc.decaps(sk, ct)
        assert ss_dec == exp_ss, f"HQC-1 KAT {count}: decaps ss mismatch"
        assert hqc.poly_parity(ct[: hqc.VEC_N_SIZE_BYTES]) == 0, f"HQC-1 KAT {count}: u parity != 0"


def test_hqc_kat_first5() -> None:
    rsp_path = SPEC_DIR / "vendor" / "hqc-v5.1.0" / "kats" / "hqc-1" / "PQCkemKAT_32.rsp"
    assert hashlib.sha256(rsp_path.read_bytes()).hexdigest() == hqc.HQC_KAT_RSP_SHA256
    # Verify HQC-1 algebraic generator polynomial matches RS_POLY_COEFS and first 5 KATs pass.
    poly = [1]
    for i in range(1, 2 * hqc.PARAM_T + 1):
        root = hqc._GF_EXP[i]
        nxt = [0] * (len(poly) + 1)
        for j, c in enumerate(poly):
            nxt[j] ^= hqc._GF_MUL[c][root]
            nxt[j + 1] ^= c
        poly = nxt
    assert tuple(poly) == hqc._RS_POLY_COEFS
    _run_hqc_kats(5)


def test_hqc_kat_all() -> None:
    _run_hqc_kats(None)


def test_hqc_validation_and_implicit_rejection() -> None:
    seed1 = bytes.fromhex("11" * 32)
    seed2 = bytes.fromhex("22" * 32)
    eseed = bytes.fromhex("33" * 32)
    pk1, dk1 = hqc.keygen_derand(seed1)
    pk2, dk2 = hqc.keygen_derand(seed2)
    assert len(pk1) == keys.HQC_PK_LEN == 2241 and pk1 != pk2
    assert len(dk1) == keys.HQC_DK_SEED_LEN == 32 and dk1 == seed1
    assert pk1[hqc.HQC_PK_PAD_OFFSET] & hqc.HQC_PAD_MASK == 0

    ss, ct = hqc.encaps_derand(pk1, eseed)
    assert len(ss) == keys.HQC_SS_LEN == 32
    assert len(ct) == keys.HQC_CT_LEN == 4433
    assert ct[hqc.HQC_CT_PAD_OFFSET] & hqc.HQC_PAD_MASK == 0
    assert hqc.decaps(dk1, ct) == ss

    # Wrong key and tampered ciphertext silently trigger salted implicit rejection (32B != ss).
    wrong_ss = hqc.decaps(dk2, ct)
    assert len(wrong_ss) == keys.HQC_SS_LEN == 32 and wrong_ss != ss
    for pos in (0, 2208, 2209, 4416, 4432):
        bad_ct = bytearray(ct)
        bad_ct[pos] ^= 0x01
        rej_ss = hqc.decaps(dk1, bytes(bad_ct))
        assert len(rej_ss) == keys.HQC_SS_LEN == 32 and rej_ss != ss
        # Confirm exact match to J(H(ek_pke) || sigma || u || v || salt).
        kem_xof = hashlib.shake_256(dk1 + bytes([hqc.PARAM_K])).digest(48)
        sigma = kem_xof[32:48]
        expected_kbar = hashlib.sha3_256(
            hashlib.sha3_256(pk1 + b"\x01").digest() + sigma + bytes(bad_ct) + b"\x03"
        ).digest()
        assert rej_ss == expected_kbar, f"implicit rejection mismatch at pos {pos}"

    # Canonical padding bit checks and malformed key/ciphertext rejections.
    for bit in (0x20, 0x40, 0x80):
        bad_pk = bytearray(pk1)
        bad_pk[hqc.HQC_PK_PAD_OFFSET] |= bit
        expect_error(lambda p=bytes(bad_pk): hqc.check_hqc_pk(p), f"pk_hqc pad bit {bit:#x}")
        expect_error(lambda p=bytes(bad_pk): hqc.encaps_derand(p, eseed), f"encaps pk_hqc pad bit {bit:#x}")
        bad_ct = bytearray(ct)
        bad_ct[hqc.HQC_CT_PAD_OFFSET] |= bit
        expect_error(lambda c=bytes(bad_ct): hqc.check_hqc_ct(c), f"ct_hqc pad bit {bit:#x}")
        expect_error(lambda c=bytes(bad_ct): hqc.decaps(dk1, c), f"decaps ct_hqc pad bit {bit:#x}")

    expect_error(lambda: hqc.check_hqc_pk(bytes(keys.HQC_PK_LEN)), "zero pk_hqc")
    expect_error(lambda: hqc.encaps_derand(bytes(keys.HQC_PK_LEN), eseed), "encaps zero pk_hqc")
    expect_error(lambda: hqc.check_hqc_ct(bytes(keys.HQC_CT_LEN)), "zero ct_hqc")
    expect_error(lambda: hqc.decaps(dk1, bytes(keys.HQC_CT_LEN)), "decaps zero ct_hqc")
    expect_error(lambda: hqc.check_hqc_pk(pk1[:-1]), "short pk_hqc")
    expect_error(lambda: hqc.check_hqc_pk(pk1 + b"\x00"), "long pk_hqc")
    expect_error(lambda: hqc.check_hqc_ct(ct[:-1]), "short ct_hqc")
    expect_error(lambda: hqc.check_hqc_ct(ct + b"\x00"), "long ct_hqc")
    expect_error(lambda: hqc.keygen_derand(seed1[:-1]), "short dk_hqc seed")
    expect_error(lambda: hqc.keygen_derand(seed1 + b"\x00"), "long dk_hqc seed")
    expect_error(lambda: hqc.keygen_derand(bytes(hqc.HQC_DK_LEN)), "zero dk_hqc seed")
    expect_error(lambda: hqc.encaps_derand(pk1, eseed[:-1]), "short eseed_hqc")
    expect_error(lambda: hqc.decaps(dk1[:-1], ct), "short dk_hqc in decaps")


def test_hqc_keygen_derand_adapter() -> None:
    """Verify the real HQC-1 KeyGenDerand adapter against v5.1.0 internal steps and wallet keys."""
    acct = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    pk_hqc, dk_hqc = hqc.keygen_derand(acct.dk_hqc)
    assert dk_hqc == acct.dk_hqc and len(dk_hqc) == hqc.HQC_DK_LEN == 32
    assert len(pk_hqc) == hqc.HQC_PK_LEN == 2241
    assert pk_hqc[hqc.HQC_PK_PAD_OFFSET] & hqc.HQC_PAD_MASK == 0

    # Match HQC v5.1.0 internal domain derivation: seed_pke = SHAKE256(seed || 0x10, 32),
    # I(seed_pke) = SHA3-512(seed_pke || 0x02) -> seed_dk (32 B) || seed_ek (32 B) == pk_hqc[:32].
    seed_pke = hashlib.shake_256(acct.dk_hqc + bytes([hqc.PARAM_K])).digest(hqc.SEED_BYTES)
    seed_i = hashlib.sha3_512(seed_pke + bytes([hqc.I_FCT_DOMAIN])).digest()
    assert pk_hqc[: hqc.SEED_BYTES] == seed_i[32:64]

    # Matches derive_combined_keypair and viewing-key derivation byte for byte.
    kp = kem.derive_combined_keypair(acct)
    ivk_kp = viewing.IncomingViewingKey.from_account(acct).derive_keypair()
    fvk_kp = viewing.FullViewingKey.from_account(acct).derive_keypair()
    assert kp.pk_hqc == pk_hqc and kp.dk_hqc == dk_hqc
    assert ivk_kp.pk_hqc == pk_hqc and fvk_kp.pk_hqc == pk_hqc

    # EncapsDerand + Decaps round-trip through the adapter.
    eseed = bytes.fromhex("5a" * 32)
    ss_enc, ct = hqc.encaps_derand(pk_hqc, eseed)
    assert hqc.decaps(dk_hqc, ct) == ss_enc
    # Reject invalid seeds.
    expect_error(lambda: hqc.keygen_derand(bytes(32)), "zero seed in KeyGenDerand")
    expect_error(lambda: hqc.keygen_derand(b"\x01" * 31), "31-byte seed in KeyGenDerand")
    expect_error(lambda: hqc.keygen_derand(b"\x01" * 33), "33-byte seed in KeyGenDerand")


def test_hqc_parity_anonymity() -> None:
    # H1: w_r and w_e must be even, and parity(u) must be constant (0) across real keys
    # whose public polynomials `h` have both parity 0 and parity 1.
    assert hqc.PARAM_OMEGA_R % 2 == 0 and hqc.PARAM_OMEGA_E % 2 == 0

    keys_h0: list[bytes] = []
    keys_h1: list[bytes] = []
    nonce = 0
    while len(keys_h0) < 4 or len(keys_h1) < 4:
        seed = hashlib.sha256(b"hqc-parity-key-" + nonce.to_bytes(4, "big")).digest()
        nonce += 1
        pk, _ = hqc.keygen_derand(seed)
        h_parity = hqc.expand_public_h(pk).bit_count() & 1
        if h_parity == 0 and len(keys_h0) < 4:
            keys_h0.append(pk)
        elif h_parity == 1 and len(keys_h1) < 4:
            keys_h1.append(pk)

    assert len(keys_h0) == 4 and len(keys_h1) == 4

    v_parities: set[int] = set()
    for group_idx, pk_list in enumerate((keys_h0, keys_h1)):
        for k_idx, pk in enumerate(pk_list):
            for e_idx in range(3):
                eseed = hashlib.sha256(
                    f"hqc-parity-enc-{group_idx}-{k_idx}-{e_idx}".encode("ascii")
                ).digest()
                _, ct = hqc.encaps_derand(pk, eseed)
                u_bytes = ct[: hqc.VEC_N_SIZE_BYTES]
                v_bytes = ct[hqc.VEC_N_SIZE_BYTES : hqc.VEC_N_SIZE_BYTES + hqc.VEC_N1N2_SIZE_BYTES]
                assert hqc.poly_parity(u_bytes) == 0, (
                    f"parity(u) leaked bit for group={group_idx} key={k_idx} enc={e_idx}"
                )
                v_parities.add(hqc.poly_parity(v_bytes))

    # Truncation of 5 bits destroys global parity of v, so both parities appear across samples.
    assert v_parities == {0, 1}, "expected truncated v parity to take both 0 and 1"


def test_registry_entry_roundtrips_and_rejections() -> None:
    acct = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    kp = kem.derive_combined_keypair(acct)
    entry = kp.registry_entry(acct.receiver)

    raw = entry.to_bytes()
    assert len(raw) == kem.REGISTRY_ENTRY_BYTES == 3489
    assert kem.RegistryEntry.from_bytes(raw) == entry

    recv_felts, pk_felts = entry.to_felts()
    assert len(recv_felts) == 2
    assert len(pk_felts) == kem.REGISTRY_PK_FELTS == 112
    assert kem.RegistryEntry.from_felts(recv_felts, pk_felts) == entry

    flat = entry.to_flat_felts()
    assert len(flat) == kem.REGISTRY_ENTRY_FELTS == 114
    assert kem.RegistryEntry.from_flat_felts(flat) == entry

    # Negative checks.
    expect_error(lambda: kem.RegistryEntry(bytes(32), entry.pk_xwing, entry.pk_hqc), "zero receiver")
    expect_error(lambda: kem.RegistryEntry.from_bytes(raw[:-1]), "short registry entry")
    expect_error(lambda: kem.RegistryEntry.from_flat_felts(flat[:-1]), "short flat felts")
    bad_pk_felts = list(pk_felts)
    bad_pk_felts[0] = 1 << 248
    expect_error(lambda: kem.RegistryEntry.from_felts(recv_felts, bad_pk_felts), "pk felt >= 2^248")
    bad_last_pk = list(pk_felts)
    bad_last_pk[-1] = 1 << 128
    expect_error(lambda: kem.RegistryEntry.from_felts(recv_felts, bad_last_pk), "last pk felt >= 2^128")
    bad_hqc_pk = bytearray(entry.pk_hqc)
    bad_hqc_pk[hqc.HQC_PK_PAD_OFFSET] |= 0x80
    expect_error(lambda: kem.RegistryEntry(entry.receiver, entry.pk_xwing, bytes(bad_hqc_pk)), "pk_hqc pad bit")
    bad_mlkem_pk = bytearray(entry.pk_xwing)
    bad_mlkem_pk[0] = 0xFF
    bad_mlkem_pk[1] |= 0x0F
    expect_error(lambda: kem.RegistryEntry(entry.receiver, bytes(bad_mlkem_pk), entry.pk_hqc), "pk_M coeff >= q")
    bad_x_pk = entry.pk_xwing[: mlkem768.EK_LEN] + bytes(32)
    expect_error(lambda: kem.RegistryEntry(entry.receiver, bad_x_pk, entry.pk_hqc), "low-order pk_X")


def test_combiner_properties() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    eseed_x, eseed_h = alice.contact_encaps_seeds(
        SAMPLE_ADDR_B, bob.receiver, bob_kp.pk_xwing, bob_kp.pk_hqc
    )
    ss_x, ct_x = xwing.encapsulate_derand(bob_kp.pk_xwing, eseed_x)
    ss_h, ct_h = hqc.encaps_derand(bob_kp.pk_hqc, eseed_h)
    pk_x, pk_h = bob_kp.pk_xwing, bob_kp.pk_hqc

    ss_comb = kem.combine_shared_secrets(ss_x, ss_h, ct_x, ct_h, pk_x, pk_h)
    assert len(ss_comb) == 32 and ss_comb != bytes(32)

    # OR-combiner property: zeroing either component secret still succeeds and depends on the other.
    ss_h_only_1 = kem.combine_shared_secrets(bytes(32), ss_h, ct_x, ct_h, pk_x, pk_h)
    ss_h_only_2 = kem.combine_shared_secrets(
        bytes(32), bytes([ss_h[0] ^ 1]) + ss_h[1:], ct_x, ct_h, pk_x, pk_h
    )
    assert ss_h_only_1 != bytes(32) and ss_h_only_1 != ss_h_only_2

    ss_x_only_1 = kem.combine_shared_secrets(ss_x, bytes(32), ct_x, ct_h, pk_x, pk_h)
    ss_x_only_2 = kem.combine_shared_secrets(
        bytes([ss_x[0] ^ 1]) + ss_x[1:], bytes(32), ct_x, ct_h, pk_x, pk_h
    )
    assert ss_x_only_1 != bytes(32) and ss_x_only_1 != ss_x_only_2

    # 1-bit flip in every single input (ss, ct, pk for both KEMs) must change ss_combined.
    def flip0(b: bytes) -> bytes:
        return bytes([b[0] ^ 1]) + b[1:]

    for args in (
        (flip0(ss_x), ss_h, ct_x, ct_h, pk_x, pk_h),
        (ss_x, flip0(ss_h), ct_x, ct_h, pk_x, pk_h),
        (ss_x, ss_h, flip0(ct_x), ct_h, pk_x, pk_h),
        (ss_x, ss_h, ct_x, flip0(ct_h), pk_x, pk_h),
        (ss_x, ss_h, ct_x, ct_h, flip0(pk_x), pk_h),
        (ss_x, ss_h, ct_x, ct_h, pk_x, flip0(pk_h)),
    ):
        assert kem.combine_shared_secrets(*args) != ss_comb

    # Length rejections.
    expect_error(lambda: kem.combine_shared_secrets(ss_x[:-1], ss_h, ct_x, ct_h, pk_x, pk_h), "short ss_x")
    expect_error(lambda: kem.combine_shared_secrets(ss_x, ss_h[:-1], ct_x, ct_h, pk_x, pk_h), "short ss_h")
    expect_error(lambda: kem.combine_shared_secrets(ss_x, ss_h, ct_x[:-1], ct_h, pk_x, pk_h), "short ct_x")
    expect_error(lambda: kem.combine_shared_secrets(ss_x, ss_h, ct_x, ct_h[:-1], pk_x, pk_h), "short ct_h")
    expect_error(lambda: kem.combine_shared_secrets(ss_x, ss_h, ct_x, ct_h, pk_x[:-1], pk_h), "short pk_x")
    expect_error(lambda: kem.combine_shared_secrets(ss_x, ss_h, ct_x, ct_h, pk_x, pk_h[:-1]), "short pk_h")


def test_contact_record_roundtrip_and_recovery() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    alice_kp = kem.derive_combined_keypair(alice)
    bob_kp = kem.derive_combined_keypair(bob)

    registry = {
        SAMPLE_ADDR_A: alice_kp.registry_entry(alice.receiver),
        SAMPLE_ADDR_B: bob_kp.registry_entry(bob.receiver),
    }

    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, registry[SAMPLE_ADDR_B])
    raw = opened.record.to_bytes()
    words = opened.record.to_felts()
    assert len(opened.record.payer_hint) == kem.PAYER_HINT_LEN == 112
    assert len(raw) == kem.CONTACT_RECORD_BYTES == 5681
    assert len(words) == kem.CONTACT_RECORD_FELTS == 184
    assert kem.ContactRecord.from_felts(words) == opened.record

    # A second device of Alice produces the exact same contact record and keys.
    alice_dev2 = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    opened_dev2 = kem._open_contact_unverified(alice_dev2, SAMPLE_ADDR_B, registry[SAMPLE_ADDR_B])
    assert opened_dev2 == opened

    # Bob detects the contact record from the 184 felts alone and derives matching keys.
    detected = kem.detect_contact_record(
        SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, words
    )
    assert detected is not None
    assert detected.contact_id == opened.contact_id
    assert detected.ss_combined == opened.ss_combined
    assert detected.k_enc == opened.k_enc
    assert detected.k_tag == opened.k_tag
    assert detected.k_check == opened.k_check

    # Alice's fresh device recovers the contact from root + 184 felts with ZERO registry lookups (M2).
    recovered = kem.recover_payer_contact(alice_dev2, words)
    assert recovered == opened

    # Directionality: Bob -> Alice is a separate contact with identical length and felt count.
    opened_ba = kem._open_contact_unverified(bob, SAMPLE_ADDR_A, registry[SAMPLE_ADDR_A])
    assert len(opened_ba.record.to_bytes()) == len(raw)
    assert len(opened_ba.record.to_felts()) == len(words)
    assert opened_ba.contact_id != opened.contact_id
    assert opened_ba.k_enc != opened.k_enc and opened_ba.k_tag != opened.k_tag
    detected_a = kem.detect_contact_record(
        SN_SEPOLIA, SAMPLE_POOL, alice.receiver, alice_kp, opened_ba.record.to_felts()
    )
    assert detected_a is not None and detected_a.k_enc == opened_ba.k_enc


def test_contact_record_negative_cases() -> None:
    root_c = bytes.fromhex("303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f")
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    carol = keys.WalletRoot(root_c).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    carol_kp = kem.derive_combined_keypair(carol)

    bob_entry = bob_kp.registry_entry(bob.receiver)
    registry = {SAMPLE_ADDR_B: bob_entry}
    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_entry)
    raw = opened.record.to_bytes()
    words = opened.record.to_felts()

    # Wrong recipient and wrong payer return None.
    assert kem.detect_contact_record(SN_SEPOLIA, SAMPLE_POOL, carol.receiver, carol_kp, words) is None
    assert kem.recover_payer_contact(carol, words) is None

    # Cross-chain and cross-pool replay must fail for both recipient and payer.
    assert kem.detect_contact_record(SN_MAIN, SAMPLE_POOL, bob.receiver, bob_kp, words) is None
    assert kem.detect_contact_record(SN_SEPOLIA, SAMPLE_POOL_2, bob.receiver, bob_kp, words) is None
    alice_main = keys.WalletRoot(ROOT_A).account(SN_MAIN, SAMPLE_POOL, 0)
    assert kem.recover_payer_contact(alice_main, words) is None

    # Tampering any region (ct_M, ct_X, ct_hqc, payer_hint, check_value) fails both sides.
    for offset in (0, 1088, 1120, 3000, 5553, 5665, 5680):
        mut = bytearray(raw)
        mut[offset] ^= 0x01
        mut_words = encoding.bytes_to_felts(bytes(mut))
        assert kem.detect_contact_record(
            SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, mut_words
        ) is None, f"recipient accepted tamper at offset {offset}"
        assert kem.recover_payer_contact(
            alice, mut_words
        ) is None, f"payer accepted tamper at offset {offset}"

    # Section 5.6 step 3: validly authenticated payer_hint with out-of-range recipient_address,
    # zero receiver, zero ss_combined, or check_value mismatch must be rejected cleanly.
    nonce = kem._payer_hint_nonce(opened.record.ct_xwing, opened.record.ct_hqc)
    ad = kem._payer_hint_ad(SN_SEPOLIA, SAMPLE_POOL, opened.record.ct_xwing, opened.record.ct_hqc)
    for label, bad_pt in (
        ("address == 0", bytes(32) + bob.receiver + opened.ss_combined),
        ("address == 2^251", (1 << 251).to_bytes(32, "big") + bob.receiver + opened.ss_combined),
        ("address == STARK_PRIME", encoding.STARK_PRIME.to_bytes(32, "big") + bob.receiver + opened.ss_combined),
        ("zero receiver", encoding.felt32_be(SAMPLE_ADDR_B) + bytes(32) + opened.ss_combined),
        ("zero ss_combined", encoding.felt32_be(SAMPLE_ADDR_B) + bob.receiver + bytes(32)),
    ):
        forged_hint = aead.encrypt(alice.k_payer_hint, nonce, bad_pt, ad)
        assert (
            kem.decrypt_payer_hint(
                alice.k_payer_hint,
                SN_SEPOLIA,
                SAMPLE_POOL,
                opened.record.ct_xwing,
                opened.record.ct_hqc,
                forged_hint,
            )
            is None
        ), f"decrypt_payer_hint accepted {label}"
        forged_check = kem.compute_contact_check_value(
            opened.k_check, opened.record.ct_xwing, opened.record.ct_hqc, forged_hint
        )
        forged_rec = kem.ContactRecord(
            ct_xwing=opened.record.ct_xwing,
            ct_hqc=opened.record.ct_hqc,
            payer_hint=forged_hint,
            check_value=forged_check,
        )
        assert kem.recover_payer_contact(alice, forged_rec.to_felts()) is None, (
            f"recover_payer_contact accepted {label}"
        )

    # Syntactically valid forged hint whose ss_combined mismatches check_value must fail step 5.
    bad_ss = bytes([opened.ss_combined[0] ^ 1]) + opened.ss_combined[1:]
    mismatched_hint = kem.compute_payer_hint(
        alice.k_payer_hint,
        SN_SEPOLIA,
        SAMPLE_POOL,
        SAMPLE_ADDR_B,
        bob.receiver,
        bad_ss,
        opened.record.ct_xwing,
        opened.record.ct_hqc,
    )
    mismatched_rec = kem.ContactRecord(
        ct_xwing=opened.record.ct_xwing,
        ct_hqc=opened.record.ct_hqc,
        payer_hint=mismatched_hint,
        check_value=opened.record.check_value,
    )
    assert kem.recover_payer_contact(alice, mismatched_rec.to_felts()) is None

    # Rogue registry entry: Mallory copies Bob's KEM public keys with Mallory's receiver.
    rogue_addr = 0x0555555555555555555555555555555555555555555555555555555555555555
    rogue_entry = kem.RegistryEntry(receiver=carol.receiver, pk_xwing=bob_kp.pk_xwing, pk_hqc=bob_kp.pk_hqc)
    opened_rogue = kem._open_contact_unverified(alice, rogue_addr, rogue_entry)
    # Bob must reject the contact record because `contact_ctx` binds `receiver`.
    assert kem.detect_contact_record(
        SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, opened_rogue.record.to_felts()
    ) is None

    # Malformed felt encodings (wrong length, word >= 2^248, final 8-byte word >= 2^64).
    expect_error(lambda: kem.ContactRecord.from_felts(words[:-1]), "183 felts")
    expect_error(lambda: kem.ContactRecord.from_felts(words + [0]), "185 felts")
    bad_w0 = list(words)
    bad_w0[0] = 1 << 248
    expect_error(lambda: kem.ContactRecord.from_felts(bad_w0), "word 0 >= 2^248")
    assert kem.detect_contact_record(SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, bad_w0) is None
    assert kem.recover_payer_contact(alice, bad_w0) is None

    bad_last = list(words)
    bad_last[-1] = 1 << 64
    expect_error(lambda: kem.ContactRecord.from_felts(bad_last), "last word >= 2^64")
    assert kem.detect_contact_record(SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, bad_last) is None

    # Non-canonical ct_X (bit 255 set) and ct_hqc unused padding bits must be rejected.
    bad_ctx_bit255 = bytearray(raw)
    bad_ctx_bit255[1119] |= 0x80
    expect_error(lambda: kem.ContactRecord.from_bytes(bytes(bad_ctx_bit255)), "ct_X bit 255 set")
    assert kem.detect_contact_record(
        SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, encoding.bytes_to_felts(bytes(bad_ctx_bit255))
    ) is None

    bad_ct_hqc_pad = bytearray(raw)
    bad_ct_hqc_pad[keys.XWING_CT_LEN + hqc.HQC_CT_PAD_OFFSET] |= 0x80
    expect_error(lambda: kem.ContactRecord.from_bytes(bytes(bad_ct_hqc_pad)), "ct_hqc pad bit")
    assert kem.detect_contact_record(
        SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, encoding.bytes_to_felts(bytes(bad_ct_hqc_pad))
    ) is None


def test_poseidon_and_delivery_digest() -> None:
    # Exact Cairo corelib docstring vector for `poseidon_hash_span([1, 2])`.
    assert (
        poseidon.poseidon_hash_span([1, 2])
        == 0x0371CB6995EA5E7EFFCD2E174DE264B5B407027A75A231A70C2C8D196107F0E7
    )

    # Asset IDs match Pool V4 conventions.
    assert poseidon.asset_id(20, SAMPLE_TOKEN) == SAMPLE_TOKEN
    a721 = poseidon.asset_id(721, SAMPLE_TOKEN, (2, 0))
    a1155 = poseidon.asset_id(1155, SAMPLE_TOKEN, (2, 0))
    assert 0 < a721 < encoding.ADDRESS_BOUND
    assert 0 < a1155 < encoding.ADDRESS_BOUND
    assert a721 != a1155
    expect_error(lambda: poseidon.asset_id(99, SAMPLE_TOKEN), "unknown token standard")

    # Delivery digest matches `Poseidon('CTRL_DELIVERY_V1', 310, words[0..10])`.
    raw = bytes((i * 29 + 5) & 0xFF for i in range(notes.NOTE_BYTES))
    words = encoding.bytes_to_felts(raw)
    assert len(words) == notes.PAYLOAD_LENGTH == 10
    expected = poseidon.poseidon_hash_span([poseidon.DELIVERY_TAG, notes.NOTE_BYTES, *words])
    assert notes.delivery_digest(words) == expected

    # Delivery digest rejects wrong felt count or word >= 2^248.
    expect_error(lambda: notes.delivery_digest(words[:-1]), "9 felts")
    expect_error(lambda: notes.delivery_digest(words + [0]), "11 felts")
    bad = list(words)
    bad[3] = 1 << 248
    expect_error(lambda: notes.delivery_digest(bad), "word >= 2^248")


def test_note_tag_prf_and_counters() -> None:
    k1 = bytes.fromhex("11" * 32)
    k2 = bytes.fromhex("22" * 32)
    t0 = notes.note_tag(k1, 0)
    t1 = notes.note_tag(k1, 1)
    t_max = notes.note_tag(k1, (1 << 64) - 1)
    assert len(t0) == notes.NOTE_TAG_LEN == 16
    assert len({t0, t1, t_max, notes.note_tag(k2, 0)}) == 4
    assert notes.note_tag(k1, 0) == t0

    # Independent cross-check against raw HMAC-SHA256.
    expected_t0 = hmac.new(k1, b"templar/note-tag/v1\x00" + (0).to_bytes(8, "big"), hashlib.sha256).digest()[:16]
    assert t0 == expected_t0

    # Rejections.
    expect_error(lambda: notes.note_tag(bytes(32), 0), "zero k_tag")
    expect_error(lambda: notes.note_tag(k1[:-1], 0), "short k_tag")
    expect_error(lambda: notes.note_tag(k1, -1), "negative counter")
    expect_error(lambda: notes.note_tag(k1, 1 << 64), "counter 2^64")
    expect_error(lambda: notes.note_tag(k1, False), "bool counter")


def test_note_plaintext_roundtrip_and_rejections() -> None:
    recv = bytes.fromhex("aa" * 32)
    rho = bytes.fromhex("bb" * 32)

    pt_ord = notes.make_ordinary_plaintext(SAMPLE_TOKEN, recv, rho, 123456789)
    raw_ord = pt_ord.to_bytes()
    assert len(raw_ord) == notes.NOTE_PLAINTEXT_BYTES == 254
    assert raw_ord[0] == notes.NOTE_VERSION
    assert raw_ord[1] == notes.NOTE_TYPE_ORDINARY
    assert raw_ord[114:] == bytes(140)
    assert notes.NotePlaintext.from_bytes(raw_ord) == pt_ord

    pt_open = notes.make_open_destination_plaintext(SAMPLE_TOKEN, recv, rho)
    raw_open = pt_open.to_bytes()
    assert len(raw_open) == 254
    assert raw_open[1] == notes.NOTE_TYPE_OPEN_DESTINATION
    assert raw_open[98:114] == bytes(16)
    assert raw_open[114:] == bytes(140)
    assert notes.NotePlaintext.from_bytes(raw_open) == pt_open

    # Rejections on malformed plaintexts.
    expect_error(lambda: notes.NotePlaintext.from_bytes(raw_ord[:-1]), "253-byte plaintext")
    expect_error(lambda: notes.NotePlaintext.from_bytes(raw_ord + b"\x00"), "255-byte plaintext")

    for bad_ver in (0x00, 0x02):
        b = bytearray(raw_ord)
        b[0] = bad_ver
        expect_error(lambda x=bytes(b): notes.NotePlaintext.from_bytes(x), f"version {bad_ver}")

    for bad_type in (0x00, notes.NOTE_TYPE_POLICY_RESERVED, notes.NOTE_TYPE_POLICY_SPLIT_RESERVED, 0xFF):
        b = bytearray(raw_ord)
        b[1] = bad_type
        expect_error(lambda x=bytes(b): notes.NotePlaintext.from_bytes(x), f"note_type {bad_type:#x}")

    # Decided 2026-12-11 (ADR-0030): version 1 accepts and ignores the 140-byte extension region,
    # so a later memo reaches older wallets. The note's meaning and commitment don't change.
    for ext_off in (114, 180, 253):
        b = bytearray(raw_ord)
        b[ext_off] = 0x01
        got = notes.NotePlaintext.from_bytes(bytes(b))
        assert got.to_bytes() == bytes(b)
        assert (got.asset, got.receiver, got.rho, got.amount) == (
            pt_ord.asset, pt_ord.receiver, pt_ord.rho, pt_ord.amount
        )
        assert got.commitment(SN_SEPOLIA, SAMPLE_POOL) == pt_ord.commitment(SN_SEPOLIA, SAMPLE_POOL)
    expect_error(
        lambda: notes.NotePlaintext(
            pt_ord.note_type, pt_ord.asset, pt_ord.receiver, pt_ord.rho, pt_ord.amount, bytes(139)
        ),
        "extension of 139 bytes",
    )

    # Zero asset, asset >= 2^251, zero receiver, zero rho.
    b = bytearray(raw_ord)
    b[2:34] = bytes(32)
    expect_error(lambda: notes.NotePlaintext.from_bytes(bytes(b)), "zero asset")
    b = bytearray(raw_ord)
    b[2] = 0x08
    expect_error(lambda: notes.NotePlaintext.from_bytes(bytes(b)), "asset >= 2^251")
    b = bytearray(raw_ord)
    b[34:66] = bytes(32)
    expect_error(lambda: notes.NotePlaintext.from_bytes(bytes(b)), "zero receiver")
    b = bytearray(raw_ord)
    b[66:98] = bytes(32)
    expect_error(lambda: notes.NotePlaintext.from_bytes(bytes(b)), "zero rho")

    # Ordinary with amount 0, and open destination with nonzero amount.
    b = bytearray(raw_ord)
    b[98:114] = bytes(16)
    expect_error(lambda: notes.NotePlaintext.from_bytes(bytes(b)), "ordinary amount 0")
    b = bytearray(raw_open)
    b[113] = 1
    expect_error(lambda: notes.NotePlaintext.from_bytes(bytes(b)), "open destination amount != 0")


def test_note_aead_roundtrip_and_negative_cases() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    bob_entry = bob_kp.registry_entry(bob.receiver)

    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_entry)
    detected = kem.detect_contact_record(
        SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, opened.record.to_felts()
    )
    assert detected is not None

    rho = bytes.fromhex("77" * 32)
    nonce = bytes.fromhex("88" * 24)
    pt = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, rho, 5000)
    enc = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt, nonce=nonce)

    raw = enc.to_bytes()
    words = enc.to_felts()
    assert len(raw) == notes.NOTE_BYTES == 310
    assert len(words) == notes.PAYLOAD_LENGTH == 10
    assert enc.delivery_digest() != 0
    assert notes.EncryptedNote.from_felts(words) == enc

    # Bob decrypts and verifies commitment.
    dec = notes.decrypt_note(detected.k_enc, SN_SEPOLIA, SAMPLE_POOL, 0, notes.EncryptedNote.from_felts(words))
    assert dec == pt
    assert dec is not None
    assert dec.commitment(SN_SEPOLIA, SAMPLE_POOL) == blake.note(
        SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, 5000, blake.inner(bob.receiver, rho)
    )

    # Negative: wrong key, wrong counter, wrong chain, wrong pool.
    wrong_key = bytes([detected.k_enc[0] ^ 1]) + detected.k_enc[1:]
    assert notes.decrypt_note(wrong_key, SN_SEPOLIA, SAMPLE_POOL, 0, enc) is None
    assert notes.decrypt_note(detected.k_enc, SN_SEPOLIA, SAMPLE_POOL, 1, enc) is None
    assert notes.decrypt_note(detected.k_enc, SN_MAIN, SAMPLE_POOL, 0, enc) is None
    assert notes.decrypt_note(detected.k_enc, SN_SEPOLIA, SAMPLE_POOL_2, 0, enc) is None

    # Negative: tampered tag, nonce, ciphertext body, or Poly1305 tag.
    for offset in (0, 15, 16, 39, 40, 150, 232, 247):
        mut = bytearray(raw)
        mut[offset] ^= 0x01
        mut_enc = notes.EncryptedNote.from_bytes(bytes(mut))
        assert notes.decrypt_note(detected.k_enc, SN_SEPOLIA, SAMPLE_POOL, 0, mut_enc) is None, (
            f"tamper at offset {offset} accepted"
        )

    # Negative: hostile inner plaintext validly authenticated under k_enc, with a reserved note type.
    bad_ad = notes.note_aad(SN_SEPOLIA, SAMPLE_POOL, 0, enc.tag)
    bad_pt = bytearray(pt.to_bytes())
    bad_pt[1] = notes.NOTE_TYPE_POLICY_RESERVED
    hostile_ct = aead.encrypt(opened.k_enc, nonce, bytes(bad_pt), bad_ad)
    hostile_enc = notes.EncryptedNote(tag=enc.tag, nonce=nonce, aead_ct=hostile_ct)
    assert notes.decrypt_note(detected.k_enc, SN_SEPOLIA, SAMPLE_POOL, 0, hostile_enc) is None

    # Positive: authenticated bytes in the extension region decrypt and keep the note's meaning
    # (ADR-0030: version 1 accepts and ignores them).
    ext_pt = bytearray(pt.to_bytes())
    ext_pt[150] = 0xFF
    ext_ct = aead.encrypt(opened.k_enc, nonce, bytes(ext_pt), bad_ad)
    ext_enc = notes.EncryptedNote(tag=enc.tag, nonce=nonce, aead_ct=ext_ct)
    got = notes.decrypt_note(detected.k_enc, SN_SEPOLIA, SAMPLE_POOL, 0, ext_enc)
    assert got is not None
    assert got.commitment(SN_SEPOLIA, SAMPLE_POOL) == pt.commitment(SN_SEPOLIA, SAMPLE_POOL)

    # Negative: malformed felt counts and word bounds.
    expect_error(lambda: notes.EncryptedNote.from_felts(words[:-1]), "9 felts")
    expect_error(lambda: notes.EncryptedNote.from_felts(words + [0]), "11 felts")
    bad_words = list(words)
    bad_words[9] = 1 << 248
    expect_error(lambda: notes.EncryptedNote.from_felts(bad_words), "word 9 >= 2^248")


def test_change_dummy_and_indistinguishability() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_kp.registry_entry(bob.receiver))

    # Change note uses (k_change_enc, k_change_tag) without any contact record.
    rho_c1 = bytes.fromhex("31" * 32)
    rho_c2 = bytes.fromhex("32" * 32)
    pt_c1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, rho_c1, 750)
    pt_c2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, rho_c2, 250)

    # Two devices of Alice reuse change counter 0 concurrently with fresh random nonces.
    chg1 = notes.encrypt_note(alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_c1)
    chg2 = notes.encrypt_note(alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_c2)
    assert chg1.tag == chg2.tag
    assert chg1.nonce != chg2.nonce
    assert chg1.aead_ct != chg2.aead_ct
    assert notes.decrypt_note(alice.k_change_enc, SN_SEPOLIA, SAMPLE_POOL, 0, chg1) == pt_c1
    assert notes.decrypt_note(alice.k_change_enc, SN_SEPOLIA, SAMPLE_POOL, 0, chg2) == pt_c2
    # Contact key cannot decrypt change note.
    assert notes.decrypt_note(opened.k_enc, SN_SEPOLIA, SAMPLE_POOL, 0, chg1) is None

    # Dummy output.
    dummy = notes.create_dummy_output(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN)
    assert dummy.commitment == blake.note(
        SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, 0, blake.inner(dummy.receiver, dummy.rho)
    )
    assert notes.decrypt_note(alice.k_change_enc, SN_SEPOLIA, SAMPLE_POOL, 0, dummy.encrypted) is None
    assert notes.decrypt_note(opened.k_enc, SN_SEPOLIA, SAMPLE_POOL, 0, dummy.encrypted) is None

    # Contact note and open-note destination for size indistinguishability check.
    contact_note = notes.encrypt_note(
        opened.k_enc,
        opened.k_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        0,
        notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("41" * 32), 100),
    )
    _, open_note = notes.build_open_destination_payload(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        1,
        SAMPLE_TOKEN,
        alice.receiver,
        bytes.fromhex("42" * 32),
    )

    for obj in (contact_note, chg1, open_note, dummy.encrypted):
        assert len(obj.to_bytes()) == notes.NOTE_BYTES == 310
        words = obj.to_felts()
        assert len(words) == notes.PAYLOAD_LENGTH == 10
        assert all(0 <= w < encoding.WORD_BOUND for w in words)
        assert obj.delivery_digest() != 0


def test_open_note_destination_roundtrip_and_rejections() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    rho = bytes.fromhex("91" * 32)
    inner, enc = notes.build_open_destination_payload(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        3,
        SAMPLE_TOKEN,
        alice.receiver,
        rho,
        nonce=bytes.fromhex("92" * 24),
    )
    assert inner == blake.inner(alice.receiver, rho)

    # Pool settles the swap for 42_000 units at leaf index 17.
    settled_amount = 42_000
    leaf_index = 17
    pool_cm = blake.note(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, settled_amount, inner)
    funded = {
        leaf_index: notes.OpenNoteFundedEvent(
            note_id=1, index=leaf_index, token=SAMPLE_TOKEN, amount=settled_amount
        )
    }

    dec = notes.decrypt_note(alice.k_change_enc, SN_SEPOLIA, SAMPLE_POOL, 3, enc)
    assert dec is not None
    assert dec.note_type == notes.NOTE_TYPE_OPEN_DESTINATION
    assert dec.amount == 0

    resolved = notes.open_destination_amount_and_commitment(
        SN_SEPOLIA, SAMPLE_POOL, leaf_index, dec, funded
    )
    assert resolved == (settled_amount, pool_cm)

    # Negative open-note checks.
    assert notes.open_destination_amount_and_commitment(SN_SEPOLIA, SAMPLE_POOL, leaf_index, dec, {}) is None
    assert notes.open_destination_amount_and_commitment(SN_SEPOLIA, SAMPLE_POOL, leaf_index + 1, dec, funded) is None
    bad_token = {
        leaf_index: notes.OpenNoteFundedEvent(
            note_id=1, index=leaf_index, token=SAMPLE_TOKEN + 1, amount=settled_amount
        )
    }
    assert notes.open_destination_amount_and_commitment(SN_SEPOLIA, SAMPLE_POOL, leaf_index, dec, bad_token) is None
    zero_amt = {
        leaf_index: notes.OpenNoteFundedEvent(note_id=1, index=leaf_index, token=SAMPLE_TOKEN, amount=0)
    }
    assert notes.open_destination_amount_and_commitment(SN_SEPOLIA, SAMPLE_POOL, leaf_index, dec, zero_amt) is None
    wrong_amt = {
        leaf_index: notes.OpenNoteFundedEvent(
            note_id=1, index=leaf_index, token=SAMPLE_TOKEN, amount=settled_amount + 1
        )
    }
    bad_res = notes.open_destination_amount_and_commitment(SN_SEPOLIA, SAMPLE_POOL, leaf_index, dec, wrong_amt)
    assert bad_res is not None and bad_res[1] != pool_cm

    # Third-party open-note destination delivered over a contact channel.
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_kp.registry_entry(bob.receiver))
    detected = kem.detect_contact_record(
        SN_SEPOLIA, SAMPLE_POOL, bob.receiver, bob_kp, opened.record.to_felts()
    )
    assert detected is not None
    rho_b = bytes.fromhex("93" * 32)
    inner_b, enc_b = notes.build_open_destination_payload(
        opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, SAMPLE_TOKEN, bob.receiver, rho_b
    )
    dec_b = notes.decrypt_note(detected.k_enc, SN_SEPOLIA, SAMPLE_POOL, 0, enc_b)
    assert dec_b is not None and dec_b.receiver == bob.receiver
    funded_b = {20: notes.OpenNoteFundedEvent(note_id=2, index=20, token=SAMPLE_TOKEN, amount=999)}
    res_b = notes.open_destination_amount_and_commitment(SN_SEPOLIA, SAMPLE_POOL, 20, dec_b, funded_b)
    assert res_b == (999, blake.note(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN, 999, inner_b))


def test_output_value_disclosure() -> None:
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    pt = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("77" * 32), 600)
    cm = pt.commitment(SN_SEPOLIA, SAMPLE_POOL)
    sent = recovery.SentNote(
        leaf_index=2, account_index=0, recipient_address=SAMPLE_ADDR_B, contact_id=b"c" * 32,
        counter=0, note_type=pt.note_type, commitment=cm, asset=pt.asset, amount=pt.amount,
        receiver=pt.receiver, rho=pt.rho,
    )
    # Model an independently authenticated leaf. Delivery data plays no part in this check.
    event = recovery.NotePublishedEvent(index=2, commitment=cm, digest=1, words=())
    value = disclosure.OutputValue.from_note(SN_SEPOLIA, SAMPLE_POOL, sent)
    assert asdict(value) == {
        "chain": SN_SEPOLIA, "pool": SAMPLE_POOL, "leaf_index": 2,
        "asset": SAMPLE_TOKEN, "amount": 600, "inner": pt.inner(),
    }

    def verify(claim=value, chain=SN_SEPOLIA, pool=SAMPLE_POOL, leaf=event):
        claim.verify(chain=chain, pool=pool, event=leaf)

    verify()
    expect_error(lambda: verify(chain=SN_MAIN), "wrong chain")
    expect_error(lambda: verify(pool=SAMPLE_POOL_2), "wrong pool")
    expect_error(lambda: verify(leaf=replace(event, index=3)), "same commitment elsewhere")
    expect_error(lambda: verify(leaf=replace(event, index=True)), "invalid event position")
    for bad in (b"x" * 32, b"x" * 31, bytes(32)):
        expect_error(lambda: verify(leaf=replace(event, commitment=bad)), "wrong commitment")
    for field, invalid in {
        "chain": [0, 1 << 251], "pool": [0, 1 << 251], "leaf_index": [-1, 1 << 32, True, 3],
        "asset": [0, 1 << 251, SAMPLE_TOKEN + 1], "amount": [0, 1 << 128, True, 601],
        "inner": [bytes(32), b"x" * 31, b"x" * 32, bytearray(pt.inner())],
    }.items():
        for bad in invalid:
            expect_error(lambda: verify(replace(value, **{field: bad})), f"bad disclosure {field}")
    for changed in (replace(sent, note_type=notes.NOTE_TYPE_OPEN_DESTINATION), replace(sent, amount=1)):
        expect_error(lambda: disclosure.OutputValue.from_note(SN_SEPOLIA, SAMPLE_POOL, changed), "bad export")


def test_viewing_keys_roundtrip_and_rejections() -> None:
    # F4Jumble invertibility and avalanche on valid lengths; rejection below 48 bytes.
    for length in (48, 128, 178, 242):
        msg = bytes((i * 41 + 7) & 0xFF for i in range(length))
        jumbled = viewing.f4jumble(msg)
        assert len(jumbled) == length and jumbled != msg
        assert viewing.f4jumble_inv(jumbled) == msg
        flipped = bytes([msg[0] ^ 1]) + msg[1:]
        j2 = viewing.f4jumble(flipped)
        assert j2[:16] != jumbled[:16] and j2[-16:] != jumbled[-16:]
    expect_error(lambda: viewing.f4jumble(bytes(47)), "f4jumble < 48 bytes")

    for chain, exp_ivk_len, exp_fvk_len, ivk_hrp, fvk_hrp in (
        (SN_MAIN, 302, 405, "templarivk", "templarfvk"),
        (SN_SEPOLIA, 305, 408, "templarivksep", "templarfvksep"),
    ):
        acct_a = keys.WalletRoot(ROOT_A).account(chain, SAMPLE_POOL, 0)
        kp_a = kem.derive_combined_keypair(acct_a)
        entry_a = kp_a.registry_entry(acct_a.receiver)

        ivk = viewing.IncomingViewingKey.from_account(acct_a)
        fvk = viewing.FullViewingKey.from_account(acct_a)
        s_ivk = ivk.encode()
        s_fvk = fvk.encode()
        assert s_ivk.startswith(ivk_hrp + "1") and len(s_ivk) == exp_ivk_len
        assert s_fvk.startswith(fvk_hrp + "1") and len(s_fvk) == exp_fvk_len

        # Lowercase and uppercase round-trip with registry authentication.
        assert viewing.IncomingViewingKey.import_key(s_ivk, chain, SAMPLE_POOL, entry_a) == ivk
        assert viewing.IncomingViewingKey.import_key(s_ivk.upper(), chain, SAMPLE_POOL, entry_a) == ivk
        assert viewing.FullViewingKey.import_key(s_fvk, chain, SAMPLE_POOL, entry_a) == fvk
        assert viewing.FullViewingKey.import_key(s_fvk.upper(), chain, SAMPLE_POOL, entry_a) == fvk

        # Cross-type rejection (SDK-M16).
        expect_error(lambda s=s_fvk: viewing.IncomingViewingKey.decode_unverified(s), "fvk as ivk")
        expect_error(lambda s=s_ivk: viewing.FullViewingKey.decode_unverified(s), "ivk as fvk")

    # Detailed negative checks on Sepolia viewing keys.
    acct_a = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    acct_b = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    entry_a = kem.derive_combined_keypair(acct_a).registry_entry(acct_a.receiver)
    entry_b = kem.derive_combined_keypair(acct_b).registry_entry(acct_b.receiver)
    ivk_a = viewing.IncomingViewingKey.from_account(acct_a)
    fvk_a = viewing.FullViewingKey.from_account(acct_a)
    s_ivk = ivk_a.encode()
    s_fvk = fvk_a.encode()

    # Self-consistent key for Alice must fail import against Bob's registry entry or wrong pool/chain.
    expect_error(lambda: viewing.IncomingViewingKey.import_key(s_ivk, SN_SEPOLIA, SAMPLE_POOL, entry_b), "ivk wrong entry")
    expect_error(lambda: viewing.FullViewingKey.import_key(s_fvk, SN_SEPOLIA, SAMPLE_POOL, entry_b), "fvk wrong entry")
    expect_error(lambda: viewing.IncomingViewingKey.import_key(s_ivk, SN_SEPOLIA, SAMPLE_POOL_2, entry_a), "ivk wrong pool")
    expect_error(lambda: viewing.FullViewingKey.import_key(s_fvk, SN_MAIN, SAMPLE_POOL, entry_a), "fvk wrong chain")

    # Mixed case, checksum tamper, and over-length string.
    mixed = "".join(c.upper() if i % 2 == 0 else c for i, c in enumerate(s_ivk))
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(mixed), "mixed case")
    bad_chk = s_ivk[:-10] + ("p" if s_ivk[-10] == "q" else "q") + s_ivk[-9:]
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(bad_chk), "checksum tamper")
    expect_error(lambda: viewing.bech32m_decode("templarivksep1" + "q" * 1020), "over 1023 chars")

    # Crafted raw payloads: bad version (0x01 legacy), bad type, HRP/chain mismatch, bad pad, wrong length, legacy Bech32.
    def pack_raw(hrp: str, payload: bytes, pad: bytes | None = None, const: int = viewing._BECH32M_CONST) -> str:
        hrp_b = hrp.encode("ascii")
        p = (hrp_b + bytes(16 - len(hrp_b))) if pad is None else pad
        j = viewing.f4jumble(payload + p)
        data5 = viewing._convert_bits(j, 8, 5, pad=True)
        pm = viewing._bech32_polymod(viewing._bech32_hrp_expand(hrp) + data5 + [0] * 6) ^ const
        chk = [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
        return hrp + "1" + "".join(viewing._BECH32_CHARSET[d] for d in data5 + chk)

    good_ivk_payload = (
        bytes([viewing.VIEWING_KEY_VERSION, viewing.KIND_INCOMING])
        + encoding.felt32_be(SN_SEPOLIA)
        + encoding.felt32_be(SAMPLE_POOL)
        + acct_a.receiver
        + acct_a.dk_xwing
        + acct_a.dk_hqc
    )
    assert viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", good_ivk_payload)) == ivk_a
    # Legacy Bech32 checksum constant = 1 must be rejected.
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", good_ivk_payload, const=1)), "legacy bech32")
    # Legacy version 0x01 rejected.
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", b"\x01" + good_ivk_payload[1:])), "version 0x01")
    # Type mismatch inside IVK HRP.
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", b"\x02\x03" + good_ivk_payload[2:])), "type mismatch")
    # HRP/chain mismatch (mainnet HRP wrapping Sepolia chain).
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivk", good_ivk_payload)), "hrp/chain mismatch")
    # Corrupted HRP padding block.
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", good_ivk_payload, pad=bytes(16))), "bad hrp pad")
    # Short/long payload.
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", good_ivk_payload[:-1])), "short ivk payload")
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", good_ivk_payload + b"\x00")), "long ivk payload")
    # Zero receiver / zero dk_xwing / zero dk_hqc.
    zero_recv = bytearray(good_ivk_payload)
    zero_recv[66:98] = bytes(32)
    expect_error(lambda: viewing.IncomingViewingKey.decode_unverified(pack_raw("templarivksep", bytes(zero_recv))), "zero receiver")


def test_receiving_tag_window_gap_and_duplicate_tags() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    bob_entry = bob_kp.registry_entry(bob.receiver)

    # Case 1: Note at counter 64 with 0..63 unused lies strictly outside TAG_WINDOW_SIZE (64).
    pool1 = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    pool1.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_entry)
    pool1.publish_contact(opened.record.to_felts())

    pt64 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("a1" * 32), 100)
    enc64 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 64, pt64)
    pool1.deposit_erc20(SAMPLE_TOKEN, 100, pt64.inner(), enc64.to_felts())
    res1 = recovery.recover_wallet(ROOT_B, pool1.snapshot())
    assert res1.completeness.complete is True
    assert len(res1.owned_notes) == 0, "counter 64 should be outside initial window [0..63]"

    # Adding counter 0 (even AFTER leaf 0!) brings counter 64 into [0..64] via window slide.
    pt0 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("a2" * 32), 200)
    enc0 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt0)
    pool1.deposit_erc20(SAMPLE_TOKEN, 200, pt0.inner(), enc0.to_felts())
    # Counter 65 is STILL strictly outside [0..64] (gap of 64 from 0 is 64; 65 is beyond!).
    pt65 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("a3" * 32), 300)
    enc65 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 65, pt65)
    # Only deposit pt65 when counter 64 wasn't matched; here counter 64 WAS matched, so test 65 on a fresh pool!
    res1_after = recovery.recover_wallet(ROOT_B, pool1.snapshot())
    assert [n.amount for n in res1_after.owned_notes] == [100, 200]
    assert res1_after.incoming_contacts[(0, opened.contact_id)].next_counter == 65

    # Case 2: Counter 0 present (h = 0), counter 65 is outside [0..64], counter 63/64 inside.
    pool2 = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    pool2.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    pool2.publish_contact(opened.record.to_felts())
    pool2.deposit_erc20(SAMPLE_TOKEN, 200, pt0.inner(), enc0.to_felts())
    pool2.deposit_erc20(SAMPLE_TOKEN, 300, pt65.inner(), enc65.to_felts())
    res2 = recovery.recover_wallet(ROOT_B, pool2.snapshot())
    assert [n.amount for n in res2.owned_notes] == [200]
    assert res2.incoming_contacts[(0, opened.contact_id)].next_counter == 1

    # Case 3: Duplicate tags (concurrent devices at counter 0, plus late duplicate after counter 10).
    pool3 = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    pool3.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    pool3.publish_contact(opened.record.to_felts())
    pt_d1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("b1" * 32), 111)
    pt_d2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("b2" * 32), 222)
    pt_c10 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("b3" * 32), 333)
    pt_late0 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("b4" * 32), 444)
    enc_d1 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_d1)
    enc_d2 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_d2)
    enc_c10 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 10, pt_c10)
    enc_late0 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_late0)
    assert enc_d1.tag == enc_d2.tag == enc_late0.tag
    for pt_x, enc_x in ((pt_d1, enc_d1), (pt_d2, enc_d2), (pt_c10, enc_c10), (pt_late0, enc_late0)):
        pool3.deposit_erc20(SAMPLE_TOKEN, pt_x.amount, pt_x.inner(), enc_x.to_felts())
    # Also inject a hostile note under the right contact key but with wrong receiver and wrong commitment.
    wrong_recv_pt = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, bytes.fromhex("b5" * 32), 555)
    wrong_recv_enc = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 1, wrong_recv_pt)
    pool3.deposit_erc20(SAMPLE_TOKEN, 555, wrong_recv_pt.inner(), wrong_recv_enc.to_felts())
    # Wrong commitment (encrypted amount 666, deposited amount 667).
    mismatch_pt = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("b6" * 32), 666)
    mismatch_enc = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 2, mismatch_pt)
    pool3.deposit_erc20(SAMPLE_TOKEN, 667, mismatch_pt.inner(), mismatch_enc.to_felts())

    res3 = recovery.recover_wallet(ROOT_B, pool3.snapshot())
    assert [n.amount for n in res3.owned_notes] == [111, 222, 333, 444]
    assert res3.unspent_balances() == {SAMPLE_TOKEN: 1110}
    assert res3.incoming_contacts[(0, opened.contact_id)].next_counter == 11


def test_receiving_completeness_against_pool() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    bob_entry = bob_kp.registry_entry(bob.receiver)

    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    assert pool.snapshot().merkle_root == recovery.EMPTY_SUBTREES[32]
    pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_entry)
    pool.publish_contact(opened.record.to_felts())
    pt0 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes.fromhex("c1" * 32), 500)
    enc0 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt0)
    pool.deposit_erc20(SAMPLE_TOKEN, 500, pt0.inner(), enc0.to_felts())

    base = pool.snapshot()
    # Cross-check BlakeMerkleTree against naive level-by-level hashing for counts 0..5.
    def naive_root(leaves_list: list[bytes]) -> bytes:
        layer = list(leaves_list)
        for lvl in range(32):
            if not layer:
                return recovery.EMPTY_SUBTREES[32]
            if len(layer) & 1:
                layer.append(recovery.EMPTY_SUBTREES[lvl])
            layer = [blake.node(lvl, layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
        return layer[0]

    for n_leaves in range(6):
        sample_leaves = [bytes([k + 1]) * 32 for k in range(n_leaves)]
        assert recovery.compute_merkle_root(sample_leaves) == naive_root(sample_leaves), f"root mismatch at {n_leaves}"

    cur = base.notes[0].commitment
    for lvl in range(32):
        cur = blake.node(lvl, cur, recovery.EMPTY_SUBTREES[lvl])
    assert base.merkle_root == cur

    # Identical repeated NotePublished event: still complete and credited once.
    dup_ok = recovery.PoolSnapshot(**{**base.__dict__, "notes": (base.notes[0], base.notes[0])})
    res_dup = recovery.recover_wallet(ROOT_B, dup_ok)
    assert res_dup.completeness.complete is True
    assert len(res_dup.owned_notes) == 1

    # Tampered delivery digest: incomplete and leaf NOT credited.
    bad_dig_ev = recovery.NotePublishedEvent(
        index=base.notes[0].index,
        commitment=base.notes[0].commitment,
        digest=base.notes[0].digest ^ 1,
        words=base.notes[0].words,
    )
    snap_bad_dig = recovery.PoolSnapshot(**{**base.__dict__, "notes": (bad_dig_ev,)})
    res_bad_dig = recovery.recover_wallet(ROOT_B, snap_bad_dig)
    assert res_bad_dig.completeness.complete is False
    assert res_bad_dig.completeness.bad_digests == (0,)
    assert len(res_bad_dig.owned_notes) == 0

    # Conflicting NotePublished event at same index: incomplete and leaf NOT credited.
    conflict_ev = recovery.NotePublishedEvent(
        index=0,
        commitment=bytes([base.notes[0].commitment[0] ^ 1]) + base.notes[0].commitment[1:],
        digest=base.notes[0].digest,
        words=base.notes[0].words,
    )
    snap_conflict = recovery.PoolSnapshot(**{**base.__dict__, "notes": (base.notes[0], conflict_ev)})
    res_conflict = recovery.recover_wallet(ROOT_B, snap_conflict)
    assert res_conflict.completeness.complete is False
    assert res_conflict.completeness.conflicting_note_indices == (0,)
    assert len(res_conflict.owned_notes) == 0

    # Missing leaf vs leaf_count, wrong Merkle root, missing ContactPublished.
    snap_missing_leaf = recovery.PoolSnapshot(**{**base.__dict__, "notes": ()})
    res_ml = recovery.recover_wallet(ROOT_B, snap_missing_leaf)
    assert res_ml.completeness.complete is False and res_ml.completeness.missing_note_indices is True

    snap_bad_root = recovery.PoolSnapshot(
        **{**base.__dict__, "merkle_root": bytes([base.merkle_root[0] ^ 1]) + base.merkle_root[1:]}
    )
    res_br = recovery.recover_wallet(ROOT_B, snap_bad_root)
    assert res_br.completeness.complete is False and res_br.completeness.root_mismatch is True

    snap_missing_contact = recovery.PoolSnapshot(**{**base.__dict__, "contacts": ()})
    res_mc = recovery.recover_wallet(ROOT_B, snap_missing_contact)
    assert res_mc.completeness.complete is False and res_mc.completeness.missing_contact_indices is True

    # Contact-count mismatch caused by extra events (0..contact_count-1 all present + extra index).
    extra_contact_ev = recovery.ContactPublishedEvent(
        contact_index=base.contact_count, words=base.contacts[0].words
    )
    snap_extra_contact = recovery.PoolSnapshot(
        **{**base.__dict__, "contacts": base.contacts + (extra_contact_ev,)}
    )
    res_ec = recovery.recover_wallet(ROOT_B, snap_extra_contact)
    assert res_ec.completeness.complete is False
    assert res_ec.completeness.missing_contact_indices is False
    assert res_ec.completeness.conflicting_contact_indices == ()
    assert res_ec.completeness.contact_count_mismatch is True


def test_account_gap_limit_recovery() -> None:
    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    w = keys.WalletRoot(ROOT_A)

    # Activity on account 0 (deposit), account 3 (deposit, within 0 + 3), and account 7 (beyond 3 + 3 = 6!).
    for acct_idx, amt in ((0, 100), (3, 300), (7, 700)):
        a = w.account(SN_SEPOLIA, SAMPLE_POOL, acct_idx)
        pt = notes.make_ordinary_plaintext(SAMPLE_TOKEN, a.receiver, bytes([acct_idx + 1]) * 32, amt)
        enc = notes.encrypt_note(a.k_change_enc, a.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt)
        pool.deposit_erc20(SAMPLE_TOKEN, amt, pt.inner(), enc.to_felts())

    res = recovery.recover_wallet(ROOT_A, pool.snapshot())
    assert res.completeness.complete is True
    assert res.highest_used_account == 3
    assert [(n.account_index, n.amount) for n in res.owned_notes] == [(0, 100), (3, 300)]
    assert res.unspent_balances() == {SAMPLE_TOKEN: 400}

    # Round-2 N2: registration alone is NOT activity, and recovery makes no per-index registry reads.
    # (A burst of registry reads across indexes would link the user's addresses.)
    acct4 = w.account(SN_SEPOLIA, SAMPLE_POOL, 4)
    addr_acct4 = 0x0444444444444444444444444444444444444444444444444444444444444444
    recv_f4, pk_f4, _ = kem.prepare_registration_calldata(acct4, addr_acct4)
    pool.register(addr_acct4, recv_f4, pk_f4)

    reads: list[str] = []
    src_cls = kem.AuthenticatedCommitmentSource
    orig_comm = src_cls.registry_commitment_for

    def count_comm(self, address):  # noqa: ANN001
        reads.append("registry_commitments")
        return orig_comm(self, address)

    src_cls.registry_commitment_for = count_comm
    try:
        res_reg = recovery.recover_wallet(ROOT_A, pool.snapshot())
        live = recovery.LiveWalletScanner(ROOT_A, SN_SEPOLIA, SAMPLE_POOL)
        live_res = live.sync(pool.snapshot())
    finally:
        src_cls.registry_commitment_for = orig_comm
    assert reads == [], f"recovery read registry slots: {reads}"
    assert res_reg.completeness.complete is True
    assert res_reg.highest_used_account == 3  # registration of acct 4 does not raise the window
    assert [(n.account_index, n.amount) for n in res_reg.owned_notes] == [(0, 100), (3, 300)]
    assert live_res.highest_used_account == res_reg.highest_used_account
    assert live_res.owned_notes == res_reg.owned_notes

    # Once account 4 receives a note (real activity), the window reaches 4 + 3 = 7 and uncovers acct 7.
    pt4 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, acct4.receiver, bytes([0x44]) * 32, 400)
    enc4 = notes.encrypt_note(acct4.k_change_enc, acct4.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt4)
    pool.deposit_erc20(SAMPLE_TOKEN, 400, pt4.inner(), enc4.to_felts())
    res_reg = recovery.recover_wallet(ROOT_A, pool.snapshot())
    assert res_reg.highest_used_account == 7
    # Notes are listed in leaf order; account 4's note landed after account 7's.
    assert [(n.account_index, n.amount) for n in res_reg.owned_notes] == [
        (0, 100), (3, 300), (7, 700), (4, 400)
    ]

    # Also verify outgoing-contact-only activity on account 10 extends discovery to account 13.
    acct13 = w.account(SN_SEPOLIA, SAMPLE_POOL, 13)
    pt13 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, acct13.receiver, bytes([0x13]) * 32, 1300)
    enc13 = notes.encrypt_note(acct13.k_change_enc, acct13.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt13)
    pool.deposit_erc20(SAMPLE_TOKEN, 1300, pt13.inner(), enc13.to_felts())
    assert recovery.recover_wallet(ROOT_A, pool.snapshot()).highest_used_account == 7

    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_entry = kem.derive_combined_keypair(bob).registry_entry(bob.receiver)
    pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    acct10 = w.account(SN_SEPOLIA, SAMPLE_POOL, 10)
    opened10 = kem._open_contact_unverified(acct10, SAMPLE_ADDR_B, bob_entry)
    pool.publish_contact(opened10.record.to_felts())
    res2 = recovery.recover_wallet(ROOT_A, pool.snapshot())
    assert res2.highest_used_account == 13  # acct 10 outgoing contact raised window to 10+3=13!
    assert [(n.account_index, n.amount) for n in res2.owned_notes] == [
        (0, 100),
        (3, 300),
        (7, 700),
        (4, 400),
        (13, 1300),
    ]
    assert (10, SAMPLE_ADDR_B) in res2.outgoing_contacts


def test_multi_device_chain_simulation() -> None:
    root_c = bytes.fromhex("505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f")
    addr_c = 0x0666666666666666666666666666666666666666666666666666666666666666
    token2 = 0x0555555555555555555555555555555555555555555555555555555555555555

    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)

    # Active devices: Alice has TWO devices sharing ROOT_A; Bob has one; Carol is background noise.
    alice_dev1 = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    alice_dev2 = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_active = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    carol_active = keys.WalletRoot(root_c).account(SN_SEPOLIA, SAMPLE_POOL, 0)

    alice_kp = kem.derive_combined_keypair(alice_dev1)
    bob_kp = kem.derive_combined_keypair(bob_active)
    carol_kp = kem.derive_combined_keypair(carol_active)

    alice_entry = alice_kp.registry_entry(alice_dev1.receiver)
    bob_entry = bob_kp.registry_entry(bob_active.receiver)
    carol_entry = carol_kp.registry_entry(carol_active.receiver)

    # 1. Write-once registrations (confirm overwriting is rejected).
    pool.register(SAMPLE_ADDR_A, *alice_entry.to_felts())
    pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    pool.register(addr_c, *carol_entry.to_felts())
    expect_error(lambda: pool.register(SAMPLE_ADDR_B, *carol_entry.to_felts()), "overwrite registry entry")

    # 2. Alice deposits 10,000 of SAMPLE_TOKEN to herself (change counter 0).
    pt_dep = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice_dev1.receiver, bytes.fromhex("01" * 32), 10_000)
    enc_dep = notes.encrypt_note(
        alice_dev1.k_change_enc, alice_dev1.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_dep
    )
    dep_leaf = pool.deposit_erc20(SAMPLE_TOKEN, 10_000, pt_dep.inner(), enc_dep.to_felts())
    dep_cm = pt_dep.commitment(SN_SEPOLIA, SAMPLE_POOL)

    # 3. Open directional contacts ahead of payments: Alice->Bob, Bob->Alice, Carol->Bob.
    ab_dev1 = kem._open_contact_unverified(alice_dev1, SAMPLE_ADDR_B, bob_entry)
    ab_dev2 = kem._open_contact_unverified(alice_dev2, SAMPLE_ADDR_B, bob_entry)
    assert ab_dev1 == ab_dev2
    pool.publish_contact(ab_dev1.record.to_felts())

    ba = kem._open_contact_unverified(bob_active, SAMPLE_ADDR_A, alice_entry)
    pool.publish_contact(ba.record.to_felts())

    cb = kem._open_contact_unverified(carol_active, SAMPLE_ADDR_B, bob_entry)
    pool.publish_contact(cb.record.to_felts())

    # 4. Alice dev1 spends her 10,000 deposit (single-input with sticky dummy) -> 3,000 to Bob (ctr 0) + 7,000 change (chg ctr 1).
    nf_dep = blake.nullifier(alice_dev1.nk, dep_cm, dep_leaf)
    sd_dep = alice_dev1.sticky_dummy(dep_cm, dep_leaf)
    pt_pay0 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob_active.receiver, bytes.fromhex("02" * 32), 3_000)
    enc_pay0 = notes.encrypt_note(ab_dev1.k_enc, ab_dev1.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_pay0)
    pt_chg1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice_dev1.receiver, bytes.fromhex("03" * 32), 7_000)
    enc_chg1 = notes.encrypt_note(
        alice_dev1.k_change_enc, alice_dev1.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_chg1
    )
    bob_leaf0, chg1_leaf = pool.apply_spend(
        (nf_dep, sd_dep.nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN)),
        (
            (pt_pay0.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_pay0.to_felts()),
            (pt_chg1.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_chg1.to_felts()),
        ),
    )

    # 5. Alice splits 7,000 into two 3,500 notes (chg ctrs 2 and 3) so dev1 and dev2 can spend concurrently.
    chg1_cm = pt_chg1.commitment(SN_SEPOLIA, SAMPLE_POOL)
    nf_chg1 = blake.nullifier(alice_dev1.nk, chg1_cm, chg1_leaf)
    sd_chg1 = alice_dev1.sticky_dummy(chg1_cm, chg1_leaf)
    pt_s1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice_dev1.receiver, bytes.fromhex("04" * 32), 3_500)
    pt_s2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice_dev1.receiver, bytes.fromhex("05" * 32), 3_500)
    enc_s1 = notes.encrypt_note(alice_dev1.k_change_enc, alice_dev1.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 2, pt_s1)
    enc_s2 = notes.encrypt_note(alice_dev1.k_change_enc, alice_dev1.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 3, pt_s2)
    s1_leaf, s2_leaf = pool.apply_spend(
        (nf_chg1, sd_chg1.nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN)),
        (
            (pt_s1.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_s1.to_felts()),
            (pt_s2.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_s2.to_felts()),
        ),
    )

    # 6. CONCURRENT RACE: Alice dev1 and dev2 BOTH pay Bob at Alice->Bob counter 1 simultaneously!
    # dev1: spends s1 (3,500) -> 2,000 to Bob (ctr 1) + 1,500 change (chg ctr 4).
    s1_cm = pt_s1.commitment(SN_SEPOLIA, SAMPLE_POOL)
    pt_pay1_d1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob_active.receiver, bytes.fromhex("06" * 32), 2_000)
    enc_pay1_d1 = notes.encrypt_note(ab_dev1.k_enc, ab_dev1.k_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_pay1_d1)
    pt_chg4 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice_dev1.receiver, bytes.fromhex("07" * 32), 1_500)
    enc_chg4 = notes.encrypt_note(alice_dev1.k_change_enc, alice_dev1.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 4, pt_chg4)
    _, chg4_leaf = pool.apply_spend(
        (
            blake.nullifier(alice_dev1.nk, s1_cm, s1_leaf),
            alice_dev1.sticky_dummy(s1_cm, s1_leaf).nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN),
        ),
        (
            (pt_pay1_d1.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_pay1_d1.to_felts()),
            (pt_chg4.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_chg4.to_felts()),
        ),
    )

    # dev2: spends s2 (3,500) -> 3,500 to Bob (SAME counter 1 -> duplicate tag, random nonce!) + dummy output.
    s2_cm = pt_s2.commitment(SN_SEPOLIA, SAMPLE_POOL)
    pt_pay1_d2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob_active.receiver, bytes.fromhex("08" * 32), 3_500)
    enc_pay1_d2 = notes.encrypt_note(ab_dev2.k_enc, ab_dev2.k_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_pay1_d2)
    assert enc_pay1_d1.tag == enc_pay1_d2.tag and enc_pay1_d1.nonce != enc_pay1_d2.nonce
    dummy_d2 = notes.create_dummy_output(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN)
    pool.apply_spend(
        (
            blake.nullifier(alice_dev2.nk, s2_cm, s2_leaf),
            alice_dev2.sticky_dummy(s2_cm, s2_leaf).nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN),
        ),
        (
            (pt_pay1_d2.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_pay1_d2.to_felts()),
            (dummy_d2.commitment, dummy_d2.encrypted.to_felts()),
        ),
    )

    # 7. Carol deposits and pays Bob 500 (noise from a third party).
    pt_carol = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob_active.receiver, bytes.fromhex("09" * 32), 500)
    enc_carol = notes.encrypt_note(cb.k_enc, cb.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_carol)
    pool.deposit_erc20(SAMPLE_TOKEN, 500, pt_carol.inner(), enc_carol.to_felts())

    # 8. Alice executes an open-note swap: spends 1,500 (chg4) -> 500 change (chg ctr 5) + dummy + 900 token2 open destination (chg ctr 6).
    chg4_cm = pt_chg4.commitment(SN_SEPOLIA, SAMPLE_POOL)
    pt_chg5 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice_dev1.receiver, bytes.fromhex("0a" * 32), 500)
    enc_chg5 = notes.encrypt_note(alice_dev1.k_change_enc, alice_dev1.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 5, pt_chg5)
    dummy_swap = notes.create_dummy_output(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN)
    open_inner, open_enc = notes.build_open_destination_payload(
        alice_dev1.k_change_enc,
        alice_dev1.k_change_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        6,
        token2,
        alice_dev1.receiver,
        bytes.fromhex("0b" * 32),
    )
    pool.apply_spend_with_invoke(
        (
            blake.nullifier(alice_dev1.nk, chg4_cm, chg4_leaf),
            alice_dev1.sticky_dummy(chg4_cm, chg4_leaf).nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN),
        ),
        (
            (pt_chg5.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_chg5.to_felts()),
            (dummy_swap.commitment, dummy_swap.encrypted.to_felts()),
        ),
        [(1, token2, 900, open_inner, open_enc.to_felts())],
    )

    # 9. Bob spends his first received note (3,000 at bob_leaf0) -> 1,200 to Alice (Bob->Alice ctr 0) + 1,800 change (Bob chg ctr 0).
    bob_cm0 = pt_pay0.commitment(SN_SEPOLIA, SAMPLE_POOL)
    pt_b_to_a = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice_dev1.receiver, bytes.fromhex("0c" * 32), 1_200)
    enc_b_to_a = notes.encrypt_note(ba.k_enc, ba.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_b_to_a)
    pt_b_chg = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob_active.receiver, bytes.fromhex("0d" * 32), 1_800)
    enc_b_chg = notes.encrypt_note(bob_active.k_change_enc, bob_active.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_b_chg)
    alice_from_bob_leaf, _ = pool.apply_spend(
        (
            blake.nullifier(bob_active.nk, bob_cm0, bob_leaf0),
            bob_active.sticky_dummy(bob_cm0, bob_leaf0).nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN),
        ),
        (
            (pt_b_to_a.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_b_to_a.to_felts()),
            (pt_b_chg.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_b_chg.to_felts()),
        ),
    )

    snap = pool.snapshot()

    # 10. FRESH-DEVICE RECOVERY FOR ALICE (ROOT_A + public snapshot only).
    alice_fresh = recovery.recover_wallet(ROOT_A, snap)
    assert alice_fresh.completeness.complete is True
    assert alice_fresh.highest_used_account == 0
    assert alice_fresh.unspent_balances() == {SAMPLE_TOKEN: 1_700, token2: 900}
    assert alice_fresh.change_next_counters[0] == 7
    assert (0, SAMPLE_ADDR_B) in alice_fresh.outgoing_contacts
    assert alice_fresh.outgoing_contacts[(0, SAMPLE_ADDR_B)].contact_id == ab_dev1.contact_id
    assert alice_fresh.outgoing_contacts[(0, SAMPLE_ADDR_B)].next_counter == 2
    assert sorted(n.amount for n in alice_fresh.sent_notes) == [2_000, 3_000, 3_500]
    assert (0, ba.contact_id) in alice_fresh.incoming_contacts
    assert alice_fresh.incoming_contacts[(0, ba.contact_id)].next_counter == 1
    # Sticky dummy on Alice's fresh device matches dev1 for her unspent 1,200 note.
    alice_fresh_acct = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    a_unspent_cm = pt_b_to_a.commitment(SN_SEPOLIA, SAMPLE_POOL)
    assert alice_fresh_acct.sticky_dummy(a_unspent_cm, alice_from_bob_leaf) == alice_dev1.sticky_dummy(
        a_unspent_cm, alice_from_bob_leaf
    )

    # 11. FRESH-DEVICE RECOVERY FOR BOB (ROOT_B + public snapshot only).
    bob_fresh = recovery.recover_wallet(ROOT_B, snap)
    assert bob_fresh.completeness.complete is True
    assert bob_fresh.highest_used_account == 0
    # Bob received 3,000 (spent), 2,000 (unspent), 3,500 (unspent), 500 (from Carol, unspent), 1,800 (change, unspent).
    assert sorted(n.amount for n in bob_fresh.owned_notes) == [500, 1_800, 2_000, 3_000, 3_500]
    assert bob_fresh.unspent_balances() == {SAMPLE_TOKEN: 7_800}
    assert bob_fresh.incoming_contacts[(0, ab_dev1.contact_id)].next_counter == 2
    assert bob_fresh.incoming_contacts[(0, cb.contact_id)].next_counter == 1
    assert bob_fresh.outgoing_contacts[(0, SAMPLE_ADDR_A)].next_counter == 1
    assert bob_fresh.change_next_counters[0] == 1

    # Both sides can open the same output value even after it was spent.
    sent = next(n for n in alice_fresh.sent_notes if n.amount == 3_000)
    received = next(n for n in bob_fresh.owned_notes if n.leaf_index == sent.leaf_index)
    assert received.spent is True
    value = disclosure.OutputValue.from_note(SN_SEPOLIA, SAMPLE_POOL, sent)
    assert value == disclosure.OutputValue.from_note(SN_SEPOLIA, SAMPLE_POOL, received)
    value.verify(chain=SN_SEPOLIA, pool=SAMPLE_POOL, event=snap.notes[sent.leaf_index])

    # 12. VIEWING KEYS FOR BOB ON THE EXACT SAME SIMULATED CHAIN (authenticated against snap.auth).
    bob_ivk_str = viewing.IncomingViewingKey.from_account(bob_active).encode()
    bob_fvk_str = viewing.FullViewingKey.from_account(bob_active).encode()
    bob_ivk = viewing.IncomingViewingKey.import_key(
        bob_ivk_str, SN_SEPOLIA, SAMPLE_POOL, bob_entry, expected_address=SAMPLE_ADDR_B, auth=snap.auth
    )
    bob_fvk = viewing.FullViewingKey.import_key(
        bob_fvk_str, SN_SEPOLIA, SAMPLE_POOL, bob_entry, expected_address=SAMPLE_ADDR_B, auth=snap.auth
    )

    ivk_res = recovery.scan_with_viewing_key(bob_ivk, snap)
    assert ivk_res.completeness.complete is True
    # IVK sees external incoming notes ONLY (3000 + 2000 + 3500 + 500 = 9000), never Bob's 1,800 change.
    assert sorted(n.amount for n in ivk_res.owned_notes) == [500, 2_000, 3_000, 3_500]
    assert ivk_res.received_totals() == {SAMPLE_TOKEN: 9_000}
    assert all(n.nullifier is None and n.spent is None for n in ivk_res.owned_notes)
    expect_error(lambda: ivk_res.unspent_balances(), "IVK cannot compute unspent balance")

    fvk_res = recovery.scan_with_viewing_key(bob_fvk, snap)
    assert fvk_res.completeness.complete is True
    # FVK sees external incoming + Bob's 1,800 change, computes spent status and exact unspent balance 7,800, no outgoing contacts.
    assert fvk_res.owned_notes == bob_fresh.owned_notes
    assert fvk_res.unspent_balances() == {SAMPLE_TOKEN: 7_800}
    assert fvk_res.outgoing_contacts == {} and fvk_res.sent_notes == ()


def test_counter_reservation_in_flight_and_multi_output() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_kp = kem.derive_combined_keypair(bob)
    bob_entry = bob_kp.registry_entry(bob.receiver)
    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_entry)

    ch_bob = f"out:0:{opened.contact_id.hex()}"
    ch_chg = "chg:0"
    book = recovery.CounterReservationBook()

    # 1. One device with TWO spends in flight concurrently gets strictly distinct tags.
    rec1 = book.reserve_for_plan("spend-1", (bytes([1]) * 32,), {ch_bob: 1, ch_chg: 1})
    book.mark_left_device("spend-1")
    rec2 = book.reserve_for_plan("spend-2", (bytes([2]) * 32,), {ch_bob: 1, ch_chg: 1})
    book.mark_left_device("spend-2")

    assert rec1.reservations[ch_bob] == (0,)
    assert rec2.reservations[ch_bob] == (1,)
    assert rec1.reservations[ch_chg] == (0,)
    assert rec2.reservations[ch_chg] == (1,)

    pt_b1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x11]) * 32, 100)
    pt_b2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x12]) * 32, 200)
    enc_b1 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, rec1.reservations[ch_bob][0], pt_b1)
    enc_b2 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, rec2.reservations[ch_bob][0], pt_b2)
    assert enc_b1.tag != enc_b2.tag, "two in-flight spends on one device collided on tag"

    pt_c1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, bytes([0x13]) * 32, 300)
    pt_c2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, bytes([0x14]) * 32, 400)
    enc_c1 = notes.encrypt_note(alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, rec1.reservations[ch_chg][0], pt_c1)
    enc_c2 = notes.encrypt_note(alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, rec2.reservations[ch_chg][0], pt_c2)
    assert enc_c1.tag != enc_c2.tag, "two in-flight change notes collided on tag"

    # 2. One transaction with TWO outputs on one channel gets distinct tags:
    #    (a) change + self open-note destination on the change channel;
    #    (b) two payments to Bob in one 2-output spend on the contact channel.
    rec3 = book.reserve_for_plan("spend-self-open", (bytes([3]) * 32,), {ch_chg: 2})
    assert rec3.reservations[ch_chg] == (2, 3)
    enc_chg_a = notes.encrypt_note(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        rec3.reservations[ch_chg][0],
        notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, bytes([0x15]) * 32, 50),
    )
    _, enc_open_self = notes.build_open_destination_payload(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        rec3.reservations[ch_chg][1],
        SAMPLE_TOKEN,
        alice.receiver,
        bytes([0x16]) * 32,
    )
    assert enc_chg_a.tag != enc_open_self.tag, "change + self open-note destination collided on tag"

    rec4 = book.reserve_for_plan("spend-two-bob", (bytes([4]) * 32,), {ch_bob: 2})
    assert rec4.reservations[ch_bob] == (2, 3)
    enc_bob_a = notes.encrypt_note(
        opened.k_enc,
        opened.k_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        rec4.reservations[ch_bob][0],
        notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x17]) * 32, 60),
    )
    enc_bob_b = notes.encrypt_note(
        opened.k_enc,
        opened.k_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        rec4.reservations[ch_bob][1],
        notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x18]) * 32, 70),
    )
    assert enc_bob_a.tag != enc_bob_b.tag, "two outputs on one contact collided on tag"

    # 3. Re-planning an existing live in-flight record keeps its exact reserved counters.
    re_rec1 = book.replan_record("spend-1")
    assert re_rec1.reservations == {ch_bob: (0,), ch_chg: (0,)}
    # Adding a second output on ch_bob during re-plan keeps 0 and allocates only one fresh counter (4).
    re_rec1_ext = book.replan_record("spend-1", {ch_bob: 2, ch_chg: 1})
    assert re_rec1_ext.reservations[ch_bob] == (0, 4)
    assert re_rec1_ext.reservations[ch_chg] == (0,)

    # 4. Dead record whose ciphertext left the device NEVER releases counters for a different spend.
    expect_error(lambda: book.abort_unsubmitted("spend-2"), "abort after ciphertext left device")
    book.mark_dead("spend-2")
    assert 1 in book.channel_state(ch_bob).burned_counters
    assert 1 in book.channel_state(ch_chg).burned_counters
    rec5 = book.reserve_for_plan("spend-after-dead", (bytes([5]) * 32,), {ch_bob: 1, ch_chg: 1})
    assert rec5.reservations[ch_bob] == (5,), "reused burned counter after dead spend"
    assert rec5.reservations[ch_chg] == (4,), "reused burned change counter after dead spend"

    # 5. Unsubmitted local abort BEFORE ciphertext leaves the device cleanly releases top counters.
    book.abort_unsubmitted("spend-after-dead")
    rec6 = book.reserve_for_plan("spend-after-local-abort", (bytes([6]) * 32,), {ch_bob: 1, ch_chg: 1})
    assert rec6.reservations[ch_bob] == (5,)
    assert rec6.reservations[ch_chg] == (4,)

    # 6. Verify all tags from the single-device spends are pairwise distinct on chain.
    all_tags = [enc_b1.tag, enc_b2.tag, enc_c1.tag, enc_c2.tag, enc_chg_a.tag, enc_open_self.tag, enc_bob_a.tag, enc_bob_b.tag]
    assert len(set(all_tags)) == len(all_tags)


def test_counter_reservation_cap_and_concurrent_linkage() -> None:
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_entry = kem.derive_combined_keypair(bob).registry_entry(bob.receiver)
    opened = kem._open_contact_unverified(alice, SAMPLE_ADDR_B, bob_entry)

    ch_a = f"out:0:{opened.contact_id.hex()}"
    ch_other = "chg:0"

    # Part A: Enforce MAX_PENDING_RESERVATIONS (16) live cap per channel.
    book = recovery.CounterReservationBook()
    for i in range(recovery.MAX_PENDING_RESERVATIONS - 1):
        rec = book.reserve_for_plan(f"p-{i}", (bytes([i + 1]) * 32,), {ch_a: 1})
        assert rec.reservations[ch_a] == (i,)
        book.mark_left_device(f"p-{i}")
    assert book.live_count(ch_a) == 15

    # Atomic refusal: requesting 2 outputs when only 1 slot remains fails with zero mutation.
    expect_error(
        lambda: book.reserve_for_plan("p-atomic-fail", (bytes([99]) * 32,), {ch_a: 2}),
        "atomic 2-output request exceeding MAX_PENDING_RESERVATIONS",
    )
    assert book.live_count(ch_a) == 15
    assert book.next_counter(ch_a) == 15

    # 16th single reservation fills the cap exactly.
    rec15 = book.reserve_for_plan("p-15", (bytes([16]) * 32,), {ch_a: 1})
    assert rec15.reservations[ch_a] == (15,)
    book.mark_left_device("p-15")
    assert book.live_count(ch_a) == recovery.MAX_PENDING_RESERVATIONS == 16

    # 17th reservation on ch_a must be refused at the cap.
    expect_error(
        lambda: book.reserve_for_plan("p-16", (bytes([17]) * 32,), {ch_a: 1}),
        "17th reservation exceeding MAX_PENDING_RESERVATIONS",
    )
    # Re-plan of an existing live record succeeds even at the cap (reuses its reserved counter).
    assert book.replan_record("p-0").reservations[ch_a] == (0,)
    # Another channel remains completely unblocked.
    rec_other = book.reserve_for_plan("p-other", (bytes([18]) * 32,), {ch_other: 1})
    assert rec_other.reservations[ch_other] == (0,)

    # Settling one live record on ch_a releases its live slot and advances highest_matched.
    book.mark_settled("p-0", {ch_a: 0})
    assert book.live_count(ch_a) == 15
    rec16 = book.reserve_for_plan("p-16", (bytes([19]) * 32,), {ch_a: 1})
    assert rec16.reservations[ch_a] == (16,)

    # Part B: Enforce MAX_COUNTER_GAP (48 < TAG_WINDOW_SIZE = 64) across dead exported spends.
    gap_book = recovery.CounterReservationBook()
    for i in range(recovery.MAX_COUNTER_GAP):
        pid = f"dead-{i}"
        rec = gap_book.reserve_for_plan(pid, (bytes([(i % 250) + 1]) * 32,), {ch_a: 1})
        assert rec.reservations[ch_a] == (i,)
        gap_book.mark_left_device(pid)
        gap_book.mark_dead(pid)
    assert gap_book.live_count(ch_a) == 0
    assert gap_book.next_counter(ch_a) == recovery.MAX_COUNTER_GAP == 48
    # Counter 48 is past the ordinary gap cap (distance 49 from base -1), but with no live record on
    # the channel it is allowed in the recovery zone, so the channel can never deadlock (round-2 N1).
    rec_zone = gap_book.reserve_for_plan("zone-unblock", (bytes([251]) * 32,), {ch_a: 1})
    assert rec_zone.reservations[ch_a] == (48,)
    # While that live zone record is pending, an ordinary allocation could only go higher and is
    # also in the zone, which stays allowed because every live reservation is in the zone.
    rec_zone2 = gap_book.reserve_for_plan("zone-unblock-2", (bytes([250]) * 32,), {ch_a: 1})
    assert rec_zone2.reservations[ch_a] == (49,)
    # Once chain activity matches counter 10, the gap shrinks and ordinary allocation resumes.
    gap_book.sync_matched(ch_a, 10)
    rec_resumed = gap_book.reserve_for_plan("after-sync", (bytes([252]) * 32,), {ch_a: 1})
    assert rec_resumed.reservations[ch_a] == (50,)

    # Part C: Concurrent uncoordinated devices sharing ROOT_A produce a PUBLIC TAG LINKAGE.
    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    pool.publish_contact(opened.record.to_felts())

    # Initial confirmed payment at counter 0.
    pt0 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x20]) * 32, 100)
    enc0 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt0)
    pool.deposit_erc20(SAMPLE_TOKEN, 100, pt0.inner(), enc0.to_felts())

    # Device 1 and Device 2 both sync highest_matched = 0, then spend concurrently without coordination.
    dev1_book = recovery.CounterReservationBook()
    dev2_book = recovery.CounterReservationBook()
    dev1_book.sync_matched(ch_a, 0)
    dev2_book.sync_matched(ch_a, 0)

    r_d1 = dev1_book.reserve_for_plan("dev1-pay", (bytes([0x31]) * 32,), {ch_a: 1})
    r_d2 = dev2_book.reserve_for_plan("dev2-pay", (bytes([0x32]) * 32,), {ch_a: 1})
    assert r_d1.reservations[ch_a] == (1,) and r_d2.reservations[ch_a] == (1,)

    pt_d1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x21]) * 32, 250)
    pt_d2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x22]) * 32, 350)
    enc_d1 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_d1)
    enc_d2 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_d2)
    leaf1 = pool.deposit_erc20(SAMPLE_TOKEN, 250, pt_d1.inner(), enc_d1.to_felts())
    leaf2 = pool.deposit_erc20(SAMPLE_TOKEN, 350, pt_d2.inner(), enc_d2.to_felts())

    # Passive observer holding NO secrets reads only the first 16 bytes of each published leaf.
    snap = pool.snapshot()
    obs_tag_1 = encoding.felts_to_bytes(snap.notes[leaf1].words, notes.NOTE_BYTES)[: notes.NOTE_TAG_LEN]
    obs_tag_2 = encoding.felts_to_bytes(snap.notes[leaf2].words, notes.NOTE_BYTES)[: notes.NOTE_TAG_LEN]
    assert obs_tag_1 == obs_tag_2, "concurrent-device race must be recorded as a public tag linkage"
    assert enc_d1.nonce != enc_d2.nonce, "nonces remain distinct despite equal tags"

    # Bob still recovers and credits both notes cleanly, and next counter advances to 2.
    bob_rec = recovery.recover_wallet(ROOT_B, snap)
    assert [n.amount for n in bob_rec.owned_notes] == [100, 250, 350]
    assert bob_rec.incoming_contacts[(0, opened.contact_id)].next_counter == 2


def test_counter_recovery_zone_and_fresh_device() -> None:
    """Round-2 N1: the recovery zone unblocks a channel, the last resort reuses only unbroadcast
    counters, and a fresh device starts above anything a lost device could have reserved."""
    ch = "chg:0"
    zone_floor = recovery.MAX_COUNTER_GAP + 1

    # (a) An ordinary live reservation blocks the zone: the wallet must wait instead.
    book = recovery.CounterReservationBook()
    for i in range(recovery.MAX_COUNTER_GAP - 1):
        book.reserve_for_plan(f"d-{i}", (bytes([i + 1]) * 32,), {ch: 1})
        book.mark_left_device(f"d-{i}")
        book.mark_dead(f"d-{i}")
    live = book.reserve_for_plan("live-ordinary", (bytes([200]) * 32,), {ch: 1})
    assert live.reservations[ch] == (47,)
    expect_error(
        lambda: book.reserve_for_plan("blocked", (bytes([201]) * 32,), {ch: 1}),
        "zone refused while an ordinary reservation is live",
    )
    book.abort_unsubmitted("live-ordinary")

    # (b) With no live record, the zone allows counters up to base + RECOVERY_ZONE_TOP.
    zone = []
    for i in range(recovery.RECOVERY_ZONE_TOP - recovery.MAX_COUNTER_GAP + 1):
        pid = f"z-{i}"
        rec = book.reserve_for_plan(pid, (bytes([(i % 200) + 30]) * 32,), {ch: 1})
        zone.append(rec.reservations[ch][0])
        # Every other zone attempt reaches only the relayer and is never broadcast.
        book.mark_left_device(pid, broadcast=(i % 2 == 0))
        book.mark_dead(pid)
    assert zone == list(range(47, recovery.RECOVERY_ZONE_TOP - 1 + 1)), zone
    assert max(zone) == -1 + recovery.RECOVERY_ZONE_TOP

    # (c) The window is now full. The last resort reuses the lowest unbroadcast counter only.
    unbroadcast = sorted(zone[1::2])
    reused = book.reserve_for_plan("last-resort", (bytes([240]) * 32,), {ch: 1})
    assert reused.reservations[ch] == (unbroadcast[0],), (reused.reservations, unbroadcast)
    assert reused.reservations[ch][0] not in book.channel_state(ch).burned_public
    # A pending last-resort record blocks further last-resort reuse.
    expect_error(
        lambda: book.reserve_for_plan("last-resort-2", (bytes([241]) * 32,), {ch: 1}),
        "last resort refused while a record is live",
    )
    book.abort_unsubmitted("last-resort")

    # (d) If every counter in the window was broadcast, the channel refuses with a clear error.
    pub = recovery.CounterReservationBook()
    for i in range(recovery.RECOVERY_ZONE_TOP):
        pub.reserve_for_plan(f"p-{i}", (bytes([(i % 200) + 1]) * 32,), {ch: 1})
        pub.mark_left_device(f"p-{i}")
        pub.mark_dead(f"p-{i}")
    expect_error(
        lambda: pub.reserve_for_plan("p-blocked", (bytes([250]) * 32,), {ch: 1}),
        "every counter in the window was broadcast",
    )
    # Round-3 Low 1: with no live record nothing can land, so only an explicit, user-confirmed unblock
    # frees the channel. It reuses the oldest broadcast counter (one public link to a dead attempt).
    unblock = pub.reserve_for_plan(
        "p-unblock", (bytes([249]) * 32,), {ch: 1}, allow_public_reuse=True
    )
    assert unblock.reservations[ch] == (0,), unblock.reservations
    pub.abort_unsubmitted("p-unblock")
    # Landing any transaction on the channel moves the base and frees the channel again.
    pub.sync_matched(ch, 30)
    assert pub.reserve_for_plan("p-after", (bytes([251]) * 32,), {ch: 1}).reservations[ch][0] > 30

    # (e) A fresh (restored or additional) device starts in the zone, above every counter a lost
    # device could have reserved relative to any base at or below the current one.
    lost = recovery.CounterReservationBook()
    lost.sync_matched(ch, 10)
    lost_counters = []
    for i in range(recovery.MAX_COUNTER_GAP):
        rec = lost.reserve_for_plan(f"l-{i}", (bytes([(i % 200) + 1]) * 32,), {ch: 1})
        lost_counters.extend(rec.reservations[ch])
        lost.mark_left_device(f"l-{i}")
        lost.mark_dead(f"l-{i}")
    fresh = recovery.CounterReservationBook(fresh_device=True)
    fresh.sync_matched(ch, 10)
    first = fresh.reserve_for_plan("f-0", (bytes([77]) * 32,), {ch: 1}).reservations[ch][0]
    assert first == 10 + zone_floor and first > max(lost_counters), (first, max(lost_counters))
    # The fresh device may keep allocating in the zone while its own zone records are pending.
    second = fresh.reserve_for_plan("f-1", (bytes([78]) * 32,), {ch: 1}).reservations[ch][0]
    assert second == first + 1
    # Round-3 Low 4: `highest_matched` comes only from counters confirmed on chain. A re-planned record
    # holding 3 counters of which only the first landed must not move the base to the last one.
    rb = recovery.CounterReservationBook()
    rb.sync_matched(ch, 10)
    rb.reserve_for_plan("grow", (bytes([90]) * 32,), {ch: 1})
    rb.replan_record("grow", {ch: 3})
    assert rb.record("grow").reservations[ch] == (11, 12, 13)
    expect_error(lambda: rb.mark_settled("grow", None), "settle without confirmed counters")
    expect_error(lambda: rb.mark_settled("grow", {ch: 99}), "settle with an unreserved counter")
    rb.mark_settled("grow", {ch: 11})
    assert rb.channel_state(ch).base == 11
    # Every later counter stays inside the recipient's window, which ends at chain h + 64 = 75.
    later = []
    for i in range(recovery.MAX_PENDING_RESERVATIONS):
        rec = rb.reserve_for_plan(f"after-{i}", (bytes([100 + i]) * 32,), {ch: 1})
        later.extend(rec.reservations[ch])
        rb.mark_left_device(f"after-{i}")
        rb.mark_dead(f"after-{i}")
    for i in range(recovery.RECOVERY_ZONE_TOP):
        try:
            rec = rb.reserve_for_plan(f"zone-{i}", (bytes([(i % 90) + 120]) * 32,), {ch: 1})
        except ValueError:
            break
        later.extend(rec.reservations[ch])
        rb.mark_left_device(f"zone-{i}")
        rb.mark_dead(f"zone-{i}")
    assert max(later) <= 11 + recovery.RECOVERY_ZONE_TOP < 11 + recovery.TAG_WINDOW_SIZE, max(later)

    # A default (non-fresh) book on a brand-new wallet still starts at counter 0.
    assert recovery.CounterReservationBook().reserve_for_plan(
        "new-0", (bytes([79]) * 32,), {ch: 1}
    ).reservations[ch] == (0,)


def test_registry_entry_authentication() -> None:
    root_mallory = bytes.fromhex("606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f")
    unregistered_addr = 0x0599999999999999999999999999999999999999999999999999999999999999

    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    mallory = keys.WalletRoot(root_mallory).account(SN_SEPOLIA, SAMPLE_POOL, 0)

    alice_entry = kem.derive_combined_keypair(alice).registry_entry(alice.receiver)
    bob_entry = kem.derive_combined_keypair(bob).registry_entry(bob.receiver)
    mallory_kp = kem.derive_combined_keypair(mallory)
    mallory_own_entry = mallory_kp.registry_entry(mallory.receiver)

    # Exact H3 attack: dishonest RPC answers for Bob's address with Bob's real receiver
    # paired with Mallory's KEM public keys.
    substituted_entry = kem.RegistryEntry(
        receiver=bob.receiver,
        pk_xwing=mallory_kp.pk_xwing,
        pk_hqc=mallory_kp.pk_hqc,
    )

    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    commit_a = pool.register(SAMPLE_ADDR_A, *alice_entry.to_felts())
    commit_b = pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    assert commit_a != 0 and commit_b != 0 and commit_a != commit_b
    # Address binding: same entry under a different address produces a different commitment.
    assert bob_entry.commitment(SAMPLE_ADDR_A) != commit_b

    auth = pool.authenticated_state(block_number=42)
    assert auth.registry_commitment_for(SAMPLE_ADDR_B) == commit_b
    assert auth.registry_commitment_for(unregistered_addr) is None

    # 1. Honest lookup, contact opening, zero-lookup payer recovery, and viewing-key import all succeed.
    fetched = kem.fetch_authenticated_registry_entry(
        SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, pool.lookup_registry, auth
    )
    assert fetched == bob_entry
    opened = kem.open_contact(alice, SAMPLE_ADDR_B, fetched, auth=auth)
    pool.publish_contact(opened.record.to_felts())
    recovered = kem.recover_payer_contact(alice, opened.record.to_felts())
    assert recovered == opened

    bob_ivk_str = viewing.IncomingViewingKey.from_account(bob).encode()
    bob_fvk_str = viewing.FullViewingKey.from_account(bob).encode()
    assert (
        viewing.IncomingViewingKey.import_key(
            bob_ivk_str,
            SN_SEPOLIA,
            SAMPLE_POOL,
            bob_entry,
            expected_address=SAMPLE_ADDR_B,
            auth=auth,
        )
        == viewing.IncomingViewingKey.from_account(bob)
    )
    assert (
        viewing.FullViewingKey.import_key(
            bob_fvk_str,
            SN_SEPOLIA,
            SAMPLE_POOL,
            bob_entry,
            expected_address=SAMPLE_ADDR_B,
            auth=auth,
        )
        == viewing.FullViewingKey.from_account(bob)
    )

    # 2. Dishonest RPC substituting Mallory's KEM keys for Bob is refused at fetch and contact opening.
    dishonest_rpc = {SAMPLE_ADDR_B: substituted_entry}.get
    expect_error(
        lambda: kem.fetch_authenticated_registry_entry(
            SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, dishonest_rpc, auth
        ),
        "substituted entry on fetch",
    )
    expect_error(
        lambda: kem.open_contact(alice, SAMPLE_ADDR_B, substituted_entry, auth=auth),
        "substituted entry on open_contact",
    )
    # Round-2 N7: the wallet API cannot skip authentication. Passing no source is refused, so a
    # substituted entry can never be opened through `open_contact`.
    expect_error(
        lambda: kem.open_contact(alice, SAMPLE_ADDR_B, substituted_entry, None),
        "open_contact without an authenticated source",
    )
    expect_error(
        lambda: kem.open_contact(alice, SAMPLE_ADDR_B, bob_entry, None),
        "open_contact without an authenticated source, honest entry",
    )

    # 3. Dishonest RPC substituting an entry on viewing-key import (section 8.4 rule 4) is refused.
    mallory_forged_ivk = viewing.IncomingViewingKey(
        chain=SN_SEPOLIA,
        pool=SAMPLE_POOL,
        receiver=bob.receiver,
        dk_xwing=mallory.dk_xwing,
        dk_hqc=mallory.dk_hqc,
    ).encode()
    # Sanity check: without auth, the self-consistent forged IVK matches substituted_entry.
    assert (
        viewing.IncomingViewingKey.import_key(
            mallory_forged_ivk, SN_SEPOLIA, SAMPLE_POOL, substituted_entry
        ).receiver
        == bob.receiver
    )
    # With storage-proven auth, the forged IVK + substituted entry is refused.
    expect_error(
        lambda: viewing.IncomingViewingKey.import_key(
            mallory_forged_ivk,
            SN_SEPOLIA,
            SAMPLE_POOL,
            substituted_entry,
            expected_address=SAMPLE_ADDR_B,
            auth=auth,
        ),
        "substituted entry on IVK import",
    )
    mallory_fvk_str = viewing.FullViewingKey.from_account(mallory).encode()
    expect_error(
        lambda: viewing.FullViewingKey.import_key(
            mallory_fvk_str,
            SN_SEPOLIA,
            SAMPLE_POOL,
            mallory_own_entry,
            expected_address=SAMPLE_ADDR_B,
            auth=auth,
        ),
        "substituted entry on FVK import",
    )
    expect_error(
        lambda: viewing.IncomingViewingKey.import_key(
            bob_ivk_str, SN_SEPOLIA, SAMPLE_POOL, bob_entry, auth=auth
        ),
        "auth provided without expected_address",
    )

    # 4. Cross-address replay, unregistered address, wrong (chain, pool), and zero commitment refused.
    expect_error(
        lambda: kem.verify_authenticated_registry_entry(
            SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, alice_entry, auth
        ),
        "Alice entry replayed under Bob address",
    )
    expect_error(
        lambda: kem.verify_authenticated_registry_entry(
            SN_SEPOLIA, SAMPLE_POOL, unregistered_addr, bob_entry, auth
        ),
        "unregistered address",
    )
    wrong_pool_auth = kem.AuthenticatedCommitmentSource(
        chain=SN_SEPOLIA,
        pool=SAMPLE_POOL_2,
        block_number=42,
        registry_commitments={SAMPLE_ADDR_B: commit_b},
    )
    expect_error(
        lambda: kem.verify_authenticated_registry_entry(
            SN_SEPOLIA, SAMPLE_POOL, SAMPLE_ADDR_B, bob_entry, wrong_pool_auth
        ),
        "wrong pool in auth source",
    )
    expect_error(
        lambda: kem.AuthenticatedCommitmentSource(
            chain=SN_SEPOLIA,
            pool=SAMPLE_POOL,
            block_number=42,
            registry_commitments={SAMPLE_ADDR_B: 0},
        ),
        "zero commitment in auth source",
    )


def test_completeness_event_accumulators() -> None:
    root_carol = bytes.fromhex("707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f")
    token_usdc = 0x0555555555555555555555555555555555555555555555555555555555555555
    nft_contract = 0x0777777777777777777777777777777777777777777777777777777777777777

    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    carol = keys.WalletRoot(root_carol).account(SN_SEPOLIA, SAMPLE_POOL, 0)

    alice_entry = kem.derive_combined_keypair(alice).registry_entry(alice.receiver)
    bob_entry = kem.derive_combined_keypair(bob).registry_entry(bob.receiver)

    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    pool.register(SAMPLE_ADDR_A, *alice_entry.to_felts())
    pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())

    opened_ab = kem.open_contact(alice, SAMPLE_ADDR_B, bob_entry, auth=pool.authenticated_state())
    pool.publish_contact(opened_ab.record.to_felts())

    # Leaf 0: Alice self-deposit 10,000 ETH.
    pt_dep = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, bytes([0x10]) * 32, 10_000)
    enc_dep = notes.encrypt_note(
        alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_dep
    )
    dep_leaf = pool.deposit_erc20(SAMPLE_TOKEN, 10_000, pt_dep.inner(), enc_dep.to_felts())
    dep_cm = pt_dep.commitment(SN_SEPOLIA, SAMPLE_POOL)

    # Spend leaf 0 -> Leaf 1 (Bob 3,000 ETH, ctr 0) + Leaf 2 (Alice change 7,000 ETH, chg ctr 1).
    pt_b0 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x11]) * 32, 3_000)
    enc_b0 = notes.encrypt_note(opened_ab.k_enc, opened_ab.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_b0)
    pt_c1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, alice.receiver, bytes([0x12]) * 32, 7_000)
    enc_c1 = notes.encrypt_note(
        alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_c1
    )
    bob_leaf0, chg1_leaf = pool.apply_spend(
        (
            blake.nullifier(alice.nk, dep_cm, dep_leaf),
            alice.sticky_dummy(dep_cm, dep_leaf).nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN),
        ),
        (
            (pt_b0.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_b0.to_felts()),
            (pt_c1.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_c1.to_felts()),
        ),
    )

    # Spend leaf 2 with invoke -> Leaf 3 (Bob 2,000 ETH, ctr 1) + Leaf 4 (dummy) + Leaf 5 (Alice 900 USDC open note).
    chg1_cm = pt_c1.commitment(SN_SEPOLIA, SAMPLE_POOL)
    pt_b1 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x13]) * 32, 2_000)
    enc_b1 = notes.encrypt_note(opened_ab.k_enc, opened_ab.k_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_b1)
    dummy = notes.create_dummy_output(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN)
    open_inner, open_enc = notes.build_open_destination_payload(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        SAMPLE_POOL,
        2,
        token_usdc,
        alice.receiver,
        bytes([0x14]) * 32,
    )
    pool.apply_spend_with_invoke(
        (
            blake.nullifier(alice.nk, chg1_cm, chg1_leaf),
            alice.sticky_dummy(chg1_cm, chg1_leaf).nullifier(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN),
        ),
        (
            (pt_b1.commitment(SN_SEPOLIA, SAMPLE_POOL), enc_b1.to_felts()),
            (dummy.commitment, dummy.encrypted.to_felts()),
        ),
        [(1, token_usdc, 900, open_inner, open_enc.to_felts())],
    )

    # Leaf 6: ERC721 deposit to Bob (emits AssetRegistered).
    nft_asset = poseidon.asset_id(721, nft_contract, (42, 0))
    pt_nft = notes.make_ordinary_plaintext(nft_asset, bob.receiver, bytes([0x15]) * 32, 1)
    enc_nft = notes.encrypt_note(opened_ab.k_enc, opened_ab.k_tag, SN_SEPOLIA, SAMPLE_POOL, 2, pt_nft)
    registered_aid, nft_leaf = pool.deposit_erc721(nft_contract, (42, 0), pt_nft.inner(), enc_nft.to_felts())
    assert registered_aid == nft_asset

    base = pool.snapshot(block_number=100)
    assert base.auth.contact_accumulator != 0
    assert base.auth.note_accumulator != 0
    assert base.auth.nullifier_accumulator != 0
    assert base.auth.open_funded_accumulator != 0
    assert base.auth.asset_accumulator != 0

    # Honest baseline passes every check.
    alice_ok = recovery.recover_wallet(ROOT_A, base)
    bob_ok = recovery.recover_wallet(ROOT_B, base)
    assert alice_ok.completeness.complete is True
    assert bob_ok.completeness.complete is True
    assert alice_ok.unspent_balances() == {token_usdc: 900}
    assert bob_ok.unspent_balances() == {SAMPLE_TOKEN: 5_000, nft_asset: 1}
    bob_nft = [n for n in bob_ok.owned_notes if n.leaf_index == nft_leaf][0]
    assert bob_nft.asset_kind == "ERC721"

    # Attack 1: Swapped contact record (same contact_count=1, valid 182 felts).
    fake_contact = kem._open_contact_unverified(carol, SAMPLE_ADDR_B, bob_entry)
    swapped_contact_ev = recovery.ContactPublishedEvent(
        contact_index=0, words=tuple(fake_contact.record.to_felts())
    )
    snap_swapped_contact = recovery.PoolSnapshot(**{**base.__dict__, "contacts": (swapped_contact_ev,)})
    res_sc = recovery.recover_wallet(ROOT_B, snap_swapped_contact)
    assert res_sc.completeness.complete is False
    assert res_sc.completeness.contact_count_mismatch is False
    assert res_sc.completeness.missing_contact_indices is False
    assert res_sc.completeness.root_mismatch is False
    assert res_sc.completeness.contact_acc_mismatch is True
    assert len(res_sc.owned_notes) == 0  # Bob would silently miss all notes without the accumulator.

    # Attack 2: Swapped note ciphertext WITH recomputed delivery_digest (passes digest & Merkle root!).
    fake_words = tuple(notes.create_dummy_output(SN_SEPOLIA, SAMPLE_POOL, SAMPLE_TOKEN).encrypted.to_felts())
    fake_digest = notes.delivery_digest(fake_words)
    orig_leaf = base.notes[bob_leaf0]
    swapped_note_ev = recovery.NotePublishedEvent(
        index=orig_leaf.index,
        commitment=orig_leaf.commitment,
        digest=fake_digest,
        words=fake_words,
    )
    mod_notes = list(base.notes)
    mod_notes[bob_leaf0] = swapped_note_ev
    snap_swapped_note = recovery.PoolSnapshot(**{**base.__dict__, "notes": tuple(mod_notes)})
    res_sn = recovery.recover_wallet(ROOT_B, snap_swapped_note)
    assert res_sn.completeness.complete is False
    assert res_sn.completeness.bad_digests == ()  # Recomputed digest passes per-event digest check.
    assert res_sn.completeness.leaf_count_mismatch is False
    assert res_sn.completeness.root_mismatch is False
    assert res_sn.completeness.note_acc_mismatch is True
    assert res_sn.unspent_balances()[SAMPLE_TOKEN] == 2_000  # 3,000 ETH note hidden without accumulator.

    # Attack 3: Hidden NullifierSpent event (and reordered NullifierSpent events).
    snap_hidden_nf = recovery.PoolSnapshot(
        **{**base.__dict__, "nullifier_events": base.nullifier_events[1:]}
    )
    res_hnf = recovery.recover_wallet(ROOT_A, snap_hidden_nf)
    assert res_hnf.completeness.complete is False
    assert res_hnf.completeness.root_mismatch is False
    assert res_hnf.completeness.note_acc_mismatch is False
    assert res_hnf.completeness.nullifier_acc_mismatch is True
    assert res_hnf.unspent_balances().get(SAMPLE_TOKEN) == 10_000  # Inflated balance caught!

    reordered_nfs = (base.nullifier_events[1], base.nullifier_events[0]) + base.nullifier_events[2:]
    snap_reordered_nf = recovery.PoolSnapshot(**{**base.__dict__, "nullifier_events": reordered_nfs})
    res_rnf = recovery.recover_wallet(ROOT_A, snap_reordered_nf)
    assert res_rnf.completeness.complete is False
    assert res_rnf.completeness.nullifier_acc_mismatch is True

    # Attack 4: Hidden OpenNoteFunded event.
    snap_hidden_open = recovery.PoolSnapshot(**{**base.__dict__, "open_funded_events": ()})
    res_hopen = recovery.recover_wallet(ROOT_A, snap_hidden_open)
    assert res_hopen.completeness.complete is False
    assert res_hopen.completeness.root_mismatch is False
    assert res_hopen.completeness.note_acc_mismatch is False
    assert res_hopen.completeness.open_funded_acc_mismatch is True
    assert token_usdc not in res_hopen.unspent_balances()  # Missing swap output caught!

    # Attack 5: Hidden AssetRegistered event (prevents ERC721 -> ERC20 misclassification).
    snap_hidden_asset = recovery.PoolSnapshot(**{**base.__dict__, "asset_events": ()})
    res_hasset = recovery.recover_wallet(ROOT_B, snap_hidden_asset)
    assert res_hasset.completeness.complete is False
    assert res_hasset.completeness.root_mismatch is False
    assert res_hasset.completeness.note_acc_mismatch is False
    assert res_hasset.completeness.asset_acc_mismatch is True
    hidden_nft = [n for n in res_hasset.owned_notes if n.leaf_index == nft_leaf][0]
    assert hidden_nft.asset_kind == "Unknown"  # Not misclassified as ERC20!

    # Attack 6: Wrong (chain, pool) context on authenticated commitment source.
    bad_auth = kem.AuthenticatedCommitmentSource(
        chain=SN_SEPOLIA,
        pool=SAMPLE_POOL_2,
        block_number=100,
        registry_commitments=dict(base.auth.registry_commitments),
        leaf_count=base.auth.leaf_count,
        merkle_root=base.auth.merkle_root,
        contact_count=base.auth.contact_count,
        contact_accumulator=base.auth.contact_accumulator,
        note_accumulator=base.auth.note_accumulator,
        nullifier_accumulator=base.auth.nullifier_accumulator,
        open_funded_accumulator=base.auth.open_funded_accumulator,
        asset_accumulator=base.auth.asset_accumulator,
    )
    snap_bad_auth = recovery.PoolSnapshot(**{**base.__dict__, "auth": bad_auth})
    res_ba = recovery.recover_wallet(ROOT_B, snap_bad_auth)
    assert res_ba.completeness.complete is False
    assert res_ba.completeness.auth_context_mismatch is True


def _spam_record(i: int) -> list[int]:
    """A contact record that passes the pool's checks but means nothing (pool V4 spec §7.2)."""
    return [(i * 1000 + j + 1) for j in range(kem.CONTACT_RECORD_FELTS)]


def test_pool_contract_checks_and_checkpoints() -> None:
    """The simulated pool runs the contract's checks only, and writes each checkpoint once."""
    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL, checkpoint_interval=4)

    # Contract checks only: spam-shaped records and entries pass, wallet validation doesn't run.
    for i in range(9):
        pool.set_block(10 + i)
        assert pool.publish_contact(_spam_record(i)) == i
    # The last byte of pk_hqc has its unused top bits set: in range for the pool, invalid for a wallet.
    junk_recv, junk_pk = [5, 6], [7] * (kem.REGISTRY_PK_FELTS - 1) + [0xFF]
    pool.register(0x0999, junk_recv, junk_pk)
    expect_error(lambda: pool.lookup_registry(0x0999), "lookup of a malformed entry")
    assert 0x0999 not in pool.snapshot().registry

    # The contract refusals.
    expect_error(lambda: pool.publish_contact(_spam_record(0)[:-1]), "183-felt record")
    big = _spam_record(0)
    big[0] = 1 << 248
    expect_error(lambda: pool.publish_contact(big), "record word 0 at 2^248")
    last = _spam_record(0)
    last[-1] = 1 << 64
    expect_error(lambda: pool.publish_contact(last), "record word 183 at 2^64")
    expect_error(lambda: pool.register(0, junk_recv, junk_pk), "zero caller")
    expect_error(lambda: pool.register(0x0998, [0, 0], junk_pk), "zero receiver")
    expect_error(lambda: pool.register(0x0998, [1 << 128, 0], junk_pk), "receiver half at 2^128")
    expect_error(lambda: pool.register(0x0998, junk_recv, [0] * kem.REGISTRY_PK_FELTS), "all-zero pk_kem")
    expect_error(lambda: pool.register(0x0998, junk_recv, junk_pk[:-1]), "111-felt pk_kem")
    bad_pk = list(junk_pk)
    bad_pk[-1] = 1 << 128
    expect_error(lambda: pool.register(0x0998, junk_recv, bad_pk), "pk_kem word 111 at 2^128")
    expect_error(lambda: pool.register(0x0999, junk_recv, junk_pk), "second registration")

    # Checkpoints after records 3 and 7 (positions + 1 = 4 and 8), each with its own block.
    auth = pool.authenticated_state()
    acc = 0
    for i in range(9):
        digest = poseidon.contact_record_digest(kem.CONTACT_RECORD_BYTES, tuple(_spam_record(i)))
        acc = poseidon.acc_contact_step(acc, i, digest)
        if i == 3:
            assert auth.checkpoints[(poseidon.ACC_CONTACT_TAG, 1)] == (acc, 13)
        if i == 7:
            assert auth.checkpoints[(poseidon.ACC_CONTACT_TAG, 2)] == (acc, 17)
    assert acc == auth.contact_accumulator
    assert (poseidon.ACC_CONTACT_TAG, 3) not in auth.checkpoints
    assert auth.registration_contact_counts[0x0999] == 9

    # Notes: a spend straddling a boundary writes the checkpoint after the boundary note only.
    notes_pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL, checkpoint_interval=4)
    words = [i + 1 for i in range(notes.PAYLOAD_LENGTH)]
    for i in range(3):
        notes_pool.deposit_erc20(SAMPLE_TOKEN, 10 + i, bytes([0x40 + i]) * 32, words)
    note_acc_3 = notes_pool.authenticated_state().note_accumulator
    notes_pool.apply_spend(
        (bytes([0x51]) * 32, bytes([0x52]) * 32),
        ((bytes([0x61]) * 32, words), (bytes([0x62]) * 32, words)),
    )
    a = notes_pool.authenticated_state()
    cm3 = bytes([0x61]) * 32
    expected = poseidon.acc_note_step(note_acc_3, 3, cm3, notes.delivery_digest(words))
    assert a.checkpoints[(poseidon.ACC_NOTE_TAG, 1)][0] == expected != a.note_accumulator
    assert (poseidon.ACC_NF_TAG, 1) not in a.checkpoints and a.nullifier_count == 2


def test_contact_stream_late_start() -> None:
    """A new device starts at index 0's registration and still proves the stream (formats §7.1)."""
    w_a = keys.WalletRoot(ROOT_A)
    alice = w_a.account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    alice_entry = kem.derive_combined_keypair(alice).registry_entry(alice.receiver)
    bob_entry = kem.derive_combined_keypair(bob).registry_entry(bob.receiver)

    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL, checkpoint_interval=4)
    for i in range(9):  # spam from before Alice joined
        pool.publish_contact(_spam_record(i))
    alice_commit = pool.register(SAMPLE_ADDR_A, *alice_entry.to_felts())  # c0 = 9
    pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    opened = kem.open_contact(alice, SAMPLE_ADDR_B, bob_entry, auth=pool.authenticated_state())
    pool.publish_contact(opened.record.to_felts())  # index 9
    for i in range(9, 12):
        pool.publish_contact(_spam_record(i))  # indexes 10..12
    snap = pool.snapshot()
    auth = snap.auth

    start, value, _block = recovery.contact_stream_start(auth, SAMPLE_ADDR_A, alice_commit)
    assert start == 8  # floor(9 / 4) * 4: records 8 and up are still scanned
    assert recovery.verify_contact_suffix(snap.contacts, start, value, auth)

    # A dishonest RPC can't make the wallet skip, reorder or change a record.
    dropped = tuple(ev for ev in snap.contacts if ev.contact_index != 9)
    assert not recovery.verify_contact_suffix(dropped, start, value, auth)
    changed = tuple(
        recovery.ContactPublishedEvent(ev.contact_index, ev.words[:-1] + (ev.words[-1] ^ 1,))
        if ev.contact_index == 10
        else ev
        for ev in snap.contacts
    )
    assert not recovery.verify_contact_suffix(changed, start, value, auth)
    assert not recovery.verify_contact_suffix(snap.contacts, start, value + 1, auth)

    # A wrong address, or a copy's commitment, means a fold from record 0, which also verifies.
    copy_commit = pool.register(0x0777, *alice_entry.to_felts())
    snap2 = pool.snapshot()
    assert recovery.contact_stream_start(snap2.auth, 0x0777, alice_commit) == (0, 0, 0)
    assert recovery.contact_stream_start(snap2.auth, SAMPLE_ADDR_A, copy_commit) == (0, 0, 0)
    assert recovery.verify_contact_suffix(snap2.contacts, 0, 0, snap2.auth)
    # An index 0 registered before the first checkpoint starts at 0 (checkpoint 0 is implicit).
    early = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL, checkpoint_interval=4)
    early_commit = early.register(SAMPLE_ADDR_A, *alice_entry.to_felts())
    early.publish_contact(_spam_record(0))
    assert recovery.contact_stream_start(
        early.authenticated_state(), SAMPLE_ADDR_A, early_commit
    ) == (0, 0, 0)


def test_registry_write_once_and_copies() -> None:
    """Verify the write-once rule, that copied entries change nothing, and pre-registration self-validation."""
    w_a = keys.WalletRoot(ROOT_A)
    acct0 = w_a.account(SN_SEPOLIA, SAMPLE_POOL, 0)
    acct1 = w_a.account(SN_SEPOLIA, SAMPLE_POOL, 1)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)

    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)

    # Wallet self-validation succeeds before write-once submission.
    recv0, pk0, commit0 = kem.prepare_registration_calldata(acct0, SAMPLE_ADDR_A)
    assert len(recv0) == 2 and len(pk0) == kem.REGISTRY_PK_FELTS == 112 and commit0 != 0
    assert pool.register(SAMPLE_ADDR_A, recv0, pk0) == commit0
    assert pool.authenticated_state().registry_commitment_for(SAMPLE_ADDR_A) == commit0

    # Write-once rule: same address cannot overwrite with the same entry OR a different entry.
    expect_error(
        lambda: pool.register(SAMPLE_ADDR_A, recv0, pk0),
        "write-once overwrite with same entry",
    )
    bob_recv, bob_pk, _ = kem.prepare_registration_calldata(bob, SAMPLE_ADDR_B)
    expect_error(
        lambda: pool.register(SAMPLE_ADDR_A, bob_recv, bob_pk),
        "write-once overwrite with different entry",
    )

    # Decided 2026-12-11 (ADR-0030): the pool no longer refuses a `receiver` registered elsewhere, so
    # nobody can squat one. Anyone may copy a public entry to their own address. The copy gets its
    # own address-bound commitment, and the original entry is unchanged.
    copy_commit = pool.register(SAMPLE_ADDR_B, recv0, pk0)
    assert copy_commit != commit0
    assert pool.authenticated_state().registry_commitment_for(SAMPLE_ADDR_A) == commit0
    assert pool.lookup_registry(SAMPLE_ADDR_A) == pool.lookup_registry(SAMPLE_ADDR_B)

    # Distinct account_index (acct1) produces a distinct receiver and registers cleanly under a second address.
    addr_a2 = 0x0511111111111111111111111111111111111111111111111111111111111111
    recv1, pk1, commit1 = kem.prepare_registration_calldata(acct1, addr_a2)
    assert acct1.receiver != acct0.receiver
    assert pool.register(addr_a2, recv1, pk1) == commit1

    # Self-validation rejects invalid caller address before registration.
    expect_error(
        lambda: kem.prepare_registration_calldata(acct0, 0),
        "zero caller address in prepare_registration_calldata",
    )
    expect_error(
        lambda: kem.prepare_registration_calldata(acct0, 1 << 251),
        "out-of-range caller address in prepare_registration_calldata",
    )


def test_late_notes_and_live_recovery_parity() -> None:
    """Verify L1 full tag retention (0..highest_matched), live vs recovery parity, and M2 zero-lookup recovery."""
    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob = keys.WalletRoot(ROOT_B).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    bob_entry = kem.derive_combined_keypair(bob).registry_entry(bob.receiver)

    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    pool.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    opened = kem.open_contact(alice, SAMPLE_ADDR_B, bob_entry, auth=pool.authenticated_state())
    pool.publish_contact(opened.record.to_felts())

    bob_live = recovery.LiveWalletScanner(ROOT_B, SN_SEPOLIA, SAMPLE_POOL)
    alice_live = recovery.LiveWalletScanner(ROOT_A, SN_SEPOLIA, SAMPLE_POOL)

    # Part A (L1 stale_duplicate_loss): Send 71 notes (counters 0..70, skipping 5 initially, then arriving late!).
    expected_total = 0
    for ctr in range(71):
        if ctr == 5:
            continue
        amt = 100 + ctr
        expected_total += amt
        rho = hashlib.sha256(b"rho-ctr-" + ctr.to_bytes(4, "big")).digest()
        pt = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, rho, amt)
        enc = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, ctr, pt)
        pool.deposit_erc20(SAMPLE_TOKEN, amt, pt.inner(), enc.to_felts())

    snap_before_late = pool.snapshot(block_number=10)
    bob_live_1 = bob_live.sync(snap_before_late)
    alice_live_1 = alice_live.sync(snap_before_late)
    assert bob_live_1.incoming_contacts[(0, opened.contact_id)].highest_matched == 70
    assert bob_live_1.unspent_balances() == {SAMPLE_TOKEN: expected_total}
    assert alice_live_1.outgoing_contacts[(0, SAMPLE_ADDR_B)].highest_matched == 70

    # Now a LATE note at counter 5 arrives after counter 70 (distance 65 > 64!).
    late_amt = 5555
    expected_total += late_amt
    rho_late = hashlib.sha256(b"rho-late-5").digest()
    pt_late = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, rho_late, late_amt)
    enc_late = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 5, pt_late)
    pool.deposit_erc20(SAMPLE_TOKEN, late_amt, pt_late.inner(), enc_late.to_felts())

    snap_after_late = pool.snapshot(block_number=11)
    bob_live_2 = bob_live.sync(snap_after_late)
    bob_fresh_2 = recovery.recover_wallet(ROOT_B, snap_after_late)
    assert bob_live_2.unspent_balances() == {SAMPLE_TOKEN: expected_total}
    assert bob_fresh_2.owned_notes == bob_live_2.owned_notes
    assert bob_fresh_2.unspent_balances() == bob_live_2.unspent_balances()
    assert any(n.counter == 5 and n.amount == late_amt for n in bob_live_2.owned_notes)

    # M2 check: Alice recovers every outgoing contact and sent note even when snapshot.registry is EMPTY!
    snap_no_registry = recovery.PoolSnapshot(**{**snap_after_late.__dict__, "registry": {}})
    alice_fresh_no_reg = recovery.recover_wallet(ROOT_A, snap_no_registry)
    assert alice_fresh_no_reg.completeness.complete is True
    assert (0, SAMPLE_ADDR_B) in alice_fresh_no_reg.outgoing_contacts
    assert alice_fresh_no_reg.outgoing_contacts[(0, SAMPLE_ADDR_B)].next_counter == 71
    assert len(alice_fresh_no_reg.sent_notes) == 71
    assert sum(n.amount for n in alice_fresh_no_reg.sent_notes) == expected_total

    # Part B (L1 live vs fresh recovery parity on cross-batch out-of-order deliveries):
    # Batch 1 has counter 0 (window [0..64]) and counter 65 (outside [0..64]!).
    # Batch 2 delivers counter 2 (advancing highest_matched -> 2, window -> [0..66]), which must
    # retroactively credit counter 65 from Batch 1 in LiveWalletScanner just as in recover_wallet!
    pool2 = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)
    pool2.register(SAMPLE_ADDR_B, *bob_entry.to_felts())
    pool2.publish_contact(opened.record.to_felts())

    pt_c0 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x41]) * 32, 100)
    enc_c0 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_c0)
    pool2.deposit_erc20(SAMPLE_TOKEN, 100, pt_c0.inner(), enc_c0.to_felts())

    pt_c65 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x42]) * 32, 6500)
    enc_c65 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 65, pt_c65)
    pool2.deposit_erc20(SAMPLE_TOKEN, 6500, pt_c65.inner(), enc_c65.to_felts())

    live2 = recovery.LiveWalletScanner(ROOT_B, SN_SEPOLIA, SAMPLE_POOL)
    snap_b1 = pool2.snapshot(block_number=20)
    r_b1_live = live2.sync(snap_b1)
    r_b1_fresh = recovery.recover_wallet(ROOT_B, snap_b1)
    assert [n.amount for n in r_b1_live.owned_notes] == [100]
    assert r_b1_live.owned_notes == r_b1_fresh.owned_notes

    # Batch 2 arrives with counter 2.
    pt_c2 = notes.make_ordinary_plaintext(SAMPLE_TOKEN, bob.receiver, bytes([0x43]) * 32, 200)
    enc_c2 = notes.encrypt_note(opened.k_enc, opened.k_tag, SN_SEPOLIA, SAMPLE_POOL, 2, pt_c2)
    pool2.deposit_erc20(SAMPLE_TOKEN, 200, pt_c2.inner(), enc_c2.to_felts())

    snap_b2 = pool2.snapshot(block_number=21)
    r_b2_live = live2.sync(snap_b2)
    r_b2_fresh = recovery.recover_wallet(ROOT_B, snap_b2)
    assert sorted(n.amount for n in r_b2_live.owned_notes) == [100, 200, 6500]
    assert r_b2_live.owned_notes == r_b2_fresh.owned_notes
    assert r_b2_live.unspent_balances() == r_b2_fresh.unspent_balances() == {SAMPLE_TOKEN: 6800}
    assert r_b2_live.incoming_contacts[(0, opened.contact_id)].next_counter == 66


def test_asset_registration_validation() -> None:
    """Verify Section 7.3 step 7: valid 721/1155 AssetRegistered accepted; mismatched registration rejected."""
    nft_contract = 0x0666666666666666666666666666666666666666666666666666666666666666
    sft_contract = 0x0677777777777777777777777777777777777777777777777777777777777777

    alice = keys.WalletRoot(ROOT_A).account(SN_SEPOLIA, SAMPLE_POOL, 0)
    pool = recovery.SimulatedPool(SN_SEPOLIA, SAMPLE_POOL)

    # Deposit a valid ERC721 (token_id = 7) and valid ERC1155 (token_id = 9, amount = 50) to Alice's change channel.
    aid_721 = poseidon.asset_id(721, nft_contract, (7, 0))
    pt_721 = notes.make_ordinary_plaintext(aid_721, alice.receiver, bytes([0x51]) * 32, 1)
    enc_721 = notes.encrypt_note(alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 0, pt_721)
    reg_721, leaf_721 = pool.deposit_erc721(nft_contract, (7, 0), pt_721.inner(), enc_721.to_felts())
    assert reg_721 == aid_721

    aid_1155 = poseidon.asset_id(1155, sft_contract, (9, 0))
    pt_1155 = notes.make_ordinary_plaintext(aid_1155, alice.receiver, bytes([0x52]) * 32, 50)
    enc_1155 = notes.encrypt_note(alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, SAMPLE_POOL, 1, pt_1155)
    reg_1155, leaf_1155 = pool.deposit_erc1155(
        sft_contract, (9, 0), 50, pt_1155.inner(), enc_1155.to_felts()
    )
    assert reg_1155 == aid_1155

    snap = pool.snapshot()
    res_ok = recovery.recover_wallet(ROOT_A, snap)
    assert res_ok.completeness.complete is True
    by_leaf = {n.leaf_index: n for n in res_ok.owned_notes}
    assert by_leaf[leaf_721].asset_kind == "ERC721" and by_leaf[leaf_721].amount == 1
    assert by_leaf[leaf_1155].asset_kind == "ERC1155" and by_leaf[leaf_1155].amount == 50

    # Section 7.3 step 7 negative case: AssetRegistered event maps `aid_721` to the WRONG token_id `(99, 0)`,
    # so `asset_id(721, nft_contract, (99, 0)) != aid_721`. Even if `asset_accumulator` commits to that
    # malformed event, step 7 must reject the note rather than crediting it.
    bad_asset_ev = recovery.AssetRegisteredEvent(
        asset=aid_721, standard=721, contract=nft_contract, token_id=(99, 0)
    )
    bad_events = (bad_asset_ev, snap.asset_events[1])
    bad_asset_acc = 0
    for ev in bad_events:
        bad_asset_acc = poseidon.acc_asset_step(
            bad_asset_acc, ev.asset, ev.standard, ev.contract, ev.token_id
        )
    auth_with_bad_reg = kem.AuthenticatedCommitmentSource(
        chain=snap.auth.chain,
        pool=snap.auth.pool,
        block_number=snap.auth.block_number,
        registry_commitments=dict(snap.auth.registry_commitments),
        leaf_count=snap.auth.leaf_count,
        merkle_root=snap.auth.merkle_root,
        contact_count=snap.auth.contact_count,
        contact_accumulator=snap.auth.contact_accumulator,
        note_accumulator=snap.auth.note_accumulator,
        nullifier_accumulator=snap.auth.nullifier_accumulator,
        open_funded_accumulator=snap.auth.open_funded_accumulator,
        asset_accumulator=bad_asset_acc,
    )
    snap_bad_reg = recovery.PoolSnapshot(
        **{**snap.__dict__, "asset_events": bad_events, "auth": auth_with_bad_reg}
    )
    res_bad = recovery.recover_wallet(ROOT_A, snap_bad_reg)
    assert res_bad.completeness.complete is True
    credited_leaves = {n.leaf_index for n in res_bad.owned_notes}
    assert leaf_721 not in credited_leaves, "note with mismatched AssetRegistered was credited"
    assert leaf_1155 in credited_leaves


def test_policy_known_answers() -> None:
    expected = json.loads((SPEC_DIR / "policy-vectors.json").read_text(encoding="utf-8"))
    seed = bytes(range(32))
    root = keys.outis_root_from_seed(seed)
    acct = keys.WalletRoot(root).account(123, 456, 0)
    pt = policy.PolicyPlaintext(789, 100, 10, 11, 12, 13, bytes(range(32)), bytes(range(16)), 0)
    rebuilt = policy.rebuild_policy(acct, pt)
    split = policy.SplitPlaintext(789, acct.receiver, bytes(range(1, 33)), 100, 1)
    values = {
        "seed": seed.hex(), "root": root.hex(), "chain": 123, "pool": 456, "account": 0,
        "backup": pt.to_bytes().hex(), "split": split.to_bytes().hex(),
        "cap": rebuilt.cap.hex(), "rho": rebuilt.rho.hex(), "salt": rebuilt.salt.hex(),
        "refund_rho": rebuilt.refund_rho.hex(), "refund_nonce": rebuilt.refund_nonce.hex(),
        "refund_plaintext": rebuilt.refund_plaintext.to_bytes().hex(),
        "refund_wire": rebuilt.refund.to_bytes().hex(),
        "refund_delivery": str(rebuilt.refund.delivery_digest()),
        "outcome_tag": policy.outcome_tag(acct.k_change_tag, bytes(range(24))).hex(),
        "o0": rebuilt.o0.hex(), "policy": rebuilt.policy.hex(), "pnk": rebuilt.pnk.hex(),
        "policy_id": rebuilt.policy_id.hex(), "leaf": rebuilt.leaf.hex(),
    }
    assert values == expected
    assert policy.PolicyPlaintext.from_bytes(pt.to_bytes()) == pt
    assert policy.SplitPlaintext.from_bytes(split.to_bytes()) == split
    assert policy.decrypt_payload(acct.k_change_enc, 123, 456, 0, rebuilt.refund) == rebuilt.refund_plaintext.to_bytes()
    assert policy.decrypt_payload(acct.k_change_enc, 123, 456, 1, rebuilt.refund) is None
    assert notes.decrypt_note(acct.k_change_enc, 123, 456, 0, rebuilt.refund) == rebuilt.refund_plaintext
    assert split.value_and_commitment(123, 456, 37)[0] == 63
    expect_error(lambda: split.value_and_commitment(123, 456, 100), "zero split remainder")
    expect_error(lambda: policy.PolicyPlaintext.from_bytes(pt.to_bytes()[:-1] + b'\x01'), "policy padding")
    expect_error(lambda: notes.NotePlaintext.from_bytes(pt.to_bytes()), "legacy policy rejection")
    expect_error(lambda: notes.NotePlaintext.from_bytes(split.to_bytes()), "legacy split rejection")
    used = {b'\x01' * 16}
    def reserve(nonce: bytes) -> bool:
        if nonce in used:
            return False
        used.add(nonce)
        return True
    with patch.object(policy.secrets, 'token_bytes', side_effect=[b'\x01' * 16, b'\x02' * 16]):
        assert policy.new_policy_nonce(reserve) == b'\x02' * 16
    assert b'\x02' * 16 in used


def test_policy_backup_seed_recovery() -> None:
    seed = bytes(range(32))
    root = keys.outis_root_from_seed(seed)
    acct = keys.WalletRoot(root).account(123, 456, 0)
    backup = policy.PolicyPlaintext(789, 100, 10, 11, 12, 13, bytes(range(32)), bytes(range(16)), 0)
    rebuilt = policy.rebuild_policy(acct, backup)
    pool = recovery.SimulatedPool(123, 456)
    def encrypted(raw: bytes, counter: int) -> notes.EncryptedNote:
        return policy.encrypt_payload(acct.k_change_enc, 123, 456, counter,
                                      notes.note_tag(acct.k_change_tag, counter),
                                      bytes([counter + 1]) * 24, raw)
    # An authenticated but malformed backup must not prevent a later valid backup.
    malformed = backup.to_bytes()[:-1] + b'\x01'
    pool._append_note(b'\x01' * 32, encrypted(malformed, 0).to_felts())
    pool._append_note(rebuilt.leaf, encrypted(backup.to_bytes(), 1).to_felts())
    pool._append_note(b'\x02' * 32, encrypted(backup.to_bytes(), 2).to_felts())
    refund_leaf = rebuilt.refund_plaintext.commitment(123, 456)
    pool._append_note(refund_leaf, rebuilt.refund.to_felts())
    snapshot = pool.snapshot()
    fresh = recovery.recover_wallet(keys.outis_root_from_seed(seed), snapshot)
    live = recovery.LiveWalletScanner(keys.outis_root_from_seed(seed), 123, 456).sync(snapshot)
    for result in (fresh, live):
        assert result.completeness.complete
        assert len(result.policy_backups) == 1
        restored = result.policy_backups[0]
        assert restored.leaf_index == 1 and restored.rebuilt == rebuilt
        assert restored.counter == 1 and not restored.spent
        assert result.change_next_counters[0] == 2
        assert result.highest_used_account == 0
        assert result.unspent_balances() == {789: 100}
        assert result.owned_notes[0].counter is None
    full_view = recovery.scan_with_viewing_key(viewing.FullViewingKey.from_account(acct), snapshot)
    assert not full_view.completeness.complete and full_view.completeness.unverified_policy_backups
    assert full_view.unspent_balances() == {789: 100}
    assert len(full_view.policy_backups) == 0
    forged_pool = recovery.SimulatedPool(123, 456)
    forged_pool._append_note(b'\x03' * 32, encrypted(backup.to_bytes(), 63).to_felts())
    seed_view = recovery.recover_wallet(root, forged_pool.snapshot())
    full_view = recovery.scan_with_viewing_key(viewing.FullViewingKey.from_account(acct), forged_pool.snapshot())
    assert seed_view.change_next_counters[0] == 0
    assert full_view.change_next_counters[0] == 64
    assert not full_view.completeness.complete and full_view.completeness.unverified_policy_backups
    delayed = recovery.LiveWalletScanner(keys.outis_root_from_seed(seed), 123, 456)
    missing = replace(snapshot, notes=tuple(n for n in snapshot.notes if n.index != 1))
    assert not delayed.sync(missing).completeness.complete
    caught_up = delayed.sync(snapshot)
    assert caught_up.completeness.complete and caught_up.policy_backups == fresh.policy_backups
    assert caught_up.owned_notes == fresh.owned_notes
    altered = tuple(replace(n, commitment=b'\x07' * 32) if n.index == 1 else n for n in snapshot.notes)
    delayed = recovery.LiveWalletScanner(keys.outis_root_from_seed(seed), 123, 456)
    assert not delayed.sync(replace(snapshot, notes=altered)).completeness.complete
    repaired = delayed.sync(snapshot)
    assert repaired.completeness.complete and repaired.policy_backups == fresh.policy_backups
    assert repaired.owned_notes == fresh.owned_notes


def test_policy_split_candidates() -> None:
    root = keys.outis_root_from_seed(bytes(range(32)))
    acct = keys.WalletRoot(root).account(123, 456, 0)
    pool = recovery.SimulatedPool(123, 456)
    for side in (0, 1):
        pt = policy.SplitPlaintext(789, acct.receiver, bytes([side + 10]) * 32,
                                   0 if side == 0 else 100, side)
        nonce = bytes([side + 20]) * 24
        enc = policy.encrypt_payload(acct.k_change_enc, 123, 456, 0,
                                     policy.outcome_tag(acct.k_change_tag, nonce), nonce, pt.to_bytes())
        _, cm = pt.value_and_commitment(123, 456, 37)
        pool._append_note(cm, enc.to_felts())
    ch = recovery.ChannelTracker("change", "change", 0, acct.receiver,
                                 acct.k_change_enc, acct.k_change_tag, nk=acct.nk)
    snapshot = pool.snapshot()
    live = recovery.LiveWalletScanner(root, 123, 456)
    for result in (recovery.recover_wallet(root, snapshot), live.sync(snapshot)):
        assert not result.completeness.complete and result.completeness.unvalued_policy_notes
        assert len(result.unvalued_policy_notes) == 2 and not result.owned_notes
    def scan(snap):
        return recovery._scan_policy_outcomes(snap, list(snap.notes), set(), [ch], {}, True)
    owned, sent, missing = scan(snapshot)
    assert not owned and not sent and len(missing) == 2
    pool._policy_events.append(recovery.PolicySettledEvent(0, 38))
    owned, sent, wrong = scan(pool.snapshot())
    assert not owned and len(wrong) == 2
    pool._policy_events.append(recovery.PolicySettledEvent(0, 37))
    owned, sent, missing = scan(pool.snapshot())
    assert not sent and not missing
    assert {n.leaf_index: n.amount for n in owned} == {0: 37, 1: 63}
    assert all(n.counter is None for n in owned) and ch.highest_matched is None
    for result in (recovery.recover_wallet(root, pool.snapshot()), live.sync(pool.snapshot())):
        assert result.completeness.complete and not result.unvalued_policy_notes
        assert {n.leaf_index: n.amount for n in result.owned_notes} == {0: 37, 1: 63}
        assert result.change_next_counters[0] == 0


def test_policy_contact_checkpoint_start() -> None:
    acct = keys.WalletRoot(ROOT_A).account(123, 456, 0)
    pool = recovery.SimulatedPool(123, 456, checkpoint_interval=2)
    payload = notes.encrypt_note(acct.k_change_enc, acct.k_change_tag, 123, 456, 0,
                                 notes.make_ordinary_plaintext(789, acct.receiver, b'\x09' * 32, 1),
                                 nonce=b'\x07' * 24)
    pool.set_block(1)
    for i in (1, 2):
        pool._append_note(bytes([i]) * 32, payload.to_felts())
    pool.set_block(2)
    pool.publish_contact([0] * kem.CONTACT_RECORD_FELTS)
    pool.publish_contact([0] * kem.CONTACT_RECORD_FELTS)
    pool.publish_contact([0] * kem.CONTACT_RECORD_FELTS)
    for i in (3, 4):
        pool._append_note(bytes([i]) * 32, payload.to_felts())
    snap = pool.snapshot(block_number=2)
    report, _, _ = recovery._verify_pool_completeness(snap)
    assert report.complete
    channel = recovery.ChannelTracker("in", "incoming", 0, acct.receiver,
                                      acct.k_change_enc, acct.k_change_tag, contact_index=2)
    assert recovery._contact_outcome_start(snap, channel, report, 2) == 2
    # The equal-block note checkpoint occurs after the contact and cannot be used.
    assert snap.auth.checkpoints[(poseidon.ACC_NOTE_TAG, 2)][1] == 2
    lied = replace(snap, contacts=tuple(replace(c, reported_block=9999) for c in snap.contacts),
                   notes=tuple(replace(n, reported_block=9999) for n in snap.notes))
    lied_report, _, _ = recovery._verify_pool_completeness(lied)
    assert lied_report.complete
    assert recovery._contact_outcome_start(lied, channel, lied_report, 2) == 2
    tampered = replace(lied, auth=replace(lied.auth, checkpoint_interval=999999))
    assert recovery._contact_outcome_start(tampered, channel, lied_report, 2) == 2


def test_policy_contact_lied_blocks() -> None:
    sender = keys.WalletRoot(ROOT_A).account(123, 456, 0)
    recipient = keys.WalletRoot(ROOT_B).account(123, 456, 0)
    pool = recovery.SimulatedPool(123, 456, checkpoint_interval=2)
    entry = kem.derive_combined_keypair(recipient).registry_entry(recipient.receiver)
    pool.register(SAMPLE_ADDR_B, *entry.to_felts())
    opened = kem.open_contact(sender, SAMPLE_ADDR_B, entry, auth=pool.authenticated_state())
    dummy = notes.create_dummy_output(123, 456, 789)
    pool.set_block(1)
    pool._append_note(dummy.commitment, dummy.encrypted.to_felts())
    pool._append_note(dummy.commitment, dummy.encrypted.to_felts())
    pool.set_block(2)
    pool.publish_contact([0] * kem.CONTACT_RECORD_FELTS)
    pool.publish_contact([0] * kem.CONTACT_RECORD_FELTS)
    pool.publish_contact(opened.record.to_felts())
    pool.publish_contact([0] * kem.CONTACT_RECORD_FELTS)
    pt = notes.make_ordinary_plaintext(789, recipient.receiver, b'\x42' * 32, 71)
    nonce = b'\x21' * 24
    encrypted = policy.encrypt_payload(opened.k_enc, 123, 456, 0,
                                       policy.outcome_tag(opened.k_tag, nonce), nonce, pt.to_bytes())
    pool._append_note(pt.commitment(123, 456), encrypted.to_felts())
    pool._append_note(dummy.commitment, dummy.encrypted.to_felts())
    snap = pool.snapshot(block_number=2)
    lied = replace(snap, contacts=tuple(replace(c, reported_block=9999) for c in snap.contacts),
                   notes=tuple(replace(n, reported_block=9999) for n in snap.notes))
    fresh = recovery.recover_wallet(ROOT_B, lied, checkpoint_interval=2)
    live_scanner = recovery.LiveWalletScanner(ROOT_B, 123, 456, checkpoint_interval=2)
    sparse = replace(lied, contacts=tuple(c for c in lied.contacts if c.contact_index != 2))
    assert not live_scanner.sync(sparse).completeness.complete
    live = live_scanner.sync(lied)
    for result in (fresh, live):
        assert result.completeness.complete
        assert [(n.leaf_index, n.amount, n.counter) for n in result.owned_notes] == [(2, 71, None)]
        assert result.incoming_contacts[(0, opened.contact_id)].next_counter == 0


def test_policy_change_before_ordinary() -> None:
    root = keys.outis_root_from_seed(bytes(range(32)))
    acct = keys.WalletRoot(root).account(123, 456, 0)
    pool = recovery.SimulatedPool(123, 456)
    first = notes.make_ordinary_plaintext(789, acct.receiver, b'\x31' * 32, 12)
    nonce = b'\x32' * 24
    outcome = policy.encrypt_payload(acct.k_change_enc, 123, 456, 0,
                                     policy.outcome_tag(acct.k_change_tag, nonce), nonce, first.to_bytes())
    pool._append_note(first.commitment(123, 456), outcome.to_felts())
    second = notes.make_ordinary_plaintext(789, acct.receiver, b'\x33' * 32, 25)
    ordinary = notes.encrypt_note(acct.k_change_enc, acct.k_change_tag, 123, 456, 0,
                                  second, nonce=b'\x34' * 24)
    pool._append_note(second.commitment(123, 456), ordinary.to_felts())
    fresh = recovery.recover_wallet(root, pool.snapshot())
    live = recovery.LiveWalletScanner(root, 123, 456).sync(pool.snapshot())
    for result in (fresh, live):
        assert [(n.leaf_index, n.amount, n.counter) for n in result.owned_notes] == [(0, 12, None), (1, 25, 0)]
        assert result.change_next_counters[0] == 1


def test_policy_tag_collision() -> None:
    root = keys.outis_root_from_seed(bytes(range(32)))
    acct = keys.WalletRoot(root).account(123, 456, 0)
    pool = recovery.SimulatedPool(123, 456)
    tag = notes.note_tag(acct.k_change_tag, 0)
    pt = notes.make_ordinary_plaintext(789, acct.receiver, b'\x08' * 32, 41)
    enc = policy.encrypt_payload(acct.k_change_enc, 123, 456, 0, tag, b'\x09' * 24, pt.to_bytes())
    pool._append_note(pt.commitment(123, 456), enc.to_felts())
    with patch.object(policy, 'outcome_tag', return_value=tag):
        fresh = recovery.recover_wallet(root, pool.snapshot())
        live = recovery.LiveWalletScanner(root, 123, 456).sync(pool.snapshot())
    for result in (fresh, live):
        assert [(n.leaf_index, n.amount, n.counter) for n in result.owned_notes] == [(0, 41, None)]
        assert result.unspent_balances() == {789: 41}
        assert result.change_next_counters[0] == 0

    backup = policy.PolicyPlaintext(789, 100, 10, 11, 12, 13, bytes(range(32)), bytes(range(16)), 0)
    pool = recovery.SimulatedPool(123, 456)
    with patch.object(policy, 'refund_tag', return_value=tag):
        rebuilt = policy.rebuild_policy(acct, backup)
        pool._append_note(rebuilt.refund_plaintext.commitment(123, 456), rebuilt.refund.to_felts())
        backup_enc = policy.encrypt_payload(acct.k_change_enc, 123, 456, 1,
                                            notes.note_tag(acct.k_change_tag, 1),
                                            b'\x12' * 24, backup.to_bytes())
        pool._append_note(rebuilt.leaf, backup_enc.to_felts())
        fresh = recovery.recover_wallet(root, pool.snapshot())
        live = recovery.LiveWalletScanner(root, 123, 456).sync(pool.snapshot())
    for result in (fresh, live):
        assert [(n.leaf_index, n.amount, n.counter) for n in result.owned_notes] == [(0, 100, None)]
        assert result.change_next_counters[0] == 2

    pool = recovery.SimulatedPool(123, 456)
    rebuilt = policy.rebuild_policy(acct, backup)
    backup_enc = policy.encrypt_payload(acct.k_change_enc, 123, 456, 0, tag,
                                        b'\x13' * 24, backup.to_bytes())
    pool._append_note(rebuilt.leaf, backup_enc.to_felts())
    with patch.object(policy, 'outcome_tag', return_value=tag):
        fresh = recovery.recover_wallet(root, pool.snapshot())
        live = recovery.LiveWalletScanner(root, 123, 456).sync(pool.snapshot())
    for result in (fresh, live):
        assert result.completeness.complete and len(result.policy_backups) == 1
        assert result.change_next_counters[0] == 1

    pool = recovery.SimulatedPool(123, 456)
    open_pt = notes.make_open_destination_plaintext(789, acct.receiver, b'\x14' * 32)
    open_enc = notes.encrypt_note(acct.k_change_enc, acct.k_change_tag, 123, 456, 0,
                                  open_pt, nonce=b'\x15' * 24)
    dummy = notes.create_dummy_output(123, 456, 789)
    pool.apply_spend_with_invoke((b'\x21' * 32, b'\x22' * 32),
        ((dummy.commitment, dummy.encrypted.to_felts()), (dummy.commitment, dummy.encrypted.to_felts())),
        [(7, 789, 50, open_pt.inner(), open_enc.to_felts())])
    with patch.object(policy, 'outcome_tag', return_value=tag):
        fresh = recovery.recover_wallet(root, pool.snapshot())
        live = recovery.LiveWalletScanner(root, 123, 456).sync(pool.snapshot())
    for result in (fresh, live):
        assert [(n.leaf_index, n.amount, n.counter) for n in result.owned_notes] == [(2, 50, 0)]
        assert result.change_next_counters[0] == 1


def test_vectors_match_checked_in_file() -> None:
    vec_path = SPEC_DIR / "vectors.json"
    vectors.write_vectors(vec_path)
    assert vec_path.exists(), "bench/wallet-formats/vectors.json is missing"
    expected_text = vectors.generate_vectors_json()
    actual_text = vec_path.read_text(encoding="utf-8")
    assert actual_text == expected_text, "bench/wallet-formats/vectors.json does not match reference output"
    assert "MOCK" not in actual_text.upper(), "mock HQC marker remains in bench/wallet-formats/vectors.json"
    assert "OPAQUE" not in actual_text.upper(), "opaque HQC marker remains in bench/wallet-formats/vectors.json"

    data = json.loads(actual_text)
    assert data["meta"]["hqc_spec"] == hqc.HQC_SPEC_VERSION
    assert data["meta"]["hqc_git_tag"] == hqc.HQC_GIT_TAG
    assert data["combiner"]["ct_hqc_u_parity"] == 0
    assert "TAG_RETAIN_BEHIND" not in data["meta"]["constants"]
    assert data["meta"]["constants"]["MAX_PENDING_RESERVATIONS"] == recovery.MAX_PENDING_RESERVATIONS == 16
    assert data["meta"]["constants"]["MAX_COUNTER_GAP"] == recovery.MAX_COUNTER_GAP == 48
    assert data["meta"]["constants"]["PAYER_HINT_PLAINTEXT_LEN"] == kem.PAYER_HINT_PLAINTEXT_LEN == 96
    assert data["meta"]["constants"]["PAYER_HINT_LEN"] == kem.PAYER_HINT_LEN == 112
    assert data["meta"]["constants"]["CONTACT_RECORD_BYTES"] == kem.CONTACT_RECORD_BYTES == 5681
    assert data["meta"]["constants"]["CONTACT_RECORD_FELTS"] == kem.CONTACT_RECORD_FELTS == 184
    assert int(data["registry_entry"]["registry_commitment"], 16) != 0
    assert int(data["recovery_snapshot"]["contact_accumulator"], 16) != 0
    assert int(data["recovery_snapshot"]["note_accumulator"], 16) != 0
    assert int(data["recovery_snapshot"]["nullifier_accumulator"], 16) != 0
    assert int(data["recovery_snapshot"]["open_funded_accumulator"], 16) != 0
    assert int(data["recovery_snapshot"]["asset_accumulator"], 16) != 0
    assert len(data["registry_entry"]["pk_kem_felts"]) == kem.REGISTRY_PK_FELTS == 112
    assert len(data["contact_record"]["record_felts"]) == kem.CONTACT_RECORD_FELTS == 184
    assert len(data["notes"]["contact_ordinary"]["felts"]) == notes.PAYLOAD_LENGTH == 10
    assert data["notes"]["contact_ordinary"]["tag"] == data["notes"]["contact_duplicate_tag"]["tag"]
    assert data["notes"]["contact_ordinary"]["nonce"] != data["notes"]["contact_duplicate_tag"]["nonce"]


TESTS: list[tuple[str, Callable[[], None]]] = [
    ("policy_known_answers", test_policy_known_answers),
    ("policy_backup_seed_recovery", test_policy_backup_seed_recovery),
    ("policy_split_candidates", test_policy_split_candidates),
    ("policy_contact_checkpoint_start", test_policy_contact_checkpoint_start),
    ("policy_contact_lied_blocks", test_policy_contact_lied_blocks),
    ("policy_change_before_ordinary", test_policy_change_before_ordinary),
    ("policy_tag_collision", test_policy_tag_collision),
    ("rfc5869_hkdf_vectors", test_rfc5869_hkdf_vectors),
    ("blake2s_relation_matches_cairo", test_blake2s_relation_matches_cairo),
    ("encoding_roundtrips_and_rejections", test_encoding_roundtrips_and_rejections),
    ("keys_root_and_outis_rejections", test_keys_root_and_outis_rejections),
    ("keys_context_and_gap_limit", test_keys_context_and_gap_limit),
    ("keys_domain_separation_and_determinism", test_keys_domain_separation_and_determinism),
    ("keys_contact_encaps_seeds", test_keys_contact_encaps_seeds),
    ("keys_contact_symmetric_keys", test_keys_contact_symmetric_keys),
    ("keys_sticky_dummy", test_keys_sticky_dummy),
    ("keys_shadow_scope", test_keys_shadow_scope),
    ("keys_ledger_slip21_fallback", test_keys_ledger_slip21_fallback),
    ("keys_zero_output_rejection", test_keys_zero_output_rejection),
    ("keys_labels_prefix_free", test_keys_labels_prefix_free),
    ("xwing_official_vectors", test_xwing_official_vectors),
    ("xchacha20_poly1305_vectors", test_xchacha20_poly1305_vectors),
    ("hqc_kat_first5", test_hqc_kat_first5),
    ("hqc_validation_and_implicit_rejection", test_hqc_validation_and_implicit_rejection),
    ("hqc_keygen_derand_adapter", test_hqc_keygen_derand_adapter),
    ("hqc_parity_anonymity", test_hqc_parity_anonymity),
    ("registry_entry_roundtrips_and_rejections", test_registry_entry_roundtrips_and_rejections),
    ("registry_entry_authentication", test_registry_entry_authentication),
    ("registry_write_once_and_copies", test_registry_write_once_and_copies),
    ("pool_contract_checks_and_checkpoints", test_pool_contract_checks_and_checkpoints),
    ("contact_stream_late_start", test_contact_stream_late_start),
    ("combiner_properties", test_combiner_properties),
    ("contact_record_roundtrip_and_recovery", test_contact_record_roundtrip_and_recovery),
    ("contact_record_negative_cases", test_contact_record_negative_cases),
    ("poseidon_and_delivery_digest", test_poseidon_and_delivery_digest),
    ("note_tag_prf_and_counters", test_note_tag_prf_and_counters),
    ("note_plaintext_roundtrip_and_rejections", test_note_plaintext_roundtrip_and_rejections),
    ("note_aead_roundtrip_and_negative_cases", test_note_aead_roundtrip_and_negative_cases),
    ("change_dummy_and_indistinguishability", test_change_dummy_and_indistinguishability),
    ("open_note_destination_roundtrip_and_rejections", test_open_note_destination_roundtrip_and_rejections),
    ("output_value_disclosure", test_output_value_disclosure),
    ("viewing_keys_roundtrip_and_rejections", test_viewing_keys_roundtrip_and_rejections),
    ("receiving_tag_window_gap_and_duplicate_tags", test_receiving_tag_window_gap_and_duplicate_tags),
    ("late_notes_and_live_recovery_parity", test_late_notes_and_live_recovery_parity),
    ("asset_registration_validation", test_asset_registration_validation),
    ("counter_reservation_in_flight_and_multi_output", test_counter_reservation_in_flight_and_multi_output),
    ("counter_reservation_cap_and_concurrent_linkage", test_counter_reservation_cap_and_concurrent_linkage),
    ("counter_recovery_zone_and_fresh_device", test_counter_recovery_zone_and_fresh_device),
    ("receiving_completeness_against_pool", test_receiving_completeness_against_pool),
    ("completeness_event_accumulators", test_completeness_event_accumulators),
    ("account_gap_limit_recovery", test_account_gap_limit_recovery),
    ("multi_device_chain_simulation", test_multi_device_chain_simulation),
    ("vectors_match_checked_in_file", test_vectors_match_checked_in_file),
]

def test_pool_vectors_match_checked_in_file() -> None:
    """The Cairo B1 vectors regenerate byte for byte from the reference (about 15 s)."""
    from reference import pool_vectors

    assert pool_vectors.CAIRO_PATH.read_text(encoding="utf-8") == pool_vectors.generate_cairo()


EXTRA_TESTS: list[tuple[str, Callable[[], None]]] = [
    ("hqc_kat_all", test_hqc_kat_all),
    ("pool_vectors_match_checked_in_file", test_pool_vectors_match_checked_in_file),
]


def main(argv: list[str]) -> int:
    flt = argv[1] if len(argv) > 1 else None
    pool = TESTS if flt is None else TESTS + EXTRA_TESTS
    selected = [(n, fn) for n, fn in pool if flt is None or flt in n]
    if not selected:
        print(f"[FAIL] filter no tests matched {flt!r}")
        print("Tests: 0 passed, 1 failed")
        return 1
    passed = 0
    failed = 0
    for name, fn in selected:
        try:
            fn()
            print(f"[PASS] {name}")
            passed += 1
        except Exception as exc:
            print(f"[FAIL] {name} {exc}")
            failed += 1
    print(f"Tests: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
