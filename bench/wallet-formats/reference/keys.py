"""Wallet key derivations for Templar post-quantum formats (spec section 2)."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from . import blake
from .encoding import (
    U32_BOUND,
    check_address_felt,
    check_bytes,
    check_nonzero_bytes,
    check_u32,
    felt32_be,
    u32_be,
)
from .kdf import hkdf_expand, hkdf_extract, slip21_derive_path

ACCOUNT_GAP_LIMIT = 3

# Pinned KEM public key and seed byte lengths (spec sections 1.4 and 2).
XWING_PK_LEN = 1216
XWING_CT_LEN = 1120
XWING_DK_SEED_LEN = 32
XWING_ENCAPS_SEED_LEN = 64
XWING_SS_LEN = 32

# HQC-1 v5.1.0 (spec PDF 2026-11-09, git tag v5.1.0 2026-10-26).
HQC_PK_LEN = 2241
HQC_CT_LEN = 4433
HQC_DK_SEED_LEN = 32
HQC_ENCAPS_SEED_LEN = 32
HQC_SS_LEN = 32

# Salts.
SALT_WALLET = b"templar/wallet/v1"
SALT_ACCOUNT = b"templar/account/v1"
SALT_CHANGE_KEYS = b"templar/change-keys/v1"
SALT_PAYER = b"templar/payer/v1"
SALT_CONTACT = b"templar/contact/v1"
SALT_LEDGER_SLIP21 = b"templar/ledger-slip21/v1"

# Domain-separated HKDF info prefixes (each terminated by 0x00).
INFO_STORE = b"templar/store/v1\x00"
INFO_STORE_ID = b"templar/store-id/v1\x00"
INFO_ACCOUNT = b"templar/account/v1\x00"
INFO_SPEND = b"templar/spend/v1\x00"
INFO_KEM_XWING = b"templar/kem/xwing/v1\x00"
INFO_KEM_HQC = b"templar/kem/hqc1/v1\x00"
INFO_CHANGE = b"templar/change/v1\x00"
INFO_CHANGE_ENC = b"templar/change-enc/v1\x00"
INFO_CHANGE_TAG = b"templar/change-tag/v1\x00"
INFO_PAYER = b"templar/payer/v1\x00"
INFO_PAYER_HINT = b"templar/payer-hint/v1\x00"
INFO_CONTACT_ENCAPS_XWING = b"templar/contact-encaps/xwing/v1\x00"
INFO_CONTACT_ENCAPS_HQC = b"templar/contact-encaps/hqc1/v1\x00"
INFO_CONTACT_ENC = b"templar/contact-enc/v1\x00"
INFO_CONTACT_TAG = b"templar/contact-tag/v1\x00"
INFO_CONTACT_CHECK = b"templar/contact-check/v1\x00"
INFO_STICKY_SK = b"templar/sticky-dummy/sk/v1\x00"
INFO_STICKY_RHO = b"templar/sticky-dummy/rho/v1\x00"
INFO_STICKY_POS = b"templar/sticky-dummy/pos/v1\x00"
INFO_SHADOW_SCOPE = b"templar/shadow-scope/v1\x00"
INFO_REGISTRY_ENTRY = b"templar/registry-entry/v1\x00"
INFO_LEDGER_ROOT = b"templar/root/v1\x00"

# Informational Outis root derivation label (CONTEXT.md section 2).
OUTIS_SEED_INFO = b"outis/seed/v1"
LEDGER_SLIP21_PATH = ("templar", "v1")


def _reject_all_zero(data: bytes, name: str) -> bytes:
    if data == bytes(len(data)):
        raise ValueError(f"derived {name} is all zero")
    return data


def outis_root_from_seed(seed: bytes) -> bytes:
    """Compute Outis's 32-byte wallet root `HKDF-SHA256(seed, info="outis/seed/v1")`."""
    if not isinstance(seed, (bytes, bytearray)):
        raise ValueError("seed must be bytes")
    raw = bytes(seed)
    if len(raw) < 16 or len(raw) > 64:
        raise ValueError("seed must be between 16 and 64 bytes")
    if raw == bytes(len(raw)):
        raise ValueError("seed must not be all zero")
    prk = hkdf_extract(b"", raw)
    return _reject_all_zero(hkdf_expand(prk, OUTIS_SEED_INFO, 32), "root")


def ledger_slip21_key_to_root(slip21_key: bytes) -> bytes:
    """Convert a 32-byte SLIP-0021 key from a Ledger device into a 32-byte Templar root."""
    key_bytes = check_nonzero_bytes(slip21_key, 32, "slip21_key")
    prk = hkdf_extract(SALT_LEDGER_SLIP21, key_bytes)
    return _reject_all_zero(hkdf_expand(prk, INFO_LEDGER_ROOT, 32), "ledger root")


def ledger_root_from_seed(bip39_seed: bytes) -> bytes:
    """Simulate the Phase 2 Ledger SLIP-0021 derivation from a BIP-39 seed."""
    slip21_key = slip21_derive_path(bip39_seed, LEDGER_SLIP21_PATH)
    return ledger_slip21_key_to_root(slip21_key)


def check_account_index(index: int, highest_used: int | None) -> None:
    """Enforce the recovery account-index gap limit (`ACCOUNT_GAP_LIMIT = 3`)."""
    idx = check_u32(index, "account_index")
    if highest_used is None:
        max_allowed = ACCOUNT_GAP_LIMIT
    else:
        used = check_u32(highest_used, "highest_used")
        max_allowed = min(used + ACCOUNT_GAP_LIMIT, U32_BOUND - 1)
    if idx > max_allowed:
        raise ValueError(
            f"account index {idx} exceeds gap limit {max_allowed}"
        )


def derive_change_keys(
    k_change: bytes, chain: int, pool: int, receiver: bytes
) -> tuple[bytes, bytes]:
    """Derive `(k_change_enc, k_change_tag)` from `k_change` and `(chain, pool, receiver)`."""
    kc = check_nonzero_bytes(k_change, 32, "k_change")
    c = check_address_felt(chain, "chain")
    p = check_address_felt(pool, "pool")
    recv = check_nonzero_bytes(receiver, 32, "receiver")
    self_ctx = felt32_be(c) + felt32_be(p) + recv
    prk_change = hkdf_extract(SALT_CHANGE_KEYS, kc)
    k_enc = _reject_all_zero(hkdf_expand(prk_change, INFO_CHANGE_ENC + self_ctx, 32), "k_change_enc")
    k_tag = _reject_all_zero(hkdf_expand(prk_change, INFO_CHANGE_TAG + self_ctx, 32), "k_change_tag")
    return k_enc, k_tag


def registry_entry_digest(
    chain: int,
    pool: int,
    recipient_address: int,
    receiver: bytes,
    pk_xwing: bytes,
    pk_hqc: bytes,
) -> bytes:
    """Compute the 32-byte domain-separated SHA-256 commitment to a recipient registry entry."""
    c = check_address_felt(chain, "chain")
    p = check_address_felt(pool, "pool")
    addr = check_address_felt(recipient_address, "recipient_address")
    recv = check_nonzero_bytes(receiver, 32, "receiver")
    pk_x = check_bytes(pk_xwing, XWING_PK_LEN, "pk_xwing")
    pk_h = check_bytes(pk_hqc, HQC_PK_LEN, "pk_hqc")
    h = hashlib.sha256()
    h.update(INFO_REGISTRY_ENTRY)
    h.update(felt32_be(c))
    h.update(felt32_be(p))
    h.update(felt32_be(addr))
    h.update(recv)
    h.update(pk_x)
    h.update(pk_h)
    return h.digest()


def derive_contact_encaps_seeds(
    k_payer: bytes,
    chain: int,
    pool: int,
    recipient_address: int,
    receiver: bytes,
    pk_xwing: bytes,
    pk_hqc: bytes,
) -> tuple[bytes, bytes]:
    """Derive deterministic `(eseed_xwing (64 B), eseed_hqc (32 B))` for a recipient entry."""
    kp = check_nonzero_bytes(k_payer, 32, "k_payer")
    digest = registry_entry_digest(chain, pool, recipient_address, receiver, pk_xwing, pk_hqc)
    prk_payer = hkdf_extract(SALT_PAYER, kp)
    eseed_xwing = _reject_all_zero(
        hkdf_expand(prk_payer, INFO_CONTACT_ENCAPS_XWING + digest, XWING_ENCAPS_SEED_LEN),
        "eseed_xwing",
    )
    eseed_hqc = _reject_all_zero(
        hkdf_expand(prk_payer, INFO_CONTACT_ENCAPS_HQC + digest, HQC_ENCAPS_SEED_LEN),
        "eseed_hqc",
    )
    return eseed_xwing, eseed_hqc


def derive_contact_keys(
    ss_combined: bytes, chain: int, pool: int, receiver: bytes
) -> tuple[bytes, bytes, bytes]:
    """Derive `(k_enc, k_tag, k_check)` from the combined KEM shared secret and recipient context."""
    ss = check_nonzero_bytes(ss_combined, 32, "ss_combined")
    c = check_address_felt(chain, "chain")
    p = check_address_felt(pool, "pool")
    recv = check_nonzero_bytes(receiver, 32, "receiver")
    contact_ctx = felt32_be(c) + felt32_be(p) + recv
    prk_contact = hkdf_extract(SALT_CONTACT, ss)
    k_enc = _reject_all_zero(hkdf_expand(prk_contact, INFO_CONTACT_ENC + contact_ctx, 32), "k_enc")
    k_tag = _reject_all_zero(hkdf_expand(prk_contact, INFO_CONTACT_TAG + contact_ctx, 32), "k_tag")
    k_check = _reject_all_zero(hkdf_expand(prk_contact, INFO_CONTACT_CHECK + contact_ctx, 32), "k_check")
    return k_enc, k_tag, k_check


@dataclass(frozen=True)
class StickyDummy:
    """Deterministic sticky dummy companion for a single-input spend of `(cm, position)`."""

    sk: bytes
    ak: bytes
    nk: bytes
    receiver: bytes
    rho: bytes
    position: int

    def nullifier(self, chain: int, pool: int, token: int) -> bytes:
        """Compute the dummy nullifier `NF(nk_dummy, cm_dummy, pos_dummy)` for `token`."""
        inn = blake.inner(self.receiver, self.rho)
        cm_dummy = blake.note(chain, pool, token, 0, inn)
        return blake.nullifier(self.nk, cm_dummy, self.position)

    def check_before_proving(
        self,
        chain: int,
        pool: int,
        token: int,
        nf_real: bytes,
        spent_nullifiers: set[bytes] | frozenset[bytes],
    ) -> bytes:
        """Enforce Section 2.8 pre-prove rules: `nf_dummy != nf_real` and `nf_dummy` unspent."""
        real = check_nonzero_bytes(nf_real, 32, "nf_real")
        nf_dummy = self.nullifier(chain, pool, token)
        if hmac.compare_digest(nf_dummy, real):
            raise ValueError("sticky dummy nullifier collides with real nullifier")
        if nf_dummy in spent_nullifiers:
            raise ValueError("sticky dummy nullifier already appears in NullifierSpent")
        return nf_dummy


def derive_sticky_dummy(prk_acct: bytes, cm: bytes, position: int) -> StickyDummy:
    """Derive the deterministic sticky dummy input for note `(cm, position)`."""
    prk = check_nonzero_bytes(prk_acct, 32, "prk_acct")
    cm_bytes = check_nonzero_bytes(cm, 32, "cm")
    pos = check_u32(position, "position")
    ctx = cm_bytes + u32_be(pos)
    sk_dummy = _reject_all_zero(hkdf_expand(prk, INFO_STICKY_SK + ctx, 32), "sk_dummy")
    rho_dummy = _reject_all_zero(hkdf_expand(prk, INFO_STICKY_RHO + ctx, 32), "rho_dummy")
    pos_dummy = int.from_bytes(hkdf_expand(prk, INFO_STICKY_POS + ctx, 4), "big")
    ak_dummy = _reject_all_zero(blake.auth(sk_dummy), "ak_dummy")
    nk_dummy = _reject_all_zero(blake.nk(sk_dummy), "nk_dummy")
    recv_dummy = _reject_all_zero(blake.owner(ak_dummy, nk_dummy), "receiver_dummy")
    _reject_all_zero(blake.inner(recv_dummy, rho_dummy), "inner_dummy")
    return StickyDummy(
        sk=sk_dummy,
        ak=ak_dummy,
        nk=nk_dummy,
        receiver=recv_dummy,
        rho=rho_dummy,
        position=pos_dummy,
    )


def derive_shadow_scope(
    prk_acct: bytes, anonymizer: int, dapp: int, scope_index: int
) -> bytes:
    """Derive the 32-byte private `scope` for a shadow-account `COMPUTE` spend."""
    prk = check_nonzero_bytes(prk_acct, 32, "prk_acct")
    anon = check_address_felt(anonymizer, "anonymizer")
    app = check_address_felt(dapp, "dapp")
    idx = check_u32(scope_index, "scope_index")
    ctx = felt32_be(anon) + felt32_be(app) + u32_be(idx)
    return _reject_all_zero(hkdf_expand(prk, INFO_SHADOW_SCOPE + ctx, 32), "scope")


@dataclass(frozen=True)
class StoreKeys:
    """Pool-scoped local store keys."""

    chain: int
    pool: int
    k_store: bytes
    k_store_id: bytes


@dataclass(frozen=True)
class AccountKeys:
    """All derived secrets and digests for one `(chain, pool, account_index)`."""

    chain: int
    pool: int
    index: int
    prk_acct: bytes
    sk: bytes
    ak: bytes
    nk: bytes
    receiver: bytes
    dk_xwing: bytes
    dk_hqc: bytes
    k_change: bytes
    k_change_enc: bytes
    k_change_tag: bytes
    k_payer: bytes
    k_payer_hint: bytes

    def contact_encaps_seeds(
        self,
        recipient_address: int,
        receiver: bytes,
        pk_xwing: bytes,
        pk_hqc: bytes,
    ) -> tuple[bytes, bytes]:
        return derive_contact_encaps_seeds(
            self.k_payer,
            self.chain,
            self.pool,
            recipient_address,
            receiver,
            pk_xwing,
            pk_hqc,
        )

    def sticky_dummy(self, cm: bytes, position: int) -> StickyDummy:
        return derive_sticky_dummy(self.prk_acct, cm, position)

    def shadow_scope(self, anonymizer: int, dapp: int, scope_index: int) -> bytes:
        scope = derive_shadow_scope(self.prk_acct, anonymizer, dapp, scope_index)
        _reject_all_zero(blake.identity(self.ak, scope), "identity")
        return scope

    def shadow_identity(self, anonymizer: int, dapp: int, scope_index: int) -> bytes:
        scope = self.shadow_scope(anonymizer, dapp, scope_index)
        return _reject_all_zero(blake.identity(self.ak, scope), "identity")


class WalletRoot:
    """Templar root secret holder that derives pool and account keys."""

    def __init__(self, root: bytes) -> None:
        self._root = check_nonzero_bytes(root, 32, "root")
        self._prk_wallet = hkdf_extract(SALT_WALLET, self._root)

    @property
    def prk_wallet(self) -> bytes:
        return self._prk_wallet

    def store_keys(self, chain: int, pool: int) -> StoreKeys:
        c = check_address_felt(chain, "chain")
        p = check_address_felt(pool, "pool")
        pool_ctx = felt32_be(c) + felt32_be(p)
        k_store = _reject_all_zero(hkdf_expand(self._prk_wallet, INFO_STORE + pool_ctx, 32), "k_store")
        k_store_id = _reject_all_zero(
            hkdf_expand(self._prk_wallet, INFO_STORE_ID + pool_ctx, 32), "k_store_id"
        )
        return StoreKeys(chain=c, pool=p, k_store=k_store, k_store_id=k_store_id)

    def account(self, chain: int, pool: int, index: int) -> AccountKeys:
        c = check_address_felt(chain, "chain")
        p = check_address_felt(pool, "pool")
        idx = check_u32(index, "account_index")
        acct_ctx = felt32_be(c) + felt32_be(p) + u32_be(idx)
        acct_ikm = _reject_all_zero(hkdf_expand(self._prk_wallet, INFO_ACCOUNT + acct_ctx, 32), "acct_ikm")
        prk_acct = hkdf_extract(SALT_ACCOUNT, acct_ikm)

        sk = _reject_all_zero(hkdf_expand(prk_acct, INFO_SPEND, 32), "sk")
        ak = _reject_all_zero(blake.auth(sk), "ak")
        nk = _reject_all_zero(blake.nk(sk), "nk")
        receiver = _reject_all_zero(blake.owner(ak, nk), "receiver")

        dk_xwing = _reject_all_zero(hkdf_expand(prk_acct, INFO_KEM_XWING, 32), "dk_xwing")
        dk_hqc = _reject_all_zero(hkdf_expand(prk_acct, INFO_KEM_HQC, 32), "dk_hqc")

        k_change = _reject_all_zero(hkdf_expand(prk_acct, INFO_CHANGE, 32), "k_change")
        k_change_enc, k_change_tag = derive_change_keys(k_change, c, p, receiver)

        k_payer = _reject_all_zero(hkdf_expand(prk_acct, INFO_PAYER, 32), "k_payer")
        k_payer_hint = _reject_all_zero(hkdf_expand(prk_acct, INFO_PAYER_HINT, 32), "k_payer_hint")

        return AccountKeys(
            chain=c,
            pool=p,
            index=idx,
            prk_acct=prk_acct,
            sk=sk,
            ak=ak,
            nk=nk,
            receiver=receiver,
            dk_xwing=dk_xwing,
            dk_hqc=dk_hqc,
            k_change=k_change,
            k_change_enc=k_change_enc,
            k_change_tag=k_change_tag,
            k_payer=k_payer,
            k_payer_hint=k_payer_hint,
        )
