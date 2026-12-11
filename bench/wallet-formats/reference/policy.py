"""Policy note backup, deterministic refund, and outcome payloads."""
from __future__ import annotations
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Callable
from . import aead, blake, notes
from .encoding import (ADDRESS_BOUND, check_address_felt, check_bytes, check_felt,
                       check_nonzero_bytes, check_u32, check_u64, check_u128,
                       felt32_be, felt32_le, u32_be, u64_be, u128_be, u128_le)
from .kdf import hkdf_expand

PREFIX = b'templar/policy/v1/'

def new_policy_nonce(reserve: Callable[[bytes], bool]) -> bytes:
    """Draw a nonce and atomically reserve it in the account's durable nonce store.

    The caller must share this store across devices that create policies for the account.
    The callback returns false for a nonce that was already reserved.
    """
    while True:
        nonce = secrets.token_bytes(16)
        if reserve(nonce):
            return nonce

def _hash(person: bytes, msg: bytes, key: bytes = b'') -> bytes:
    return hashlib.blake2s(msg, digest_size=32, key=key, salt=b'TMV1' + bytes(4), person=person).digest()

def outcome_tag(key: bytes, nonce: bytes) -> bytes:
    return hmac.new(check_nonzero_bytes(key, 32, 'tag key'), PREFIX + b'outcome-tag\x00' +
                    check_bytes(nonce, 24, 'nonce'), hashlib.sha256).digest()[:16]

def refund_tag(key: bytes, nonce: bytes) -> bytes:
    return hmac.new(check_nonzero_bytes(key, 32, 'tag key'), PREFIX + b'refund-tag\x00' +
                    check_bytes(nonce, 16, 'policy nonce'), hashlib.sha256).digest()[:16]

def encrypt_payload(key: bytes, chain: int, pool: int, counter: int, tag: bytes,
                    nonce: bytes, plaintext: bytes) -> notes.EncryptedNote:
    check_bytes(plaintext, notes.NOTE_PLAINTEXT_BYTES, 'plaintext')
    return notes.EncryptedNote(tag, nonce, aead.encrypt(key, nonce, plaintext,
                               notes.note_aad(chain, pool, counter, tag)))

def decrypt_payload(key: bytes, chain: int, pool: int, counter: int,
                    payload: notes.EncryptedNote) -> bytes | None:
    try:
        return aead.decrypt(key, payload.nonce, payload.aead_ct,
                            notes.note_aad(chain, pool, counter, payload.tag))
    except ValueError:
        return None

@dataclass(frozen=True)
class PolicyPlaintext:
    asset: int
    amount: int
    controller: int
    controller_class: int
    handle: int
    deadline: int
    orest: bytes
    nonce: bytes
    refund_index: int

    def __post_init__(self) -> None:
        check_address_felt(self.asset, 'asset')
        if not check_u128(self.amount, 'amount'):
            raise ValueError('amount must be nonzero')
        check_felt(self.controller, 'controller')
        if self.controller >= ADDRESS_BOUND:
            raise ValueError('controller out of range')
        check_felt(self.controller_class, 'controller class')
        check_felt(self.handle, 'handle')
        check_u64(self.deadline, 'deadline')
        check_bytes(self.orest, 32, 'orest')
        check_bytes(self.nonce, 16, 'nonce')
        check_u32(self.refund_index, 'refund index')

    def to_bytes(self) -> bytes:
        return (b'\x01\x03' + felt32_be(self.asset) + u128_be(self.amount) +
                felt32_be(self.controller) + felt32_be(self.controller_class) +
                felt32_be(self.handle) + u64_be(self.deadline) + self.orest +
                self.nonce + u32_be(self.refund_index) + bytes(48))

    @classmethod
    def from_bytes(cls, data: bytes) -> PolicyPlaintext:
        raw = check_bytes(data, 254, 'policy plaintext')
        if raw[:2] != b'\x01\x03' or raw[206:] != bytes(48):
            raise ValueError('invalid policy plaintext')
        n = lambda start, end: int.from_bytes(raw[start:end], 'big')
        return cls(n(2,34), n(34,50), n(50,82), n(82,114), n(114,146),
                   n(146,154), raw[154:186], raw[186:202], n(202,206))

@dataclass(frozen=True)
class SplitPlaintext:
    asset: int
    receiver: bytes
    rho: bytes
    amount: int
    side: int

    def __post_init__(self) -> None:
        check_address_felt(self.asset, 'asset')
        check_nonzero_bytes(self.receiver, 32, 'receiver')
        check_nonzero_bytes(self.rho, 32, 'rho')
        check_u128(self.amount, 'amount')
        if self.side not in (0, 1) or isinstance(self.side, bool):
            raise ValueError('invalid split side')
        if (self.side == 0 and self.amount != 0) or (self.side == 1 and self.amount == 0):
            raise ValueError('invalid split amount')

    def to_bytes(self) -> bytes:
        return (b'\x01\x04' + felt32_be(self.asset) + self.receiver + self.rho +
                u128_be(self.amount) + bytes([self.side]) + bytes(139))

    @classmethod
    def from_bytes(cls, data: bytes) -> SplitPlaintext:
        raw = check_bytes(data, 254, 'split plaintext')
        if raw[:2] != b'\x01\x04' or raw[115:] != bytes(139):
            raise ValueError('invalid split plaintext')
        return cls(int.from_bytes(raw[2:34], 'big'), raw[34:66], raw[66:98],
                   int.from_bytes(raw[98:114], 'big'), raw[114])

    def value_and_commitment(self, chain: int, pool: int, x: int) -> tuple[int, bytes]:
        check_u128(x, 'x')
        if not x or (self.side == 1 and x >= self.amount):
            raise ValueError('invalid split x')
        value = x if self.side == 0 else self.amount - x
        return value, blake.note(chain, pool, self.asset, value, blake.inner(self.receiver, self.rho))

@dataclass(frozen=True)
class RebuiltPolicy:
    cap: bytes
    rho: bytes
    salt: bytes
    refund_rho: bytes
    refund_nonce: bytes
    refund_plaintext: notes.NotePlaintext
    refund: notes.EncryptedNote
    o0: bytes
    policy: bytes
    pnk: bytes
    policy_id: bytes
    leaf: bytes

def rebuild_policy(account, backup: PolicyPlaintext) -> RebuiltPolicy:
    if account.index != backup.refund_index:
        raise ValueError('refund account mismatch')
    context = felt32_be(account.chain) + felt32_be(account.pool) + backup.nonce
    def derive(label: bytes, size: int) -> bytes:
        value = hkdf_expand(account.prk_acct, PREFIX + label + b'\x00' + context, size)
        if size == 32:
            check_nonzero_bytes(value, 32, label.decode())
        return value
    cap, rho, salt, refund_rho = (derive(label, 32) for label in
                                  (b'cap', b'rho', b'salt', b'refund-rho'))
    nonce = derive(b'refund-nonce', 24)
    pt = notes.make_ordinary_plaintext(backup.asset, account.receiver, refund_rho, backup.amount)
    tag = refund_tag(account.k_change_tag, backup.nonce)
    refund = encrypt_payload(account.k_change_enc, account.chain, account.pool, 0, tag, nonce, pt.to_bytes())
    delivery = refund.delivery_digest()
    if delivery == 0:
        raise ValueError('zero refund delivery')
    out = (b'\x01' + account.receiver + refund_rho + u128_le(backup.amount) +
           felt32_le(delivery))
    o0 = _hash(b'TMPLOUTC', b'\x01' + bytes(8) + out + bytes(113) + bytes(48))
    pol = _hash(b'TMPLPOLI', b'\x01\x01' + felt32_le(backup.controller) +
                felt32_le(backup.controller_class) + felt32_le(backup.handle) +
                backup.deadline.to_bytes(8, 'little') + salt + o0 + backup.orest)
    pnk = _hash(b'TMPLPNK_', b'', cap)
    recv = _hash(b'TMPLPRCV', pnk + pol)
    pid = _hash(b'TMPLPLID', felt32_le(account.chain) + felt32_le(account.pool) +
                felt32_le(backup.asset) + u128_le(backup.amount) + pol)
    leaf = blake.note(account.chain, account.pool, backup.asset, backup.amount, blake.inner(recv, rho))
    return RebuiltPolicy(cap, rho, salt, refund_rho, nonce, pt, refund, o0, pol, pnk, pid, leaf)
