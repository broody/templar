"""F1 companion to the wallet reference. All roots and note events come from authenticated history.

This is deliberately separate from ordinary R0 scanning. Deposit position and cutoff
are assigned at settlement, so they cannot be part of the pre-funded ciphertext.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from enum import IntEnum

from . import blake, notes
from .encoding import check_bytes, check_u32, check_u64, check_u128, digest_to_felts

ZERO = bytes(32)
DEPOSIT = b"TMF1D"
OUTPUT = b"TMF1O"


class Status(IntEnum):
    PENDING = 0
    FLAGGED = 1
    SEALED = 2
    CARRY = 3  # private witness choice, never a tree update


@dataclass(frozen=True)
class Lot:
    amount: int
    origin: int
    cutoff: int

    def __post_init__(self):
        if not check_u128(self.amount, "amount") or not check_u64(self.cutoff, "cutoff"):
            raise ValueError("empty lot")
        check_u32(self.origin, "origin")

    def packed(self) -> bytes:
        return (self.amount.to_bytes(16, "little") + self.origin.to_bytes(4, "little")
                + self.cutoff.to_bytes(8, "little") + bytes(4))

    @classmethod
    def unpack(cls, wire: bytes) -> Lot:
        if len(wire) != 32 or any(wire[28:]):
            raise ValueError("invalid packed lot")
        return cls(int.from_bytes(wire[:16], "little"), int.from_bytes(wire[16:20], "little"),
                   int.from_bytes(wire[20:28], "little"))


@dataclass(frozen=True)
class Value:
    total: int
    lots: tuple[Lot, ...] = ()

    def __post_init__(self):
        check_u128(self.total, "total")
        if type(self.lots) is not tuple or len(self.lots) > 2:
            raise ValueError("lot capacity")
        if len(self.lots) == 2 and self.lots[0].origin >= self.lots[1].origin:
            raise ValueError("unsorted or repeated origin")
        if sum(x.amount for x in self.lots) > self.total:
            raise ValueError("lots exceed total")

    def words(self) -> list[int]:
        fields = [n for x in self.lots for n in (x.amount, x.origin, x.cutoff)]
        return [self.total, *fields, *([0] * (6 - len(fields)))]

    def packed(self) -> bytes:
        return b"".join(x.packed() for x in self.lots).ljust(64, b"\0")

    def commitment(self, chain: int, pool: int, token: int, inner: bytes) -> bytes:
        # NODE domain with two reserved salts outside the two depth-32 trees.
        lots = blake._hash("NODE", self.packed(), level=101)
        body = blake._hash("NODE", check_bytes(inner, 32, "inner") + lots, level=100)
        return blake.note(chain, pool, token, self.total, body)


def plaintext(token: int, receiver: bytes, rho: bytes, value: Value, *, deposit=False):
    """Encrypt with notes.encrypt_note. For deposits the pool will label the full amount."""
    if deposit and value.lots:
        raise ValueError("deposit origin is assigned by the pool")
    pt = notes.make_ordinary_plaintext(token, receiver, rho, value.total)
    payload = DEPOSIT if deposit else OUTPUT + value.packed()
    return replace(pt, extension=payload.ljust(notes.NOTE_EXTENSION_LEN, b"\0"))


def restore(pt: notes.NotePlaintext, chain: int, pool: int, token: int, position: int,
            commitment: bytes, *, receiver: bytes, deposit_cutoff: int | None = None) -> Value:
    """After tag/AEAD checks, bind a decrypted opening to the emitted F1 leaf."""
    check_u32(position, "position")
    if pt.receiver != receiver or pt.asset != token or pt.note_type != notes.NOTE_TYPE_ORDINARY:
        raise ValueError("wrong note context")
    if deposit_cutoff is not None:
        value = Value(pt.amount, (Lot(pt.amount, position, deposit_cutoff),))
        canonical = DEPOSIT
    else:
        payload = pt.extension[len(OUTPUT):len(OUTPUT) + 64]
        chunks = (payload[:32], payload[32:])
        value = Value(pt.amount, tuple(Lot.unpack(c) for c in chunks if c != ZERO))
        canonical = OUTPUT + value.packed()
    if pt.extension != canonical.ljust(notes.NOTE_EXTENSION_LEN, b"\0"):
        raise ValueError("noncanonical F1 extension")
    if value.commitment(chain, pool, token, pt.inner()) != commitment:
        raise ValueError("F1 opening mismatch")
    return value


class Decisions:
    """Replay the public Decision stream locally. Never query a provider by private lot."""

    def __init__(self):
        self._nodes = {}
        self._empty = [ZERO]
        for level in range(32):
            z = self._empty[-1]
            self._empty.append(blake.node(level, z, z))

    def _read(self, level, index):
        return self._nodes.get((level, index), self._empty[level])

    @property
    def root(self) -> bytes:
        return self._read(32, 0)

    def record(self, origin: int, status: Status):
        check_u32(origin, "origin")
        if type(status) is not Status or status not in (Status.FLAGGED, Status.SEALED):
            raise ValueError("invalid terminal decision")
        if self._read(0, origin) != ZERO:
            raise ValueError("decision is final")
        self._nodes[0, origin] = int(status).to_bytes(32, "little")
        index = origin
        for level in range(32):
            left = index & ~1
            value = blake.node(level, self._read(level, left), self._read(level, left + 1))
            index //= 2
            self._nodes[level + 1, index] = value

    def status(self, origin: int, trusted_root: bytes) -> Status:
        if trusted_root == ZERO or self.root != trusted_root:
            raise ValueError("incomplete decision history")
        return Status(int.from_bytes(self._read(0, check_u32(origin, "origin")), "little"))

    def proof(self, origin: int, trusted_root: bytes) -> list[int]:
        words = [int(self.status(origin, trusted_root))]
        for level in range(32):
            words += digest_to_felts(self._read(level, origin ^ 1))
            origin //= 2
        return words


def evidence(value: Value, book: Decisions, trusted_root: bytes, *, carry=frozenset()):
    """Produce both fixed-size decision witnesses. Unverified lots must remain owner-bound."""
    words = []
    for i in range(2):
        if i >= len(value.lots) or value.lots[i].origin in carry:
            words += [int(Status.CARRY)] + [0] * 64
        else:
            words += book.proof(value.lots[i].origin, trusted_root)
    return words


def accepts(values: Iterable[Value], due: int, now: int, book: Decisions, trusted_root: bytes,
            *, max_provisional: int = 0, max_remaining: int = 0) -> bool:
    """One complete invoice, after checking payee, asset, distinct leaves and confirmations.

    Default to final-only. The limits apply across all notes in this invoice. A time
    limit bounds the scheduled review interval, not the delay in publishing a seal.
    """
    check_u64(now, "now")
    check_u64(max_remaining, "remaining")
    check_u128(max_provisional, "provisional limit")
    if not check_u128(due, "due"):
        return False
    total = provisional = 0
    for value in values:
        total += value.total
        for lot in value.lots:
            if trusted_root == ZERO or book.root != trusted_root:
                return False
            state = book.status(lot.origin, trusted_root)
            if state == Status.SEALED:
                continue
            if state == Status.FLAGGED or not 0 < lot.cutoff - now <= max_remaining:
                return False
            provisional += lot.amount
    return total == due and provisional <= max_provisional


@dataclass(frozen=True)
class Input:
    value: Value
    rho: bytes
    position: int
    siblings: tuple[bytes, ...]


@dataclass(frozen=True)
class Output:
    value: Value
    receiver: bytes
    rho: bytes
    encrypted: notes.EncryptedNote


@dataclass(frozen=True)
class Plan:
    private_words: tuple[int, ...] = field(repr=False)
    binding: int
    root: bytes
    nullifiers: tuple[bytes, ...]
    commitments: tuple[bytes, ...]


def prepare(account, token: int, inputs: tuple[Input, ...], outputs: tuple[Output, ...],
            book: Decisions, trusted_root: bytes, through: int, valid_until: int, *,
            recipient=0, withdrawal=0, carry=frozenset()) -> Plan:
    """Build the private F1 witness and expected binding for a local prover.

    Supply three outputs including zero padding. The spend relation enforces value
    conservation. Reserve real inputs and check both nullifiers before submitting.
    """
    from . import poseidon
    from .encoding import check_address_felt, short_string_to_felt
    chain, pool = account.chain, account.pool
    if len(inputs) not in (1, 2) or len(outputs) != 3:
        raise ValueError("F1 shape")
    if bool(recipient) != bool(check_u128(withdrawal, "withdrawal")):
        raise ValueError("withdrawal destination")
    if recipient:
        check_address_felt(recipient, "recipient")
    ctx = [pool, token, *digest_to_felts(trusted_root), check_u64(through, "through"),
           check_u64(valid_until, "valid_until"), recipient, withdrawal]
    data = [*ctx, int(len(inputs) == 1)]
    nfs, cms = [], []
    root = None
    for src in inputs:
        if not src.value.total or len(src.siblings) != 32:
            raise ValueError("bad note or path")
        index = check_u32(src.position, "position")
        cm = src.value.commitment(chain, pool, token, blake.inner(account.receiver, src.rho))
        nfs.append(blake.nullifier(account.nk, cm, index))
        data += [*digest_to_felts(account.sk), *digest_to_felts(src.rho), *src.value.words(), index]
        current = cm
        for level, sibling in enumerate(src.siblings):
            data += digest_to_felts(sibling)
            current = (blake.node(level, sibling, current) if index & 1
                       else blake.node(level, current, sibling))
            index //= 2
        if root is not None and root != current:
            raise ValueError("different note roots")
        root = current
        data += evidence(src.value, book, trusted_root, carry=carry)
    if len(inputs) == 1:
        dummy = account.sticky_dummy(cm, src.position)
        dummy_value = Value(0)
        dummy_cm = dummy_value.commitment(chain, pool, token, blake.inner(dummy.receiver, dummy.rho))
        nfs.append(blake.nullifier(dummy.nk, dummy_cm, dummy.position))
        data += [*digest_to_felts(dummy.sk), *digest_to_felts(dummy.rho),
                 *dummy_value.words(), dummy.position, *([0] * 64)]
        data += evidence(dummy_value, book, trusted_root)
    if ZERO in nfs or nfs[0] == nfs[1]:
        raise ValueError("invalid nullifiers")
    public = [short_string_to_felt("TMF1_BIND_B2S"), chain, *ctx,
              *digest_to_felts(root), *digest_to_felts(nfs[0]), *digest_to_felts(nfs[1])]
    for dst in outputs:
        delivery = dst.encrypted.delivery_digest()
        cm = dst.value.commitment(chain, pool, token, blake.inner(dst.receiver, dst.rho))
        cms.append(cm)
        public += [*digest_to_felts(cm), delivery]
        data += [*digest_to_felts(dst.receiver), *digest_to_felts(dst.rho),
                 *dst.value.words(), delivery]
    return Plan(tuple(data), poseidon.poseidon_hash_span(public), root, tuple(nfs), tuple(cms))
