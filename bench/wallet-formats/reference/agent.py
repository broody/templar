"""Experimental F2 wallet. Keep the grant opening and private prover words off-chain."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import blake, poseidon
from .encoding import (
    check_address_felt, check_felt, check_nonzero_bytes, check_u32, check_u64, check_u128,
    STARK_PRIME, digest_to_felts, felt32_le, felts_to_digest, short_string_to_felt,
)
from .notes import EncryptedNote
from .provisional import ZERO, Input, Output, Plan, Value


def key_id(secret: bytes) -> int:
    auth = blake.auth(check_nonzero_bytes(secret, 32, "grant secret"))
    return poseidon.poseidon_hash_span([short_string_to_felt("TMF2P_KEY"), *digest_to_felts(auth)])


def budget_commitment(secret: bytes, amount: int) -> int:
    s = check_nonzero_bytes(secret, 32, "grant secret")
    result = poseidon.poseidon_hash_span([
        short_string_to_felt("TMF2P_BUDGET"), *digest_to_felts(s), check_u128(amount, "budget"),
    ])
    if not result:
        raise ValueError("reserved budget commitment")
    return result


def _mask(secret: bytes, grant_id: int, recovery: bool, nf: bytes, change: bytes) -> int:
    return poseidon.poseidon_hash_span([
        short_string_to_felt("TMF2P_RECEIPT"), *digest_to_felts(secret), grant_id, int(recovery),
        *digest_to_felts(nf), *digest_to_felts(change),
    ])


@dataclass(frozen=True)
class Grant:
    chain: int
    pool: int
    token: int
    controller: int
    key_id: int
    agent: int
    initial_budget: int
    expires: int

    def __post_init__(self):
        for name in ("chain", "pool", "token", "controller", "agent"):
            check_address_felt(getattr(self, name), name)
        if (self.controller == self.agent or not check_felt(self.key_id, "key_id")
                or not check_felt(self.initial_budget, "initial_budget")
                or not check_u64(self.expires, "expires") or not self.id):
            raise ValueError("invalid grant")

    @property
    def calldata(self) -> list[int]:
        """Public create_agent_grant arguments. The controller must submit this call."""
        return [self.key_id, self.agent, self.initial_budget, self.expires]

    @property
    def id(self) -> int:
        return poseidon.poseidon_hash_span([
            short_string_to_felt("TMF2P_GRANT"), self.chain, self.pool, self.token,
            self.controller, *self.calldata,
        ])

    def open_initial(self, secret: bytes, limit: int, registered_id: int) -> Budget:
        """Check the intended terms against an authenticated grant ID before funding."""
        self.receiver(secret)
        if not limit or self.id != check_felt(registered_id, "grant id"):
            raise ValueError("invalid initial allowance or grant")
        return Budget(limit, self.initial_budget).checked(secret)

    def receiver(self, secret: bytes) -> bytes:
        if key_id(secret) != self.key_id:
            raise ValueError("wrong grant key")
        ak = blake._hash("NODE", blake.auth(secret) + felt32_le(self.id), level=102)
        return blake.owner(ak, blake.nk(secret))

    def commitment(self, receiver: bytes, rho: bytes, value: Value) -> bytes:
        check_nonzero_bytes(receiver, 32, "receiver")
        check_nonzero_bytes(rho, 32, "rho")
        if value.lots:
            raise ValueError("F2 requires unlabelled funds")
        cm = value.commitment(self.chain, self.pool, self.token, blake.inner(receiver, rho))
        return check_nonzero_bytes(cm, 32, "commitment")

    def check_funding(self, secret: bytes, plan: Plan, outputs: tuple[Output, ...],
                      expected_amount: int) -> tuple[int, ...]:
        """Check a local F1 spend before signing. Return the grant's output indices."""
        owner = self.receiver(secret)
        if len(outputs) != 3 or len(plan.commitments) != 3 or not check_u128(expected_amount, "funding"):
            raise ValueError("expected a positive F1 transfer")
        funded = []
        for index, (dst, cm) in enumerate(zip(outputs, plan.commitments, strict=True)):
            if dst.receiver == owner:
                # F1 may transfer a label, but the F2 statement cannot consume one.
                opening = self.commitment(owner, dst.rho, dst.value)
                if dst.value.total:
                    funded.append(index)
            else:
                inner = blake.inner(dst.receiver, dst.rho)
                opening = dst.value.commitment(self.chain, self.pool, self.token, inner)
            if opening != cm:
                raise ValueError("funding output differs from F1 plan")
        if sum(outputs[i].value.total for i in funded) != expected_amount:
            raise ValueError("unexpected grant funding")
        return tuple(funded)


@dataclass(frozen=True)
class Settlement:
    """Public AgentSettled event. The caller authenticates the pool and finalized event order."""

    grant_id: int
    recovery: bool
    nf: bytes
    change: bytes
    change_position: int
    next_budget: int
    receipt: int

    def __post_init__(self):
        check_nonzero_bytes(self.nf, 32, "nullifier")
        check_nonzero_bytes(self.change, 32, "change")
        check_felt(self.receipt, "receipt")
        check_u32(self.change_position, "change position")
        if (type(self.recovery) is not bool or not check_felt(self.grant_id, "grant")
                or (check_felt(self.next_budget, "next budget") == 0) != self.recovery):
            raise ValueError("invalid settlement mode")

    @classmethod
    def decode(cls, grant_id: int, data: list[int]) -> Settlement:
        if len(data) != 8 or check_felt(data[0], "mode") not in (0, 1):
            raise ValueError("invalid settlement encoding")
        return cls(grant_id, bool(data[0]), felts_to_digest(data[1:3]),
                   felts_to_digest(data[3:5]), *data[5:])

    def debit(self, grant: Grant, secret: bytes) -> int:
        if grant.id != self.grant_id or key_id(secret) != grant.key_id:
            raise ValueError("wrong settlement context")
        pad = _mask(secret, self.grant_id, self.recovery, self.nf, self.change)
        amount = check_u128((self.receipt - pad) % STARK_PRIME, "debit")
        if not amount:
            raise ValueError("empty settlement")
        return amount


@dataclass(frozen=True)
class Budget:
    """Private opening of the last authenticated on-chain commitment."""

    remaining: int = field(repr=False)
    commitment: int

    def checked(self, secret: bytes) -> Budget:
        if budget_commitment(secret, self.remaining) != self.commitment:
            raise ValueError("budget opening mismatch")
        return self

    def advance(self, grant: Grant, secret: bytes, event: Settlement) -> Budget:
        """Replay a confirmed receipt even if the source note is unknown to the controller."""
        self.checked(secret)
        debit = event.debit(grant, secret)
        if event.recovery:
            return self
        if debit > self.remaining or event.next_budget == self.commitment:
            raise ValueError("invalid budget transition")
        return Budget(self.remaining - debit, event.next_budget).checked(secret)


@dataclass(frozen=True)
class Payment:
    entrypoint: str
    calldata: tuple[int, ...]
    proof_plan: Plan = field(repr=False)


def recover_change(grant: Grant, secret: bytes, src: Input, event: Settlement) -> tuple[Value, bytes]:
    """Match a confirmed receipt to the original opening. Use event.change_position for the new path."""
    owner = grant.receiver(secret)
    cm = grant.commitment(owner, src.rho, src.value)
    if blake.nullifier(blake.nk(secret), cm, src.position) != event.nf:
        raise ValueError("unrelated input")
    debit = event.debit(grant, secret)
    if debit > src.value.total:
        raise ValueError("invalid debit")
    rho = blake._hash("NODE", secret + event.nf, level=103)
    value = Value(src.value.total - debit)
    if grant.commitment(owner, rho, value) != event.change:
        raise ValueError("wrong change")
    return value, rho


def prepare(grant: Grant, secret: bytes, src: Input, payment: Output,
            change_delivery: EncryptedNote, valid_until: int, *, budget: Budget | None = None,
            recovery: bool = False) -> Payment:
    """Build a local proof request and public pool call. Sign only the latter plus proof facts.

    Use an authenticated F1 payment channel. Change delivery may be encrypted padding
    because both parties can reconstruct the change directly from the original note.
    The pool evaluates the current grant state when the transaction settles.
    """
    owner = grant.receiver(secret)
    debit = payment.value.total
    if type(recovery) is not bool or not check_u64(valid_until, "valid_until"):
        raise ValueError("invalid context")
    if len(src.siblings) != 32 or owner == payment.receiver or not 0 < debit <= src.value.total:
        raise ValueError("invalid payment")
    if recovery:
        if budget is not None:
            raise ValueError("recovery takes no budget")
        remaining = prior = after = 0
    else:
        if budget is None or debit > budget.checked(secret).remaining:
            raise ValueError("missing or insufficient budget")
        remaining, prior = budget.remaining, budget.commitment
        after = budget_commitment(secret, remaining - debit)
        if after == prior:
            raise ValueError("unchanged budget")
    cm = grant.commitment(owner, src.rho, src.value)
    index = check_u32(src.position, "position")
    nf = check_nonzero_bytes(blake.nullifier(blake.nk(secret), cm, index), 32, "nullifier")
    ctx = [grant.pool, grant.token, grant.id, grant.key_id, int(recovery), valid_until]
    data = [*ctx, debit, remaining, *digest_to_felts(secret), *digest_to_felts(src.rho),
            src.value.total, index]
    root = cm
    for level, sibling in enumerate(src.siblings):
        data.extend(digest_to_felts(sibling))
        root = (blake.node(level, sibling, root) if index & 1 else blake.node(level, root, sibling))
        index //= 2
    if root == ZERO:
        raise ValueError("zero root")
    change_rho = blake._hash("NODE", secret + nf, level=103)
    cms = (grant.commitment(payment.receiver, payment.rho, payment.value),
           grant.commitment(owner, change_rho, Value(src.value.total - debit)))
    data.extend([*digest_to_felts(payment.receiver), *digest_to_felts(payment.rho)])
    path_words = [*digest_to_felts(root), *digest_to_felts(nf)]
    receipt = (debit + _mask(secret, grant.id, recovery, nf, cms[1])) % STARK_PRIME
    public = [short_string_to_felt("TMF2P_BIND_B2S"), grant.chain, *ctx, prior, after, receipt,
              *path_words]
    args = [grant.id, valid_until, after, receipt, *path_words]
    for leaf, enc in zip(cms, (payment.encrypted, change_delivery), strict=True):
        digest = enc.delivery_digest()
        if not digest:
            raise ValueError("zero delivery")
        data.append(digest)
        public.extend([*digest_to_felts(leaf), digest])
        args.extend([2, *digest_to_felts(leaf), 10, *enc.to_felts()])
    plan = Plan(tuple(data), poseidon.poseidon_hash_span(public), root, (nf,), cms)
    return Payment("recover_grant" if recovery else "agent_pay", tuple(args), plan)
