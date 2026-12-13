"""Reference-only partial opening of the value committed at one Pool V4 leaf.

The verifier supplies an independently authenticated event. This check cannot
establish who paid, who can spend, whether delivery worked, or provenance.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import blake
from .encoding import check_address_felt, check_nonzero_bytes, check_u32, check_u128
from .notes import NOTE_TYPE_ORDINARY
from .recovery import CreditedNote, NotePublishedEvent, SentNote


@dataclass(frozen=True, slots=True)
class OutputValue:
    """Share only these fields. The leaf index identifies a public transaction."""

    chain: int
    pool: int
    leaf_index: int
    asset: int
    amount: int
    inner: bytes

    def __post_init__(self) -> None:
        check_address_felt(self.chain, "chain")
        check_address_felt(self.pool, "pool")
        check_u32(self.leaf_index, "leaf_index")
        check_address_felt(self.asset, "asset")
        if check_u128(self.amount, "amount") == 0:
            raise ValueError("cannot disclose a zero-value output")
        if not isinstance(self.inner, bytes):
            raise ValueError("inner must be immutable bytes")
        check_nonzero_bytes(self.inner, 32, "inner")

    @classmethod
    def from_note(cls, chain: int, pool: int, note: CreditedNote | SentNote) -> OutputValue:
        """Export from a recovered ordinary note. Note type is a local check only."""
        if check_u32(note.note_type, "note_type") != NOTE_TYPE_ORDINARY:
            raise ValueError("expected an ordinary note")
        value = cls(chain, pool, note.leaf_index, note.asset, note.amount, blake.inner(note.receiver, note.rho))
        value._check_commitment(note.commitment)
        return value

    def _check_commitment(self, commitment: bytes) -> None:
        expected = check_nonzero_bytes(commitment, 32, "commitment")
        if blake.note(self.chain, self.pool, self.asset, self.amount, self.inner) != expected:
            raise ValueError("output value does not match commitment")

    def verify(self, *, chain: int, pool: int, event: NotePublishedEvent) -> None:
        """Raise on mismatch. Pin the deployment and authenticate this exact event first."""
        if check_address_felt(chain, "chain") != self.chain or check_address_felt(pool, "pool") != self.pool:
            raise ValueError("wrong deployment")
        # NOTE omits position. Two different leaves may contain the same commitment.
        if check_u32(event.index, "event index") != self.leaf_index:
            raise ValueError("wrong leaf index")
        self._check_commitment(event.commitment)
