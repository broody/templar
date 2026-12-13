"""Offline recovery reference for the F1 single-token pilot.

Persist only public pages. The caller supplies one independently authenticated
block, its pool state, the decision root and the configured token. The journal
does not authenticate headers or decide which fork is canonical. A restore
rebuilds the whole projection and uses a bounded tag search per channel.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import json

from . import blake, kem, keys, notes, provisional as f1, recovery
from .encoding import check_felt, check_u32, check_u64, felts_to_digest


class IncompleteHistory(ValueError):
    """Retry from a complete public history before showing any balance."""


@dataclass(frozen=True)
class Page:
    """One block, including empty blocks, in canonical event order.

    Rows are contact(index, words...), admission(position, cutoff),
    note(index, lo, hi, digest, words...), spent(position, lo, hi) and
    decision(origin, code, new_root_lo, new_root_hi). Positions on admissions
    come from the corresponding deposit's NotePublished event.
    """
    height: int
    parent: int
    block: int
    rows: tuple[tuple, ...]


@dataclass(frozen=True)
class Anchor:
    auth: kem.AuthenticatedCommitmentSource
    block: int
    token: int
    timestamp: int
    decision_root: bytes


@dataclass(frozen=True)
class Balance:
    final: int
    pending: int
    overdue: int
    flagged: int
    live: tuple[int, ...]
    spent: tuple[int, ...]


@dataclass(frozen=True)
class Verified:
    """Projection of a single verified public snapshot, without wallet keys."""
    anchor: Anchor
    contacts: tuple[recovery.ContactPublishedEvent, ...]
    notes: tuple[recovery.NotePublishedEvent, ...]
    spent: frozenset[bytes]
    admissions: tuple[tuple[int, int], ...]
    decisions: tuple[tuple[int, f1.Status], ...]

    def balance(self, account: keys.AccountKeys, *, counter_limit: int) -> Balance:
        """Scan [0, counter_limit) on every channel, including self-change.

        The finite bound must cover every reserved counter used in this
        fixture. A complete public stream cannot establish that bound.
        """
        auth = self.anchor.auth
        if (account.chain, account.pool) != (auth.chain, auth.pool):
            raise ValueError('account context mismatch')
        if not check_u64(counter_limit, 'counter_limit'):
            raise ValueError('empty counter range')
        pair = kem.derive_combined_keypair(account)
        channels = {(account.k_change_enc, account.k_change_tag)}
        for event in self.contacts:
            c = kem.detect_contact_record(auth.chain, auth.pool, account.receiver, pair, event.words)
            if c is not None:
                channels.add((c.k_enc, c.k_tag))
        tags = defaultdict(list)
        for key, tag in channels:
            for n in range(counter_limit):
                tags[notes.note_tag(tag, n)].append((key, n))

        live, spent = [], []
        final = pending = overdue = flagged = 0
        cutoffs, states = dict(self.admissions), dict(self.decisions)
        for event in self.notes:
            enc = notes.EncryptedNote.from_felts(event.words)
            pos = event.index
            for key, n in tags.get(enc.tag, ()):
                pt = notes.decrypt_note(key, auth.chain, auth.pool, n, enc)
                if pt is None:
                    continue
                try:
                    value = f1.restore(pt, auth.chain, auth.pool, self.anchor.token, pos,
                                       event.commitment, receiver=account.receiver,
                                       deposit_cutoff=cutoffs.get(pos))
                except ValueError as exc:
                    raise IncompleteHistory(f'unresolved F1 opening at {pos}') from exc
                if blake.nullifier(account.nk, event.commitment, pos) in self.spent:
                    spent.append(pos)
                    break
                live.append(pos)
                final += value.total - sum(l.amount for l in value.lots)
                for lot in value.lots:
                    if cutoffs.get(lot.origin) != lot.cutoff:
                        raise IncompleteHistory('missing origin or inconsistent cutoff')
                    status = states.get(lot.origin, f1.Status.PENDING)
                    if status == f1.Status.SEALED:
                        final += lot.amount
                    elif status == f1.Status.FLAGGED:
                        flagged += lot.amount
                    elif self.anchor.timestamp >= lot.cutoff:
                        overdue += lot.amount
                    else:
                        pending += lot.amount
                break
        return Balance(final, pending, overdue, flagged, tuple(live), tuple(spent))


class Journal:
    """Block-level append, restart and explicit suffix replacement."""
    def __init__(self, first_height: int, parent: int):
        self.first = check_u64(first_height, 'first height')
        self.parent = check_felt(parent, 'parent')
        self._pages: list[Page] = []

    def push(self, page: Page):
        parent = self._pages[-1].block if self._pages else self.parent
        if page.height != self.first + len(self._pages) or page.parent != parent:
            raise IncompleteHistory('noncontiguous block or competing branch')
        if not check_felt(page.block, 'block') or page.block == parent:
            raise IncompleteHistory('bad block identifier')
        self._pages.append(page)

    def rollback(self, height: int, block: int):
        """The caller selects a known common ancestor before adding a new suffix."""
        idx = height - self.first
        if not 0 <= idx < len(self._pages) or self._pages[idx].block != block:
            raise IncompleteHistory('unknown ancestor')
        del self._pages[idx + 1:]

    def checkpoint(self) -> bytes:
        rows = [(p.height, p.parent, p.block, p.rows) for p in self._pages]
        return json.dumps([1, self.first, self.parent, rows], separators=(',', ':')).encode()

    @classmethod
    def resume(cls, saved: bytes) -> Journal:
        version, first, parent, pages = json.loads(saved)
        if version != 1:
            raise ValueError('unsupported journal version')
        journal = cls(first, parent)
        for height, previous, block, rows in pages:
            journal.push(Page(height, previous, block, tuple(map(tuple, rows))))
        return journal

    def verify(self, anchor: Anchor) -> Verified:
        auth = anchor.auth
        if not self._pages or (self._pages[-1].height, self._pages[-1].block) != (
                auth.block_number, anchor.block):
            raise IncompleteHistory('not at requested snapshot')
        check_u64(anchor.timestamp, 'timestamp')
        contacts, events, nfs = [], [], []
        cutoffs, states = {}, {}
        book = f1.Decisions()
        for page in self._pages:
            for kind, i, *data in page.rows:
                if kind == 'contact' and i == len(contacts):
                    contacts.append(recovery.ContactPublishedEvent(i, tuple(data)))
                elif kind == 'admission' and i == len(events) and i not in cutoffs:
                    cutoff, = data
                    cutoffs[check_u32(i, 'origin')] = check_u64(cutoff, 'cutoff')
                elif kind == 'note' and i == len(events):
                    events.append(recovery.NotePublishedEvent(
                        i, felts_to_digest(data[:2]), data[2], tuple(data[3:])))
                elif kind == 'spent' and i == len(nfs):
                    nfs.append(felts_to_digest(data))
                elif kind == 'decision' and i in cutoffs and i < len(events):
                    code, lo, hi = data
                    states[i] = f1.Status(code)
                    book.record(i, states[i])
                    if book.root != felts_to_digest([lo, hi]):
                        raise IncompleteHistory('intermediate decision root mismatch')
                else:
                    raise IncompleteHistory('unexpected or out-of-order event')
            if len(events) in cutoffs:
                raise IncompleteHistory('unpaired admission')
        if len(set(nfs)) != len(nfs) or book.root != anchor.decision_root:
            raise IncompleteHistory('duplicate nullifier or incomplete decisions')
        if auth.open_funded_count or auth.asset_count:
            raise IncompleteHistory('unexpected streams in F1 pool')
        snapshot = recovery.PoolSnapshot(
            chain=auth.chain, pool=auth.pool, leaf_count=len(events), merkle_root=auth.merkle_root,
            contact_count=len(contacts), registry={}, contacts=tuple(contacts), notes=tuple(events),
            nullifier_events=tuple(nfs), open_funded_events=(), asset_events=(), auth=auth)
        report, _, _ = recovery._verify_pool_completeness(snapshot)
        if not report.complete:
            raise IncompleteHistory('incomplete pool streams')
        return Verified(anchor, snapshot.contacts, snapshot.notes, frozenset(nfs),
                        tuple(cutoffs.items()), tuple(states.items()))
