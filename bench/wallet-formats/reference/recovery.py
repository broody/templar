"""Receiving, tag-window scanning, pool completeness, fresh-device recovery, and simulated chain.

Corresponds to Section 7 of `docs/wallet-formats-spec.md`.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace

from . import blake, kem, keys, notes, policy, poseidon, viewing
from .encoding import (
    check_address_felt,
    check_nonzero_bytes,
    check_u32,
    check_u64,
    check_u128,
    felts_to_bytes,
)

TREE_DEPTH = 32
TAG_WINDOW_SIZE = 64
MAX_PENDING_RESERVATIONS = 16
MAX_COUNTER_GAP = 48
# Counters base + MAX_COUNTER_GAP + 1 .. base + RECOVERY_ZONE_TOP form the recovery zone (§6.2.1):
# still inside every recipient's tag window, but never used by ordinary allocations.
RECOVERY_ZONE_TOP = TAG_WINDOW_SIZE - 1

assert 0 < MAX_PENDING_RESERVATIONS < MAX_COUNTER_GAP < RECOVERY_ZONE_TOP < TAG_WINDOW_SIZE


def _compute_empty_subtrees() -> tuple[bytes, ...]:
    zeros = [bytes(32)]
    for level in range(TREE_DEPTH):
        zeros.append(blake.node(level, zeros[-1], zeros[-1]))
    return tuple(zeros)


EMPTY_SUBTREES = _compute_empty_subtrees()


class BlakeMerkleTree:
    """Append-only depth-32 BLAKE2s Merkle tree matching Pool V4 (`bench/b2s`)."""

    def __init__(self) -> None:
        self._leaves: list[bytes] = []
        self._frontier: list[bytes] = [bytes(32)] * TREE_DEPTH

    @property
    def leaf_count(self) -> int:
        return len(self._leaves)

    @property
    def leaves(self) -> tuple[bytes, ...]:
        return tuple(self._leaves)

    def append(self, leaf: bytes) -> int:
        cm = check_nonzero_bytes(leaf, 32, "commitment")
        index = len(self._leaves)
        if index >= (1 << TREE_DEPTH):
            raise ValueError("Merkle tree is full")
        self._leaves.append(cm)
        cur = cm
        idx = index
        for level in range(TREE_DEPTH):
            if idx & 1 == 0:
                self._frontier[level] = cur
                break
            cur = blake.node(level, self._frontier[level], cur)
            idx >>= 1
        return index

    def root(self) -> bytes:
        count = len(self._leaves)
        if count == 0:
            return EMPTY_SUBTREES[TREE_DEPTH]
        cur = EMPTY_SUBTREES[0]
        for level in range(TREE_DEPTH):
            if (count >> level) & 1:
                cur = blake.node(level, self._frontier[level], cur)
            else:
                cur = blake.node(level, cur, EMPTY_SUBTREES[level])
        return cur


def compute_merkle_root(leaves: list[bytes]) -> bytes:
    """Rebuild the depth-32 BLAKE2s Merkle root from an ordered list of leaves."""
    tree = BlakeMerkleTree()
    for leaf in leaves:
        tree.append(leaf)
    return tree.root()


@dataclass(frozen=True)
class ContactPublishedEvent:
    contact_index: int
    words: tuple[int, ...]
    reported_block: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class NotePublishedEvent:
    index: int
    commitment: bytes
    digest: int
    words: tuple[int, ...]
    reported_block: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class AssetRegisteredEvent:
    asset: int
    standard: int
    contract: int
    token_id: tuple[int, int]


@dataclass(frozen=True)
class PolicySettledEvent:
    first_index: int
    x: int


@dataclass(frozen=True)
class PoolSnapshot:
    """Public pool state, event logs, and storage-proven commitments at a finalized block."""

    chain: int
    pool: int
    leaf_count: int
    merkle_root: bytes
    contact_count: int
    registry: dict[int, kem.RegistryEntry]
    contacts: tuple[ContactPublishedEvent, ...]
    notes: tuple[NotePublishedEvent, ...]
    nullifier_events: tuple[bytes, ...]
    open_funded_events: tuple[notes.OpenNoteFundedEvent, ...]
    asset_events: tuple[AssetRegisteredEvent, ...]
    auth: kem.AuthenticatedCommitmentSource
    registry_complete: bool = True
    policy_events: tuple[PolicySettledEvent, ...] = ()

    @property
    def nullifiers_spent(self) -> frozenset[bytes]:
        return frozenset(self.nullifier_events)

    @property
    def open_notes_funded(self) -> dict[int, notes.OpenNoteFundedEvent]:
        return {ev.index: ev for ev in self.open_funded_events}

    @property
    def assets_registered(self) -> dict[int, AssetRegisteredEvent]:
        return {ev.asset: ev for ev in self.asset_events}


CHECKPOINT_INTERVAL = 1024


def _check_receiver_felts(words: list[int] | tuple[int, ...]) -> list[int]:
    """The pool's own receiver check: two canonical u128 halves, not both zero."""
    if not isinstance(words, (list, tuple)) or len(words) != 2:
        raise ValueError("receiver must be 2 felts")
    lo, hi = (check_u128(w, "receiver half") for w in words)
    if lo == 0 and hi == 0:
        raise ValueError("receiver must be nonzero")
    return [lo, hi]


def _check_pk_kem_felts(words: list[int] | tuple[int, ...]) -> list[int]:
    """The pool's own pk_kem check: 112 felts, word bounds, not all zero (pool V4 spec §7.1)."""
    raw = felts_to_bytes(list(words), kem.REGISTRY_PK_BYTES)  # length and word bounds
    if raw == bytes(len(raw)):
        raise ValueError("pk_kem must not be all zero")
    return list(words)


class SimulatedPool:
    """In-memory Pool V4 for end-to-end, recovery and differential tests.

    It runs the contract's own checks only (pool V4 spec §7), never wallet-side validation, so
    tests can feed it spam-shaped records and entries. Wallet checks stay in the wallet functions.
    """

    def __init__(self, chain: int, pool: int, checkpoint_interval: int = CHECKPOINT_INTERVAL) -> None:
        self.chain = check_address_felt(chain, "chain")
        self.pool = check_address_felt(pool, "pool")
        if not isinstance(checkpoint_interval, int) or checkpoint_interval < 1:
            raise ValueError("checkpoint_interval must be a positive integer")
        self.checkpoint_interval = checkpoint_interval
        self.block_number = 1
        self._tree = BlakeMerkleTree()
        self._registry_felts: dict[int, tuple[tuple[int, ...], tuple[int, ...]]] = {}
        self._registry_commitments: dict[int, int] = {}
        self._registration_contact_counts: dict[int, int] = {}
        self._contacts: list[ContactPublishedEvent] = []
        self._notes: list[NotePublishedEvent] = []
        self._nullifiers: set[bytes] = set()
        self._nullifier_events: list[bytes] = []
        self._open_funded: dict[int, notes.OpenNoteFundedEvent] = {}
        self._open_funded_events: list[notes.OpenNoteFundedEvent] = []
        self._assets: dict[int, AssetRegisteredEvent] = {}
        self._asset_events: list[AssetRegisteredEvent] = []
        self._policy_events: list[PolicySettledEvent] = []
        self._contact_acc: int = 0
        self._note_acc: int = 0
        self._nullifier_acc: int = 0
        self._open_funded_acc: int = 0
        self._asset_acc: int = 0
        self._checkpoints: dict[tuple[int, int], tuple[int, int]] = {}

    def set_block(self, block_number: int) -> None:
        self.block_number = check_u64(block_number, "block_number")

    def _checkpoint(self, stream: int, position: int, value: int) -> None:
        """Write a checkpoint after the event at `position` when `position + 1` is a multiple."""
        if (position + 1) % self.checkpoint_interval == 0:
            k = (position + 1) // self.checkpoint_interval
            if (stream, k) in self._checkpoints:
                raise AssertionError("a checkpoint is written exactly once")
            self._checkpoints[(stream, k)] = (value, self.block_number)

    def register(
        self,
        caller: int,
        receiver_felts: list[int] | tuple[int, ...],
        pk_kem_felts: list[int] | tuple[int, ...],
    ) -> int:
        """Write-once registration keyed by `caller`, with the contract's checks only.

        A `receiver` may appear under several addresses (ADR-0030). The pool records the contact
        count at registration for the late start of the contact stream (formats spec §7.1).
        """
        addr = check_address_felt(caller, "caller")
        if addr == 0:
            raise ValueError("caller must be nonzero")
        if addr in self._registry_commitments:
            raise ValueError("registry entry already exists (write-once)")
        recv = _check_receiver_felts(receiver_felts)
        pk = _check_pk_kem_felts(pk_kem_felts)
        commit = poseidon.registry_entry_commitment(addr, kem.REGISTRY_ENTRY_BYTES, recv + pk)
        self._registry_felts[addr] = (tuple(recv), tuple(pk))
        self._registry_commitments[addr] = commit
        self._registration_contact_counts[addr] = len(self._contacts)
        return commit

    def lookup_registry(self, address: int) -> kem.RegistryEntry | None:
        """An untrusted lookup by address. Raises if the stored entry isn't a valid one."""
        felts = self._registry_felts.get(address)
        if felts is None:
            return None
        return kem.RegistryEntry.from_felts(list(felts[0]), list(felts[1]))

    def _parsed_registry(self) -> dict[int, kem.RegistryEntry]:
        out: dict[int, kem.RegistryEntry] = {}
        for addr, (recv, pk) in self._registry_felts.items():
            try:
                out[addr] = kem.RegistryEntry.from_felts(list(recv), list(pk))
            except ValueError:
                continue  # malformed entries exist on chain; wallets refuse them
        return out

    def publish_contact(self, words: list[int] | tuple[int, ...]) -> int:
        """Append a contact record with the contract's checks only (length and word bounds)."""
        felts_to_bytes(list(words), kem.CONTACT_RECORD_BYTES)
        idx = len(self._contacts)
        word_tuple = tuple(words)
        self._contacts.append(ContactPublishedEvent(contact_index=idx, words=word_tuple))
        digest = poseidon.contact_record_digest(kem.CONTACT_RECORD_BYTES, word_tuple)
        self._contact_acc = poseidon.acc_contact_step(self._contact_acc, idx, digest)
        self._checkpoint(poseidon.ACC_CONTACT_TAG, idx, self._contact_acc)
        return idx

    def _append_note(self, commitment: bytes, words: list[int] | tuple[int, ...]) -> int:
        cm = check_nonzero_bytes(commitment, 32, "commitment")
        digest = notes.delivery_digest(words)
        if digest == 0:
            raise ValueError("zero delivery digest")
        idx = self._tree.append(cm)
        self._notes.append(
            NotePublishedEvent(index=idx, commitment=cm, digest=digest, words=tuple(words))
        )
        self._note_acc = poseidon.acc_note_step(self._note_acc, idx, cm, digest)
        self._checkpoint(poseidon.ACC_NOTE_TAG, idx, self._note_acc)
        return idx

    def _spend_nullifier(self, nf: bytes) -> None:
        if nf in self._nullifiers:
            raise ValueError("nullifier already spent")
        position = len(self._nullifier_events)
        self._nullifiers.add(nf)
        self._nullifier_events.append(nf)
        self._nullifier_acc = poseidon.acc_nullifier_step(self._nullifier_acc, nf)
        self._checkpoint(poseidon.ACC_NF_TAG, position, self._nullifier_acc)

    def register_asset(
        self, standard: int, contract: int, token_id: tuple[int, int] = (0, 0)
    ) -> int:
        """Register an asset id (e.g., ERC721/ERC1155) if new, advancing `asset_accumulator`."""
        c = check_address_felt(contract, "contract")
        lo = check_u128(token_id[0], "token_id.low")
        hi = check_u128(token_id[1], "token_id.high")
        aid = poseidon.asset_id(standard, c, (lo, hi))
        if aid not in self._assets:
            position = len(self._asset_events)
            ev = AssetRegisteredEvent(asset=aid, standard=standard, contract=c, token_id=(lo, hi))
            self._assets[aid] = ev
            self._asset_events.append(ev)
            self._asset_acc = poseidon.acc_asset_step(
                self._asset_acc, ev.asset, ev.standard, ev.contract, ev.token_id
            )
            self._checkpoint(poseidon.ACC_ASSET_TAG, position, self._asset_acc)
        return aid

    def deposit_erc20(
        self, token: int, amount: int, inner: bytes, words: list[int] | tuple[int, ...]
    ) -> int:
        t = check_address_felt(token, "token")
        amt = check_u128(amount, "amount")
        if amt == 0:
            raise ValueError("deposit amount must be nonzero")
        cm = blake.note(self.chain, self.pool, t, amt, inner)
        return self._append_note(cm, words)

    def deposit_erc721(
        self,
        contract: int,
        token_id: tuple[int, int],
        inner: bytes,
        words: list[int] | tuple[int, ...],
    ) -> tuple[int, int]:
        """Register an ERC721 token if needed and deposit it as a 1-unit note."""
        aid = self.register_asset(721, contract, token_id)
        cm = blake.note(self.chain, self.pool, aid, 1, inner)
        return aid, self._append_note(cm, words)

    def deposit_erc1155(
        self,
        contract: int,
        token_id: tuple[int, int],
        amount: int,
        inner: bytes,
        words: list[int] | tuple[int, ...],
    ) -> tuple[int, int]:
        """Register an ERC1155 token if needed and deposit `amount` units as a note."""
        amt = check_u128(amount, "amount")
        if amt == 0:
            raise ValueError("deposit amount must be nonzero")
        aid = self.register_asset(1155, contract, token_id)
        cm = blake.note(self.chain, self.pool, aid, amt, inner)
        return aid, self._append_note(cm, words)

    def apply_spend(
        self,
        nullifiers: tuple[bytes, bytes],
        outputs: tuple[tuple[bytes, list[int]], tuple[bytes, list[int]]],
    ) -> tuple[int, int]:
        """Mark two distinct fresh nullifiers spent and append two output notes."""
        nf0 = check_nonzero_bytes(nullifiers[0], 32, "nf0")
        nf1 = check_nonzero_bytes(nullifiers[1], 32, "nf1")
        if nf0 == nf1:
            raise ValueError("duplicate nullifier in spend")
        if nf0 in self._nullifiers or nf1 in self._nullifiers:
            raise ValueError("nullifier already spent")
        self._spend_nullifier(nf0)
        self._spend_nullifier(nf1)
        idx0 = self._append_note(outputs[0][0], outputs[0][1])
        idx1 = self._append_note(outputs[1][0], outputs[1][1])
        return idx0, idx1

    def apply_spend_with_invoke(
        self,
        nullifiers: tuple[bytes, bytes],
        outputs: tuple[tuple[bytes, list[int]], tuple[bytes, list[int]]],
        open_destinations: list[tuple[int, int, int, bytes, list[int]]],
    ) -> tuple[int, int, list[int]]:
        """Spend + fund open-note destinations `(note_id, token, actual_amount, inner, words)`."""
        idx0, idx1 = self.apply_spend(nullifiers, outputs)
        open_indices: list[int] = []
        for note_id, token, actual_amount, inner, words in open_destinations:
            t = check_address_felt(token, "token")
            amt = check_u128(actual_amount, "actual_amount")
            if amt == 0:
                raise ValueError("open-note funded amount must be nonzero")
            cm = blake.note(self.chain, self.pool, t, amt, inner)
            leaf_idx = self._append_note(cm, words)
            open_indices.append(leaf_idx)
        # The pool appends every note first, then emits one OpenNoteFunded per funded note
        # (pool V4 spec §5.3). Each stream folds in its own order, so the result is the same.
        for (note_id, token, actual_amount, _inner, _words), leaf_idx in zip(
            open_destinations, open_indices
        ):
            ev = notes.OpenNoteFundedEvent(
                note_id=note_id, index=leaf_idx, token=token, amount=actual_amount
            )
            position = len(self._open_funded_events)
            self._open_funded[leaf_idx] = ev
            self._open_funded_events.append(ev)
            self._open_funded_acc = poseidon.acc_open_funded_step(
                self._open_funded_acc, ev.note_id, ev.index, ev.token, ev.amount
            )
            self._checkpoint(poseidon.ACC_OPEN_TAG, position, self._open_funded_acc)
        return idx0, idx1, open_indices

    def authenticated_state(self, block_number: int = 1) -> kem.AuthenticatedCommitmentSource:
        """Return the storage-proven pool commitments and accumulators at `block_number`."""
        return kem.AuthenticatedCommitmentSource(
            chain=self.chain,
            pool=self.pool,
            block_number=block_number,
            registry_commitments=dict(self._registry_commitments),
            leaf_count=self._tree.leaf_count,
            merkle_root=self._tree.root(),
            contact_count=len(self._contacts),
            contact_accumulator=self._contact_acc,
            note_accumulator=self._note_acc,
            nullifier_accumulator=self._nullifier_acc,
            open_funded_accumulator=self._open_funded_acc,
            asset_accumulator=self._asset_acc,
            nullifier_count=len(self._nullifier_events),
            open_funded_count=len(self._open_funded_events),
            asset_count=len(self._asset_events),
            registration_contact_counts=dict(self._registration_contact_counts),
            checkpoints=dict(self._checkpoints),
            checkpoint_interval=self.checkpoint_interval,
        )

    def snapshot(self, block_number: int = 1) -> PoolSnapshot:
        return PoolSnapshot(
            chain=self.chain,
            pool=self.pool,
            leaf_count=self._tree.leaf_count,
            merkle_root=self._tree.root(),
            contact_count=len(self._contacts),
            registry=self._parsed_registry(),
            contacts=tuple(self._contacts),
            notes=tuple(self._notes),
            nullifier_events=tuple(self._nullifier_events),
            open_funded_events=tuple(self._open_funded_events),
            asset_events=tuple(self._asset_events),
            auth=self.authenticated_state(block_number=block_number),
            registry_complete=True,
            policy_events=tuple(self._policy_events),
        )


def contact_stream_start(
    auth: kem.AuthenticatedCommitmentSource, addr0: int, index0_commitment: int
) -> tuple[int, int, int]:
    """Where a new device starts the contact stream (formats spec §7.1, "late start").

    `addr0` is account index 0's address, derived from the root. `index0_commitment` is the
    commitment of index 0's own derived entry. Returns `(start_index, start_value, start_block)`.
    Any mismatch, or an unregistered index 0, means a fold from record 0.

    The interval comes from `auth` only so tests can shrink it. A real wallet pins 1,024, the pool
    constant, and never takes it from a provider.
    """
    addr = check_address_felt(addr0, "addr0")
    proven = auth.registry_commitment_for(addr)
    if proven is None or proven != index0_commitment:
        return (0, 0, 0)
    c0 = auth.registration_contact_counts.get(addr)
    if c0 is None:
        return (0, 0, 0)
    k = c0 // auth.checkpoint_interval
    if k == 0:
        return (0, 0, 0)  # checkpoint 0 is implicit: value 0 at block 0
    value, block = auth.checkpoints.get((poseidon.ACC_CONTACT_TAG, k), (0, 0))
    if value == 0:
        return (0, 0, 0)  # a missing checkpoint is a malformed state: fold from the start
    return (k * auth.checkpoint_interval, value, block)


def verify_contact_suffix(
    contacts: tuple[ContactPublishedEvent, ...] | list[ContactPublishedEvent],
    start_index: int,
    start_value: int,
    auth: kem.AuthenticatedCommitmentSource,
) -> bool:
    """Fold the records from `start_index` on, starting at `start_value` (formats spec §7.1).

    The records kept must run contiguously from `start_index` to `contact_count - 1`, and the
    fold must equal the proven `contact_accumulator`. Repeats are recognised by content.
    """
    by_index: dict[int, tuple[int, ...]] = {}
    for ev in contacts:
        if ev.contact_index < start_index:
            continue
        prev = by_index.get(ev.contact_index)
        if prev is not None and prev != ev.words:
            return False  # two conflicting records for one index
        by_index[ev.contact_index] = ev.words
    if sorted(by_index) != list(range(start_index, auth.contact_count)):
        return False
    acc = start_value
    for idx in range(start_index, auth.contact_count):
        digest = poseidon.contact_record_digest(kem.CONTACT_RECORD_BYTES, by_index[idx])
        acc = poseidon.acc_contact_step(acc, idx, digest)
    return acc == auth.contact_accumulator


@dataclass
class InFlightRecord:
    """Persisted in-flight spend record holding reserved per-channel note counters (§6.2.1)."""

    plan_id: str
    input_nullifiers: tuple[bytes, ...]
    reservations: dict[str, tuple[int, ...]]
    ciphertext_left_device: bool = False
    status: str = "live"  # "live", "settled", "dead", "aborted"
    _held_counters: dict[str, set[int]] = field(default_factory=dict, repr=False)


@dataclass
class ChannelCounterState:
    """Per-channel local counter state on one sender device."""

    channel_id: str
    highest_matched: int | None = None
    highest_reserved: int | None = None
    live_reserved: set[int] = field(default_factory=set)
    burned_counters: set[int] = field(default_factory=set)
    # Burned counters whose attempt was broadcast to the network (included or reverted on chain).
    burned_public: set[int] = field(default_factory=set)
    # Whether this device has ever reserved a counter on this channel.
    has_history: bool = False

    @property
    def base(self) -> int:
        return -1 if self.highest_matched is None else self.highest_matched

    @property
    def next_counter(self) -> int:
        res = -1 if self.highest_reserved is None else self.highest_reserved
        return max(self.base, res) + 1


class CounterReservationBook:
    """Single-device per-channel counter allocator backed by persisted in-flight records (§6.2.1).

    `fresh_device=True` is for a device that does not hold the wallet's complete reservation
    history: a restored, imported or additional device. Its first allocation on each channel starts
    in the recovery zone, above every counter any other device of the wallet could have reserved.
    """

    def __init__(self, fresh_device: bool = False) -> None:
        self._channels: dict[str, ChannelCounterState] = {}
        self._records: dict[str, InFlightRecord] = {}
        self.fresh_device = bool(fresh_device)

    def _channel(self, channel_id: str) -> ChannelCounterState:
        if not isinstance(channel_id, str) or not channel_id:
            raise ValueError("channel_id must be a non-empty string")
        st = self._channels.get(channel_id)
        if st is None:
            st = ChannelCounterState(channel_id=channel_id)
            self._channels[channel_id] = st
        return st

    def channel_state(self, channel_id: str) -> ChannelCounterState:
        return self._channel(channel_id)

    def record(self, plan_id: str) -> InFlightRecord:
        rec = self._records.get(plan_id)
        if rec is None:
            raise ValueError(f"unknown plan_id: {plan_id}")
        return rec

    def next_counter(self, channel_id: str) -> int:
        return self._channel(channel_id).next_counter

    def live_count(self, channel_id: str) -> int:
        return len(self._channel(channel_id).live_reserved)

    def sync_matched(self, channel_id: str, highest_matched: int | None) -> None:
        st = self._channel(channel_id)
        if highest_matched is None:
            return
        h = check_u64(highest_matched, "highest_matched")
        if st.highest_matched is None or h > st.highest_matched:
            st.highest_matched = h

    def _validate_extra(
        self, st: ChannelCounterState, count: int, allow_public_reuse: bool = False
    ) -> tuple[int, ...]:
        if isinstance(count, bool) or not isinstance(count, int) or count <= 0:
            raise ValueError("output count per channel must be a positive integer")
        if len(st.live_reserved) + count > MAX_PENDING_RESERVATIONS:
            raise ValueError(
                f"channel {st.channel_id} reservation cap reached ({MAX_PENDING_RESERVATIONS})"
            )
        base = st.base
        zone_floor = base + MAX_COUNTER_GAP + 1
        zone_top = base + RECOVERY_ZONE_TOP
        start = st.next_counter
        if self.fresh_device and not st.has_history:
            # Fresh mode: jump past every counter another device of this wallet could have reserved.
            start = max(start, zone_floor)
        end = start + count - 1
        if end >= (1 << 64):
            raise ValueError("channel counter overflow")
        if end - base > MAX_COUNTER_GAP:
            # The recovery zone may be used only while every live reservation on the channel is itself
            # in the zone (none at all, or a fresh device's own zone reservations).
            zone_allowed = all(c >= zone_floor for c in st.live_reserved)
            if not zone_allowed:
                raise ValueError(
                    f"channel {st.channel_id} counter gap cap reached ({MAX_COUNTER_GAP}); "
                    "wait for a pending transaction on this channel to confirm"
                )
            if end > zone_top:
                return self._last_resort(st, count, allow_public_reuse)
        counters = tuple(range(start, end + 1))
        for c in counters:
            if c in st.live_reserved or c in st.burned_counters:
                raise ValueError(f"counter {c} already reserved or burned on {st.channel_id}")
        return counters

    @staticmethod
    def _last_resort(
        st: ChannelCounterState, count: int, allow_public_reuse: bool = False
    ) -> tuple[int, ...]:
        """Reuse burned counters when the window is otherwise full (§6.2.1 rule 6).

        Only allowed with no live reservations. Counters whose attempts were never broadcast come first:
        reusing one repeats a tag only the relayer or prover of the dead attempt saw, assuming it never
        submits that attempt later. If none is left, the channel is refused unless the user explicitly
        confirms an unblock (`allow_public_reuse`). That reuses the oldest broadcast counter and accepts
        one public link to a dead, reverted attempt.
        """
        if st.live_reserved:
            raise ValueError(
                f"channel {st.channel_id} recovery zone exhausted; wait for a pending transaction to confirm"
            )
        reusable = sorted(
            c for c in st.burned_counters - st.burned_public if st.base < c <= st.base + RECOVERY_ZONE_TOP
        )
        if len(reusable) < count:
            if not allow_public_reuse:
                raise ValueError(
                    f"channel {st.channel_id} blocked: every counter in the tag window was used by a broadcast "
                    "attempt; confirm an explicit unblock, which links the next note to one dead attempt"
                )
            public = sorted(c for c in st.burned_public if st.base < c <= st.base + RECOVERY_ZONE_TOP)
            reusable = sorted(set(reusable) | set(public[: count - len(reusable)]))
            if len(reusable) < count:
                raise ValueError(f"channel {st.channel_id} has too few counters to reuse")
        chosen = tuple(reusable[:count])
        st.burned_counters.difference_update(chosen)
        st.burned_public.difference_update(chosen)
        return chosen

    def reserve_for_plan(
        self,
        plan_id: str,
        input_nullifiers: tuple[bytes, ...],
        channel_counts: dict[str, int],
        allow_public_reuse: bool = False,
    ) -> InFlightRecord:
        """Atomically allocate distinct counters per output and persist an in-flight record.

        `allow_public_reuse` is set only after the user confirms an explicit unblock (§6.2.1 rule 6).
        """
        if not isinstance(plan_id, str) or not plan_id:
            raise ValueError("plan_id must be a non-empty string")
        if plan_id in self._records:
            raise ValueError(f"duplicate plan_id: {plan_id}")
        if not input_nullifiers:
            raise ValueError("input_nullifiers must be non-empty")
        checked_nfs = tuple(check_nonzero_bytes(nf, 32, "input_nullifier") for nf in input_nullifiers)
        if not channel_counts:
            raise ValueError("channel_counts must be non-empty")

        # Phase 1: validate every channel before mutating any state.
        planned: dict[str, tuple[int, ...]] = {}
        for ch_id, count in channel_counts.items():
            st = self._channel(ch_id)
            planned[ch_id] = self._validate_extra(st, count, allow_public_reuse)

        # Phase 2: commit reservations atomically.
        held: dict[str, set[int]] = {}
        for ch_id, counters in planned.items():
            st = self._channel(ch_id)
            st.has_history = True
            st.live_reserved.update(counters)
            st.highest_reserved = (
                counters[-1] if st.highest_reserved is None else max(st.highest_reserved, counters[-1])
            )
            held[ch_id] = set(counters)

        rec = InFlightRecord(
            plan_id=plan_id,
            input_nullifiers=checked_nfs,
            reservations=planned,
            ciphertext_left_device=False,
            status="live",
            _held_counters=held,
        )
        self._records[plan_id] = rec
        return rec

    def mark_left_device(self, plan_id: str, broadcast: bool = True) -> None:
        """Record that this plan's ciphertexts may have left the device; burns counters against other spends.

        `broadcast=False` records that the attempt reached only a relayer or prover and was never sent to
        the network. Such counters may be reused as a last resort (§6.2.1 rule 6). The default is the
        conservative `True`.
        """
        rec = self.record(plan_id)
        if rec.status != "live":
            raise ValueError(f"cannot mark non-live record {plan_id} as left device")
        rec.ciphertext_left_device = True
        for ch_id, counters in rec.reservations.items():
            st = self._channel(ch_id)
            st.burned_counters.update(counters)
            if broadcast:
                st.burned_public.update(counters)

    def mark_broadcast(self, plan_id: str) -> None:
        """Record that an exported attempt was sent to the network, so its counters are never reused."""
        rec = self.record(plan_id)
        if not rec.ciphertext_left_device:
            raise ValueError(f"record {plan_id} has not left the device")
        for ch_id, counters in rec.reservations.items():
            self._channel(ch_id).burned_public.update(counters)

    def replan_record(
        self,
        plan_id: str,
        channel_counts: dict[str, int] | None = None,
    ) -> InFlightRecord:
        """Re-plan a live in-flight record while keeping its already-reserved counters."""
        rec = self.record(plan_id)
        if rec.status != "live":
            raise ValueError(f"cannot re-plan non-live record {plan_id}")
        if channel_counts is None:
            return rec
        if not channel_counts:
            raise ValueError("channel_counts must be non-empty")

        # Phase 1: validate any additional counters needed on existing or new channels.
        additions: dict[str, tuple[int, ...]] = {}
        for ch_id, new_count in channel_counts.items():
            if isinstance(new_count, bool) or not isinstance(new_count, int) or new_count <= 0:
                raise ValueError("output count per channel must be a positive integer")
            existing = rec.reservations.get(ch_id, ())
            extra = new_count - len(existing)
            if extra > 0:
                st = self._channel(ch_id)
                additions[ch_id] = self._validate_extra(st, extra)

        # Phase 2: build updated reservation mapping.
        new_reservations: dict[str, tuple[int, ...]] = {}
        for ch_id, new_count in channel_counts.items():
            existing = rec.reservations.get(ch_id, ())
            if new_count <= len(existing):
                kept = existing[:new_count]
                dropped = existing[new_count:]
                new_reservations[ch_id] = kept
                if dropped and not rec.ciphertext_left_device:
                    st = self._channel(ch_id)
                    st.live_reserved.difference_update(dropped)
                    rec._held_counters[ch_id].difference_update(dropped)
                    self._recompute_highest_reserved(st)
            else:
                extra_ctrs = additions[ch_id]
                st = self._channel(ch_id)
                st.has_history = True
                st.live_reserved.update(extra_ctrs)
                st.highest_reserved = (
                    extra_ctrs[-1]
                    if st.highest_reserved is None
                    else max(st.highest_reserved, extra_ctrs[-1])
                )
                rec._held_counters.setdefault(ch_id, set()).update(extra_ctrs)
                new_reservations[ch_id] = existing + extra_ctrs

        # Handle completely removed channels.
        for ch_id, old_ctrs in list(rec.reservations.items()):
            if ch_id not in channel_counts and not rec.ciphertext_left_device:
                st = self._channel(ch_id)
                st.live_reserved.difference_update(old_ctrs)
                rec._held_counters[ch_id].difference_update(old_ctrs)
                self._recompute_highest_reserved(st)

        rec.reservations = new_reservations
        return rec

    @staticmethod
    def _recompute_highest_reserved(st: ChannelCounterState) -> None:
        all_used = st.live_reserved | st.burned_counters
        st.highest_reserved = max(all_used) if all_used else None

    def mark_settled(
        self,
        plan_id: str,
        confirmed_counters: dict[str, int],
    ) -> None:
        """Close a settled record, releasing live slots and advancing `highest_matched`.

        `confirmed_counters` maps each channel to the highest counter of this record that was actually
        matched on chain. It is required: `highest_matched` must come only from confirmed on-chain
        matches, never from the record's own reservations, or later allocations could fall outside the
        recipient's tag window (round-3 Low 4).
        """
        if confirmed_counters is None:
            raise ValueError("mark_settled requires the counters confirmed on chain")
        rec = self.record(plan_id)
        if rec.status != "live":
            raise ValueError(f"cannot settle non-live record {plan_id}")
        for ch_id, ctr in confirmed_counters.items():
            if ctr not in rec.reservations.get(ch_id, ()):
                raise ValueError(f"confirmed counter {ctr} on {ch_id} is not reserved by {plan_id}")
        rec.status = "settled"
        for ch_id, held in rec._held_counters.items():
            st = self._channel(ch_id)
            st.live_reserved.difference_update(held)
        for ch_id, ctr in confirmed_counters.items():
            self.sync_matched(ch_id, ctr)

    def mark_dead(self, plan_id: str) -> None:
        """Mark an evicted record dead; exported counters remain permanently burned against reuse."""
        rec = self.record(plan_id)
        if rec.status != "live":
            raise ValueError(f"cannot mark non-live record {plan_id} dead")
        rec.status = "dead"
        for ch_id, held in rec._held_counters.items():
            st = self._channel(ch_id)
            st.live_reserved.difference_update(held)
            if rec.ciphertext_left_device:
                st.burned_counters.update(held)
            else:
                self._recompute_highest_reserved(st)

    def abort_unsubmitted(self, plan_id: str) -> None:
        """Abort a locally failed plan before any ciphertext leaves the device and release its counters."""
        rec = self.record(plan_id)
        if rec.status != "live":
            raise ValueError(f"cannot abort non-live record {plan_id}")
        if rec.ciphertext_left_device:
            raise ValueError("cannot release counters after ciphertext may have left the device")
        rec.status = "aborted"
        for ch_id, held in rec._held_counters.items():
            st = self._channel(ch_id)
            st.live_reserved.difference_update(held)
            self._recompute_highest_reserved(st)


@dataclass
class ChannelTracker:
    """Tracks tag window and highest matched counter for one contact or change channel."""

    channel_id: str
    kind: str  # "incoming", "change", or "outgoing"
    account_index: int
    expected_receiver: bytes
    k_enc: bytes
    k_tag: bytes
    nk: bytes | None = None
    recipient_address: int | None = None
    contact_id: bytes | None = None
    contact_index: int | None = None
    account: keys.AccountKeys | None = None
    backups: dict[int, PolicyBackup] = field(default_factory=dict)
    viewing_refund_tags: set[bytes] = field(default_factory=set)
    highest_matched: int | None = None
    _window_lo: int = 0
    _window_hi: int = -1  # inclusive upper bound currently populated in tag index

    @property
    def next_counter(self) -> int:
        return 0 if self.highest_matched is None else self.highest_matched + 1

    def desired_range(self) -> tuple[int, int]:
        """Return inclusive `(0, hi)` counter range active in the tag lookup table (L1: full retention)."""
        if self.highest_matched is None:
            return 0, TAG_WINDOW_SIZE - 1
        hi = min(self.highest_matched + TAG_WINDOW_SIZE, (1 << 64) - 1)
        return 0, hi


@dataclass(frozen=True)
class CreditedNote:
    leaf_index: int
    account_index: int
    channel_kind: str  # "incoming" or "change"
    contact_id: bytes | None
    counter: int | None
    note_type: int
    commitment: bytes
    asset: int
    asset_kind: str  # "ERC20", "ERC721", "ERC1155", or "Unknown"
    amount: int
    receiver: bytes
    rho: bytes
    nullifier: bytes | None
    spent: bool | None


@dataclass(frozen=True)
class SentNote:
    leaf_index: int
    account_index: int
    recipient_address: int
    contact_id: bytes
    counter: int | None
    note_type: int
    commitment: bytes
    asset: int
    amount: int
    receiver: bytes
    rho: bytes


@dataclass(frozen=True)
class ContactState:
    contact_id: bytes
    account_index: int
    k_enc: bytes
    k_tag: bytes
    highest_matched: int | None
    next_counter: int
    recipient_address: int | None = None
    receiver: bytes | None = None


@dataclass(frozen=True)
class PolicyBackup:
    leaf_index: int
    account_index: int
    counter: int
    plaintext: policy.PolicyPlaintext
    rebuilt: policy.RebuiltPolicy
    nullifier: bytes
    spent: bool


@dataclass(frozen=True)
class UnvaluedPolicyNote:
    leaf_index: int
    account_index: int
    commitment: bytes
    plaintext: policy.SplitPlaintext


@dataclass(frozen=True)
class CompletenessReport:
    complete: bool
    bad_digests: tuple[int, ...] = ()
    conflicting_note_indices: tuple[int, ...] = ()
    conflicting_contact_indices: tuple[int, ...] = ()
    missing_note_indices: bool = False
    missing_contact_indices: bool = False
    leaf_count_mismatch: bool = False
    contact_count_mismatch: bool = False
    root_mismatch: bool = False
    auth_context_mismatch: bool = False
    contact_acc_mismatch: bool = False
    note_acc_mismatch: bool = False
    nullifier_acc_mismatch: bool = False
    open_funded_acc_mismatch: bool = False
    asset_acc_mismatch: bool = False
    unvalued_policy_notes: bool = False
    unverified_policy_backups: bool = False


@dataclass(frozen=True)
class ScanResult:
    completeness: CompletenessReport
    owned_notes: tuple[CreditedNote, ...]
    sent_notes: tuple[SentNote, ...]
    incoming_contacts: dict[tuple[int, bytes], ContactState]
    outgoing_contacts: dict[tuple[int, int], ContactState]  # (account_index, recipient_address)
    change_next_counters: dict[int, int]
    highest_used_account: int | None
    policy_backups: tuple[PolicyBackup, ...] = ()
    unvalued_policy_notes: tuple[UnvaluedPolicyNote, ...] = ()

    def unspent_balances(self) -> dict[int, int]:
        """Compute per-asset unspent totals (raises if nullifiers were unavailable, e.g., IVK)."""
        totals: dict[int, int] = {}
        for n in self.owned_notes:
            if n.spent is None:
                raise ValueError("unspent balance requires nullifier key (FVK or wallet root)")
            if not n.spent:
                totals[n.asset] = totals.get(n.asset, 0) + n.amount
        return totals

    def received_totals(self) -> dict[int, int]:
        """Compute per-asset total received amounts (available to IVK, FVK, and wallet root)."""
        totals: dict[int, int] = {}
        for n in self.owned_notes:
            totals[n.asset] = totals.get(n.asset, 0) + n.amount
        return totals


def _verify_pool_completeness(
    snapshot: PoolSnapshot,
) -> tuple[CompletenessReport, list[ContactPublishedEvent], list[NotePublishedEvent]]:
    """Validate event contiguity, conflicts, digests, counts, Merkle root, and all 5 accumulators."""
    auth = snapshot.auth
    auth_context_mismatch = auth.chain != snapshot.chain or auth.pool != snapshot.pool
    target_contact_count = auth.contact_count
    target_leaf_count = auth.leaf_count

    # Contact events.
    contacts_by_idx: dict[int, ContactPublishedEvent] = {}
    conflict_contacts: list[int] = []
    for ev in snapshot.contacts:
        prev = contacts_by_idx.get(ev.contact_index)
        if prev is None:
            contacts_by_idx[ev.contact_index] = ev
        elif prev != ev:
            conflict_contacts.append(ev.contact_index)

    ordered_contacts: list[ContactPublishedEvent] = []
    missing_contacts = False
    for idx in range(target_contact_count):
        ev = contacts_by_idx.get(idx)
        if ev is None:
            missing_contacts = True
        else:
            ordered_contacts.append(ev)
    contact_count_mismatch = (
        len(contacts_by_idx) != target_contact_count or snapshot.contact_count != target_contact_count
    )

    # Contact accumulator check (binds every byte of every contact record).
    contact_acc_mismatch = True
    if not missing_contacts and not contact_count_mismatch and not conflict_contacts:
        try:
            acc_c = 0
            for ev in ordered_contacts:
                if len(ev.words) != kem.CONTACT_RECORD_FELTS:
                    raise ValueError("wrong contact record felt length")
                c_digest = poseidon.contact_record_digest(kem.CONTACT_RECORD_BYTES, ev.words)
                acc_c = poseidon.acc_contact_step(acc_c, ev.contact_index, c_digest)
            contact_acc_mismatch = acc_c != auth.contact_accumulator
        except ValueError:
            contact_acc_mismatch = True

    # Note events.
    notes_by_idx: dict[int, NotePublishedEvent] = {}
    conflict_notes: list[int] = []
    bad_digests: list[int] = []
    for ev in snapshot.notes:
        prev = notes_by_idx.get(ev.index)
        if prev is None:
            notes_by_idx[ev.index] = ev
        elif prev != ev:
            conflict_notes.append(ev.index)

    ordered_notes: list[NotePublishedEvent] = []
    missing_notes = False
    leaves_for_root: list[bytes] = []
    computed_note_digests: list[int] = []
    for idx in range(target_leaf_count):
        ev = notes_by_idx.get(idx)
        if ev is None:
            missing_notes = True
            continue
        computed_digest: int | None = None
        try:
            computed_digest = notes.delivery_digest(ev.words)
            if computed_digest == 0 or computed_digest != ev.digest:
                bad_digests.append(idx)
        except ValueError:
            bad_digests.append(idx)
        ordered_notes.append(ev)
        leaves_for_root.append(ev.commitment)
        computed_note_digests.append(computed_digest if computed_digest is not None else 0)

    leaf_count_mismatch = (
        len(notes_by_idx) != target_leaf_count or snapshot.leaf_count != target_leaf_count
    )
    root_mismatch = True
    if not missing_notes and not leaf_count_mismatch and not conflict_notes:
        try:
            rebuilt_root = compute_merkle_root(leaves_for_root)
            root_mismatch = rebuilt_root != snapshot.merkle_root or rebuilt_root != auth.merkle_root
        except ValueError:
            root_mismatch = True

    # Note accumulator check (folds locally recomputed delivery_digest(words), never trusting ev.digest alone).
    note_acc_mismatch = True
    if not missing_notes and not leaf_count_mismatch and not conflict_notes and not bad_digests:
        try:
            acc_n = 0
            for ev, local_digest in zip(ordered_notes, computed_note_digests):
                acc_n = poseidon.acc_note_step(acc_n, ev.index, ev.commitment, local_digest)
            note_acc_mismatch = acc_n != auth.note_accumulator
        except ValueError:
            note_acc_mismatch = True

    # NullifierSpent accumulator check (canonical emission order).
    try:
        acc_nf = 0
        for nf in snapshot.nullifier_events:
            acc_nf = poseidon.acc_nullifier_step(acc_nf, nf)
        nullifier_acc_mismatch = acc_nf != auth.nullifier_accumulator
    except ValueError:
        nullifier_acc_mismatch = True

    # OpenNoteFunded accumulator check (canonical emission order).
    try:
        acc_open = 0
        for ev in snapshot.open_funded_events:
            acc_open = poseidon.acc_open_funded_step(
                acc_open, ev.note_id, ev.index, ev.token, ev.amount
            )
        open_funded_acc_mismatch = acc_open != auth.open_funded_accumulator
    except ValueError:
        open_funded_acc_mismatch = True

    # AssetRegistered accumulator check (canonical emission order).
    try:
        acc_asset = 0
        for ev in snapshot.asset_events:
            acc_asset = poseidon.acc_asset_step(
                acc_asset, ev.asset, ev.standard, ev.contract, ev.token_id
            )
        asset_acc_mismatch = acc_asset != auth.asset_accumulator
    except ValueError:
        asset_acc_mismatch = True

    complete = (
        not auth_context_mismatch
        and not bad_digests
        and not conflict_notes
        and not conflict_contacts
        and not missing_notes
        and not missing_contacts
        and not leaf_count_mismatch
        and not contact_count_mismatch
        and not root_mismatch
        and not contact_acc_mismatch
        and not note_acc_mismatch
        and not nullifier_acc_mismatch
        and not open_funded_acc_mismatch
        and not asset_acc_mismatch
    )
    report = CompletenessReport(
        complete=complete,
        bad_digests=tuple(sorted(set(bad_digests))),
        conflicting_note_indices=tuple(sorted(set(conflict_notes))),
        conflicting_contact_indices=tuple(sorted(set(conflict_contacts))),
        missing_note_indices=missing_notes,
        missing_contact_indices=missing_contacts,
        leaf_count_mismatch=leaf_count_mismatch,
        contact_count_mismatch=contact_count_mismatch,
        root_mismatch=root_mismatch,
        auth_context_mismatch=auth_context_mismatch,
        contact_acc_mismatch=contact_acc_mismatch,
        note_acc_mismatch=note_acc_mismatch,
        nullifier_acc_mismatch=nullifier_acc_mismatch,
        open_funded_acc_mismatch=open_funded_acc_mismatch,
        asset_acc_mismatch=asset_acc_mismatch,
    )
    return report, ordered_contacts, ordered_notes


class _TagIndex:
    """Maps 16-byte tags to lists of `(ChannelTracker, counter)` candidates for O(1) scan.

    Retains every historical counter `0..highest_matched` alongside the forward look-ahead
    `[highest_matched + 1 .. min(highest_matched + TAG_WINDOW_SIZE, 2^64 - 1)]` (L1).
    """

    def __init__(self) -> None:
        self._table: dict[bytes, list[tuple[ChannelTracker, int]]] = {}
        self._high_populated: dict[str, int] = {}

    def sync_channel(self, ch: ChannelTracker) -> list[bytes]:
        """Populate any new counters up to `desired_range()[1]` and return newly added tags."""
        _, hi = ch.desired_range()
        prev_hi = self._high_populated.get(ch.channel_id, -1)
        added_tags: list[bytes] = []
        if hi > prev_hi:
            for ctr in range(prev_hi + 1, hi + 1):
                t = notes.note_tag(ch.k_tag, ctr)
                self._table.setdefault(t, []).append((ch, ctr))
                added_tags.append(t)
            self._high_populated[ch.channel_id] = hi
        return added_tags

    def lookup(self, tag: bytes) -> list[tuple[ChannelTracker, int]]:
        return list(self._table.get(tag, ()))


def _classify_asset(snapshot: PoolSnapshot, asset: int, asset_complete: bool) -> str | None:
    reg = snapshot.assets_registered.get(asset)
    if reg is not None:
        try:
            derived = poseidon.asset_id(reg.standard, reg.contract, reg.token_id)
        except ValueError:
            return None
        if derived != asset:
            return None
        if reg.standard == 721:
            return "ERC721"
        if reg.standard == 1155:
            return "ERC1155"
        if reg.standard == 20:
            return "ERC20"
        return None
    return "ERC20" if asset_complete else "Unknown"


def _match_policy_backup(
    snapshot: PoolSnapshot, ev: NotePublishedEvent, ch: ChannelTracker, ctr: int,
    encrypted: notes.EncryptedNote,
) -> PolicyBackup | None:
    if ch.kind != "change" or ch.account is None:
        return None
    raw = policy.decrypt_payload(ch.k_enc, snapshot.chain, snapshot.pool, ctr, encrypted)
    if raw is None:
        return None
    try:
        pt = policy.PolicyPlaintext.from_bytes(raw)
        rebuilt = policy.rebuild_policy(ch.account, pt)
        if rebuilt.leaf != ev.commitment:
            return None
        nf = blake.nullifier(rebuilt.pnk, rebuilt.leaf, check_u32(ev.index, "leaf_index"))
        return PolicyBackup(ev.index, ch.account_index, ctr, pt, rebuilt, nf,
                            nf in snapshot.nullifiers_spent)
    except ValueError:
        return None


def _contact_outcome_start(snapshot: PoolSnapshot, ch: ChannelTracker,
                           completeness: CompletenessReport,
                           checkpoint_interval: int = CHECKPOINT_INTERVAL) -> int:
    """Use only checkpoint blocks from authenticated storage, never event metadata."""
    if (ch.contact_index is None or completeness.contact_acc_mismatch or
            completeness.note_acc_mismatch or completeness.auth_context_mismatch):
        return 0
    interval = check_u32(checkpoint_interval, "checkpoint interval")
    if interval == 0:
        raise ValueError("checkpoint interval must be positive")
    k = ch.contact_index // interval
    if not k:
        return 0
    contact = snapshot.auth.checkpoints.get((poseidon.ACC_CONTACT_TAG, k))
    if contact is None:
        return 0
    contact_block = contact[1]
    candidates = [m for (stream, m), (_, block) in snapshot.auth.checkpoints.items()
                  if stream == poseidon.ACC_NOTE_TAG and m * interval <= snapshot.auth.leaf_count
                  and block < contact_block]
    return max(candidates, default=0) * interval


def _scan_policy_outcomes(
    snapshot: PoolSnapshot, ordered_notes: list[NotePublishedEvent], bad_indices: set[int],
    channels: list[ChannelTracker], starts: dict[str, int], asset_complete: bool,
) -> tuple[list[CreditedNote], list[SentNote], list[UnvaluedPolicyNote]]:
    owned: dict[int, CreditedNote] = {}
    sent: dict[int, SentNote] = {}
    unresolved: dict[int, UnvaluedPolicyNote] = {}
    for ch in channels:
        refunds = {b.rebuilt.refund.to_bytes(): b for b in ch.backups.values()}
        for ev in ordered_notes:
            if ev.index in bad_indices:
                continue
            try:
                enc = notes.EncryptedNote.from_felts(ev.words)
            except ValueError:
                continue
            refund = refunds.get(enc.to_bytes())
            viewing_refund = enc.tag in ch.viewing_refund_tags
            if refund is None:
                if ev.index < starts.get(ch.channel_id, 0):
                    continue
                if not viewing_refund and enc.tag != policy.outcome_tag(ch.k_tag, enc.nonce):
                    continue
                raw = policy.decrypt_payload(ch.k_enc, snapshot.chain, snapshot.pool, 0, enc)
                if raw is None:
                    continue
            else:
                raw = refund.rebuilt.refund_plaintext.to_bytes()
            try:
                if raw[1] == notes.NOTE_TYPE_ORDINARY:
                    pt = notes.NotePlaintext.from_bytes(raw)
                    amount, cm = pt.amount, pt.commitment(snapshot.chain, snapshot.pool)
                elif raw[1] == notes.NOTE_TYPE_POLICY_SPLIT_RESERVED:
                    pt = policy.SplitPlaintext.from_bytes(raw)
                    if pt.receiver != ch.expected_receiver:
                        continue
                    resolved = None
                    for event in snapshot.policy_events:
                        try:
                            if check_u32(event.first_index, "first_index") + pt.side != ev.index:
                                continue
                            candidate = pt.value_and_commitment(snapshot.chain, snapshot.pool, event.x)
                        except ValueError:
                            continue
                        if candidate[1] == ev.commitment:
                            resolved = candidate
                            break
                    if resolved is None:
                        unresolved[ev.index] = UnvaluedPolicyNote(
                            ev.index, ch.account_index, ev.commitment, pt)
                        continue
                    amount, cm = resolved
                else:
                    continue
                if pt.receiver != ch.expected_receiver or cm != ev.commitment:
                    continue
                asset_kind = _classify_asset(snapshot, pt.asset, asset_complete)
                if asset_kind is None:
                    continue
                unresolved.pop(ev.index, None)
                if ch.kind in ("incoming", "change"):
                    nf = (blake.nullifier(ch.nk, cm, check_u32(ev.index, "leaf_index"))
                          if ch.nk is not None else None)
                    owned[ev.index] = CreditedNote(
                        ev.index, ch.account_index, ch.kind, ch.contact_id, None, raw[1], cm,
                        pt.asset, asset_kind, amount, pt.receiver, pt.rho, nf,
                        nf in snapshot.nullifiers_spent if nf is not None else None)
                else:
                    assert ch.recipient_address is not None and ch.contact_id is not None
                    sent[ev.index] = SentNote(
                        ev.index, ch.account_index, ch.recipient_address, ch.contact_id,
                        None, raw[1], cm, pt.asset, amount, pt.receiver, pt.rho)
            except ValueError:
                continue
    for index in owned.keys() | sent.keys():
        unresolved.pop(index, None)
    return list(owned.values()), list(sent.values()), list(unresolved.values())


def _policy_starts(snapshot: PoolSnapshot, channels: list[ChannelTracker],
                   completeness: CompletenessReport, checkpoint_interval: int) -> dict[str, int]:
    return {ch.channel_id: (_contact_outcome_start(snapshot, ch, completeness, checkpoint_interval)
                            if ch.contact_index is not None else 0) for ch in channels}


def _is_policy_tag_collision(ch: ChannelTracker, ctr: int, enc: notes.EncryptedNote) -> bool:
    if ctr != 0:
        return False
    if enc.tag == policy.outcome_tag(ch.k_tag, enc.nonce):
        return True
    if enc.tag in ch.viewing_refund_tags:
        return True
    return any(enc.to_bytes() == backup.rebuilt.refund.to_bytes() for backup in ch.backups.values())


def _scan_channels_over_notes(
    snapshot: PoolSnapshot,
    ordered_notes: list[NotePublishedEvent],
    bad_digests: set[int],
    channels: list[ChannelTracker],
    asset_complete: bool = True,
) -> tuple[list[CreditedNote], list[SentNote]]:
    tag_index = _TagIndex()
    for ch in channels:
        tag_index.sync_channel(ch)

    owned_by_leaf: dict[int, CreditedNote] = {}
    sent_by_leaf: dict[int, SentNote] = {}

    # Iterative scan handles out-of-order deliveries within TAG_WINDOW_SIZE without crossing >= 64 gaps.
    while True:
        advanced = False
        for ev in ordered_notes:
            if ev.index in bad_digests:
                continue
            try:
                enc = notes.EncryptedNote.from_felts(ev.words)
            except ValueError:
                continue
            candidates = tag_index.lookup(enc.tag)
            if not candidates:
                continue
            for ch, ctr in candidates:
                if ch.kind in ("incoming", "change") and ev.index in owned_by_leaf:
                    continue
                if ch.kind == "outgoing" and ev.index in sent_by_leaf:
                    continue
                pt = notes.decrypt_note(ch.k_enc, snapshot.chain, snapshot.pool, ctr, enc)
                if pt is None:
                    backup = _match_policy_backup(snapshot, ev, ch, ctr, enc)
                    if backup is not None:
                        ch.backups[ev.index] = backup
                        if ch.highest_matched is None or ctr > ch.highest_matched:
                            ch.highest_matched = ctr
                            tag_index.sync_channel(ch)
                            advanced = True
                    elif ch.kind == "change" and ch.account is None:
                        raw = policy.decrypt_payload(ch.k_enc, snapshot.chain, snapshot.pool, ctr, enc)
                        try:
                            candidate = policy.PolicyPlaintext.from_bytes(raw)
                            ch.viewing_refund_tags.add(policy.refund_tag(ch.k_tag, candidate.nonce))
                            if ch.highest_matched is None or ctr > ch.highest_matched:
                                ch.highest_matched = ctr
                                tag_index.sync_channel(ch)
                                advanced = True
                        except ValueError:
                            pass
                    continue
                if pt.note_type == notes.NOTE_TYPE_ORDINARY and _is_policy_tag_collision(ch, ctr, enc):
                    continue
                if pt.receiver != ch.expected_receiver:
                    continue
                if pt.note_type == notes.NOTE_TYPE_ORDINARY:
                    amount = pt.amount
                    cm = pt.commitment(snapshot.chain, snapshot.pool)
                else:
                    resolved = notes.open_destination_amount_and_commitment(
                        snapshot.chain, snapshot.pool, ev.index, pt, snapshot.open_notes_funded
                    )
                    if resolved is None:
                        continue
                    amount, cm = resolved
                if cm != ev.commitment:
                    continue
                asset_kind = _classify_asset(snapshot, pt.asset, asset_complete)
                if asset_kind is None:
                    continue

                if ch.highest_matched is None or ctr > ch.highest_matched:
                    ch.highest_matched = ctr
                    tag_index.sync_channel(ch)
                    advanced = True

                if ch.kind in ("incoming", "change"):
                    nf = (
                        blake.nullifier(ch.nk, cm, check_u32(ev.index, "leaf_index"))
                        if ch.nk is not None
                        else None
                    )
                    spent = (nf in snapshot.nullifiers_spent) if nf is not None else None
                    owned_by_leaf[ev.index] = CreditedNote(
                        leaf_index=ev.index,
                        account_index=ch.account_index,
                        channel_kind=ch.kind,
                        contact_id=ch.contact_id,
                        counter=ctr,
                        note_type=pt.note_type,
                        commitment=cm,
                        asset=pt.asset,
                        asset_kind=asset_kind,
                        amount=amount,
                        receiver=pt.receiver,
                        rho=pt.rho,
                        nullifier=nf,
                        spent=spent,
                    )
                else:
                    assert ch.recipient_address is not None and ch.contact_id is not None
                    sent_by_leaf[ev.index] = SentNote(
                        leaf_index=ev.index,
                        account_index=ch.account_index,
                        recipient_address=ch.recipient_address,
                        contact_id=ch.contact_id,
                        counter=ctr,
                        note_type=pt.note_type,
                        commitment=cm,
                        asset=pt.asset,
                        amount=amount,
                        receiver=pt.receiver,
                        rho=pt.rho,
                    )
        if not advanced:
            break

    owned = [owned_by_leaf[k] for k in sorted(owned_by_leaf)]
    sent = [sent_by_leaf[k] for k in sorted(sent_by_leaf)]
    return owned, sent


def recover_wallet(
    root: bytes,
    snapshot: PoolSnapshot,
    *, checkpoint_interval: int = CHECKPOINT_INTERVAL,
) -> ScanResult:
    """Rebuild every account, contact, note, counter, and balance from `root` and chain data alone."""
    wallet = keys.WalletRoot(root)
    completeness, ordered_contacts, ordered_notes = _verify_pool_completeness(snapshot)
    bad_indices = set(completeness.bad_digests) | set(completeness.conflicting_note_indices)

    highest_used: int | None = None
    all_channels: list[ChannelTracker] = []
    scanned_accounts: set[int] = set()
    incoming_map: dict[tuple[int, bytes], ChannelTracker] = {}
    outgoing_map: dict[tuple[int, int], ChannelTracker] = {}
    change_map: dict[int, ChannelTracker] = {}

    owned_notes: list[CreditedNote] = []
    sent_notes: list[SentNote] = []
    unvalued_notes: list[UnvaluedPolicyNote] = []

    idx = 0
    while True:
        max_idx = (
            keys.ACCOUNT_GAP_LIMIT
            if highest_used is None
            else min(highest_used + keys.ACCOUNT_GAP_LIMIT, (1 << 32) - 1)
        )
        if idx > max_idx:
            break
        if idx in scanned_accounts:
            idx += 1
            continue
        scanned_accounts.add(idx)

        acct = wallet.account(snapshot.chain, snapshot.pool, idx)
        kp = kem.derive_combined_keypair(acct)
        acct_channels: list[ChannelTracker] = []

        # Self/change channel.
        chg = ChannelTracker(
            channel_id=f"chg:{idx}",
            kind="change",
            account_index=idx,
            expected_receiver=acct.receiver,
            k_enc=acct.k_change_enc,
            k_tag=acct.k_change_tag,
            nk=acct.nk,
            account=acct,
        )
        acct_channels.append(chg)
        change_map[idx] = chg

        # Incoming and outgoing contacts from `ContactPublished`.
        for ev in ordered_contacts:
            det = kem.detect_contact_record(
                snapshot.chain, snapshot.pool, acct.receiver, kp, ev.words
            )
            if det is not None and (idx, det.contact_id) not in incoming_map:
                ch = ChannelTracker(
                    channel_id=f"in:{idx}:{det.contact_id.hex()}",
                    kind="incoming",
                    account_index=idx,
                    expected_receiver=acct.receiver,
                    k_enc=det.k_enc,
                    k_tag=det.k_tag,
                    nk=acct.nk,
                    contact_id=det.contact_id,
                    contact_index=ev.contact_index,
                )
                incoming_map[(idx, det.contact_id)] = ch
                acct_channels.append(ch)

            rec = kem.recover_payer_contact(acct, ev.words)
            if rec is not None and (idx, rec.recipient_address) not in outgoing_map:
                ch = ChannelTracker(
                    channel_id=f"out:{idx}:{rec.contact_id.hex()}",
                    kind="outgoing",
                    account_index=idx,
                    expected_receiver=rec.receiver,
                    k_enc=rec.k_enc,
                    k_tag=rec.k_tag,
                    recipient_address=rec.recipient_address,
                    contact_id=rec.contact_id,
                    contact_index=ev.contact_index,
                )
                outgoing_map[(idx, rec.recipient_address)] = ch
                acct_channels.append(ch)

        acct_owned, acct_sent = _scan_channels_over_notes(
            snapshot,
            ordered_notes,
            bad_indices,
            acct_channels,
            asset_complete=snapshot.registry_complete and not completeness.asset_acc_mismatch,
        )
        policy_owned, policy_sent, policy_unvalued = _scan_policy_outcomes(
            snapshot, ordered_notes, bad_indices, acct_channels,
            _policy_starts(snapshot, acct_channels, completeness, checkpoint_interval),
            snapshot.registry_complete and not completeness.asset_acc_mismatch,
        )
        acct_owned = list({n.leaf_index: n for n in acct_owned + policy_owned}.values())
        acct_sent = list({n.leaf_index: n for n in acct_sent + policy_sent}.values())
        unvalued_notes.extend(policy_unvalued)
        owned_notes.extend(acct_owned)
        sent_notes.extend(acct_sent)
        all_channels.extend(acct_channels)

        # Activity is decided from locally scanned data only (Section 2.2). Registration is not checked:
        # reading the registry for every scanned index would show a server all of a user's registered
        # addresses at once (round-2 N2). A registered index is always within u + 3 anyway.
        has_activity = (
            bool(acct_owned)
            or bool(acct_sent)
            or bool(chg.backups)
            or bool(policy_unvalued)
            or any(k[0] == idx for k in incoming_map)
            or any(k[0] == idx for k in outgoing_map)
        )
        if has_activity:
            highest_used = idx if highest_used is None else max(highest_used, idx)
        idx += 1

    owned_notes.sort(key=lambda n: n.leaf_index)
    sent_notes.sort(key=lambda n: n.leaf_index)

    incoming_states = {
        key: ContactState(
            contact_id=ch.contact_id or bytes(32),
            account_index=ch.account_index,
            k_enc=ch.k_enc,
            k_tag=ch.k_tag,
            highest_matched=ch.highest_matched,
            next_counter=ch.next_counter,
        )
        for key, ch in incoming_map.items()
    }
    outgoing_states = {
        key: ContactState(
            contact_id=ch.contact_id or bytes(32),
            account_index=ch.account_index,
            k_enc=ch.k_enc,
            k_tag=ch.k_tag,
            highest_matched=ch.highest_matched,
            next_counter=ch.next_counter,
            recipient_address=ch.recipient_address,
            receiver=ch.expected_receiver,
        )
        for key, ch in outgoing_map.items()
    }
    change_counters = {i: ch.next_counter for i, ch in change_map.items()}

    if unvalued_notes:
        completeness = replace(completeness, complete=False, unvalued_policy_notes=True)

    return ScanResult(
        completeness=completeness,
        owned_notes=tuple(owned_notes),
        sent_notes=tuple(sent_notes),
        incoming_contacts=incoming_states,
        outgoing_contacts=outgoing_states,
        change_next_counters=change_counters,
        highest_used_account=highest_used,
        policy_backups=tuple(b for ch in change_map.values() for b in ch.backups.values()),
        unvalued_policy_notes=tuple(sorted(unvalued_notes, key=lambda n: n.leaf_index)),
    )


def scan_with_viewing_key(
    vk: viewing.IncomingViewingKey | viewing.FullViewingKey,
    snapshot: PoolSnapshot,
    *, checkpoint_interval: int = CHECKPOINT_INTERVAL,
) -> ScanResult:
    """Scan a pool snapshot using either an IVK (incoming only) or an FVK (incoming + change + spent)."""
    if vk.chain != snapshot.chain or vk.pool != snapshot.pool:
        raise ValueError("viewing key context does not match pool snapshot")
    completeness, ordered_contacts, ordered_notes = _verify_pool_completeness(snapshot)
    bad_indices = set(completeness.bad_digests) | set(completeness.conflicting_note_indices)

    kp = vk.derive_keypair()
    is_full = isinstance(vk, viewing.FullViewingKey)
    nk = vk.nk if is_full else None

    channels: list[ChannelTracker] = []
    incoming_map: dict[tuple[int, bytes], ChannelTracker] = {}
    change_counters: dict[int, int] = {}

    if is_full:
        c_enc, c_tag = vk.change_keys()
        chg = ChannelTracker(
            channel_id="chg:0",
            kind="change",
            account_index=0,
            expected_receiver=vk.receiver,
            k_enc=c_enc,
            k_tag=c_tag,
            nk=nk,
        )
        channels.append(chg)

    for ev in ordered_contacts:
        det = kem.detect_contact_record(
            snapshot.chain, snapshot.pool, vk.receiver, kp, ev.words
        )
        if det is not None and (0, det.contact_id) not in incoming_map:
            ch = ChannelTracker(
                channel_id=f"in:0:{det.contact_id.hex()}",
                kind="incoming",
                account_index=0,
                expected_receiver=vk.receiver,
                k_enc=det.k_enc,
                k_tag=det.k_tag,
                nk=nk,
                contact_id=det.contact_id,
                contact_index=ev.contact_index,
            )
            incoming_map[(0, det.contact_id)] = ch
            channels.append(ch)

    owned, _ = _scan_channels_over_notes(
        snapshot,
        ordered_notes,
        bad_indices,
        channels,
        asset_complete=snapshot.registry_complete and not completeness.asset_acc_mismatch,
    )
    policy_owned, _, unvalued = _scan_policy_outcomes(
        snapshot, ordered_notes, bad_indices, channels,
        _policy_starts(snapshot, channels, completeness, checkpoint_interval),
        snapshot.registry_complete and not completeness.asset_acc_mismatch,
    )
    owned = sorted({n.leaf_index: n for n in owned + policy_owned}.values(), key=lambda n: n.leaf_index)
    if unvalued:
        completeness = replace(completeness, complete=False, unvalued_policy_notes=True)
    if is_full and chg.viewing_refund_tags:
        completeness = replace(completeness, complete=False, unverified_policy_backups=True)
    if is_full:
        change_counters[0] = channels[0].next_counter

    incoming_states = {
        key: ContactState(
            contact_id=ch.contact_id or bytes(32),
            account_index=0,
            k_enc=ch.k_enc,
            k_tag=ch.k_tag,
            highest_matched=ch.highest_matched,
            next_counter=ch.next_counter,
        )
        for key, ch in incoming_map.items()
    }
    return ScanResult(
        completeness=completeness,
        owned_notes=tuple(owned),
        sent_notes=(),
        incoming_contacts=incoming_states,
        outgoing_contacts={},
        change_next_counters=change_counters,
        highest_used_account=0 if (owned or incoming_states) else None,
        unvalued_policy_notes=tuple(sorted(unvalued, key=lambda n: n.leaf_index)),
    )


class LiveWalletScanner:
    """Incremental live wallet scanner using the exact unified re-check rule as fresh recovery (L1).

    Maintains a lightweight tag-to-leaf index over all historical synced leaves so whenever a
    channel's `highest_matched` advances (or a new contact/account appears), newly added forward
    tags probe historical unmatched leaves in O(newly added tags) to a fixed point.
    """

    def __init__(self, root: bytes, chain: int, pool: int, *, checkpoint_interval: int = CHECKPOINT_INTERVAL) -> None:
        self._wallet = keys.WalletRoot(root)
        self._root = check_nonzero_bytes(root, 32, "root")
        self.chain = check_address_felt(chain, "chain")
        self.pool = check_address_felt(pool, "pool")
        self._checkpoint_interval = check_u32(checkpoint_interval, "checkpoint interval")
        if self._checkpoint_interval == 0:
            raise ValueError("checkpoint interval must be positive")
        self._accounts: dict[int, tuple[keys.AccountKeys, kem.CombinedKeyPair]] = {}
        self._seen_contacts: dict[int, set[int]] = {}
        self._indexed_leaves: set[int] = set()
        self._highest_used: int | None = None
        self._tag_index = _TagIndex()
        self._leaves_by_tag: dict[bytes, list[NotePublishedEvent]] = {}
        self._incoming_map: dict[tuple[int, bytes], ChannelTracker] = {}
        self._outgoing_map: dict[tuple[int, int], ChannelTracker] = {}
        self._change_map: dict[int, ChannelTracker] = {}
        self._owned_by_leaf: dict[int, CreditedNote] = {}
        self._sent_by_leaf: dict[int, SentNote] = {}

    def _ensure_account(self, idx: int, pending_tags: list[bytes]) -> tuple[keys.AccountKeys, kem.CombinedKeyPair]:
        pair = self._accounts.get(idx)
        if pair is None:
            acct = self._wallet.account(self.chain, self.pool, idx)
            kp = kem.derive_combined_keypair(acct)
            self._accounts[idx] = (acct, kp)
            self._seen_contacts[idx] = set()
            chg = ChannelTracker(
                channel_id=f"chg:{idx}",
                kind="change",
                account_index=idx,
                expected_receiver=acct.receiver,
                k_enc=acct.k_change_enc,
                k_tag=acct.k_change_tag,
                nk=acct.nk,
                account=acct,
            )
            self._change_map[idx] = chg
            pending_tags.extend(self._tag_index.sync_channel(chg))
            return acct, kp
        return pair

    def _try_match_leaf(
        self,
        ev: NotePublishedEvent,
        snapshot: PoolSnapshot,
        asset_complete: bool,
        pending_tags: list[bytes],
    ) -> None:
        try:
            enc = notes.EncryptedNote.from_felts(ev.words)
        except ValueError:
            return
        candidates = self._tag_index.lookup(enc.tag)
        if not candidates:
            return
        for ch, ctr in candidates:
            if ch.kind in ("incoming", "change") and ev.index in self._owned_by_leaf:
                continue
            if ch.kind == "outgoing" and ev.index in self._sent_by_leaf:
                continue
            pt = notes.decrypt_note(ch.k_enc, snapshot.chain, snapshot.pool, ctr, enc)
            if pt is None:
                backup = _match_policy_backup(snapshot, ev, ch, ctr, enc)
                if backup is not None:
                    ch.backups[ev.index] = backup
                    if ch.highest_matched is None or ctr > ch.highest_matched:
                        ch.highest_matched = ctr
                        pending_tags.extend(self._tag_index.sync_channel(ch))
                continue
            if pt.note_type == notes.NOTE_TYPE_ORDINARY and _is_policy_tag_collision(ch, ctr, enc):
                continue
            if pt.receiver != ch.expected_receiver:
                continue
            if pt.note_type == notes.NOTE_TYPE_ORDINARY:
                amount = pt.amount
                cm = pt.commitment(snapshot.chain, snapshot.pool)
            else:
                resolved = notes.open_destination_amount_and_commitment(
                    snapshot.chain, snapshot.pool, ev.index, pt, snapshot.open_notes_funded
                )
                if resolved is None:
                    continue
                amount, cm = resolved
            if cm != ev.commitment:
                continue
            asset_kind = _classify_asset(snapshot, pt.asset, asset_complete)
            if asset_kind is None:
                continue

            if ch.highest_matched is None or ctr > ch.highest_matched:
                ch.highest_matched = ctr
                pending_tags.extend(self._tag_index.sync_channel(ch))

            if ch.kind in ("incoming", "change"):
                nf = (
                    blake.nullifier(ch.nk, cm, check_u32(ev.index, "leaf_index"))
                    if ch.nk is not None
                    else None
                )
                spent = (nf in snapshot.nullifiers_spent) if nf is not None else None
                self._owned_by_leaf[ev.index] = CreditedNote(
                    leaf_index=ev.index,
                    account_index=ch.account_index,
                    channel_kind=ch.kind,
                    contact_id=ch.contact_id,
                    counter=ctr,
                    note_type=pt.note_type,
                    commitment=cm,
                    asset=pt.asset,
                    asset_kind=asset_kind,
                    amount=amount,
                    receiver=pt.receiver,
                    rho=pt.rho,
                    nullifier=nf,
                    spent=spent,
                )
            else:
                assert ch.recipient_address is not None and ch.contact_id is not None
                self._sent_by_leaf[ev.index] = SentNote(
                    leaf_index=ev.index,
                    account_index=ch.account_index,
                    recipient_address=ch.recipient_address,
                    contact_id=ch.contact_id,
                    counter=ctr,
                    note_type=pt.note_type,
                    commitment=cm,
                    asset=pt.asset,
                    amount=amount,
                    receiver=pt.receiver,
                    rho=pt.rho,
                )

    def sync(self, snapshot: PoolSnapshot) -> ScanResult:
        """Incrementally sync to `snapshot`, matching `recover_wallet` identically."""
        if snapshot.chain != self.chain or snapshot.pool != self.pool:
            raise ValueError("snapshot (chain, pool) does not match live wallet scanner")
        completeness, ordered_contacts, ordered_notes = _verify_pool_completeness(snapshot)
        if not completeness.complete:
            # Never cache events from a snapshot that failed the authenticated stream checks.
            return recover_wallet(self._root, snapshot, checkpoint_interval=self._checkpoint_interval)
        bad_indices = set(completeness.bad_digests) | set(completeness.conflicting_note_indices)
        asset_complete = snapshot.registry_complete and not completeness.asset_acc_mismatch

        pending_tags: list[bytes] = []
        self._owned_by_leaf = {i: n for i, n in self._owned_by_leaf.items() if n.counter is not None}
        self._sent_by_leaf = {i: n for i, n in self._sent_by_leaf.items() if n.counter is not None}
        unvalued: list[UnvaluedPolicyNote] = []
        for ch in self._change_map.values():
            ch.backups = {i: replace(b, spent=b.nullifier in snapshot.nullifiers_spent)
                          for i, b in ch.backups.items()}

        # Ingest newly arrived note leaves into the historical tag index.
        new_leaves: list[NotePublishedEvent] = []
        for ev in ordered_notes:
            if ev.index in self._indexed_leaves or ev.index in bad_indices:
                continue
            try:
                enc = notes.EncryptedNote.from_felts(ev.words)
            except ValueError:
                continue
            self._leaves_by_tag.setdefault(enc.tag, []).append(ev)
            self._indexed_leaves.add(ev.index)
            new_leaves.append(ev)
        # Iterate account discovery + unified fixed-point tag re-check until stable.
        while True:
            prev_highest = self._highest_used
            max_idx = (
                keys.ACCOUNT_GAP_LIMIT
                if self._highest_used is None
                else min(self._highest_used + keys.ACCOUNT_GAP_LIMIT, (1 << 32) - 1)
            )
            for idx in range(max_idx + 1):
                acct, kp = self._ensure_account(idx, pending_tags)
                seen = self._seen_contacts[idx]
                for ev in ordered_contacts:
                    if ev.contact_index in seen:
                        continue
                    det = kem.detect_contact_record(
                        snapshot.chain, snapshot.pool, acct.receiver, kp, ev.words
                    )
                    if det is not None and (idx, det.contact_id) not in self._incoming_map:
                        ch = ChannelTracker(
                            channel_id=f"in:{idx}:{det.contact_id.hex()}",
                            kind="incoming",
                            account_index=idx,
                            expected_receiver=acct.receiver,
                            k_enc=det.k_enc,
                            k_tag=det.k_tag,
                            nk=acct.nk,
                            contact_id=det.contact_id,
                            contact_index=ev.contact_index,
                        )
                        self._incoming_map[(idx, det.contact_id)] = ch
                        pending_tags.extend(self._tag_index.sync_channel(ch))

                    rec = kem.recover_payer_contact(acct, ev.words)
                    if rec is not None and (idx, rec.recipient_address) not in self._outgoing_map:
                        ch = ChannelTracker(
                            channel_id=f"out:{idx}:{rec.contact_id.hex()}",
                            kind="outgoing",
                            account_index=idx,
                            expected_receiver=rec.receiver,
                            k_enc=rec.k_enc,
                            k_tag=rec.k_tag,
                            recipient_address=rec.recipient_address,
                            contact_id=rec.contact_id,
                            contact_index=ev.contact_index,
                        )
                        self._outgoing_map[(idx, rec.recipient_address)] = ch
                        pending_tags.extend(self._tag_index.sync_channel(ch))
                    seen.add(ev.contact_index)

            # Check newly arrived leaves against current tags.
            for ev in new_leaves:
                self._try_match_leaf(ev, snapshot, asset_complete, pending_tags)
            new_leaves = []

            # Probe historical leaves for every newly added tag until fixed point.
            while pending_tags:
                tag = pending_tags.pop(0)
                for ev in self._leaves_by_tag.get(tag, ()):
                    self._try_match_leaf(ev, snapshot, asset_complete, pending_tags)

            channels = list(self._change_map.values()) + list(self._incoming_map.values()) + list(self._outgoing_map.values())
            policy_owned, policy_sent, unvalued = _scan_policy_outcomes(
                snapshot, ordered_notes, bad_indices, channels,
                _policy_starts(snapshot, channels, completeness, self._checkpoint_interval), asset_complete,
            )
            self._owned_by_leaf.update((n.leaf_index, n) for n in policy_owned)
            self._sent_by_leaf.update((n.leaf_index, n) for n in policy_sent)

            # Recompute highest_used under the three-condition activity rule (Section 2.2). No registry
            # slot is read per index, so the scan cannot link the user's registered addresses (N2).
            for idx in list(self._accounts):
                has_activity = (
                    any(n.account_index == idx for n in self._owned_by_leaf.values())
                    or any(n.account_index == idx for n in self._sent_by_leaf.values())
                    or bool(self._change_map[idx].backups)
                    or any(n.account_index == idx for n in unvalued)
                    or any(k[0] == idx for k in self._incoming_map)
                    or any(k[0] == idx for k in self._outgoing_map)
                )
                if has_activity:
                    self._highest_used = idx if self._highest_used is None else max(self._highest_used, idx)

            if self._highest_used == prev_highest:
                break

        # Refresh spent status on all credited notes against latest NullifierSpent set.
        for leaf_idx, note in list(self._owned_by_leaf.items()):
            if note.nullifier is not None:
                is_spent = note.nullifier in snapshot.nullifiers_spent
                if note.spent != is_spent:
                    self._owned_by_leaf[leaf_idx] = CreditedNote(
                        leaf_index=note.leaf_index,
                        account_index=note.account_index,
                        channel_kind=note.channel_kind,
                        contact_id=note.contact_id,
                        counter=note.counter,
                        note_type=note.note_type,
                        commitment=note.commitment,
                        asset=note.asset,
                        asset_kind=note.asset_kind,
                        amount=note.amount,
                        receiver=note.receiver,
                        rho=note.rho,
                        nullifier=note.nullifier,
                        spent=is_spent,
                    )

        owned = tuple(self._owned_by_leaf[k] for k in sorted(self._owned_by_leaf))
        sent = tuple(self._sent_by_leaf[k] for k in sorted(self._sent_by_leaf))
        incoming_states = {
            key: ContactState(
                contact_id=ch.contact_id or bytes(32),
                account_index=ch.account_index,
                k_enc=ch.k_enc,
                k_tag=ch.k_tag,
                highest_matched=ch.highest_matched,
                next_counter=ch.next_counter,
            )
            for key, ch in self._incoming_map.items()
        }
        outgoing_states = {
            key: ContactState(
                contact_id=ch.contact_id or bytes(32),
                account_index=ch.account_index,
                k_enc=ch.k_enc,
                k_tag=ch.k_tag,
                highest_matched=ch.highest_matched,
                next_counter=ch.next_counter,
                recipient_address=ch.recipient_address,
                receiver=ch.expected_receiver,
            )
            for key, ch in self._outgoing_map.items()
        }
        change_counters = {i: ch.next_counter for i, ch in self._change_map.items()}
        if unvalued:
            completeness = replace(completeness, complete=False, unvalued_policy_notes=True)
        return ScanResult(
            completeness=completeness,
            owned_notes=owned,
            sent_notes=sent,
            incoming_contacts=incoming_states,
            outgoing_contacts=outgoing_states,
            change_next_counters=change_counters,
            highest_used_account=self._highest_used,
            policy_backups=tuple(b for ch in self._change_map.values() for b in ch.backups.values()),
            unvalued_policy_notes=tuple(sorted(unvalued, key=lambda n: n.leaf_index)),
        )
