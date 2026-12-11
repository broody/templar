"""Registry entry, combined KEM (X-Wing + HQC-1), combiner, and contact record (spec §§3–5)."""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field
from typing import Callable

from . import aead, hqc, keys, poseidon, xwing
from .encoding import (
    bytes_to_felts,
    check_address_felt,
    check_bytes,
    check_felt,
    check_nonzero_bytes,
    check_u64,
    digest_to_felts,
    felt32_be,
    felt_count_for_bytes,
    felts_to_bytes,
    felts_to_digest,
)

# Registry entry sizes (spec section 3).
REGISTRY_PK_BYTES = keys.XWING_PK_LEN + keys.HQC_PK_LEN  # 1,216 + 2,241 = 3,457 bytes
REGISTRY_ENTRY_BYTES = 32 + REGISTRY_PK_BYTES  # 3,489 bytes
REGISTRY_PK_FELTS = felt_count_for_bytes(REGISTRY_PK_BYTES)  # 112 felts (111 * 31 + 16)
REGISTRY_ENTRY_FELTS = 2 + REGISTRY_PK_FELTS  # 114 felts

# Contact record sizes (spec section 5).
PAYER_HINT_PLAINTEXT_LEN = 96  # felt32_be(recipient_address) || receiver (32 B) || ss_combined (32 B)
PAYER_HINT_LEN = PAYER_HINT_PLAINTEXT_LEN + aead.TAG_LEN  # 112 bytes (96 B ciphertext + 16 B Poly1305 tag)
CHECK_VALUE_LEN = 16
CONTACT_RECORD_BYTES = (
    keys.XWING_CT_LEN + keys.HQC_CT_LEN + PAYER_HINT_LEN + CHECK_VALUE_LEN
)  # 1,120 + 4,433 + 112 + 16 = 5,681 bytes
CONTACT_RECORD_FELTS = felt_count_for_bytes(CONTACT_RECORD_BYTES)  # 184 felts (183 * 31 + 8)

# Domain labels (all prefixed with "templar/" and terminated by 0x00).
COMBINER_LABEL = b"templar/kem-combiner/xwing06-hqc1/v1\x00"  # 37 bytes
PAYER_HINT_NONCE_LABEL = b"templar/payer-hint-nonce/v1\x00"  # 28 bytes
PAYER_HINT_AD_LABEL = b"templar/payer-hint-ad/v1\x00"  # 25 bytes
CONTACT_CHECK_VAL_LABEL = b"templar/contact-check-val/v1\x00"  # 29 bytes
CONTACT_ID_LABEL = b"templar/contact-id/v1\x00"  # 22 bytes


@dataclass(frozen=True)
class RegistryEntry:
    """Write-once recipient registry entry keyed by a Starknet account address."""

    receiver: bytes
    pk_xwing: bytes
    pk_hqc: bytes

    def __post_init__(self) -> None:
        check_nonzero_bytes(self.receiver, 32, "receiver")
        xwing.check_public_key(self.pk_xwing)
        hqc.check_hqc_pk(self.pk_hqc)

    def to_bytes(self) -> bytes:
        """Canonical 3,489-byte layout: `receiver (32 B) || pk_xwing (1,216 B) || pk_hqc (2,241 B)`."""
        return self.receiver + self.pk_xwing + self.pk_hqc

    @classmethod
    def from_bytes(cls, raw: bytes) -> RegistryEntry:
        data = check_bytes(raw, REGISTRY_ENTRY_BYTES, "registry_entry")
        receiver = data[0:32]
        pk_xwing = data[32 : 32 + keys.XWING_PK_LEN]
        pk_hqc = data[32 + keys.XWING_PK_LEN : REGISTRY_ENTRY_BYTES]
        return cls(receiver=receiver, pk_xwing=pk_xwing, pk_hqc=pk_hqc)

    def to_felts(self) -> tuple[list[int], list[int]]:
        """Encode as `(receiver_felts (2), pk_kem_felts (112))` for the pool's `register` call."""
        return digest_to_felts(self.receiver), bytes_to_felts(self.pk_xwing + self.pk_hqc)

    def to_flat_felts(self) -> list[int]:
        recv_felts, pk_felts = self.to_felts()
        return recv_felts + pk_felts

    @classmethod
    def from_felts(
        cls, receiver_felts: list[int] | tuple[int, ...], pk_kem_felts: list[int] | tuple[int, ...]
    ) -> RegistryEntry:
        receiver = felts_to_digest(receiver_felts)
        pk_kem = felts_to_bytes(pk_kem_felts, REGISTRY_PK_BYTES)
        return cls(
            receiver=receiver,
            pk_xwing=pk_kem[: keys.XWING_PK_LEN],
            pk_hqc=pk_kem[keys.XWING_PK_LEN :],
        )

    @classmethod
    def from_flat_felts(cls, words: list[int] | tuple[int, ...]) -> RegistryEntry:
        if not isinstance(words, (list, tuple)) or len(words) != REGISTRY_ENTRY_FELTS:
            raise ValueError(f"registry entry must be {REGISTRY_ENTRY_FELTS} felts")
        return cls.from_felts(words[:2], words[2:])

    def commitment(self, address: int) -> int:
        """Compute the Pool V4 storage commitment for this entry registered under `address`."""
        return poseidon.registry_entry_commitment(address, REGISTRY_ENTRY_BYTES, self.to_flat_felts())


@dataclass(frozen=True)
class AuthenticatedCommitmentSource:
    """Authenticated Pool V4 storage slots proven against a finalized Starknet state root.

    Models storage values verified via `starknet_getStorageProof` (JSON-RPC 0.8) against a
    `global_state_root` anchored to Ethereum L1 or cross-checked across at least two
    independent providers (Sections 3.4 and 7.1).
    """

    chain: int
    pool: int
    block_number: int
    registry_commitments: dict[int, int]
    leaf_count: int = 0
    merkle_root: bytes = bytes(32)
    contact_count: int = 0
    contact_accumulator: int = 0
    note_accumulator: int = 0
    nullifier_accumulator: int = 0
    open_funded_accumulator: int = 0
    asset_accumulator: int = 0
    registered_receivers: dict[bytes, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        check_address_felt(self.chain, "chain")
        check_address_felt(self.pool, "pool")
        check_u64(self.block_number, "block_number")
        check_u64(self.leaf_count, "leaf_count")
        check_bytes(self.merkle_root, 32, "merkle_root")
        check_u64(self.contact_count, "contact_count")
        check_felt(self.contact_accumulator, "contact_accumulator")
        check_felt(self.note_accumulator, "note_accumulator")
        check_felt(self.nullifier_accumulator, "nullifier_accumulator")
        check_felt(self.open_funded_accumulator, "open_funded_accumulator")
        check_felt(self.asset_accumulator, "asset_accumulator")
        for addr, commit in self.registry_commitments.items():
            check_address_felt(addr, "registry_commitments.key")
            c = check_felt(commit, "registry_commitments.value")
            if c == 0:
                raise ValueError("stored registry commitment must be nonzero")
        for recv, addr in self.registered_receivers.items():
            check_nonzero_bytes(recv, 32, "registered_receivers.key")
            check_address_felt(addr, "registered_receivers.value")

    def registry_commitment_for(self, address: int) -> int | None:
        """Return the storage-proven `registry_commitments[address]` felt, or `None` if zero."""
        addr = check_address_felt(address, "address")
        return self.registry_commitments.get(addr)

    def registered_address_for_receiver(self, receiver: bytes) -> int | None:
        """Return the storage-proven `registered_receivers[receiver]` address, or `None` if zero."""
        recv = check_nonzero_bytes(receiver, 32, "receiver")
        return self.registered_receivers.get(recv)


def verify_authenticated_registry_entry(
    chain: int,
    pool: int,
    address: int,
    candidate: RegistryEntry,
    auth: AuthenticatedCommitmentSource,
) -> RegistryEntry:
    """Authenticate a fetched `RegistryEntry` against the storage-proven pool commitment (Section 3.4)."""
    if auth.chain != chain or auth.pool != pool:
        raise ValueError("authenticated commitment source does not match (chain, pool)")
    addr = check_address_felt(address, "address")
    proven = auth.registry_commitment_for(addr)
    if proven is None or proven == 0:
        raise ValueError("address has no authenticated registry commitment on chain")
    computed = candidate.commitment(addr)
    if not hmac.compare_digest(felt32_be(computed), felt32_be(proven)):
        raise ValueError("registry entry commitment mismatch")
    return candidate


def fetch_authenticated_registry_entry(
    chain: int,
    pool: int,
    address: int,
    untrusted_lookup: Callable[[int], RegistryEntry | None],
    auth: AuthenticatedCommitmentSource,
) -> RegistryEntry:
    """Fetch a candidate entry from an untrusted source and verify it against `auth`."""
    addr = check_address_felt(address, "address")
    candidate = untrusted_lookup(addr)
    if candidate is None:
        raise ValueError("untrusted registry source returned no entry")
    return verify_authenticated_registry_entry(chain, pool, addr, candidate, auth)


@dataclass(frozen=True)
class CombinedKeyPair:
    """Combined KEM key pair derived from an account's `(dk_xwing, dk_hqc)` seeds."""

    pk_xwing: bytes
    dk_xwing: bytes
    pk_hqc: bytes
    dk_hqc: bytes

    def registry_entry(self, receiver: bytes) -> RegistryEntry:
        return RegistryEntry(receiver=receiver, pk_xwing=self.pk_xwing, pk_hqc=self.pk_hqc)


def derive_combined_keypair(acct: keys.AccountKeys) -> CombinedKeyPair:
    """Derive the account's combined X-Wing + HQC-1 key pair."""
    pk_x, dk_x = xwing.generate_keypair_derand(acct.dk_xwing)
    pk_h, dk_h = hqc.keygen_derand(acct.dk_hqc)
    hqc.check_hqc_pk(pk_h)
    return CombinedKeyPair(pk_xwing=pk_x, dk_xwing=dk_x, pk_hqc=pk_h, dk_hqc=dk_h)


def prepare_registration_calldata(
    acct: keys.AccountKeys, caller_address: int
) -> tuple[list[int], list[int], int]:
    """Self-validate an account's write-once registry entry before submitting `register` (Section 3.3).

    Encodes to 114 felts, decodes back, checks exact equality and KEM key validity, checks
    nonzero storage commitment, and runs a local combined-KEM encaps/decaps round-trip.
    Returns `(receiver_felts (2), pk_kem_felts (112), commitment)`.
    """
    addr = check_address_felt(caller_address, "caller_address")
    kp = derive_combined_keypair(acct)
    entry = kp.registry_entry(acct.receiver)
    recv_felts, pk_felts = entry.to_felts()
    redecoded = RegistryEntry.from_felts(recv_felts, pk_felts)
    if (
        not hmac.compare_digest(redecoded.receiver, acct.receiver)
        or not hmac.compare_digest(redecoded.pk_xwing, kp.pk_xwing)
        or not hmac.compare_digest(redecoded.pk_hqc, kp.pk_hqc)
    ):
        raise ValueError("registration calldata round-trip mismatch")
    commit = redecoded.commitment(addr)
    # Local self-encaps/decaps sanity check before irreversible write-once submission.
    eseed_x, eseed_h = acct.contact_encaps_seeds(
        addr, redecoded.receiver, redecoded.pk_xwing, redecoded.pk_hqc
    )
    ss_enc, ct_x, ct_h = combined_encaps_derand(
        redecoded.pk_xwing, redecoded.pk_hqc, eseed_x, eseed_h
    )
    ss_dec = combined_decaps(kp, ct_x, ct_h)
    if not hmac.compare_digest(ss_enc, ss_dec):
        raise ValueError("registration self-test combined KEM round-trip failed")
    return recv_felts, pk_felts, commit


def combine_shared_secrets(
    ss_xwing: bytes,
    ss_hqc: bytes,
    ct_xwing: bytes,
    ct_hqc: bytes,
    pk_xwing: bytes,
    pk_hqc: bytes,
) -> bytes:
    """Combine X-Wing and HQC-1 shared secrets with full ciphertext and public-key binding.

    `ss_xwing` and `ss_hqc` are checked for exact byte length only (not nonzero), so the
    combiner stays secure even if one component fails completely and outputs zeros.
    """
    sx = check_bytes(ss_xwing, keys.XWING_SS_LEN, "ss_xwing")
    sh = check_bytes(ss_hqc, keys.HQC_SS_LEN, "ss_hqc")
    cx = check_bytes(ct_xwing, keys.XWING_CT_LEN, "ct_xwing")
    ch = check_bytes(ct_hqc, keys.HQC_CT_LEN, "ct_hqc")
    px = check_bytes(pk_xwing, keys.XWING_PK_LEN, "pk_xwing")
    ph = check_bytes(pk_hqc, keys.HQC_PK_LEN, "pk_hqc")
    h = hashlib.sha3_256()
    h.update(COMBINER_LABEL)
    h.update(sx)
    h.update(sh)
    h.update(cx)
    h.update(ch)
    h.update(px)
    h.update(ph)
    out = h.digest()
    if out == bytes(32):
        raise ValueError("combined shared secret is all zero")
    return out


def combined_encaps_derand(
    pk_xwing: bytes,
    pk_hqc: bytes,
    eseed_xwing: bytes,
    eseed_hqc: bytes,
) -> tuple[bytes, bytes, bytes]:
    """Derandomized combined encapsulation returning `(ss_combined, ct_xwing, ct_hqc)`."""
    xwing.check_public_key(pk_xwing)
    hqc.check_hqc_pk(pk_hqc)
    ss_x, ct_x = xwing.encapsulate_derand(pk_xwing, eseed_xwing)
    ss_h, ct_h = hqc.encaps_derand(pk_hqc, eseed_hqc)
    xwing.check_ciphertext(ct_x)
    hqc.check_hqc_ct(ct_h)
    hqc.check_hqc_ss(ss_h)
    ss_combined = combine_shared_secrets(ss_x, ss_h, ct_x, ct_h, pk_xwing, pk_hqc)
    return ss_combined, ct_x, ct_h


def combined_decaps(
    keypair: CombinedKeyPair,
    ct_xwing: bytes,
    ct_hqc: bytes,
) -> bytes:
    """Combined decapsulation returning `ss_combined (32 B)`."""
    xwing.check_ciphertext(ct_xwing)
    hqc.check_hqc_ct(ct_hqc)
    ss_x = xwing.decapsulate(keypair.dk_xwing, ct_xwing)
    ss_h = hqc.decaps(keypair.dk_hqc, ct_hqc)
    return combine_shared_secrets(
        ss_x, ss_h, ct_xwing, ct_hqc, keypair.pk_xwing, keypair.pk_hqc
    )


def _payer_hint_nonce(ct_xwing: bytes, ct_hqc: bytes) -> bytes:
    return hashlib.sha256(PAYER_HINT_NONCE_LABEL + ct_xwing + ct_hqc).digest()[: aead.NONCE_LEN]


def _payer_hint_ad(chain: int, pool: int, ct_xwing: bytes, ct_hqc: bytes) -> bytes:
    c = check_address_felt(chain, "chain")
    p = check_address_felt(pool, "pool")
    return PAYER_HINT_AD_LABEL + felt32_be(c) + felt32_be(p) + ct_xwing + ct_hqc


def compute_payer_hint(
    k_payer_hint: bytes,
    chain: int,
    pool: int,
    recipient_address: int,
    receiver: bytes,
    ss_combined: bytes,
    ct_xwing: bytes,
    ct_hqc: bytes,
) -> bytes:
    """Seal `felt32_be(recipient_address) || receiver || ss_combined` (96 B) into the 112-byte `payer_hint`."""
    key = check_nonzero_bytes(k_payer_hint, 32, "k_payer_hint")
    addr = check_address_felt(recipient_address, "recipient_address")
    recv = check_nonzero_bytes(receiver, 32, "receiver")
    ss = check_nonzero_bytes(ss_combined, 32, "ss_combined")
    xwing.check_ciphertext(ct_xwing)
    hqc.check_hqc_ct(ct_hqc)
    nonce = _payer_hint_nonce(ct_xwing, ct_hqc)
    ad = _payer_hint_ad(chain, pool, ct_xwing, ct_hqc)
    plaintext = felt32_be(addr) + recv + ss
    return aead.encrypt(key, nonce, plaintext, ad)


def decrypt_payer_hint(
    k_payer_hint: bytes,
    chain: int,
    pool: int,
    ct_xwing: bytes,
    ct_hqc: bytes,
    payer_hint: bytes,
) -> tuple[int, bytes, bytes] | None:
    """Trial-decrypt a 112-byte `payer_hint`; return `(recipient_address, receiver, ss_combined)` or `None`."""
    try:
        key = check_nonzero_bytes(k_payer_hint, 32, "k_payer_hint")
        hint = check_bytes(payer_hint, PAYER_HINT_LEN, "payer_hint")
        xwing.check_ciphertext(ct_xwing)
        hqc.check_hqc_ct(ct_hqc)
        nonce = _payer_hint_nonce(ct_xwing, ct_hqc)
        ad = _payer_hint_ad(chain, pool, ct_xwing, ct_hqc)
        pt = aead.decrypt(key, nonce, hint, ad)
        if len(pt) != PAYER_HINT_PLAINTEXT_LEN:
            return None
        addr = check_address_felt(int.from_bytes(pt[0:32], "big"), "recipient_address")
        recv = check_nonzero_bytes(pt[32:64], 32, "receiver")
        ss = check_nonzero_bytes(pt[64:96], 32, "ss_combined")
        return addr, recv, ss
    except ValueError:
        return None


def compute_contact_check_value(
    k_check: bytes, ct_xwing: bytes, ct_hqc: bytes, payer_hint: bytes
) -> bytes:
    """Compute the 16-byte truncated HMAC-SHA256 contact check value."""
    key = check_nonzero_bytes(k_check, 32, "k_check")
    cx = check_bytes(ct_xwing, keys.XWING_CT_LEN, "ct_xwing")
    ch = check_bytes(ct_hqc, keys.HQC_CT_LEN, "ct_hqc")
    hint = check_bytes(payer_hint, PAYER_HINT_LEN, "payer_hint")
    return hmac.new(
        key, CONTACT_CHECK_VAL_LABEL + cx + ch + hint, hashlib.sha256
    ).digest()[:CHECK_VALUE_LEN]


def compute_contact_id(ct_xwing: bytes, ct_hqc: bytes) -> bytes:
    """Compute the 32-byte canonical identifier of a contact from its KEM ciphertexts."""
    cx = check_bytes(ct_xwing, keys.XWING_CT_LEN, "ct_xwing")
    ch = check_bytes(ct_hqc, keys.HQC_CT_LEN, "ct_hqc")
    return hashlib.sha256(CONTACT_ID_LABEL + cx + ch).digest()


@dataclass(frozen=True)
class ContactRecord:
    """Fixed-size 5,681-byte (184-felt) anonymous contact record posted on chain."""

    ct_xwing: bytes
    ct_hqc: bytes
    payer_hint: bytes
    check_value: bytes

    def __post_init__(self) -> None:
        xwing.check_ciphertext(self.ct_xwing)
        hqc.check_hqc_ct(self.ct_hqc)
        check_bytes(self.payer_hint, PAYER_HINT_LEN, "payer_hint")
        check_bytes(self.check_value, CHECK_VALUE_LEN, "check_value")

    @property
    def contact_id(self) -> bytes:
        return compute_contact_id(self.ct_xwing, self.ct_hqc)

    def to_bytes(self) -> bytes:
        """Return exact 5,681-byte wire encoding."""
        return self.ct_xwing + self.ct_hqc + self.payer_hint + self.check_value

    @classmethod
    def from_bytes(cls, raw: bytes) -> ContactRecord:
        data = check_bytes(raw, CONTACT_RECORD_BYTES, "contact_record")
        off1 = keys.XWING_CT_LEN
        off2 = off1 + keys.HQC_CT_LEN
        off3 = off2 + PAYER_HINT_LEN
        return cls(
            ct_xwing=data[0:off1],
            ct_hqc=data[off1:off2],
            payer_hint=data[off2:off3],
            check_value=data[off3:CONTACT_RECORD_BYTES],
        )

    def to_felts(self) -> list[int]:
        """Pack into 184 big-endian 31-byte felts (183 full words + 1 eight-byte final word)."""
        return bytes_to_felts(self.to_bytes())

    @classmethod
    def from_felts(cls, words: list[int] | tuple[int, ...]) -> ContactRecord:
        return cls.from_bytes(felts_to_bytes(words, CONTACT_RECORD_BYTES))


@dataclass(frozen=True)
class OpenedContact:
    """Payer-side view of an opened outgoing contact."""

    contact_id: bytes
    record: ContactRecord
    ss_combined: bytes
    k_enc: bytes
    k_tag: bytes
    k_check: bytes
    recipient_address: int
    receiver: bytes


@dataclass(frozen=True)
class DetectedContact:
    """Recipient-side view of a detected incoming contact."""

    contact_id: bytes
    ss_combined: bytes
    k_enc: bytes
    k_tag: bytes
    k_check: bytes


def open_contact(
    payer_acct: keys.AccountKeys,
    recipient_address: int,
    entry: RegistryEntry,
    auth: AuthenticatedCommitmentSource,
) -> OpenedContact:
    """Open a contact to `recipient_address` after authenticating its registry entry (Section 3.4, 5.4).

    `auth` is required: a wallet must never open a contact to an entry it has not authenticated, because
    a substituted entry would encrypt every note on the contact to whoever substituted it (round-2 N7).
    """
    if auth is None:
        raise ValueError("open_contact requires an authenticated commitment source")
    addr = check_address_felt(recipient_address, "recipient_address")
    verify_authenticated_registry_entry(payer_acct.chain, payer_acct.pool, addr, entry, auth)
    return _open_contact_unverified(payer_acct, addr, entry)


def _open_contact_unverified(
    payer_acct: keys.AccountKeys,
    recipient_address: int,
    entry: RegistryEntry,
) -> OpenedContact:
    """Build a contact record WITHOUT authenticating the entry. Test vectors and checks only.

    Wallet code must call `open_contact`, which authenticates first.
    """
    addr = check_address_felt(recipient_address, "recipient_address")
    eseed_x, eseed_h = payer_acct.contact_encaps_seeds(
        addr, entry.receiver, entry.pk_xwing, entry.pk_hqc
    )
    ss_combined, ct_x, ct_h = combined_encaps_derand(
        entry.pk_xwing, entry.pk_hqc, eseed_x, eseed_h
    )
    k_enc, k_tag, k_check = keys.derive_contact_keys(
        ss_combined, payer_acct.chain, payer_acct.pool, entry.receiver
    )
    payer_hint = compute_payer_hint(
        payer_acct.k_payer_hint,
        payer_acct.chain,
        payer_acct.pool,
        addr,
        entry.receiver,
        ss_combined,
        ct_x,
        ct_h,
    )
    check_val = compute_contact_check_value(k_check, ct_x, ct_h, payer_hint)
    record = ContactRecord(
        ct_xwing=ct_x, ct_hqc=ct_h, payer_hint=payer_hint, check_value=check_val
    )
    return OpenedContact(
        contact_id=record.contact_id,
        record=record,
        ss_combined=ss_combined,
        k_enc=k_enc,
        k_tag=k_tag,
        k_check=k_check,
        recipient_address=addr,
        receiver=entry.receiver,
    )


def detect_contact_record(
    chain: int,
    pool: int,
    receiver: bytes,
    keypair: CombinedKeyPair,
    record_words: list[int] | tuple[int, ...],
) -> DetectedContact | None:
    """Trial-decapsulate a published contact record (182 felts) for a recipient account."""
    try:
        record = ContactRecord.from_felts(record_words)
        ss_combined = combined_decaps(keypair, record.ct_xwing, record.ct_hqc)
        k_enc, k_tag, k_check = keys.derive_contact_keys(ss_combined, chain, pool, receiver)
        expected = compute_contact_check_value(
            k_check, record.ct_xwing, record.ct_hqc, record.payer_hint
        )
    except ValueError:
        return None
    if not hmac.compare_digest(expected, record.check_value):
        return None
    return DetectedContact(
        contact_id=record.contact_id,
        ss_combined=ss_combined,
        k_enc=k_enc,
        k_tag=k_tag,
        k_check=k_check,
    )


def recover_payer_contact(
    payer_acct: keys.AccountKeys,
    record_words: list[int] | tuple[int, ...],
) -> OpenedContact | None:
    """Recover an outgoing contact from a published contact record (184 felts) via sealed `payer_hint`.

    Makes zero registry lookups and zero KEM operations (Section 5.6).
    """
    try:
        record = ContactRecord.from_felts(record_words)
    except ValueError:
        return None
    unsealed = decrypt_payer_hint(
        payer_acct.k_payer_hint,
        payer_acct.chain,
        payer_acct.pool,
        record.ct_xwing,
        record.ct_hqc,
        record.payer_hint,
    )
    if unsealed is None:
        return None
    addr, receiver, ss_combined = unsealed
    try:
        k_enc, k_tag, k_check = keys.derive_contact_keys(
            ss_combined, payer_acct.chain, payer_acct.pool, receiver
        )
        expected_check = compute_contact_check_value(
            k_check, record.ct_xwing, record.ct_hqc, record.payer_hint
        )
    except ValueError:
        return None
    if not hmac.compare_digest(expected_check, record.check_value):
        return None
    return OpenedContact(
        contact_id=record.contact_id,
        record=record,
        ss_combined=ss_combined,
        k_enc=k_enc,
        k_tag=k_tag,
        k_check=k_check,
        recipient_address=addr,
        receiver=receiver,
    )
