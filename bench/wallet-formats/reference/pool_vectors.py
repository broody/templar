"""Generate the Cairo test vectors for pool V4's B1 tests (`docs/pool-v4-spec.md` §12).

The output is `bench/b2s/pool/src/tests/delivery_vectors.cairo`. The Cairo tests replay the same
history against the real contract and compare against these values, which come only from this
Python reference. Run `python3 -I bench/wallet-formats/check.py pool_vectors` to confirm the
checked-in file is current, or call `write_pool_vectors()` to regenerate it.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import blake, kem, keys, notes, poseidon, recovery, vectors
from .encoding import digest_to_felts, short_string_to_felt

SPEC_DIR = Path(__file__).resolve().parent.parent
REPO = SPEC_DIR.parent.parent
CAIRO_PATH = REPO / "bench" / "b2s" / "pool" / "src" / "tests" / "delivery_vectors.cairo"

CHAIN = short_string_to_felt("SN_SEPOLIA")
POOL = 0x5000001
TOKEN_A = 0x5000002
TOKEN_B = 0x5000003
NFT721 = 0x5000004
NFT1155 = 0x5000005
ADAPTER = 0x5000006
ALICE = 0x0111111111111111111111111111111111111111111111111111111111111111
COPIER = 0x5000007
BOB = 0x0222222222222222222222222222222222222222222222222222222222222222

ROOT_ALICE = bytes.fromhex("01" * 32)
ROOT_BOB = bytes.fromhex("02" * 32)


def words(k: int) -> list[int]:
    """A note ciphertext by formula. The pool never decrypts it, it only hashes the words."""
    return [k * 100 + j + 1 for j in range(notes.PAYLOAD_LENGTH)]


def spam_record(i: int) -> list[int]:
    """A contact record by formula, the same one the Cairo test uses for its 1,024-record run."""
    return [i * 1000 + j + 1 for j in range(kem.CONTACT_RECORD_FELTS)]


def dg(tag: int) -> bytes:
    """A distinct 32-byte digest for inners, nullifiers and output commitments.

    Its low and high halves differ, so a fold that swaps them changes the result.
    """
    return bytes((tag + i) % 256 for i in range(32))


# Every tag the Cairo tests use. `generate_cairo` emits `dg` for exactly these.
DG_TAGS = (
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C,
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
)


def _felts(values: list[int]) -> str:
    return "array![" + ", ".join(hex(v) for v in values) + "]"


def _digest_felts(d: bytes) -> str:
    lo, hi = digest_to_felts(d)
    return f"array![{hex(lo)}, {hex(hi)}]"


def build() -> dict[str, object]:
    """Run the history through the reference and return everything the Cairo tests need."""
    alice = keys.WalletRoot(ROOT_ALICE).account(CHAIN, POOL, 0)
    bob = keys.WalletRoot(ROOT_BOB).account(CHAIN, POOL, 0)
    alice_entry = kem.derive_combined_keypair(alice).registry_entry(alice.receiver)
    bob_entry = kem.derive_combined_keypair(bob).registry_entry(bob.receiver)
    alice_recv, alice_pk = alice_entry.to_felts()
    bob_recv, bob_pk = bob_entry.to_felts()

    sim = recovery.SimulatedPool(CHAIN, POOL)
    record_b = spam_record(500)  # the pool cannot tell a real record from spam

    # The history, in the order the Cairo test replays it.
    sim.publish_contact(spam_record(0))  # contact 0
    alice_commit = sim.register(ALICE, alice_recv, alice_pk)  # registered at contact count 1
    sim.publish_contact(record_b)  # contact 1
    copier_commit = sim.register(COPIER, alice_recv, alice_pk)  # an exact copy, at count 2
    bob_commit = sim.register(BOB, bob_recv, bob_pk)  # at count 2
    sim.publish_contact(spam_record(1))  # contact 2

    sim.deposit_erc20(TOKEN_A, 1000, dg(0x11), words(1))  # leaf 0
    sim.deposit_erc721(NFT721, (42, 0), dg(0x12), words(2))  # leaf 1, asset 0
    sim.deposit_erc1155(NFT1155, (7, 0), 5, dg(0x13), words(3))  # leaf 2, asset 1
    sim.deposit_erc1155(NFT1155, (7, 0), 3, dg(0x14), words(4))  # leaf 3, no new asset

    sim.apply_spend(  # leaves 4, 5; nullifiers 0, 1
        (dg(0x21), dg(0x22)),
        ((dg(0x31), words(5)), (dg(0x32), words(6))),
    )
    sim.apply_spend_with_invoke(  # leaves 6, 7, 8; nullifiers 2, 3; open funding 0
        (dg(0x23), dg(0x24)),
        ((dg(0x33), words(7)), (dg(0x34), words(8))),
        [(77, TOKEN_B, 250, dg(0x15), words(9))],
    )
    sim.apply_spend_with_invoke(  # leaves 9..12; nullifiers 4, 5; open fundings 1, 2
        (dg(0x25), dg(0x26)),
        ((dg(0x35), words(10)), (dg(0x36), words(11))),
        [(78, TOKEN_B, 100, dg(0x16), words(12)), (79, TOKEN_B, 120, dg(0x17), words(13))],
    )
    auth = sim.authenticated_state()

    # The 1,024-record run at the production interval: checkpoint 1 after record 1023.
    big = recovery.SimulatedPool(CHAIN, POOL)
    for i in range(1025):
        if i == 1000:
            acc_1000 = big.authenticated_state().contact_accumulator
        big.publish_contact(spam_record(i))
    big_auth = big.authenticated_state()
    ckpt1 = big_auth.checkpoints[(poseidon.ACC_CONTACT_TAG, 1)][0]

    # Boundary folds from preset accumulators (pool V4 spec §12, "Checkpoints").
    preset = 0x1234
    d = {k: notes.delivery_digest(words(k)) for k in range(20, 30)}
    # A two-note spend at leaves 1023 and 1024: the checkpoint holds the fold of leaf 1023 only.
    note_1023 = poseidon.acc_note_step(preset, 1023, dg(0x41), d[20])
    # A 3-note invoke at leaves 1022..1024: the checkpoint holds the folds of 1022 and 1023.
    three_a = poseidon.acc_note_step(preset, 1022, dg(0x42), d[21])
    three = poseidon.acc_note_step(three_a, 1023, dg(0x43), d[22])
    # A 4-note invoke at leaves 1021..1024 (outputs 1021 and 1022, funded notes 1023 and 1024):
    # the checkpoint holds the folds of 1021, 1022 and the first funded note.
    funded_1023 = blake.note(CHAIN, POOL, TOKEN_B, 60, dg(0x16))
    four = poseidon.acc_note_step(preset, 1021, dg(0x44), d[24])
    four = poseidon.acc_note_step(four, 1022, dg(0x45), d[25])
    four = poseidon.acc_note_step(four, 1023, funded_1023, d[26])
    # A single deposit at leaf 1023, through `publish`.
    deposit_cm = blake.note(CHAIN, POOL, TOKEN_A, 9, dg(0x18))
    deposit_1023 = poseidon.acc_note_step(preset, 1023, deposit_cm, d[23])
    # Two nullifiers at positions 1023 and 1024: the checkpoint holds the first only.
    nf_1023 = poseidon.acc_nullifier_step(preset, dg(0x27))

    # Checkpoints at k = 1 and k = 2 for every stream (pool V4 spec §12). Each run presets the
    # stream's count and accumulator, crosses a boundary, presets the count again just below the
    # next boundary, and crosses it. Values are the folds by the formats spec's formulas.
    ck: dict[str, int] = {}
    # Notes: a spend at leaves 1023 and 1024, then one at 2047 and 2048.
    a = poseidon.acc_note_step(preset, 1023, dg(0x41), d[20])
    ck["note_k1"] = a
    a = poseidon.acc_note_step(a, 1024, dg(0x46), d[29])
    a = poseidon.acc_note_step(a, 2047, dg(0x48), notes.delivery_digest(words(31)))
    ck["note_k2"] = a
    a = poseidon.acc_note_step(a, 2048, dg(0x49), notes.delivery_digest(words(32)))
    ck["note_live"] = a
    # Nullifiers: two at positions 1023 and 1024, then two at 2047 and 2048.
    a = poseidon.acc_nullifier_step(preset, dg(0x27))
    ck["nf_k1"] = a
    a = poseidon.acc_nullifier_step(a, dg(0x28))
    a = poseidon.acc_nullifier_step(a, dg(0x29))
    ck["nf_k2"] = a
    a = poseidon.acc_nullifier_step(a, dg(0x2A))
    ck["nf_live"] = a
    # Open-note fundings: after one deposit (leaf 0), an invoke funds leaves 3 and 4 at positions
    # 1023 and 1024, and a second invoke funds leaves 7 and 8 at positions 2047 and 2048.
    a = poseidon.acc_open_funded_step(preset, 78, 3, TOKEN_B, 60)
    ck["open_k1"] = a
    a = poseidon.acc_open_funded_step(a, 79, 4, TOKEN_B, 70)
    a = poseidon.acc_open_funded_step(a, 80, 7, TOKEN_B, 80)
    ck["open_k2"] = a
    a = poseidon.acc_open_funded_step(a, 81, 8, TOKEN_B, 90)
    ck["open_live"] = a
    # Asset registrations: ERC721 ids 42 and 43 at positions 1023 and 2047.
    a = poseidon.acc_asset_step(preset, poseidon.asset_id(721, NFT721, (42, 0)), 721, NFT721, (42, 0))
    ck["asset_k1"] = a
    a = poseidon.acc_asset_step(a, poseidon.asset_id(721, NFT721, (43, 0)), 721, NFT721, (43, 0))
    ck["asset_k2"] = a
    # Contacts: after the 1,025-record run, the stream jumps to 2047 and publishes record 2047.
    ck["contact_k2"] = poseidon.acc_contact_step(
        big_auth.contact_accumulator,
        2047,
        poseidon.contact_record_digest(kem.CONTACT_RECORD_BYTES, tuple(spam_record(2047))),
    )

    # Real values from `bench/wallet-formats/vectors.json`, for the pool deployed at that file's
    # pool address (pool V4 spec §12).
    vj = json.loads(vectors.DEFAULT_VECTORS_PATH.read_text(encoding="utf-8"))
    reg = vj["registry_entry"]
    snap = vj["recovery_snapshot"]
    if snap["contact_count"] != 1:
        raise ValueError("vectors.json's history is expected to publish exactly one record")
    vj_notes = [
        (
            [int(w, 16) for w in vj["notes"][name]["felts"]],
            int(vj["notes"][name]["delivery_digest"], 16),
        )
        for name in (
            "contact_ordinary",
            "contact_duplicate_tag",
            "change_ordinary",
            "open_note_destination",
            "dummy_output",
        )
    ]

    return {
        "ck": ck,
        "vj_pool": vectors.POOL_SEPOLIA,
        "vj_recipient": int(reg["recipient_address"], 16),
        "vj_receiver": [int(w, 16) for w in reg["receiver_felts"]],
        "vj_pk_kem": [int(w, 16) for w in reg["pk_kem_felts"]],
        "vj_commitment": int(reg["registry_commitment"], 16),
        "vj_record": [int(w, 16) for w in vj["contact_record"]["record_felts"]],
        "vj_contact_acc": int(snap["contact_accumulator"], 16),
        "vj_notes": vj_notes,
        "alice_recv": alice_recv,
        "alice_pk": alice_pk,
        "bob_recv": bob_recv,
        "bob_pk": bob_pk,
        "alice_commit": alice_commit,
        "copier_commit": copier_commit,
        "bob_commit": bob_commit,
        "record_b": record_b,
        "auth": auth,
        "tree_root": sim.authenticated_state().merkle_root,
        "ckpt1": ckpt1,
        "big_acc": big_auth.contact_accumulator,
        "big_acc_1000": acc_1000,
        "preset": preset,
        "note_1023": note_1023,
        "three": three,
        "four": four,
        "deposit_1023": deposit_1023,
        "nf_1023": nf_1023,
        "note_digests": [(k, notes.delivery_digest(words(k))) for k in (1, 2, 3)],
    }


def generate_cairo() -> str:
    v = build()
    auth = v["auth"]
    root_lo, root_hi = digest_to_felts(v["tree_root"])
    lines = [
        "//! Pool V4 B1 test vectors, generated by `bench/wallet-formats/reference/pool_vectors.py`.",
        "//! Do not edit by hand. The values come from the Python reference only.",
        "",
        f"pub const CHAIN: felt252 = {hex(CHAIN)};",
        f"pub const POOL: felt252 = {hex(POOL)};",
        f"pub const TOKEN_A: felt252 = {hex(TOKEN_A)};",
        f"pub const TOKEN_B: felt252 = {hex(TOKEN_B)};",
        f"pub const NFT721: felt252 = {hex(NFT721)};",
        f"pub const NFT1155: felt252 = {hex(NFT1155)};",
        f"pub const ADAPTER: felt252 = {hex(ADAPTER)};",
        f"pub const ALICE: felt252 = {hex(ALICE)};",
        f"pub const COPIER: felt252 = {hex(COPIER)};",
        f"pub const BOB: felt252 = {hex(BOB)};",
        "",
        f"pub const ALICE_COMMIT: felt252 = {hex(v['alice_commit'])};",
        f"pub const COPIER_COMMIT: felt252 = {hex(v['copier_commit'])};",
        f"pub const BOB_COMMIT: felt252 = {hex(v['bob_commit'])};",
        "",
        "// After the history.",
        f"pub const CONTACT_ACC: felt252 = {hex(auth.contact_accumulator)};",
        f"pub const NOTE_ACC: felt252 = {hex(auth.note_accumulator)};",
        f"pub const NULLIFIER_ACC: felt252 = {hex(auth.nullifier_accumulator)};",
        f"pub const OPEN_FUNDED_ACC: felt252 = {hex(auth.open_funded_accumulator)};",
        f"pub const ASSET_ACC: felt252 = {hex(auth.asset_accumulator)};",
        f"pub const CONTACT_COUNT: u64 = {auth.contact_count};",
        f"pub const TREE_COUNT: u64 = {auth.leaf_count};",
        f"pub const NULLIFIER_COUNT: u64 = {auth.nullifier_count};",
        f"pub const OPEN_FUNDED_COUNT: u64 = {auth.open_funded_count};",
        f"pub const ASSET_COUNT: u64 = {auth.asset_count};",
        f"pub const ROOT_LO: felt252 = {hex(root_lo)};",
        f"pub const ROOT_HI: felt252 = {hex(root_hi)};",
        f"pub const ALICE_REG_COUNT: u64 = {auth.registration_contact_counts[ALICE]};",
        f"pub const COPIER_REG_COUNT: u64 = {auth.registration_contact_counts[COPIER]};",
        f"pub const BOB_REG_COUNT: u64 = {auth.registration_contact_counts[BOB]};",
        "",
        "// The 1,024-record run at the production interval (records by `spam_record`).",
        f"pub const BIG_CKPT1: felt252 = {hex(v['ckpt1'])};",
        f"pub const BIG_ACC_1000: felt252 = {hex(v['big_acc_1000'])};",
        f"pub const BIG_ACC_1025: felt252 = {hex(v['big_acc'])};",
        "",
        "// Boundary folds from a preset accumulator.",
        f"pub const PRESET: felt252 = {hex(v['preset'])};",
        f"pub const NOTE_1023: felt252 = {hex(v['note_1023'])};",
        f"pub const THREE_1023: felt252 = {hex(v['three'])};",
        f"pub const FOUR_1023: felt252 = {hex(v['four'])};",
        f"pub const DEPOSIT_1023: felt252 = {hex(v['deposit_1023'])};",
        f"pub const NF_1023: felt252 = {hex(v['nf_1023'])};",
        "",
        "// Checkpoints at k = 1 and k = 2 for every stream, and the live value after each run.",
        *[f"pub const CK_{k.upper()}: felt252 = {hex(val)};" for k, val in v["ck"].items()],
        "",
        "// From `bench/wallet-formats/vectors.json`.",
        f"pub const VJ_POOL: felt252 = {hex(v['vj_pool'])};",
        f"pub const VJ_RECIPIENT: felt252 = {hex(v['vj_recipient'])};",
        f"pub const VJ_COMMITMENT: felt252 = {hex(v['vj_commitment'])};",
        f"pub const VJ_CONTACT_ACC: felt252 = {hex(v['vj_contact_acc'])};",
        "",
        "/// A note ciphertext by formula: word j of note k is k * 100 + j + 1.",
        "pub fn words(k: felt252) -> Span<felt252> {",
        "    let mut out = array![];",
        "    let mut j: felt252 = 0;",
        "    while j != 10 {",
        "        out.append(k * 100 + j + 1);",
        "        j += 1;",
        "    }",
        "    out.span()",
        "}",
        "",
        "/// A contact record by formula: word j of record i is i * 1000 + j + 1.",
        "pub fn spam_record(i: felt252) -> Span<felt252> {",
        "    let mut out = array![];",
        "    let mut j: felt252 = 0;",
        "    while j != 184 {",
        "        out.append(i * 1000 + j + 1);",
        "        j += 1;",
        "    }",
        "    out.span()",
        "}",
        "",
        "/// The digest with every byte equal to `tag`, as two felts (low half, high half).",
        "pub fn dg(tag: u8) -> Span<felt252> {",
    ]
    for tag in DG_TAGS:
        lines.append(f"    if tag == {tag} {{")
        lines.append(f"        return {_digest_felts(dg(tag))}.span();")
        lines.append("    }")
    lines += [
        "    panic!(\"no digest for this tag\")",
        "}",
        "",
        f"pub fn alice_receiver() -> Span<felt252> {{\n    {_felts(v['alice_recv'])}.span()\n}}",
        "",
        f"pub fn alice_pk_kem() -> Span<felt252> {{\n    {_felts(v['alice_pk'])}.span()\n}}",
        "",
        f"pub fn bob_receiver() -> Span<felt252> {{\n    {_felts(v['bob_recv'])}.span()\n}}",
        "",
        f"pub fn bob_pk_kem() -> Span<felt252> {{\n    {_felts(v['bob_pk'])}.span()\n}}",
        "",
        f"pub fn vj_receiver() -> Span<felt252> {{\n    {_felts(v['vj_receiver'])}.span()\n}}",
        "",
        f"pub fn vj_pk_kem() -> Span<felt252> {{\n    {_felts(v['vj_pk_kem'])}.span()\n}}",
        "",
        f"pub fn vj_record() -> Span<felt252> {{\n    {_felts(v['vj_record'])}.span()\n}}",
        "",
        "/// The five encrypted notes of `vectors.json`, with their delivery digests.",
        "pub fn vj_notes() -> Array<(Span<felt252>, felt252)> {",
        "    array![",
        *[f"        ({_felts(ws)}.span(), {hex(dv)})," for ws, dv in v["vj_notes"]],
        "    ]",
        "}",
        "",
        "/// Delivery digests of `words(1)`, `words(2)` and `words(3)` under the 310-byte rule.",
        "pub fn note_digests() -> Array<(felt252, felt252)> {",
        "    array![" + ", ".join(f"({k}, {hex(dv)})" for k, dv in v["note_digests"]) + "]",
        "}",
        "",
    ]
    return "\n".join(lines)


def write_pool_vectors(path: Path = CAIRO_PATH) -> None:
    path.write_text(generate_cairo(), encoding="utf-8")


if __name__ == "__main__":
    write_pool_vectors()
