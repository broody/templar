"""Deterministic test-vector generator for `bench/wallet-formats/vectors.json`.

Every X-Wing (draft 06) and HQC-1 (v5.1.0) key, ciphertext, and shared secret in the
generated vectors is genuine cryptographic output from the pure-Python reference.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from . import blake, encoding, hqc, kem, keys, notes, poseidon, recovery, viewing, xwing

SPEC_DIR = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS_PATH = SPEC_DIR / "vectors.json"

SN_MAIN = encoding.short_string_to_felt("SN_MAIN")
SN_SEPOLIA = encoding.short_string_to_felt("SN_SEPOLIA")
POOL_SEPOLIA = 0x02DA0011F775D73885CF86C5145FEB4CB9149D007F8546959CCE32B51B5F37B9
TOKEN_ETH = 0x049D36570D4E46F48E99674BD3FCC84644DDD6B96F7C741B1562B82F9E004DC7
TOKEN_USDC = 0x053C91253BC9682C04929CA02ED00B3E423F6710D2EE7E0D5EBB06F3ECF368A8
ALICE_ADDR = 0x0111111111111111111111111111111111111111111111111111111111111111
BOB_ADDR = 0x0222222222222222222222222222222222222222222222222222222222222222
ANON_ADDR = 0x0333333333333333333333333333333333333333333333333333333333333333
DAPP_ADDR = 0x0444444444444444444444444444444444444444444444444444444444444444

OUTIS_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
LEDGER_SEED = bytes.fromhex(
    "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f"
    "74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8"
)
ROOT_ALICE = bytes.fromhex("101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
ROOT_BOB = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeffe0e1e2e3e4e5e6e7e8e9eaebecedeeef")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _felts_hex(words: list[int] | tuple[int, ...]) -> list[str]:
    return [hex(w) for w in words]


def generate_vectors() -> dict[str, Any]:
    """Generate deterministic test vectors for every construction in `docs/wallet-formats-spec.md`."""
    # 1. Keys and derivations.
    outis_root = keys.outis_root_from_seed(OUTIS_SEED)
    ledger_root = keys.ledger_root_from_seed(LEDGER_SEED)

    w_alice = keys.WalletRoot(ROOT_ALICE)
    w_bob = keys.WalletRoot(ROOT_BOB)
    alice_store = w_alice.store_keys(SN_SEPOLIA, POOL_SEPOLIA)
    alice = w_alice.account(SN_SEPOLIA, POOL_SEPOLIA, 0)
    bob = w_bob.account(SN_SEPOLIA, POOL_SEPOLIA, 0)
    bob_main = w_bob.account(SN_MAIN, POOL_SEPOLIA, 0)

    sticky_rho = bytes.fromhex("55" * 32)
    sticky_cm = blake.note(
        SN_SEPOLIA, POOL_SEPOLIA, TOKEN_ETH, 10_000, blake.inner(alice.receiver, sticky_rho)
    )
    sticky = alice.sticky_dummy(sticky_cm, 7)
    sticky_nf = sticky.nullifier(SN_SEPOLIA, POOL_SEPOLIA, TOKEN_ETH)

    shadow_scope = alice.shadow_scope(ANON_ADDR, DAPP_ADDR, 0)
    shadow_identity = alice.shadow_identity(ANON_ADDR, DAPP_ADDR, 0)

    # 2. X-Wing official vector summary parity.
    vendor_path = SPEC_DIR / "vendor" / "x-wing-draft06" / "test-vectors.json"
    vendor_vecs = json.loads(vendor_path.read_text(encoding="utf-8"))
    xwing_parity = []
    for v in vendor_vecs:
        seed = bytes.fromhex(v["seed"])
        eseed = bytes.fromhex(v["eseed"])
        pk, sk = xwing.generate_keypair_derand(seed)
        ss_enc, ct = xwing.encapsulate_derand(pk, eseed)
        ss_dec = xwing.decapsulate(sk, ct)
        assert ss_enc == ss_dec == bytes.fromhex(v["ss"])
        xwing_parity.append(
            {
                "seed": seed.hex(),
                "eseed": eseed.hex(),
                "pk_sha256": _sha256_hex(pk),
                "ct_sha256": _sha256_hex(ct),
                "ss": ss_enc.hex(),
            }
        )

    # 3. Registry entry (Bob, real X-Wing + real HQC-1 v5.1.0).
    bob_kp = kem.derive_combined_keypair(bob)
    bob_entry = bob_kp.registry_entry(bob.receiver)
    bob_entry_bytes = bob_entry.to_bytes()
    bob_recv_felts, bob_pk_felts = bob_entry.to_felts()
    bob_entry_digest = keys.registry_entry_digest(
        SN_SEPOLIA, POOL_SEPOLIA, BOB_ADDR, bob.receiver, bob_kp.pk_xwing, bob_kp.pk_hqc
    )

    # 4. Real HQC-1 + X-Wing combiner vector (including OR-combiner zero-secret cases).
    eseed_x_ab, eseed_h_ab = alice.contact_encaps_seeds(
        BOB_ADDR, bob.receiver, bob_kp.pk_xwing, bob_kp.pk_hqc
    )
    ss_x_ab, ct_x_ab = xwing.encapsulate_derand(bob_kp.pk_xwing, eseed_x_ab)
    ss_h_ab, ct_h_ab = hqc.encaps_derand(bob_kp.pk_hqc, eseed_h_ab)
    assert hqc.decaps(bob_kp.dk_hqc, ct_h_ab) == ss_h_ab
    comb_both = kem.combine_shared_secrets(
        ss_x_ab, ss_h_ab, ct_x_ab, ct_h_ab, bob_kp.pk_xwing, bob_kp.pk_hqc
    )
    comb_zero_xwing = kem.combine_shared_secrets(
        bytes(keys.XWING_SS_LEN), ss_h_ab, ct_x_ab, ct_h_ab, bob_kp.pk_xwing, bob_kp.pk_hqc
    )
    comb_zero_hqc = kem.combine_shared_secrets(
        ss_x_ab, bytes(keys.HQC_SS_LEN), ct_x_ab, ct_h_ab, bob_kp.pk_xwing, bob_kp.pk_hqc
    )

    # 5. Contact record (Alice -> Bob using real X-Wing + real HQC-1).
    opened_ab = kem._open_contact_unverified(alice, BOB_ADDR, bob_entry)
    assert opened_ab.ss_combined == comb_both
    rec_bytes = opened_ab.record.to_bytes()
    rec_felts = opened_ab.record.to_felts()
    detected_ab = kem.detect_contact_record(
        SN_SEPOLIA, POOL_SEPOLIA, bob.receiver, bob_kp, rec_felts
    )
    assert detected_ab is not None and detected_ab.ss_combined == opened_ab.ss_combined

    # 6. Encrypted notes (contact ordinary, duplicate-tag concurrent, change, open destination, dummy).
    rho_n0 = bytes.fromhex("21" * 32)
    nonce_n0 = bytes.fromhex("31" * 24)
    pt_n0 = notes.make_ordinary_plaintext(TOKEN_ETH, bob.receiver, rho_n0, 3_000)
    enc_n0 = notes.encrypt_note(
        opened_ab.k_enc, opened_ab.k_tag, SN_SEPOLIA, POOL_SEPOLIA, 0, pt_n0, nonce=nonce_n0
    )
    cm_n0 = pt_n0.commitment(SN_SEPOLIA, POOL_SEPOLIA)

    rho_n0_dup = bytes.fromhex("22" * 32)
    nonce_n0_dup = bytes.fromhex("32" * 24)
    pt_n0_dup = notes.make_ordinary_plaintext(TOKEN_ETH, bob.receiver, rho_n0_dup, 4_500)
    enc_n0_dup = notes.encrypt_note(
        opened_ab.k_enc, opened_ab.k_tag, SN_SEPOLIA, POOL_SEPOLIA, 0, pt_n0_dup, nonce=nonce_n0_dup
    )
    cm_n0_dup = pt_n0_dup.commitment(SN_SEPOLIA, POOL_SEPOLIA)

    rho_chg = bytes.fromhex("23" * 32)
    nonce_chg = bytes.fromhex("33" * 24)
    pt_chg = notes.make_ordinary_plaintext(TOKEN_ETH, alice.receiver, rho_chg, 2_500)
    enc_chg = notes.encrypt_note(
        alice.k_change_enc, alice.k_change_tag, SN_SEPOLIA, POOL_SEPOLIA, 0, pt_chg, nonce=nonce_chg
    )
    cm_chg = pt_chg.commitment(SN_SEPOLIA, POOL_SEPOLIA)

    rho_open = bytes.fromhex("24" * 32)
    nonce_open = bytes.fromhex("34" * 24)
    open_inner, enc_open = notes.build_open_destination_payload(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        POOL_SEPOLIA,
        1,
        TOKEN_USDC,
        alice.receiver,
        rho_open,
        nonce=nonce_open,
    )
    pt_open = notes.make_open_destination_plaintext(TOKEN_USDC, alice.receiver, rho_open)
    open_settled_amount = 1_250
    cm_open = pt_open.commitment(SN_SEPOLIA, POOL_SEPOLIA, settled_amount=open_settled_amount)

    dummy_out = notes.create_dummy_output(
        SN_SEPOLIA,
        POOL_SEPOLIA,
        TOKEN_ETH,
        receiver=bytes.fromhex("61" * 32),
        rho=bytes.fromhex("62" * 32),
        tag=bytes.fromhex("63" * 16),
        nonce=bytes.fromhex("64" * 24),
        ephemeral_key=bytes.fromhex("65" * 32),
        dummy_plaintext=bytes.fromhex("66" * 254),
    )

    # 7. Viewing keys (Sepolia and Mainnet).
    bob_ivk_sep = viewing.IncomingViewingKey.from_account(bob).encode()
    bob_fvk_sep = viewing.FullViewingKey.from_account(bob).encode()
    bob_ivk_main = viewing.IncomingViewingKey.from_account(bob_main).encode()
    bob_fvk_main = viewing.FullViewingKey.from_account(bob_main).encode()

    # 8. Deterministic compact recovery snapshot vector.
    sim = recovery.SimulatedPool(SN_SEPOLIA, POOL_SEPOLIA)
    alice_kp = kem.derive_combined_keypair(alice)
    sim.register(ALICE_ADDR, *alice_kp.registry_entry(alice.receiver).to_felts())
    sim.register(BOB_ADDR, *bob_entry.to_felts())
    sim.publish_contact(rec_felts)

    # Leaf 0: Alice self-deposit (change ctr 0, amount 10,000, using sticky_rho).
    pt_dep = notes.make_ordinary_plaintext(TOKEN_ETH, alice.receiver, sticky_rho, 10_000)
    enc_dep = notes.encrypt_note(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        POOL_SEPOLIA,
        0,
        pt_dep,
        nonce=bytes.fromhex("70" * 24),
    )
    sim.deposit_erc20(TOKEN_ETH, 10_000, pt_dep.inner(), enc_dep.to_felts())

    # Spend leaf 0 -> leaf 1 (Bob 3,000, ctr 0) + leaf 2 (Alice change 7,000, chg ctr 1).
    pt_chg1 = notes.make_ordinary_plaintext(TOKEN_ETH, alice.receiver, bytes.fromhex("71" * 32), 7_000)
    enc_chg1 = notes.encrypt_note(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        POOL_SEPOLIA,
        1,
        pt_chg1,
        nonce=bytes.fromhex("72" * 24),
    )
    cm_dep = pt_dep.commitment(SN_SEPOLIA, POOL_SEPOLIA)
    sim.apply_spend(
        (
            blake.nullifier(alice.nk, cm_dep, 0),
            alice.sticky_dummy(cm_dep, 0).nullifier(SN_SEPOLIA, POOL_SEPOLIA, TOKEN_ETH),
        ),
        ((cm_n0, enc_n0.to_felts()), (pt_chg1.commitment(SN_SEPOLIA, POOL_SEPOLIA), enc_chg1.to_felts())),
    )

    # Spend leaf 2 (7,000) with invoke -> leaf 3 (Bob 4,500, DUPLICATE ctr 0) + leaf 4 (dummy) + leaf 5 (Alice open dest 1,250 USDC, chg ctr 2).
    cm_chg1 = pt_chg1.commitment(SN_SEPOLIA, POOL_SEPOLIA)
    open_inner2, enc_open2 = notes.build_open_destination_payload(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        POOL_SEPOLIA,
        2,
        TOKEN_USDC,
        alice.receiver,
        rho_open,
        nonce=nonce_open,
    )
    sim.apply_spend_with_invoke(
        (
            blake.nullifier(alice.nk, cm_chg1, 2),
            alice.sticky_dummy(cm_chg1, 2).nullifier(SN_SEPOLIA, POOL_SEPOLIA, TOKEN_ETH),
        ),
        ((cm_n0_dup, enc_n0_dup.to_felts()), (dummy_out.commitment, dummy_out.encrypted.to_felts())),
        [(1, TOKEN_USDC, open_settled_amount, open_inner2, enc_open2.to_felts())],
    )

    # Leaf 6: an ERC721 deposit to Alice (change ctr 3), so the asset accumulator is covered.
    nft_contract = 0x0777777777777777777777777777777777777777777777777777777777777777
    nft_id = (0x2A, 0)
    nft_asset = poseidon.asset_id(721, nft_contract, nft_id)
    pt_nft = notes.make_ordinary_plaintext(nft_asset, alice.receiver, bytes.fromhex("73" * 32), 1)
    enc_nft = notes.encrypt_note(
        alice.k_change_enc,
        alice.k_change_tag,
        SN_SEPOLIA,
        POOL_SEPOLIA,
        3,
        pt_nft,
        nonce=bytes.fromhex("74" * 24),
    )
    sim.deposit_erc721(nft_contract, nft_id, pt_nft.inner(), enc_nft.to_felts())

    snap = sim.snapshot()
    alice_rec = recovery.recover_wallet(ROOT_ALICE, snap)
    bob_rec = recovery.recover_wallet(ROOT_BOB, snap)
    bob_ivk_rec = recovery.scan_with_viewing_key(
        viewing.IncomingViewingKey.import_key(
            bob_ivk_sep, SN_SEPOLIA, POOL_SEPOLIA, bob_entry, expected_address=BOB_ADDR, auth=snap.auth
        ),
        snap,
    )
    bob_fvk_rec = recovery.scan_with_viewing_key(
        viewing.FullViewingKey.import_key(
            bob_fvk_sep, SN_SEPOLIA, POOL_SEPOLIA, bob_entry, expected_address=BOB_ADDR, auth=snap.auth
        ),
        snap,
    )

    kat_rsp_path = SPEC_DIR / "vendor" / "hqc-v5.1.0" / "kats" / "hqc-1" / "PQCkemKAT_32.rsp"
    kat_rsp_sha256 = _sha256_hex(kat_rsp_path.read_bytes())

    return {
        "meta": {
            "spec": "templar-pq-wallet-formats-v1",
            "xwing_spec": "draft-connolly-cfrg-xwing-kem-06",
            "hqc_spec": hqc.HQC_SPEC_VERSION,
            "hqc_git_tag": hqc.HQC_GIT_TAG,
            "hqc_kat_rsp_sha256": kat_rsp_sha256,
            "constants": {
                "ACCOUNT_GAP_LIMIT": keys.ACCOUNT_GAP_LIMIT,
                "TAG_WINDOW_SIZE": recovery.TAG_WINDOW_SIZE,
                "MAX_PENDING_RESERVATIONS": recovery.MAX_PENDING_RESERVATIONS,
                "MAX_COUNTER_GAP": recovery.MAX_COUNTER_GAP,
                "HQC_PK_LEN": keys.HQC_PK_LEN,
                "HQC_DK_LEN": keys.HQC_DK_SEED_LEN,
                "HQC_CT_LEN": keys.HQC_CT_LEN,
                "HQC_SS_LEN": keys.HQC_SS_LEN,
                "REGISTRY_ENTRY_BYTES": kem.REGISTRY_ENTRY_BYTES,
                "REGISTRY_ENTRY_FELTS": kem.REGISTRY_ENTRY_FELTS,
                "PAYER_HINT_PLAINTEXT_LEN": kem.PAYER_HINT_PLAINTEXT_LEN,
                "PAYER_HINT_LEN": kem.PAYER_HINT_LEN,
                "CONTACT_RECORD_BYTES": kem.CONTACT_RECORD_BYTES,
                "CONTACT_RECORD_FELTS": kem.CONTACT_RECORD_FELTS,
                "NOTE_PLAINTEXT_BYTES": notes.NOTE_PLAINTEXT_BYTES,
                "NOTE_BYTES": notes.NOTE_BYTES,
                "PAYLOAD_LENGTH": notes.PAYLOAD_LENGTH,
            },
        },
        "keys": {
            "outis_seed": OUTIS_SEED.hex(),
            "outis_root": outis_root.hex(),
            "ledger_seed": LEDGER_SEED.hex(),
            "ledger_root": ledger_root.hex(),
            "chain": hex(SN_SEPOLIA),
            "pool": hex(POOL_SEPOLIA),
            "alice_address": hex(ALICE_ADDR),
            "bob_address": hex(BOB_ADDR),
            "root_alice": ROOT_ALICE.hex(),
            "root_bob": ROOT_BOB.hex(),
            "alice_store": {
                "k_store": alice_store.k_store.hex(),
                "k_store_id": alice_store.k_store_id.hex(),
            },
            "alice_account_0": {
                "prk_acct": alice.prk_acct.hex(),
                "sk": alice.sk.hex(),
                "ak": alice.ak.hex(),
                "nk": alice.nk.hex(),
                "receiver": alice.receiver.hex(),
                "receiver_felts": _felts_hex(encoding.digest_to_felts(alice.receiver)),
                "dk_xwing": alice.dk_xwing.hex(),
                "dk_hqc": alice.dk_hqc.hex(),
                "k_change": alice.k_change.hex(),
                "k_change_enc": alice.k_change_enc.hex(),
                "k_change_tag": alice.k_change_tag.hex(),
                "k_payer": alice.k_payer.hex(),
                "k_payer_hint": alice.k_payer_hint.hex(),
            },
            "bob_account_0": {
                "sk": bob.sk.hex(),
                "ak": bob.ak.hex(),
                "nk": bob.nk.hex(),
                "receiver": bob.receiver.hex(),
                "dk_xwing": bob.dk_xwing.hex(),
                "dk_hqc": bob.dk_hqc.hex(),
            },
            "sticky_dummy": {
                "note_cm": sticky_cm.hex(),
                "note_position": 7,
                "token": hex(TOKEN_ETH),
                "sk_dummy": sticky.sk.hex(),
                "ak_dummy": sticky.ak.hex(),
                "nk_dummy": sticky.nk.hex(),
                "receiver_dummy": sticky.receiver.hex(),
                "rho_dummy": sticky.rho.hex(),
                "pos_dummy": sticky.position,
                "nf_dummy": sticky_nf.hex(),
            },
            "shadow_scope": {
                "anonymizer": hex(ANON_ADDR),
                "dapp": hex(DAPP_ADDR),
                "scope_index": 0,
                "scope": shadow_scope.hex(),
                "identity": shadow_identity.hex(),
            },
        },
        "xwing_draft06_parity": xwing_parity,
        "combiner": {
            "pk_xwing_sha256": _sha256_hex(bob_kp.pk_xwing),
            "pk_hqc_sha256": _sha256_hex(bob_kp.pk_hqc),
            "eseed_xwing": eseed_x_ab.hex(),
            "eseed_hqc": eseed_h_ab.hex(),
            "ct_xwing_sha256": _sha256_hex(ct_x_ab),
            "ct_hqc_sha256": _sha256_hex(ct_h_ab),
            "ct_hqc_u_parity": hqc.poly_parity(ct_h_ab[: hqc.VEC_N_SIZE_BYTES]),
            "ss_xwing": ss_x_ab.hex(),
            "ss_hqc": ss_h_ab.hex(),
            "ss_combined": comb_both.hex(),
            "ss_combined_zero_xwing": comb_zero_xwing.hex(),
            "ss_combined_zero_hqc": comb_zero_hqc.hex(),
        },
        "registry_entry": {
            "recipient_address": hex(BOB_ADDR),
            "receiver": bob.receiver.hex(),
            "pk_xwing": bob_kp.pk_xwing.hex(),
            "pk_hqc_sha256": _sha256_hex(bob_kp.pk_hqc),
            "entry_bytes_len": len(bob_entry_bytes),
            "entry_bytes_sha256": _sha256_hex(bob_entry_bytes),
            "entry_digest": bob_entry_digest.hex(),
            "registry_commitment": hex(bob_entry.commitment(BOB_ADDR)),
            "receiver_felts": _felts_hex(bob_recv_felts),
            "pk_kem_felts_count": len(bob_pk_felts),
            "pk_kem_felts": _felts_hex(bob_pk_felts),
        },
        "contact_record": {
            "payer_account_index": 0,
            "recipient_address": hex(BOB_ADDR),
            "eseed_xwing": eseed_x_ab.hex(),
            "eseed_hqc": eseed_h_ab.hex(),
            "ss_combined": opened_ab.ss_combined.hex(),
            "k_enc": opened_ab.k_enc.hex(),
            "k_tag": opened_ab.k_tag.hex(),
            "k_check": opened_ab.k_check.hex(),
            "contact_id": opened_ab.contact_id.hex(),
            "ct_xwing_sha256": _sha256_hex(opened_ab.record.ct_xwing),
            "ct_hqc_sha256": _sha256_hex(opened_ab.record.ct_hqc),
            "payer_hint": opened_ab.record.payer_hint.hex(),
            "check_value": opened_ab.record.check_value.hex(),
            "record_bytes_len": len(rec_bytes),
            "record_bytes_sha256": _sha256_hex(rec_bytes),
            "record_felts_count": len(rec_felts),
            "record_felts": _felts_hex(rec_felts),
        },
        "notes": {
            "contact_ordinary": {
                "counter": 0,
                "asset": hex(TOKEN_ETH),
                "receiver": bob.receiver.hex(),
                "rho": rho_n0.hex(),
                "amount": 3_000,
                "nonce": nonce_n0.hex(),
                "tag": enc_n0.tag.hex(),
                "aad": notes.note_aad(SN_SEPOLIA, POOL_SEPOLIA, 0, enc_n0.tag).hex(),
                "plaintext": pt_n0.to_bytes().hex(),
                "encrypted": enc_n0.to_bytes().hex(),
                "felts": _felts_hex(enc_n0.to_felts()),
                "delivery_digest": hex(enc_n0.delivery_digest()),
                "commitment": cm_n0.hex(),
                "nullifier_at_leaf_1": blake.nullifier(bob.nk, cm_n0, 1).hex(),
            },
            "contact_duplicate_tag": {
                "counter": 0,
                "asset": hex(TOKEN_ETH),
                "receiver": bob.receiver.hex(),
                "rho": rho_n0_dup.hex(),
                "amount": 4_500,
                "nonce": nonce_n0_dup.hex(),
                "tag": enc_n0_dup.tag.hex(),
                "encrypted": enc_n0_dup.to_bytes().hex(),
                "felts": _felts_hex(enc_n0_dup.to_felts()),
                "delivery_digest": hex(enc_n0_dup.delivery_digest()),
                "commitment": cm_n0_dup.hex(),
            },
            "change_ordinary": {
                "counter": 0,
                "asset": hex(TOKEN_ETH),
                "receiver": alice.receiver.hex(),
                "rho": rho_chg.hex(),
                "amount": 2_500,
                "nonce": nonce_chg.hex(),
                "tag": enc_chg.tag.hex(),
                "encrypted": enc_chg.to_bytes().hex(),
                "felts": _felts_hex(enc_chg.to_felts()),
                "delivery_digest": hex(enc_chg.delivery_digest()),
                "commitment": cm_chg.hex(),
            },
            "open_note_destination": {
                "counter": 1,
                "asset": hex(TOKEN_USDC),
                "receiver": alice.receiver.hex(),
                "rho": rho_open.hex(),
                "inner": open_inner.hex(),
                "nonce": nonce_open.hex(),
                "tag": enc_open.tag.hex(),
                "plaintext": pt_open.to_bytes().hex(),
                "encrypted": enc_open.to_bytes().hex(),
                "felts": _felts_hex(enc_open.to_felts()),
                "delivery_digest": hex(enc_open.delivery_digest()),
                "settled_amount": open_settled_amount,
                "settled_commitment": cm_open.hex(),
            },
            "dummy_output": {
                "token": hex(TOKEN_ETH),
                "receiver": dummy_out.receiver.hex(),
                "rho": dummy_out.rho.hex(),
                "commitment": dummy_out.commitment.hex(),
                "encrypted": dummy_out.encrypted.to_bytes().hex(),
                "felts": _felts_hex(dummy_out.encrypted.to_felts()),
                "delivery_digest": hex(dummy_out.encrypted.delivery_digest()),
            },
        },
        "viewing_keys": {
            "bob_sepolia_ivk": bob_ivk_sep,
            "bob_sepolia_fvk": bob_fvk_sep,
            "bob_mainnet_ivk": bob_ivk_main,
            "bob_mainnet_fvk": bob_fvk_main,
        },
        "recovery_snapshot": {
            "leaf_count": snap.leaf_count,
            "contact_count": snap.contact_count,
            "merkle_root": snap.merkle_root.hex(),
            "contact_accumulator": hex(snap.auth.contact_accumulator),
            "note_accumulator": hex(snap.auth.note_accumulator),
            "nullifier_accumulator": hex(snap.auth.nullifier_accumulator),
            "open_funded_accumulator": hex(snap.auth.open_funded_accumulator),
            "asset_accumulator": hex(snap.auth.asset_accumulator),
            "alice_unspent_balances": {hex(k): v for k, v in sorted(alice_rec.unspent_balances().items())},
            "alice_outgoing_bob_next_counter": alice_rec.outgoing_contacts[(0, BOB_ADDR)].next_counter,
            "alice_change_next_counter": alice_rec.change_next_counters[0],
            "bob_unspent_balances": {hex(k): v for k, v in sorted(bob_rec.unspent_balances().items())},
            "bob_incoming_alice_next_counter": bob_rec.incoming_contacts[(0, opened_ab.contact_id)].next_counter,
            "bob_ivk_received_totals": {hex(k): v for k, v in sorted(bob_ivk_rec.received_totals().items())},
            "bob_fvk_unspent_balances": {hex(k): v for k, v in sorted(bob_fvk_rec.unspent_balances().items())},
        },
    }


def generate_vectors_json() -> str:
    """Return canonical deterministic JSON text for `bench/wallet-formats/vectors.json`."""
    return json.dumps(generate_vectors(), indent=2) + "\n"


def write_vectors(path: Path = DEFAULT_VECTORS_PATH) -> None:
    """Write canonical `bench/wallet-formats/vectors.json` from the reference."""
    path.write_text(generate_vectors_json(), encoding="utf-8")


if __name__ == "__main__":
    write_vectors()
