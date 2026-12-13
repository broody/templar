"""Replay the research examples with the wallet reference and integer model.

Run python3 -I bench/provenance/check_indefinite.py from the repository root.
The history is simulated. No proof, policy authentication or new crypto here.
"""
import secrets
import sys
import unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "wallet-formats")]
from model import Note, Origin, balances, check, partition, plan_payment
from reference import blake, kem, keys, notes, recovery


CHAIN, POOL, ASSET = 101, 102, 103
ALICE, BOB, CAROL = (bytes([i]) * 16 for i in (1, 2, 3))  # public test seeds
A, B = "11" * 32, "22" * 32  # stand-ins for two opaque handles
EARLY = {A: Origin(0), B: Origin(1)}
LATE = {A: Origin(0), B: Origin(1, flag=10)}
RULES = dict(k=2, window=None, mixed_change=True)


def note(a, b):
    return Note(lots=tuple(pair for pair in ((A, a), (B, b)) if pair[1]))


def account(seed):
    return keys.WalletRoot(keys.outis_root_from_seed(seed)).account(CHAIN, POOL, 0)


def extension(value):
    # Test transport only. V1 ignores these bytes and its commitment omits them.
    raw = b"".join(bytes.fromhex(h) + n.to_bytes(16, "big") for h, n in value.lots)
    return raw.ljust(notes.NOTE_EXTENSION_LEN, b"\x00")


def output(owner, value, counter, contact=None):
    pt = notes.make_ordinary_plaintext(ASSET, owner.receiver, secrets.token_bytes(32), value.total)
    pt = replace(pt, extension=extension(value))
    if contact is None:
        enc, tag = owner.k_change_enc, owner.k_change_tag
    else:
        enc, tag = contact.k_enc, contact.k_tag
    return pt, notes.encrypt_note(enc, tag, CHAIN, POOL, counter, pt).to_felts()


def restore(seed, snapshot):
    """Re-open the one live note per fixture wallet. No payer state or registry of origins."""
    root = keys.outis_root_from_seed(seed)
    scan = recovery.recover_wallet(root, snapshot)
    if not scan.completeness.complete:
        raise ValueError("incomplete history")
    (owned,) = (n for n in scan.owned_notes if n.spent is False)
    if owned.channel_kind == "incoming":
        key = scan.incoming_contacts[owned.account_index, owned.contact_id].k_enc
    else:
        key = account(seed).k_change_enc
    event = snapshot.notes[owned.leaf_index]
    ciphertext = notes.EncryptedNote.from_felts(event.words)
    pt = notes.decrypt_note(key, CHAIN, POOL, owned.counter, ciphertext)
    if pt is None or pt.commitment(CHAIN, POOL) != owned.commitment:
        raise ValueError("bad opening")
    slots = [pt.extension[i:i + 48] for i in (0, 48)]
    value = Note(lots=tuple(
        (s[:32].hex(), int.from_bytes(s[32:], "big")) for s in slots if any(s)
    ))
    if value.total != owned.amount or extension(value) != pt.extension:
        raise ValueError("bad test payload")
    return owned, value


def history(b, hop):
    pool = recovery.SimulatedPool(CHAIN, POOL)
    alice, bob, carol = map(account, (ALICE, BOB, CAROL))
    entries = {}
    for address, owner in enumerate((alice, bob, carol), 1):
        entry = kem.derive_combined_keypair(owner).registry_entry(owner.receiver)
        pool.register(address, *entry.to_felts())
        entries[address] = entry

    def contact(payer, address):
        c = kem.open_contact(payer, address, entries[address], pool.authenticated_state())
        pool.publish_contact(c.record.to_felts())
        return c

    def wire(out):
        pt, words = out
        return pt.commitment(CHAIN, POOL), words

    def split(owner, leaf, cm, payment, change):
        nf = blake.nullifier(owner.nk, cm, leaf)
        dummy = owner.sticky_dummy(cm, leaf).nullifier(CHAIN, POOL, ASSET)
        pool.apply_spend((nf, dummy), (wire(payment), wire(change)))

    deposits = (note(350, 0), note(0, 250))
    nfs = []
    for i, value in enumerate(deposits):
        pt, words = output(alice, value, i)
        leaf = pool.deposit_erc20(ASSET, pt.amount, pt.inner(), words)
        nfs.append(blake.nullifier(alice.nk, pt.commitment(CHAIN, POOL), leaf))

    merged = note(350, 250)
    check(deposits, (0, 1), EARLY, day=2, change=(merged,), **RULES)
    cm, words = wire(output(alice, merged, 2))
    dummy = notes.create_dummy_output(CHAIN, POOL, ASSET)
    padding = dummy.commitment, dummy.encrypted.to_felts()
    leaf, _ = pool.apply_spend(tuple(nfs), ((cm, words), padding))

    pay, change = note(400 - b, b), note(b - 50, 250 - b)
    check([merged], (0,), EARLY, day=3, pay=(pay,), change=(change,), **RULES)
    split(alice, leaf, cm, output(bob, pay, 0, contact(alice, 2)), output(alice, change, 3))
    if hop:
        owned, received = restore(BOB, pool.snapshot(4))
        # Bob chooses by piece size without knowing the deposit behind a handle.
        portions = {350: 75, 150: 75, 50: 25, 250: 25}
        pay = Note(lots=tuple((h, portions[n]) for h, n in received.lots))
        change = Note(lots=tuple((h, n - portions[n]) for h, n in received.lots))
        check([received], (0,), EARLY, day=4, pay=(pay,), change=(change,), **RULES)
        split(bob, owned.leaf_index, owned.commitment,
              output(carol, pay, 0, contact(bob, 3)), output(bob, change, 0))
    return pool.snapshot(11)


class Indefinite(unittest.TestCase):
    def test_seed_restore_then_separate(self):
        # (available, restricted) in order Alice, Bob, optionally Carol.
        cases = {
            (50, False): [(0, 200), (350, 50)],
            (250, False): [(200, 0), (150, 250)],
            (50, True): [(0, 200), (275, 25), (75, 25)],
            (250, True): [(200, 0), (75, 225), (75, 25)],
        }
        for (b, hop), expected in cases.items():
            with self.subTest(b=b, hop=hop):
                snapshot = history(b, hop)
                result = []
                for seed in ((ALICE, BOB, CAROL) if hop else (ALICE, BOB)):
                    _, value = restore(seed, snapshot)
                    _, active, held = partition([value], LATE, 11, None)
                    q = sum(active.values())
                    result.append((q, sum(held.values())))
                    if q:
                        pay, change = plan_payment([value], LATE, day=11, window=None, q=q)
                    else:
                        pay, change = (), (value,)
                    check([value], (0,), LATE, day=11, pay=pay, change=change, **RULES)
                    self.assertEqual(balances(pay)[1], active)
                    self.assertEqual(balances(change)[1], held)
                self.assertEqual(result, expected)
                self.assertEqual(tuple(map(sum, zip(*result))), (350, 250))

    def test_missing_event(self):
        snap = history(50, True)
        with self.assertRaisesRegex(ValueError, "incomplete history"):
            restore(BOB, replace(snap, nullifier_events=snap.nullifier_events[:-2]))

    def test_same_commitment_different_allocation(self):
        pt, _ = output(account(BOB), note(350, 50), 0)
        other = replace(pt, extension=extension(note(150, 250)))
        self.assertNotEqual(pt.to_bytes(), other.to_bytes())
        self.assertEqual(pt.commitment(CHAIN, POOL), other.commitment(CHAIN, POOL))

    def test_inference_from_deposit_sizes(self):
        # Given two distinct lots and only two deposits, try both assignments.
        def possible(first, second):
            return {(a, b) for a, b in ((first, second), (second, first))
                    if a <= 350 and b <= 250}

        self.assertEqual(possible(350, 50), {(350, 50)})
        self.assertEqual(possible(150, 250), {(150, 250), (250, 150)})

    def test_stale_policy_and_outage(self):
        value = note(350, 50)

        def settle(epoch, book, payment, change=()):
            # Idealized settlement pin. Compare entire tables in place of authenticated roots.
            if (epoch, book) != (11, LATE):
                raise ValueError("wrong policy")
            check([value], (0,), book, day=11, pay=(payment,), change=change, **RULES)

        check([value], (0,), EARLY, day=9, pay=(value,), **RULES)
        for epoch, book in ((9, EARLY), (11, EARLY), (11, {A: Origin(0)}), (9, LATE)):
            with self.assertRaisesRegex(ValueError, "wrong policy"):
                settle(epoch, book, value)
        with self.assertRaises(ValueError):
            settle(11, LATE, value)
        settle(11, LATE, note(350, 0), (note(0, 50),))
        # A separate case assumes a valid current path for A alone. Unknown B stays held.
        check([value], (0,), {A: Origin(0)}, day=11, pay=(note(350, 0),),
              change=(note(0, 50),), **RULES)
        with self.assertRaises(ValueError):
            check([value], (0,), LATE, day=11, live=False, pay=(note(350, 0),),
                  change=(note(0, 50),), **RULES)
        self.assertEqual(partition([value], LATE, 11, None, live=False)[2], dict(value.lots))

    def test_seven_day_fallback(self):
        missing = {**LATE, B: Origin(1, flag=10, seal_delay=None)}
        for value in (note(350, 50), note(150, 250), note(200, 0), note(0, 200),
                      note(75, 25), note(275, 25), note(75, 225)):
            self.assertEqual(partition([value], LATE, 11, 7), (value.total, {}, {}))
            free, active, held = partition([value], missing, 11, 7)
            self.assertEqual(free, dict(value.lots).get(A, 0))
            self.assertFalse(active)
            self.assertEqual(held, partition([value], LATE, 11, None)[2])

    def test_equal_observations(self):
        # Four 100 deposits, four 100 receipts, each made from two 50 pieces.
        def receipts(pairs):
            return [Note(lots=tuple((h, 50) for h in p)) for p in pairs]

        same = receipts(["AB", "AB", "CD", "CD"])
        different = receipts(["AB", "BC", "AD", "CD"])
        book = {h: Origin(0, flag=10 if h == "B" else None) for h in "ABCD"}
        self.assertEqual(balances(same), balances(different))

        def visible(world, day):
            return [(n.total, sum(partition([n], book, day, None)[2].values())) for n in world]

        for day in (9, 11):
            self.assertEqual(visible(same, day), visible(different, day))
        for world, overlap, count in ((same, set(), 1), (different, {"A"}, 2)):
            x, y, z, _ = world
            self.assertEqual(dict(x.lots).keys() & dict(z.lots).keys(), overlap)
            # One holder with both receipts can ask if 200 fits in a single K=2 note.
            pay, change = plan_payment([x, y], book, day=9, window=None, q=200)
            check([x, y], (0, 1), book, day=9, pay=pay, change=change, **RULES)
            self.assertEqual(len(pay), count)
            # An alternative single flag on A would distinguish Carol's two receipts.
            probe = {**book, "A": Origin(0, flag=9)}
            self.assertEqual(sum(partition([y], probe, 9, None)[2].values()),
                             50 if world is same else 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
