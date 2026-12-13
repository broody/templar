"""F1 wallet recovery, invoice checks and private witness cross-checks with Cairo."""
import json
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from reference import blake, kem, keys, notes, recovery
from reference import provisional as f1
from reference.encoding import STARK_PRIME
from reference.provisional import Lot, Value, Status

CHAIN, POOL, TOKEN = 101, 102, 103
CAIRO = HERE.parent / "b2s" / "cairo"


def account(seed):
    root = keys.outis_root_from_seed(bytes([seed]) * 16)
    return keys.WalletRoot(root).account(CHAIN, POOL, 0)


def output(seed, value, counter):
    # Self-change and padding only. A payer doesn't have the payee's change keys.
    user = account(seed)
    if value.total == 0:
        dummy = notes.create_dummy_output(CHAIN, POOL, TOKEN)
        return f1.Output(value, dummy.receiver, dummy.rho, dummy.encrypted)
    rho = bytes([1 + counter]) * 32
    pt = f1.plaintext(TOKEN, user.receiver, rho, value)
    enc = notes.encrypt_note(user.k_change_enc, user.k_change_tag, CHAIN, POOL, counter, pt)
    return f1.Output(value, user.receiver, rho, enc)


def path(leaves, index):
    layer = dict(enumerate(leaves))
    zero = f1.ZERO
    siblings = []
    for level in range(32):
        siblings.append(layer.get(index ^ 1, zero))
        layer = {i: blake.node(level, layer.get(2 * i, zero), layer.get(2 * i + 1, zero))
                 for i in {j // 2 for j in layer}}
        zero = blake.node(level, zero, zero)
        index //= 2
    return tuple(siblings)


class Wallet(unittest.TestCase):
    def test_deposit_metadata_and_recovery(self):
        owner = account(1)
        pt = f1.plaintext(TOKEN, owner.receiver, bytes([4]) * 32, Value(30), deposit=True)
        expected = Value(30, (Lot(30, 0, 50),))
        cm = expected.commitment(CHAIN, POOL, TOKEN, pt.inner())
        self.assertEqual(f1.restore(pt, CHAIN, POOL, TOKEN, 0, cm,
                                    receiver=owner.receiver, deposit_cutoff=50), expected)
        with self.assertRaises(ValueError):
            f1.restore(pt, CHAIN, POOL, TOKEN, 0, cm, receiver=account(2).receiver,
                       deposit_cutoff=50)
        for index, cutoff in ((1, 50), (0, 51), (0, None)):
            with self.assertRaises(ValueError):
                f1.restore(pt, CHAIN, POOL, TOKEN, index, cm, receiver=owner.receiver,
                           deposit_cutoff=cutoff)

    def test_invoice_and_incomplete_history(self):
        book = f1.Decisions()
        vals = (Value(40, (Lot(10, 0, 80),)), Value(60, (Lot(15, 1, 90),)))
        old = book.root
        self.assertFalse(f1.accepts(vals, 100, 70, book, old))
        self.assertFalse(f1.accepts(vals, 100, 70, book, old, max_provisional=20, max_remaining=20))
        self.assertFalse(f1.accepts(vals, 100, 70, book, old, max_provisional=25, max_remaining=19))
        self.assertTrue(f1.accepts(vals, 100, 70, book, old, max_provisional=25, max_remaining=20))
        self.assertFalse(f1.accepts(vals, 100, 80, book, old, max_provisional=25, max_remaining=20))
        book.record(0, Status.SEALED)
        book.record(1, Status.FLAGGED)
        self.assertTrue(f1.accepts(vals[:1], 40, 91, book, book.root))
        self.assertFalse(f1.accepts(vals[:1], 40, 91, book, old))
        self.assertFalse(f1.accepts(vals, 100, 91, book, book.root))
        with self.assertRaises(ValueError):
            book.record(1, Status.SEALED)

    def test_invoice_checks_one_shot_iterators(self):
        book = f1.Decisions()
        book.record(1, Status.FLAGGED)
        vals = (Value(40), Value(60, (Lot(15, 1, 90),)))
        self.assertFalse(f1.accepts(iter(vals), 100, 70, book, book.root))
        self.assertFalse(f1.accepts(iter(vals), 100, 70, book, book.root,
                                    max_provisional=100, max_remaining=30))
        self.assertTrue(f1.accepts(iter(vals[:1]), 40, 70, book, book.root))
        self.assertFalse(f1.accepts(iter(vals[:1]), 41, 70, book, book.root))

    def test_final_invoice_without_decision_history(self):
        book = f1.Decisions()
        self.assertTrue(f1.accepts([Value(40)], 40, 70, book, f1.ZERO))
        pending = Value(40, (Lot(1, 0, 80),))
        self.assertFalse(f1.accepts([pending], 40, 70, book, f1.ZERO,
                                    max_provisional=40, max_remaining=20))

    def test_canonical_lots(self):
        a, b = Lot(10, 0, 50), Lot(20, 1, 60)
        for lots in ((b, a), (a, a), (a, b, a), (Lot(31, 1, 60),)):
            with self.assertRaises(ValueError):
                Value(30, lots)
        pt = f1.plaintext(TOKEN, account(1).receiver, bytes([4]) * 32, Value(30, (a, b)))
        cm = Value(30, (a, b)).commitment(CHAIN, POOL, TOKEN, pt.inner())
        with self.assertRaises(ValueError):
            f1.restore(replace(pt, extension=pt.extension[:-1] + b"!"), CHAIN, POOL, TOKEN,
                       8, cm, receiver=account(1).receiver)
        with self.assertRaises(ValueError):
            f1.restore(pt, CHAIN, POOL, TOKEN, 8, pt.commitment(CHAIN, POOL),
                       receiver=account(1).receiver)

    def test_canonical_output_extension(self):
        owner = account(1)
        lot = Lot(30, 8, 50)
        value = Value(30, (lot,))
        pt = f1.plaintext(TOKEN, owner.receiver, bytes([4]) * 32, value)
        cm = value.commitment(CHAIN, POOL, TOKEN, pt.inner())
        with self.assertRaisesRegex(ValueError, "deposit origin"):
            f1.plaintext(TOKEN, owner.receiver, pt.rho, value, deposit=True)
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            f1.restore(pt, CHAIN, POOL, TOKEN, 8, cm, receiver=owner.receiver, deposit_cutoff=50)
        # The commitment still matches if a reader silently skips an empty first slot.
        gap = (f1.OUTPUT + f1.ZERO + lot.packed()).ljust(len(pt.extension), b"\0")
        with self.assertRaisesRegex(ValueError, "noncanonical"):
            f1.restore(replace(pt, extension=gap), CHAIN, POOL, TOKEN, 8, cm, receiver=owner.receiver)
        with self.assertRaisesRegex(ValueError, "invalid packed lot"):
            Lot.unpack(lot.packed()[:-1] + b"!")

    def cairo(self, plan):
        self.assertEqual(len(plan.private_words), 457)
        self.assertNotIn("private_words", repr(plan))
        args = [CHAIN, len(plan.private_words), *plan.private_words]
        cmd = ["scarb", "--json", "execute", "--no-build", "-p", "templar_b2s_relation",
               "--executable-name", "f1", "--arguments", ",".join(map(str, args)),
               "--print-program-output", "--output", "none"]
        run = subprocess.run(cmd, cwd=CAIRO, capture_output=True, text=True, timeout=180)
        self.assertEqual(run.returncode, 0, (run.stdout + run.stderr)[-1000:])
        result = [json.loads(line)["program_output"] for line in run.stdout.splitlines()
                  if line.startswith("{") and '"program_output"' in line][-1]
        self.assertEqual([int(item) % STARK_PRIME for item in result.split()],
                         [3, CHAIN, POOL, plan.binding])

    def test_final_exit_with_incomplete_decision_history(self):
        owner = account(2)
        lot = Lot(25, 0, 100)
        src = output(2, Value(300, (lot,)), 0)
        cm = src.value.commitment(CHAIN, POOL, TOKEN, blake.inner(owner.receiver, src.rho))
        inputs = (f1.Input(src.value, src.rho, 1, path([bytes([11]) * 32, cm], 1)),)
        outputs = (output(2, Value(25, (lot,)), 1), output(2, Value(0), 2), output(2, Value(0), 3))
        args = (owner, TOKEN, inputs, outputs, f1.Decisions(), f1.ZERO, 150, 2500)
        with self.assertRaisesRegex(ValueError, "incomplete decision history"):
            f1.prepare(*args, recipient=99, withdrawal=275)
        plan = f1.prepare(*args, recipient=99, withdrawal=275, carry={lot.origin})
        self.cairo(plan)

    def test_python_to_cairo_and_back(self):
        alice = account(1)
        registry = recovery.SimulatedPool(CHAIN, POOL)
        for address in (1, 2):
            user = account(address)
            entry = kem.derive_combined_keypair(user).registry_entry(user.receiver)
            registry.register(address, *entry.to_felts())
        # Bob is offline. Alice authenticates his public entry and publishes a contact.
        snapshot = registry.snapshot()
        contact = kem.open_contact(alice, 2, snapshot.registry[2], snapshot.auth)
        registry.publish_contact(contact.record.to_felts())
        book = f1.Decisions()
        a = Value(350, (Lot(350, 0, 100),))
        b = Value(250, (Lot(250, 1, 101),))
        rhos = [bytes([7]) * 32, bytes([8]) * 32]
        leaves = [v.commitment(CHAIN, POOL, TOKEN, blake.inner(alice.receiver, rhos[i]))
                  for i, v in enumerate((a, b))]
        inputs = tuple(f1.Input(v, rhos[i], i, path(leaves, i)) for i, v in enumerate((a, b)))
        payment = Value(400, (Lot(350, 0, 100), Lot(50, 1, 101)))
        opening = f1.plaintext(TOKEN, contact.receiver, bytes([9]) * 32, payment)
        encrypted = notes.encrypt_note(contact.k_enc, contact.k_tag, CHAIN, POOL, 0, opening)
        bob = f1.Output(payment, contact.receiver, opening.rho, encrypted)
        change = output(1, Value(200, (Lot(200, 1, 101),)), 2)
        outputs = (change, bob, output(1, Value(0), 3))
        plan = f1.prepare(alice, TOKEN, inputs, outputs, book, book.root, 99, 2500)
        self.cairo(plan)
        published = [out.encrypted.to_felts() for out in outputs]
        leaves.extend(plan.commitments)
        # Bob returns with just his seed, the public contact, ciphertexts and leaves.
        owner = account(2)
        incoming = kem.detect_contact_record(CHAIN, POOL, owner.receiver,
                                             kem.derive_combined_keypair(owner),
                                             registry.snapshot().contacts[0].words)
        self.assertIsNotNone(incoming)
        tag = notes.note_tag(incoming.k_tag, 0)
        matches = [(i, enc) for i, enc in enumerate(map(notes.EncryptedNote.from_felts, published), 2)
                   if enc.tag == tag]
        self.assertEqual(len(matches), 1)
        position, enc = matches[0]
        pt = notes.decrypt_note(incoming.k_enc, CHAIN, POOL, 0, enc)
        self.assertIsNotNone(pt)
        value = f1.restore(pt, CHAIN, POOL, TOKEN, position, leaves[position], receiver=owner.receiver)
        self.assertEqual(value, payment)
        book.record(1, Status.FLAGGED)
        book.record(0, Status.SEALED)
        kept = output(2, Value(50, (Lot(50, 1, 101),)), 1)
        partial = f1.prepare(owner, TOKEN, (f1.Input(value, pt.rho, position, path(leaves, position)),),
                             (kept, output(2, Value(0), 2), output(2, Value(0), 3)),
                             book, book.root, 150, 2500, recipient=99, withdrawal=350)
        self.cairo(partial)


if __name__ == "__main__":
    unittest.main(verbosity=2)
