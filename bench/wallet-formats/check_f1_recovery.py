"""Restart and rollback exercises using only deterministic test seeds."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'b2s')]
from f1_vectors import CHAIN, POOL, TOKEN, CUTOFF, account, commitment, output, scenarios
from reference import kem, notes, provisional as f1, recovery
from reference.encoding import digest_to_felts as halves, felts_to_digest
from reference.provisional_recovery import Anchor, Balance, IncompleteHistory, Journal, Page


def fixture():
    # Build authorized state independently from a simulated pool. The wallet
    # receives encrypted public events, not the table of owners or openings.
    pool = recovery.SimulatedPool(CHAIN, POOL)
    book = f1.Decisions()
    rows, pages, anchors = [], [], []

    def finish(now):
        height = 100 + len(pages)
        pages.append(Page(height, height - 1, height, tuple(rows)))
        rows.clear()
        anchors.append(Anchor(pool.authenticated_state(height), height, TOKEN, now, book.root))

    contacts = {}
    for payee in (2, 3):
        acct = account(payee)
        entry = kem.derive_combined_keypair(acct).registry_entry(acct.receiver)
        pool.register(payee, *entry.to_felts())
        c = kem.open_contact(account(payee - 1), payee, entry, pool.authenticated_state())
        words = c.record.to_felts()
        rows.append(('contact', pool.publish_contact(words), *words))
        contacts[payee] = c
    finish(CUTOFF - 100)
    plans = scenarios()
    leaves = []

    def publish(who, amount, x=0, y=0, *, deposit=False, via=False):
        pos = len(leaves)
        lots = tuple(f1.Lot(n, origin, CUTOFF) for origin, n in enumerate((x, y)) if n)
        val = f1.Value(amount, lots)
        note = output(who, pos, val, deposit=deposit)
        cm = commitment(note)
        if via:
            c = contacts[who]
            # Reserve two unused counters to model an interrupted sender.
            pt = f1.plaintext(TOKEN, c.receiver, note.rho, val)
            ct = notes.encrypt_note(c.k_enc, c.k_tag, CHAIN, POOL, 2, pt, nonce=bytes([pos]) * 24)
        else:
            ct = note.encrypted
        words = ct.to_felts()
        if deposit:
            rows.append(('admission', pos, CUTOFF))
        # Ordinary pool helpers would derive R0 commitments and two outputs.
        # F1 has its own opening and three leaves. Use only the stream primitives.
        pool._append_note(cm, words)
        leaves.append(cm)
        rows.append(('note', pos, *halves(cm), notes.delivery_digest(words), *words))

    publish(1, 350, 350, deposit=True)
    publish(1, 250, 0, 250, deposit=True)
    finish(CUTOFF - 90)

    def spend(name, dests, now):
        plan = plans[name]
        if plan.root != recovery.compute_merkle_root(leaves):
            raise ValueError('unexpected pre-state')
        for nf in plan.nullifiers:
            rows.append(('spent', pool.authenticated_state().nullifier_count, *halves(nf)))
            pool._spend_nullifier(nf)
        for args, via in dests:
            publish(*args, via=via)
        for _ in range(3 - len(dests)):
            publish(1, 0)
        if tuple(leaves[-3:]) != plan.commitments:
            raise ValueError('unexpected published commitment')
        finish(now)

    spend('payment', [((2, 400, 350, 50), True), ((1, 200, 0, 200), False)], CUTOFF - 60)
    spend('forward', [((3, 100, 75, 25), True), ((2, 300, 275, 25), False)], CUTOFF - 30)
    book.record(1, f1.Status.FLAGGED)
    rows.append(('decision', 1, 1, *halves(book.root)))
    finish(CUTOFF - 1)
    finish(CUTOFF)
    book.record(0, f1.Status.SEALED)
    rows.append(('decision', 0, 2, *halves(book.root)))
    finish(CUTOFF + 1)
    spend('partial-exit', [((2, 25, 0, 25), False)], CUTOFF + 50)
    spend('offline-carry', [((2, 25, 0, 25), False)], CUTOFF + 100)
    return pages, anchors


def cold(pages):
    j = Journal(100, 99)
    for page in pages:
        j.push(page)
    return j


def wallets(view):
    return tuple(view.balance(account(i), counter_limit=16) for i in (1, 2, 3))


FINAL = (Balance(0, 0, 0, 200, (3,), (0, 1)),
         Balance(0, 0, 0, 25, (11,), (2, 6, 8)),
         Balance(75, 0, 0, 25, (5,), ()))


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages, cls.anchors = fixture()

    def test_native_public_replay(self):
        # Consume the saved public replay and the newer profile's rebuilt fields.
        from verify_f1_release import EXPIRY
        path = HERE.parent / 'b2s/pool/src/tests/test_pool_v4/f1_public.txt'
        # The first words hold the statement address, class and four routing facts.
        original = list(map(int, path.read_text().split()))[2 + 4 * 7:]
        modern = []
        scenarios(modern, expiry=EXPIRY)
        for profile, data, expiry in (('1.8', original, 2500), ('1.10', modern, EXPIRY)):
            with self.subTest(profile=profile):
                view = self.read_replay(iter(data), expiry)
                self.assertEqual(wallets(view), FINAL)

    def read_replay(self, words, expiry):
        # No payer keys, precomputed ownership table or private witness enter this parser.

        def take(n):
            return tuple(next(words) for _ in range(n))

        def digest():
            return felts_to_digest(take(2))

        pool = recovery.SimulatedPool(CHAIN, POOL)
        book = f1.Decisions()
        rows = []

        def publish(cm):
            ciphertext = take(10)
            pos = pool._append_note(cm, ciphertext)
            rows.append(('note', pos, *halves(cm), notes.delivery_digest(ciphertext), *ciphertext))

        for origin, amount in enumerate((350, 250)):
            rows.append(('admission', origin, CUTOFF))
            value = f1.Value(amount, (f1.Lot(amount, origin, CUTOFF),))
            publish(value.commitment(CHAIN, POOL, TOKEN, digest()))
        for step in range(4):
            if step == 2:
                for origin, status in ((1, f1.Status.FLAGGED), (0, f1.Status.SEALED)):
                    book.record(origin, status)
                    rows.append(('decision', origin, status.value, *halves(book.root)))
            self.assertEqual(digest(), pool.authenticated_state().merkle_root)
            self.assertEqual(digest(), f1.ZERO if step == 3 else book.root)
            through, end = take(2)
            self.assertEqual(end, expiry)
            self.assertGreaterEqual(through, CUTOFF + 1 if step >= 2 else CUTOFF - 3600)
            for _ in range(2):
                nf = digest()
                rows.append(('spent', pool.authenticated_state().nullifier_count, *halves(nf)))
                pool._spend_nullifier(nf)
            self.assertEqual(next(words), 3)
            for _ in range(3):
                self.assertEqual(next(words), 2)
                cm = digest()
                self.assertEqual(next(words), 10)
                publish(cm)
            self.assertEqual(take(2), (67, 275) if step == 2 else (0, 0))
        self.assertIsNone(next(words, None))
        anchor = Anchor(pool.authenticated_state(100), 100, TOKEN, CUTOFF + 1, book.root)
        return cold([Page(100, 99, 100, tuple(rows))]).verify(anchor)

    def test_every_restart_and_checkpoint(self):
        # Expected totals are independent of the scanner.
        totals = [(0, 0, 0, 0), (0, 600, 0, 0), (0, 600, 0, 0), (0, 600, 0, 0),
                  (0, 350, 0, 250), (0, 0, 350, 250), (350, 0, 0, 250),
                  (75, 0, 0, 250), (75, 0, 0, 250)]
        j = cold([])
        for idx, (page, anchor) in enumerate(zip(self.pages, self.anchors, strict=True)):
            j = Journal.resume(j.checkpoint())
            j.push(page)
            recovered = j.verify(anchor)
            self.assertEqual(recovered, cold(self.pages[:idx + 1]).verify(anchor))
            result = wallets(recovered)
            self.assertEqual(tuple(sum(getattr(b, attr) for b in result)
                                   for attr in ('final', 'pending', 'overdue', 'flagged')), totals[idx])
            if idx == 2:
                self.assertEqual(result[1], Balance(0, 400, 0, 0, (2,), ()))
            if idx == 5:
                self.assertEqual(result[1], Balance(0, 0, 275, 25, (6,), (2,)))
        self.assertEqual(result, FINAL)
        self.assertEqual(wallets(Journal.resume(j.checkpoint()).verify(self.anchors[-1])), result)

    def test_replace_unfinalized_suffix(self):
        j = cold(self.pages)
        j.rollback(102, 102)
        # On an alternate branch the forwarding and withdrawal never occurred.
        j.push(Page(103, 102, 777, ()))
        old = self.anchors[2]
        other = replace(old, auth=replace(old.auth, block_number=103), block=777, timestamp=CUTOFF)
        self.assertEqual(wallets(j.verify(other))[1], Balance(0, 0, 400, 0, (2,), ()))
        with self.assertRaises(IncompleteHistory):
            j.verify(self.anchors[3])
        j = Journal.resume(j.checkpoint())
        j.rollback(102, 102)
        for page in self.pages[3:]:
            j.push(page)
        self.assertEqual(j.checkpoint(), cold(self.pages).checkpoint())
        self.assertEqual(wallets(j.verify(self.anchors[-1]))[1].spent, (2, 6, 8))

    def test_incomplete_streams(self):
        anchor = self.anchors[-1]
        for i in range(len(self.pages)):
            with self.assertRaises(IncompleteHistory):
                cold(self.pages[:i]).verify(anchor)
        for field in ('contact', 'note', 'nullifier', 'asset', 'open_funded'):
            name = field + '_accumulator'
            wrong = replace(anchor.auth, **{name: getattr(anchor.auth, name) + 1})
            with self.assertRaises(IncompleteHistory):
                cold(self.pages).verify(replace(anchor, auth=wrong))
        for idx in (0, 1, 2, 4, 6, 8):
            pages = self.pages.copy()
            pages[idx] = replace(pages[idx], rows=pages[idx].rows[:-1])
            with self.assertRaises(IncompleteHistory):
                cold(pages).verify(anchor)

    def test_context_and_cutoff(self):
        anchor = self.anchors[-1]
        with self.assertRaises(IncompleteHistory):
            cold(self.pages).verify(replace(anchor, decision_root=f1.Decisions().root))
        with self.assertRaises(IncompleteHistory):
            cold(self.pages).verify(replace(anchor, auth=replace(anchor.auth, merkle_root=bytes(32))))
        pages = self.pages.copy()
        pages[1] = replace(pages[1], rows=(('admission', 0, CUTOFF + 1), *pages[1].rows[1:]))
        with self.assertRaises(IncompleteHistory):
            cold(pages).verify(anchor).balance(account(1), counter_limit=16)
        with self.assertRaises(IncompleteHistory):
            cold(pages).verify(anchor).balance(account(3), counter_limit=16)


if __name__ == '__main__':
    unittest.main()
