"""Accounting and allocation checks. Run with python3 -I bench/provenance/check.py."""
import sys
import unittest
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import MAX, Note, Origin, can_pay_two, check, partition, plan_payment


def note(m=0, **lots):
    return Note(m, tuple(sorted(lots.items())))


class Accounting(unittest.TestCase):
    def setUp(self):
        self.book = {"A": Origin(0), "B": Origin(1, flag=6)}
        self.deposit = (note(A=350), note(B=250))
        self.merged = note(A=350, B=250)

    def test_merge_split_then_flag(self):
        check(self.deposit, (0, 1), self.book, day=2, window=7, k=2, change=(self.merged,))
        # Two legal allocations send 400. They give very different exposure.
        for b in (50, 250):
            paid = note(A=400-b, B=b)
            change = note(B=200) if b == 50 else note(A=200)
            check([self.merged], (0,), self.book, day=3, window=7, k=2,
                  pay=(paid,), change=(change,))
            for day in (6, 8, 100):
                left = partition([paid], self.book, day, 7)[2]["B"]
                right = partition([change], self.book, day, 7)[2]["B"]
                self.assertEqual((left, right), (b, 250-b))

    def test_separate_and_exit(self):
        # The current owner keeps all restricted B. A has a positive final decision.
        check([self.merged], (0,), self.book, day=9, window=7, k=2,
              carry=(note(B=250),), exit_amount=350)
        for args in (dict(exit_amount=600), dict(pay=(note(B=250),), exit_amount=350),
                     dict(exit_amount=351, carry=(note(B=249),)),
                     dict(exit_amount=349, carry=(note(B=250),))):
            with self.assertRaises(ValueError):
                check([self.merged], (0,), self.book, day=9, window=7, k=2, **args)

    def test_finality(self):
        for flag, result in [(6, "blocked"), (7, "blocked"), (8, "mature"), (None, "mature")]:
            origin = Origin(0, flag=flag, seal_delay=2)
            self.assertEqual(origin.status(7, 7), "unknown")
            self.assertEqual(origin.status(9, 7), result)
            self.assertEqual(origin.status(300, 7), result)
        self.assertEqual(Origin(0, seal_delay=None).status(100, 7), "unknown")
        self.assertEqual(Origin(0, flag=8).status(100, None), "blocked")
        check([self.merged], (0,), {"A": Origin(0), "B": Origin(1, flag=9)},
              day=10, window=7, k=2, pay=(note(600),))

    def test_offline_wallet_and_stale_plan(self):
        before = dict(pay=(self.merged,))
        check([self.merged], (0,), self.book, day=5, window=7, k=2, **before)
        with self.assertRaises(ValueError):
            check([self.merged], (0,), self.book, day=6, window=7, k=2, **before)
        check([note(50, A=30)], (0,), self.book, day=4, window=7, k=2, live=False,
              pay=(note(50),), carry=(note(A=30),))
        check([note(50)], (0,), {}, day=4, window=7, k=2, live=False, exit_amount=50)
        with self.assertRaises(ValueError):
            check([self.merged], (0,), {}, day=30, window=7, k=2, exit_amount=600)

    def test_preserve_label_and_maturity(self):
        check([note(A=20), note(A=30)], (0, 1), self.book,
              day=1, window=7, k=1, pay=(note(A=50),))
        for args in (dict(pay=(note(A=600),)), dict(exit_amount=600),
                     dict(pay=(note(600),)), dict(pay=(note(A=349, B=251),))):
            with self.assertRaises(ValueError):
                check(self.deposit, (0, 1), self.book, day=3, window=7, k=2, **args)
        with self.assertRaises(ValueError):
            check(self.deposit, (0, 0), self.book, day=3, window=7, k=2, pay=(note(A=700),))

    def test_restricted_separation_can_require_extra_output(self):
        wallet = [note(A=2, B=4), note(C=6, D=8)]
        book = {o: Origin(0) for o in "ABC"}
        book["D"] = Origin(0, flag=1)
        # 11 needs both inputs. Any two active labels cover at most 10.
        # Two recipient notes, one change and one separate carry are necessary.
        payment = (note(A=2, B=4), note(C=5))
        plan = dict(day=3, window=7, k=2, pay=payment,
                    change=(note(C=1),), carry=(note(D=8),))
        with self.assertRaises(ValueError):
            check(wallet, (0, 1), book, **plan)
        check(wallet, (0, 1), book, slots=4, **plan)
        # Separate the affected input alone before paying.
        check(wallet, (1,), book, day=3, window=7, k=2, slots=2,
              change=(note(C=6),), carry=(note(D=8),))
        check([wallet[0], note(C=6)], (0, 1), book, day=3, window=7, k=2,
              slots=3, pay=payment, change=(note(C=1),))
        # If change is owner-bound, C and D can share the last slot.
        pay, change = plan_payment(wallet, book, day=3, window=7, q=11)
        self.assertEqual((pay, change), (payment, (note(C=1, D=8),)))
        check(wallet, (0, 1), book, day=3, window=7, k=2, mixed_change=True,
              pay=pay, change=change)
        with self.assertRaises(ValueError):
            check(wallet, (0, 1), book, day=3, window=7, k=2, mixed_change=True,
                  pay=change, change=pay)
        with self.assertRaises(ValueError):
            check(wallet, (0, 1), book, day=3, window=7, k=2, mixed_change=True,
                  pay=pay, change=(note(C=1, D=7),))
        with self.assertRaises(ValueError):
            plan_payment(wallet, book, day=3, window=7, q=13)

    def test_owner_change_boundaries(self):
        book = {"A": Origin(0), "B": Origin(0, flag=1), "C": Origin(0)}
        for wallet, q, day, live in [
            ([note(A=1, B=MAX-1), note(B=MAX-1, C=1)], 2, 1, True),
            ([note(A=1, B=MAX-1), note(B=MAX-1, C=1)], MAX, 0, True),
            ([note(4, A=2, B=1), note(3, C=1)], 7, 3, False),
            ([note(4, A=2, B=1), note(3, C=1)], 10, 7, False),
            ([note(1, B=MAX-1)], 1, 1, True),
        ]:
            pay, change = plan_payment(wallet, book, day=day, window=7, q=q, live=live)
            self.assertEqual(sum(n.total for n in pay), q)
            check(wallet, tuple(range(len(wallet))), book, day=day, window=7,
                  k=2, pay=pay, change=change, mixed_change=True, live=live)
        with self.assertRaises(ValueError):
            plan_payment([note(MAX), note(MAX)], book, day=0, window=7, q=MAX+1)

    def test_indefinite_and_delayed_hold(self):
        wallet = (note(A=350, B=50), note(B=200, C=100))
        book = {**self.book, "C": Origin(0)}
        for day in (6, 1000):
            pay, change = plan_payment(wallet, book, day=day, window=None, q=400)
            self.assertEqual(pay, (note(A=350, C=50),))
            self.assertEqual(change, (note(B=50), note(B=200, C=50)))
            check(wallet, (0, 1), book, day=day, window=None, k=2, mixed_change=True,
                  pay=pay, change=change)
            with self.assertRaises(ValueError):
                check(wallet, (0, 1), book, day=day, window=None, k=2, mixed_change=True,
                      pay=(note(400),), change=change)

    def test_bounds(self):
        for m, lots in [(0, ()), (-1, ()), (MAX, (("A", 1),)), (0, (("A", True),)),
                        (1, (("A", 0),)), (1, (("A", 1), ("A", 2))),
                        (1, [("A", 1)]), (1, (["A", 1],))]:
            with self.assertRaises(ValueError):
                Note(m, lots)
        with self.assertRaises(ValueError):
            check([self.merged], (0,), self.book, day=3, window=7, k=1, pay=(self.merged,))
        self.assertFalse(can_pay_two([note(MAX), note(MAX)], 1, MAX+1))
        self.assertTrue(can_pay_two([note(MAX), note(MAX)], 1, 2*MAX))
        self.assertEqual(partition(iter([note(7)]), {}, 0, 1)[0], 7)
        for q in (True, 0.5):
            with self.assertRaises(ValueError):
                can_pay_two([note(1)], 1, q)
        for args in (dict(k=True), dict(k=1, live="False"), dict(k=1, slots=1.5)):
            with self.assertRaises(ValueError):
                check([note(1)], (0,), {}, day=0, window=7, exit_amount=1, **args)


def brute_force(pair, k):
    """Enumerate every integer split. Count outputs by packing each party separately."""
    amounts = {}
    for n in pair:
        for label, amount in n.lots:
            amounts[label] = amounts.get(label, 0) + amount
    lots = list(amounts.values())
    mature = sum(n.mature for n in pair)
    total = sum(n.total for n in pair)
    # Any q up to the larger input can use just one note.
    two = set(range(1, max(n.total for n in pair) + 1))
    three = set()
    for parts in product(*(range(v + 1) for v in lots)):
        n_pay = sum(x > 0 for x in parts)
        n_keep = sum(x < v for x, v in zip(parts, lots))
        for m_pay in range(mature + 1):
            q = sum(parts) + m_pay
            if q == 0:
                continue
            slots = max(1, (n_pay + k - 1) // k)
            slots += max(int(q < total), (n_keep + k - 1) // k)
            if slots <= 2:
                two.add(q)
            if slots <= 3:
                three.add(q)
    return two, three


class Packing(unittest.TestCase):
    def test_owner_change_payment_range(self):
        # Negative entries below denote held lots. The wallet stores positive values.
        def cases(prefix):
            for a, b, m in product(range(-2, 3), range(-2, 3), range(2)):
                if not (a or b or m):
                    continue
                lots = {prefix + str(i): v for i, v in enumerate([a, b]) if v}
                book = {o: Origin(0, flag=0 if v < 0 else None) for o, v in lots.items()}
                available = m + max(0, a) + max(0, b)
                yield note(m, **{o: abs(v) for o, v in lots.items()}), book, available

        pairs = payments = 0
        for (x, bx, ax), (y, by, ay) in product(cases("X"), cases("Y")):
            pair = (x, y)
            book = bx | by
            pairs += 1
            for q in range(1, ax + ay + 1):
                pay, change = plan_payment(pair, book, day=1, window=7, q=q)
                self.assertEqual(sum(n.total for n in pay), q)
                check(pair, (0, 1), book, day=1, window=7, k=2, slots=3,
                      mixed_change=True, pay=pay, change=change)
                payments += 1
        print(f"Owner change: {pairs} ordered pairs, {payments} payable amounts")

    def test_against_all_integer_allocations(self):
        pairs = payments = 0
        for k in (1, 2, 3, 4):
            def inputs(prefix):
                # Empty, one or two units per slot and zero or one mature unit.
                for amounts in product(range(3), repeat=k):
                    lots = tuple((f"{prefix}{i}", v) for i, v in enumerate(amounts) if v)
                    for m in (0, 1):
                        if lots or m:
                            yield Note(m, lots)

            # Drop equivalent permutations within each note.
            left = { (x.mature, tuple(sorted(v for _, v in x.lots))): x for x in inputs("A") }
            right = { (x.mature, tuple(sorted(v for _, v in x.lots))): x for x in inputs("B") }
            for pair in product(left.values(), right.values()):
                all_q = set(range(1, sum(n.total for n in pair) + 1))
                two, three = brute_force(pair, k)
                self.assertEqual(three, all_q, pair)
                self.assertEqual(two, {q for q in all_q if can_pay_two(pair, k, q)}, pair)
                pairs += 1
                payments += len(all_q)
        print(f"Distinct-label fixtures: {pairs} ordered pairs, {payments} payment amounts")

    def test_overlap_and_skew(self):
        for pair in [(note(A=3, B=4), note(A=1, C=5)), (note(A=2, D=8), note(B=4, C=6))]:
            two, _ = brute_force(pair, 2)
            self.assertEqual(two, {q for q in range(1, 21) if can_pay_two(pair, 2, q)})
        self.assertEqual(two, set(range(1, 11)) | {12, 14, 20})


if __name__ == "__main__":
    unittest.main()
