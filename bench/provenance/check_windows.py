"""Run python3 -I bench/provenance/check_windows.py from the repository root."""
import sys
import unittest
from itertools import combinations_with_replacement, product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import Note, Origin, check, partition
from sensitivity import TRACES, reserve, schedule
from windows import Admission, FINAL, HOURS, Invoice, final_reserve, plan


def exhaustive(credits, orders, review):
    """Match individual units directly, including the choice to use reserves."""
    def solve(available, remaining):
        if not remaining:
            return 0, 0
        hour, amount, budget, terms = remaining[0]
        choices = []
        # None denotes another unit from the opening balance.
        for i, credit in enumerate((*available, None)):
            early = 0
            if credit is not None:
                if credit > hour:
                    continue
                left = credit + review - hour
                if left > 0:
                    if left > terms.remaining or budget == 0:
                        continue
                    early = 1
            rest = remaining[1:]
            if amount > 1:
                rest = [(hour, amount - 1, budget - early, terms)] + rest
            opening, provisional = solve(available[:i] + available[i + 1:], rest)
            choices.append((opening + int(credit is None), provisional + early))
        return min(choices)

    return solve(credits, [(h, v, v * t.percent // 100, t) for h, v, t in orders])


class Liquidity(unittest.TestCase):
    def test_independent_unit_matching(self):
        policies = (FINAL, Invoice(1, 50), Invoice(1, 100), Invoice(3, 100))
        times = tuple(combinations_with_replacement(range(4), 2))
        for credits, hours, a, b, review in product(times, times, policies, policies, (1, 3)):
            orders = [(hours[0], 2, a), (hours[1], 1, b)]
            events = sorted([(h, 1, 0) for h in credits] + [(h, -v, None) for h, v, _ in orders])
            self.assertEqual(plan(events, review, [a, b]), exhaustive(credits, orders, review),
                             (credits, orders, review))

    def test_competing_invoices(self):
        # Spending the final balance first on the flexible order would miss the strict one.
        events = [(0, 100, 0), (24, 100, 0), (25, -100, None), (26, -100, None)]
        self.assertEqual(plan(events, 24, [FINAL, FINAL]), (100, 0))
        self.assertEqual(plan(events, 24, [Invoice(24, 100), FINAL]), (0, 100))
        self.assertEqual(plan(events, 24, [Invoice(24, 25), FINAL]), (75, 25))

    def test_remaining_hours_and_rounding(self):
        events = [(0, 99, 0), (144, -99, None)]
        self.assertEqual(plan(events, 168, [Invoice(24, 25)]), (75, 24))
        self.assertEqual(plan(events, 168, [Invoice(23, 100)]), (99, 0))
        self.assertEqual(plan(events, 168, [Invoice(240, 100)]), (0, 99))
        self.assertEqual(plan(events, 144, [FINAL]), (0, 0))

    def test_controls(self):
        for trace, review in product(TRACES, HOURS):
            events = schedule(trace, 9)
            count = sum(v < 0 for _, v, _ in events)
            final = reserve(events, 100, review)
            self.assertEqual(plan(events, review, [FINAL] * count), (final, 0))
            self.assertEqual(final_reserve(events, review, 1), final)
            self.assertGreaterEqual(final_reserve(events, review, 24), final)
            partial = plan(events, review, [Invoice(24, 100)] * count)
            self.assertEqual(partial[0], reserve(events, 100, max(0, review - 24)))
            self.assertEqual(plan(events, review, [Invoice(review, 100)] * count)[0], 0)

    def test_publication_rounds_up(self):
        events = [(0, 10, 0), (1, 20, 0), (6, -30, None)]
        self.assertEqual(final_reserve(events, 5, 6), 0)
        self.assertEqual(final_reserve(events, 6, 6), 20)
        self.assertEqual(final_reserve(events, 6, 24), 30)


class Policy(unittest.TestCase):
    def test_overlapping_versions_and_exit(self):
        book = {"A": Admission(Origin(0, flag=168), 168),
                "B": Admission(Origin(12, flag=37), 24)}
        mixed = Note(lots=(("A", 60), ("B", 40)))
        left = Note(lots=(("A", 60),))
        for current in HOURS:
            self.assertEqual(partition([mixed], book, 36, current), (40, {"A": 60}, {}))
            check([mixed], (0,), book, day=36, window=current, k=2, exit_amount=40,
                  change=(left,), mixed_change=True)
            with self.assertRaises(ValueError):
                check([mixed], (0,), book, day=36, window=current, k=2, exit_amount=100)
            self.assertEqual(partition([mixed], book, 168, current), (40, {}, {"A": 60}))

    def test_transfer_neither_restarts_nor_shortens(self):
        book = {"A": Admission(Origin(0), 72)}
        note = Note(lots=(("A", 17),))
        for hour in (5, 23, 71):
            check([note], (0,), book, day=hour, window=24, k=2, pay=(note,))
            with self.assertRaises(ValueError):
                check([note], (0,), book, day=hour, window=24, k=2, pay=(Note(17),))
        check([note], (0,), book, day=72, window=168, k=2, pay=(Note(17),))

    def test_cutoff_and_outage(self):
        for review, offset in product(HOURS, (-1, 0, 1)):
            a = Admission(Origin(1, flag=1 + review + offset, seal_delay=6), review)
            self.assertEqual(a.cutoff, 1 + review)
            self.assertEqual(a.status(a.cutoff, 24), "unknown")
            self.assertEqual(a.status(a.cutoff + 5, 24), "unknown")
            self.assertEqual(a.status(a.cutoff + 6, 24, live=False),
                             "blocked" if offset <= 0 else "mature")
        book = {"A": Admission(Origin(0, seal_delay=None), 24)}
        funds = Note(12, (("A", 18),))
        for hour in (10, 24, 9999):
            self.assertEqual(partition([funds], book, hour, 1, live=False), (12, {}, {"A": 18}))
        self.assertEqual(partition([funds], book, 9999, 1), (12, {}, {"A": 18}))

    def test_erasure_hides_review_length_in_final_balance(self):
        for review in (24, 168):
            book = {"A": Admission(Origin(0), review)}
            check([Note(lots=(("A", 7),))], (0,), book, day=200, window=168, k=2,
                  pay=(Note(7),))
        # Neither the final note nor its partition retains the historical duration.
        self.assertEqual(partition([Note(7)], {}, 201, 168), (7, {}, {}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
