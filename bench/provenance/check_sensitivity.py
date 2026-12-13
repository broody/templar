"""Run python3 -I bench/provenance/check_sensitivity.py from the repository root."""
import sys
import unittest
from itertools import combinations, product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import Note, Origin, check, plan_payment
from sensitivity import SEEDS, TRACES, WEEK, crowded_inputs, merge_count, replay, reserve, schedule


class Sensitivity(unittest.TestCase):
    def test_reserve_and_fresh_funding(self):
        events = [(0, 100, 0), (0, 50, 80), (1, -70, None), (6, -80, None)]
        self.assertEqual(reserve(events, 0, 24, [(0, 48)]), 0)
        self.assertEqual(reserve(events, 25, 3), 20)
        self.assertEqual(reserve(events, 25, 3, [(3, 6)]), 20)  # credit at deadline
        self.assertEqual(reserve(events, 25, 3, [(3, 7)]), 100)
        self.assertEqual(reserve(events, 100, 3, [(0, 4)]), 150)

    def test_schedules(self):
        for seed, trace in product(SEEDS, TRACES):
            weeks, income, credits, demand, orders = TRACES[trace]
            events = schedule(trace, seed)
            for week in range(0, 52, weeks):
                period = [v for h, v, _ in events if week * WEEK <= h < (week + weeks) * WEEK]
                self.assertEqual(len(period), credits + orders)
                self.assertEqual(sum(v for v in period if v > 0), income)
                self.assertEqual(sum(-v for v in period if v < 0), demand)
            self.assertEqual(reserve(events, 100, 0), 0)
            self.assertEqual(reserve(events, 100, WEEK), demand)

    def test_merge_bound(self):
        for width, n in product((2, 4, 8), range(1, 200)):
            need = merge_count(n, width)
            self.assertLessEqual(n - need * (width - 1), width)
            if need:
                self.assertGreater(n - (need - 1) * (width - 1), width)

    def test_spare_input_only_with_change(self):
        credits = [(0, 100, 0), (0, 80, 0)]
        self.assertEqual(replay(credits + [(1, -100, None)], "spare")["notes"], 1)
        events = credits + [(1, -99, None)]
        for strategy, count in (("split", 2), ("spare", 1)):
            stats = replay(events, strategy)
            self.assertEqual((stats["proofs"], stats["notes"]), (1, count))

    def test_cap_counts_all_preparation(self):
        events = [(0, 10, 0)] * 8 + [(1, -40, None), (2, -40, None)]
        for strategy, one, proofs in (("split", 0, 4), ("cap2", 1, 5), ("prepare", 2, 6)):
            stats = replay(events, strategy)
            self.assertEqual((stats["ready"], stats["one_send"], stats["proofs"]), (0, one, proofs))
            self.assertEqual(stats["notes"], 0)

    def test_disjoint_origins_by_subset_sums(self):
        # Four distinct lots, two slots on each side. No split can duplicate a label.
        good = total = 0
        for a, b in product(range(2, 100, 4), repeat=2):
            sums = {x + y for x, y in combinations((a, 100 - a, b, 100 - b), 2)}
            choices = sum(100 < q < 200 for q in sums)
            self.assertLessEqual(choices, 2)
            good += choices
            total += 99
        observed = {name: (n, ok) for name, n, ok in crowded_inputs()}
        self.assertEqual(observed["Two each, disjoint"], (total, good))
        self.assertEqual((total, good), (61875, 1152))
        self.assertEqual(observed["Two each, both shared"], (total, total))

    def test_three_outputs_on_disjoint_and_shared_pairs(self):
        book = {h: Origin(0) for h in "ABCD"}
        for right, q in product(("CD", "BC", "AB"), range(101, 200)):
            pair = [Note(lots=(("A", 30), ("B", 70))),
                    Note(lots=((right[0], 62), (right[1], 38)))]
            pay, change = plan_payment(pair, book, day=1, window=None, q=q)
            self.assertEqual(sum(n.total for n in pay), q)
            check(pair, (0, 1), book, day=1, window=None, k=2, slots=3,
                  pay=pay, change=change, mixed_change=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
