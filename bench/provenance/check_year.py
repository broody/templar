"""Small independent checks on the yearly replay. Run python3 -I bench/provenance/check_year.py."""
import csv
import sys
import unittest
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import Note, Origin, check
from year import TRACES, Policy, Wallet, allocate, policies, simulate, timeline


def feasible(left, right, k, slots):
    """Enumerate all integer partitions. X and Y are held and stay with the owner."""
    totals = [left.mature + right.mature, 0, 0, 0, 0]
    for h, n in left.lots + right.lots:
        totals[1 + "ABXY".index(h)] += n

    def needed(amounts):
        lots = sum(v > 0 for v in amounts[1:])
        return max(int(amounts[0] > 0), (lots + k - 1) // k)

    possible = set()
    for m, a, b in product(*(range(v + 1) for v in totals[:3])):
        pay = [m, a, b, 0, 0]
        change = [v - p for v, p in zip(totals, pay)]
        if sum(pay) and needed(pay) + needed(change) <= slots:
            possible.add(sum(pay))
    return possible


class Replay(unittest.TestCase):
    def test_selected_pair_against_enumeration(self):
        # Include overlapping labels, free, held and final money in the same note.
        book = {h: Origin(0, flag=1 if h in "XY" else None) for h in "ABXY"}
        for k, slots in product((1, 2), (2, 3)):
            policy = Policy("transfer", 7, k, slots)
            pool = []
            for m, a, b, x, y in product(range(2), range(3), range(3), range(2), range(2)):
                lots = tuple((h, v) for h, v in zip("ABXY", (a, b, x, y)) if v)
                if (m or lots) and len(lots) <= k:
                    pool.append(Note(m, lots))
            for pair in product(pool, repeat=2):
                allowed = feasible(*pair, k, slots)
                free = sum(n.mature + sum(v for h, v in n.lots if h in "AB") for n in pair)
                for q in range(1, free + 1):
                    plan = allocate(pair, book, 2, policy, q)
                    self.assertEqual(plan is not None, q in allowed, (policy, pair, q))
                    if plan is not None:
                        pay, change = plan
                        self.assertEqual(sum(n.total for n in pay), q)
                        check(pair, (0, 1), book, day=2, window=7, k=k, slots=slots,
                              pay=pay, change=change, mixed_change=True)

    def test_two_outputs_can_require_two_sends(self):
        book = {h: Origin(0) for h in "ABCD"}
        for slots, sends in ((2, 2), (3, 1)):
            wallet = Wallet(Policy("transfer", None, 2, slots), book)
            wallet.credit(Note(lots=(("A", 50), ("B", 50))))
            wallet.credit(Note(lots=(("C", 50), ("D", 50))))
            self.assertEqual(wallet.pay(155, 1, True), (sends, False))
            self.assertEqual(sum(n.total for n in wallet.notes), 45)
            self.assertEqual(sum(n.total for n in wallet.paid), 155)

    def test_outage_and_missing_seal(self):
        # Cutoff falls in an outage. A prior seal remains usable. C never finalizes.
        book = {"A": timeline(54, 1, 7, True), "B": timeline(50, 2, 7, True),
                "C": timeline(50, 211, 7, True)}
        wallet = Wallet(Policy("transfer", 7, 2, 3), book)
        for h in book:
            wallet.credit(Note(lots=((h, 10),)))
        self.assertEqual(wallet.pay(11, 61, False), (0, False))
        self.assertEqual(len(wallet.notes), 3)
        self.assertFalse(wallet.paid)
        self.assertEqual(wallet.pay(10, 61, False), (1, True))
        self.assertEqual(wallet.pay(10, 63, True), (1, True))
        self.assertEqual(wallet.pay(1, 364, True), (0, False))
        self.assertEqual(wallet.notes, [Note(lots=(("C", 10),))])

    def test_admission_and_hold(self):
        entry = simulate("consumer", Policy("entry", 1, 0, 2), False, False)
        self.assertEqual((entry["on_time_one"], entry["merges"]), (365, 0))
        self.assertEqual(entry["paid"], 52 * 650 + 70)
        hold = simulate("consumer", Policy("hold", 7, 0, 2), False, False)
        self.assertEqual(hold["missed"], 5)  # day 5 and 6 can retry on day 7
        self.assertEqual(hold["unissued"], 700)
        self.assertEqual(hold["provisional_paid"], 0)

    def test_late_flags_across_holders(self):
        policy = Policy("transfer", None, 2, 3)
        row = simulate("consumer", policy, True, True)
        self.assertEqual(row["flagged"], 700)
        self.assertEqual(row["held"] + row["held_by_payees"], row["flagged"])
        self.assertEqual(row["provisional_paid"], row["paid"])
        self.assertEqual(row["final"], 0)
        self.assertEqual(row["on_time"], 365 - 6)
        self.assertEqual(row["retries"], 9)
        self.assertEqual(row["history_bytes"], 310 * (53 + 3 * (row["sends"] + row["merges"])))

    def test_published_comparisons(self):
        rows = {}
        with Path(__file__).with_name("year.csv").open(newline="") as stream:
            for record in csv.DictReader(stream):
                row = {k: int(v) if v.isdigit() else v for k, v in record.items()}
                key = tuple(row[k] for k in ("trace", "stress", "mode", "days", "k", "slots", "daily"))
                self.assertNotIn(key, rows)
                rows[key] = row
                self.assertEqual(row["orders"], row["one"] + row["multi"] + row["missed"] + row["queued"])
                self.assertEqual(row["inflow"], sum(row[k] for k in
                                 ("paid", "final", "provisional", "held", "unissued")))
                self.assertLessEqual(row["held_by_payees"], row["provisional_paid"])
                if row["days"] == "forever":
                    self.assertEqual(row["held"] + row["held_by_payees"], row["flagged"])

        def proofs(r):
            return r["merges"] + r["sends"]

        self.assertEqual(len(rows), len(TRACES) * len(list(policies())) * 4)
        daily_costs = []
        for key, row in rows.items():
            if not key[-1]:
                daily_costs.append(proofs(rows[key[:-1] + (1,)]) - proofs(row))
        self.assertGreaterEqual(min(daily_costs), 0)
        self.assertEqual(sum(delta > 0 for delta in daily_costs), 180)
        for k, saved, smaller in ((1, 36, 8), (2, 14, 0)):
            pairs = [(r, rows[key[:-2] + (3, key[-1])]) for key, r in rows.items()
                     if r["k"] == k and r["slots"] == 2]
            self.assertEqual(len(pairs), 80)
            self.assertEqual(sum(proofs(b) < proofs(a) for a, b in pairs), saved)
            self.assertEqual(sum(b["history_bytes"] < a["history_bytes"] for a, b in pairs), smaller)


if __name__ == "__main__":
    unittest.main(verbosity=2)
