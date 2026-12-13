"""Run python3 -I bench/provenance/check_spigot.py from the repository root."""
import sys
import unittest
from itertools import product
from pathlib import Path
from random import Random

sys.path.insert(0, str(Path(__file__).resolve().parent))
from spigot import DAY, HOUR, LIMITS, Limit, Spigot, run


class AdmissionTests(unittest.TestCase):
    def test_stricter_check_on_crossing_request(self):
        gate = Spigot()
        self.assertEqual(gate.admit(0, 575), ("ordinary", 1))
        self.assertEqual(gate.admit(0, 100), ("needs approval", None))
        self.assertFalse(gate.tight)
        self.assertEqual(gate.admit(0, 25), ("ordinary", 2))
        self.assertEqual(gate.admit(0, 1), ("needs approval", None))
        self.assertEqual(gate.admit(0, 400, enhanced=True), ("enhanced", 3))
        self.assertEqual(gate.admit(0, 1, enhanced=True), ("flow cap", None))
        self.assertEqual(gate.unresolved, 1000)

    def test_rolling_and_reset_thresholds(self):
        gate = Spigot()
        gate.admit(59, 200)
        gate.admit(60, 500, enhanced=True)
        self.assertEqual(gate.admit(61, 301, enhanced=True)[0], "flow cap")
        # At 119 minutes only the second deposit remains in the hour.
        # 500 is below the ordinary ceiling but exceeds the reset level of 450.
        self.assertEqual(gate.admit(119, 1)[0], "needs approval")
        self.assertEqual(gate.admit(120, 1)[0], "ordinary")

    def test_unsettled_budget_and_resolution(self):
        gate = Spigot(outstanding=500)
        _, key = gate.admit(0, 500)
        self.assertEqual(gate.admit(8 * DAY, 1, enhanced=True), ("open cap", None))
        gate.resolve(key)
        with self.assertRaises(KeyError):
            gate.resolve(key)
        self.assertEqual(gate.admit(8 * DAY, 1), ("ordinary", 2))
        self.assertEqual(gate.unresolved, 1)

    def test_resolution_cannot_restore_flow_capacity(self):
        gate = Spigot()
        _, key = gate.admit(0, 1000, enhanced=True)
        gate.resolve(key)
        self.assertEqual(gate.admit(0, 1, enhanced=True)[0], "flow cap")
        self.assertEqual(gate.admit(HOUR, 1)[0], "ordinary")

    def test_incident_and_pause(self):
        gate = Spigot()
        self.assertEqual(gate.admit(0, 1, incident=True)[0], "needs approval")
        self.assertEqual(gate.admit(0, 1, enhanced=True, incident=True)[0], "enhanced")
        self.assertEqual(gate.admit(1, 200, enhanced=True, paused=True)[0], "paused")
        self.assertEqual(gate.used, [1, 1])

    def test_all_ordered_splits(self):
        # Each of 11 gaps in 12 units can start a new deposit.
        for cuts in product((False, True), repeat=11):
            ends = [0, *(i for i, cut in enumerate(cuts, start=1) if cut), 12]
            amounts = [end - start for start, end in zip(ends, ends[1:])]
            args = dict(limits=(Limit(HOUR, 6, 10),))
            result = run([(0, i, v) for i, v in enumerate(amounts)], **args)
            self.assertEqual(result, run([(0, 0, v) for v in amounts], **args))
            totals, peak = result
            self.assertLessEqual(totals["ordinary"], 6)
            self.assertLessEqual(totals["ordinary"] + totals["enhanced"], 10)
            self.assertEqual(sum(totals.values()), 12)
            self.assertLessEqual(peak, 10)

    def test_rolling_bounds_against_history(self):
        rng = Random(23)
        gate = Spigot(outstanding=50000)
        admitted = []
        now = 0
        for _ in range(1200):
            now += rng.randrange(12)
            amount = rng.randrange(1, 240)
            status, key = gate.admit(now, amount, enhanced=bool(rng.randrange(2)))
            if key is not None:
                admitted.append((now, amount, status))
            for limit, used in zip(LIMITS, gate.used):
                recent = [(v, s) for t, v, s in admitted if now - limit.minutes < t <= now]
                self.assertEqual(sum(v for v, _ in recent), used)
                self.assertLessEqual(used, limit.hard)
                self.assertLessEqual(sum(v for v, s in recent if s == "ordinary"), limit.ordinary)

    def test_duration_and_missing_seals(self):
        steady = [(i * HOUR, i, 200) for i in range(8 * 24)]
        for days, refused, peak in [(1, 0, 4800), (3, 11400, 9000), (7, 24600, 9000),
                                    (None, 29400, 9000)]:
            amounts, measured = run(steady, review=days * DAY if days else None)
            self.assertEqual((amounts["open cap"], measured), (refused, peak))
            self.assertEqual(sum(amounts.values()), 38400)
        self.assertEqual(run(steady, limits=LIMITS[:1])[0]["ordinary"], 38400)
        self.assertEqual(run(steady)[0]["ordinary"], 3600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
