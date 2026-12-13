"""Accounting and closed-form checks on the illustrative hourly review queue."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from reviewer_backlog import CAP, DAY, END, HOUR, INTERVAL, OFFER, START, report, simulate


class Queue(unittest.TestCase):
    def test_strict_cutoff_and_hourly_batch(self):
        for days in (1, 3, 7):
            r = simulate(days, 0, 0, 4)
            self.assertEqual(r.admitted, r.offered)
            self.assertEqual(r.peak_overdue, 0)
            # Strictly after the deadline, then wait up to one more hourly tick.
            self.assertEqual(r.peak_unresolved, OFFER * (days * DAY + HOUR) // INTERVAL)

    def test_no_service_after_outage(self):
        for days in (1, 3, 7):
            r = simulate(days, 0, 72, 0)
            self.assertEqual(r.peak_unresolved, CAP)
            self.assertEqual(r.last_overdue, CAP)
            self.assertIsNone(r.hours_to_empty_due_queue)
            self.assertEqual(r.admitted - r.sealed, CAP)

    def test_outage_and_return(self):
        for days in (1, 3):
            r = simulate(days, 0, 72, 4)
            self.assertEqual(r.last_overdue, 72 * 4 * OFFER)
            self.assertIsNone(r.hours_to_empty_due_queue)
            fast = simulate(days, 0, 72, 8)
            self.assertEqual(fast.last_overdue, 0)
            self.assertEqual(fast.hours_to_empty_due_queue, 71)  # 72 batches, first at restart

    def test_saturation(self):
        r = simulate(7, 0, 72, 8)
        self.assertEqual(r.rejected_during, 640)
        self.assertEqual(r.first_blocked_minutes_into_outage, 56 * HOUR)
        r = simulate(7, CAP // 4, 72, 8)
        self.assertEqual(r.first_blocked_minutes_into_outage, 0)
        self.assertEqual(r.rejected_during, 72 * HOUR // INTERVAL * OFFER)
        self.assertEqual(r.peak_unresolved, CAP)

    def test_grid(self):
        grid = report()['results']
        self.assertEqual(len(grid), 30)
        for r in grid:
            self.assertEqual(r['offered'], END // INTERVAL * OFFER)
            self.assertLessEqual(r['peak_unresolved'], CAP)
            self.assertEqual(r['offered'] - r['admitted'],
                             r['rejected_before'] + r['rejected_during'] + r['rejected_after'])
            self.assertLessEqual(r['rejected_during'], r['outage_hours'] * HOUR // INTERVAL * OFFER)
            self.assertLessEqual(r['rejected_before'], START // INTERVAL * OFFER)


if __name__ == '__main__':
    unittest.main()
