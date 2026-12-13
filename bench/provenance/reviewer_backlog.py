"""Illustrative F1 review queue. Times in minutes, amounts in synthetic units.

Run from the root with python3 -I -B bench/provenance/reviewer_backlog.py.
Only the unresolved budget binds in this experiment. All requested grants
are ordinary, and no rejected amount is automatically resubmitted.
"""
from collections import deque
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from spigot import DAY, HOUR, Spigot

CAP = 9000
OFFER = 10
INTERVAL = 15
START = 9 * DAY
END = 28 * DAY


@dataclass(frozen=True)
class Result:
    window_days: int
    reserved_by_flags: int
    outage_hours: int
    reviews_per_hour_after: int
    offered: int
    admitted: int
    sealed: int
    rejected_before: int
    rejected_during: int
    rejected_after: int
    first_blocked_minutes_into_outage: int | None
    peak_unresolved: int
    peak_overdue: int
    last_overdue: int
    hours_to_empty_due_queue: int | None


def simulate(days, reserved, outage, speed):
    if (days not in (1, 3, 7) or not 0 <= reserved < CAP or speed < 0
            or outage < 0 or START + outage * HOUR >= END):
        raise ValueError('invalid workload parameters')
    # Model flagged principal from a prior period with expired rolling charges.
    gate = Spigot(outstanding=CAP - reserved)
    restart = START + outage * HOUR
    queue = deque()
    offered = admitted = sealed = peak_due = 0
    peak = reserved
    blocked = [0, 0, 0]
    first = cleared = None

    for now in range(0, END, INTERVAL):
        # A seal at the exact cutoff is too early. Process due work FIFO on
        # the hour, then handle the funding request at the same timestamp.
        if now % HOUR == 0:
            capacity = 4 if now < START else (0 if now < restart else speed)
            for _ in range(capacity):
                if not queue or queue[0][0] >= now:
                    break
                _, serial = queue.popleft()
                gate.resolve(serial)
                sealed += OFFER
            due = sum(OFFER for cutoff, _ in queue if cutoff < now)
            if now >= restart and not due and cleared is None:
                cleared = (now - restart) // HOUR
            peak_due = max(peak_due, due)
        offered += OFFER
        status, serial = gate.admit(now, OFFER)
        if serial is None:
            if status != 'open cap':
                raise AssertionError('other limit affected the experiment')
            blocked[0 if now < START else 1 if now < restart else 2] += OFFER
            if START <= now < restart and first is None:
                first = now - START
        else:
            queue.append((now + days * DAY, serial))
            admitted += OFFER
        if gate.unresolved != len(queue) * OFFER or gate.unresolved != admitted - sealed:
            raise AssertionError('review accounting differs from admission ledger')
        if offered != sum(blocked) + admitted or gate.unresolved + reserved > CAP:
            raise AssertionError('budget or flow mismatch')
        peak = max(peak, gate.unresolved + reserved)
    return Result(days, reserved, outage, speed, offered, admitted, sealed, *blocked, first,
                  peak, peak_due, due, cleared)


def report():
    return dict(
        workload=dict(capacity=CAP, offer=OFFER, interval_minutes=INTERVAL,
                      outage_start_day=START // DAY, duration_days=END // DAY,
                      normal_reviews_per_hour=4, due_sample='hourly after service'),
        results=[asdict(simulate(days, reserved, outage, speed))
                 for days in (1, 3, 7) for reserved in (0, CAP // 4)
                 for outage, speed in ((0, 4), (72, 0), (72, 2), (72, 4), (72, 8))])


if __name__ == '__main__':
    print(json.dumps(report(), indent=2))
