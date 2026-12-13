"""Research model of gross deposit limits, one asset, integer minutes.

Run python3 -I bench/provenance/spigot.py from the repository root.
Trusted clock, authorization level and settlement outcomes. No network or proofs.
"""
from collections import Counter, deque
from dataclasses import dataclass

HOUR = 60
DAY = 24 * HOUR


@dataclass(frozen=True)
class Limit:
    minutes: int
    ordinary: int
    hard: int

    def __post_init__(self):
        if not (0 < self.ordinary < self.hard and self.minutes > 0):
            raise ValueError("invalid limits")


# Illustrative units only. All funding addresses share all limits.
LIMITS = (Limit(HOUR, 600, 1000), Limit(DAY, 3600, 6000))


class Spigot:
    """Reference accounting for a single pool. Only successful funding consumes capacity."""

    def __init__(self, limits=LIMITS, outstanding=9000):
        if not limits or outstanding <= 0:
            raise ValueError("missing limits")
        self.limits = limits
        self.outstanding = outstanding
        self.history = [deque() for _ in limits]
        self.used = [0 for _ in limits]
        self.open = {}
        self.unresolved = 0
        self.tight = False
        self.time = 0
        self.count = 0

    def advance(self, now):
        if type(now) is not int or now < self.time:
            raise ValueError("invalid time")
        self.time = now
        for i, limit in enumerate(self.limits):
            queue = self.history[i]
            while queue and queue[0][0] <= now - limit.minutes:
                self.used[i] -= queue.popleft()[1]
        if all(4 * u <= 3 * limit.ordinary for u, limit in zip(self.used, self.limits)):
            self.tight = False

    def admit(self, now, amount, *, enhanced=False, incident=False, paused=False):
        """Assume a baseline authorization. Return disposition and internal deposit ID."""
        if type(amount) is not int or amount <= 0:
            raise ValueError("invalid deposit")
        self.advance(now)
        totals = [u + amount for u in self.used]
        if paused:
            return "paused", None
        if any(v > limit.hard for v, limit in zip(totals, self.limits)):
            return "flow cap", None
        if self.unresolved + amount > self.outstanding:
            return "open cap", None
        above = any(v > limit.ordinary for v, limit in zip(totals, self.limits))
        if (incident or self.tight or above) and not enhanced:
            return "needs approval", None

        # A successful pull and the state changes below are one atomic action.
        for queue in self.history:
            queue.append((now, amount))
        self.used = totals
        self.tight |= above
        self.count += 1
        self.open[self.count] = amount
        self.unresolved += amount
        return ("enhanced" if enhanced else "ordinary"), self.count

    def resolve(self, deposit_id):
        """Trusted final approval or completed resolution. Leaves gross flow unchanged."""
        self.unresolved -= self.open.pop(deposit_id)


def run(requests, *, review=DAY, approve=True, **options):
    """Offer each deposit once. An enhanced check succeeds immediately if available.

    A review of None represents permanently missing outcomes. Sender identifiers
    are included in fixtures but intentionally play no part in capacity accounting.
    """
    gate = Spigot(**options)
    releases = deque()
    amounts = Counter()
    peak = 0
    for now, _sender, amount in requests:
        while releases and releases[0][0] <= now:
            gate.resolve(releases.popleft()[1])
        status, key = gate.admit(now, amount)
        if status == "needs approval" and approve:
            status, key = gate.admit(now, amount, enhanced=True)
        if key is not None and review is not None:
            releases.append((now + review, key))
        amounts[status] += amount
        peak = max(peak, gate.unresolved)
    return amounts, peak


def main():
    print("Scope | Ordinary | Enhanced | Needs approval | Flow cap | Open cap | Peak open")
    for parts, addresses in ((1, 1), (12, 1), (12, 12), (120, 120)):
        burst = [(0, i % addresses, 1200 // parts) for i in range(parts)]
        report(f"{parts} deposits, {addresses} addresses", run(burst))
    steady = [(i * HOUR, i, 200) for i in range(8 * 24)]
    for days in (1, 3, 7, None):
        review = days * DAY if days else None
        label = {1: "1 day", 3: "3 days", 7: "7 days", None: "No seals"}[days]
        report(label, run(steady, review=review))
    report("1 day, hourly limit only", run(steady, limits=LIMITS[:1]))
    report("1 day, ordinary approvals only", run(steady, approve=False))


def report(label, result):
    amounts, peak = result
    fields = ("ordinary", "enhanced", "needs approval", "flow cap", "open cap")
    print(label, *(amounts[k] for k in fields), peak, sep=" | ")


if __name__ == "__main__":
    main()
