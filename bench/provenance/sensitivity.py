"""Counterexamples and paired sensitivity runs for the admission decision.

Run python3 -I bench/provenance/sensitivity.py from the repository root.
Only integer accounting. No new spend relation, signature or proof generation.
"""
import heapq
import sys
from collections import Counter
from itertools import groupby, product
from pathlib import Path
from random import Random
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import Note, can_pay_two, check

SEEDS = range(32)
WEEK = 168
# Period in weeks, total in, receipts, total out, requests.
TRACES = {"consumer": (1, 700, 1, 650, 7), "merchant": (1, 700, 70, 637, 1),
          "payroll": (4, 1200, 12, 1085, 7)}


def parts(rng, total, count):
    """Random positive integer parts with the same total for every seed."""
    cuts = [0, *sorted(rng.sample(range(1, total), count - 1)), total]
    return [b - a for a, b in zip(cuts, cuts[1:])]


def schedule(trace, seed):
    """(Hour, signed amount, fresh-funding draw). Every order is individually due."""
    rng = Random(seed)
    weeks, income, credits, demand, orders = TRACES[trace]
    events = []
    for week in range(0, 52, weeks):
        for i, v in enumerate(parts(rng, income, credits)):
            hour = 0 if trace == "consumer" else rng.randrange(16)
            day = i // 10 if trace == "merchant" else 0
            events.append((week * WEEK + day * 24 + hour, v, rng.randrange(100)))
        for i, v in enumerate(parts(rng, demand, orders)):
            day = {"merchant": 6, "consumer": i, "payroll": 3}[trace]
            hour = rng.randrange(16, 24) if trace == "merchant" else rng.randrange(24)
            events.append((week * WEEK + day * 24 + hour, -v, None))
    return sorted(events, key=lambda event: (event[0], event[1] < 0))


def next_live(hour, outages):
    for start, end in outages:
        if start <= hour < end:
            hour = end
    return hour


def reserve(events, fresh, delay, outages=()):
    """Least opening balance that makes every order payable on time, ignoring proof time."""
    ledger = Counter()
    for hour, amount, draw in events:
        if amount > 0 and draw < fresh:
            hour = next_live(next_live(hour, outages) + delay, outages)
        ledger[hour] += amount
    balance = needed = 0
    for hour in sorted(ledger):
        balance += ledger[hour]
        needed = max(needed, -balance)
    return needed


def merge_count(n, fan_in=2):
    """Lower bound on preparation spends for one final send consuming n source notes."""
    # Each preparation removes at most fan_in - 1 notes. Leave at most fan_in.
    return max(0, (n - 2) // (fan_in - 1))


def spend(values, payment):
    """Final notes only. A zero payment denotes a self-merge."""
    total = sum(values)
    pay = (Note(payment),) if payment else ()
    change = (Note(total - payment),) if total > payment else ()
    check([Note(v) for v in values], tuple(range(len(values))), {}, day=0, window=1,
          k=1, slots=2, pay=pay, change=change, mixed_change=True)
    return total - payment


def replay(events, strategy, opening=0):
    """Pay in time order using trusted final money. Count every merge and send."""
    wallet = [-opening] if opening else []
    stats = Counter()
    for _, daily in groupby(events, key=lambda event: event[0] // 24):
        budget = 2
        for _, amount, _ in daily:
            if amount > 0:
                heapq.heappush(wallet, -amount)
                continue
            due = -amount
            selected = []
            total = 0
            while total < due:
                value = -heapq.heappop(wallet)
                selected.append(value)
                total += value
            n = len(selected)
            stats["orders"] += 1
            stats["ready"] += n <= 2
            stats["max_inputs"] = max(stats["max_inputs"], n)
            for width in (2, 4, 8):
                stats[f"atomic{width}"] += merge_count(n, width) + 1

            # Only take an extra input when change already exists. Never require
            # extra preparation to do this. All money is trusted and same-owner.
            if strategy in ("spare", "cap2", "prepare") and n == 1 and total > due and wallet:
                selected.append(-heapq.heappop(wallet))
            needed = merge_count(n)
            if strategy == "prepare" or (strategy == "cap2" and needed <= budget):
                for _ in range(needed):
                    selected.append(spend([selected.pop(), selected.pop()], 0))
                    stats["merges"] += 1
                if strategy == "cap2":
                    budget -= needed

            # Several sends to one payee can leave an invoice only partly paid.
            stats["one_send"] += len(selected) <= 2
            for i in range(0, len(selected), 2):
                inputs = selected[i:i + 2]
                payment = min(due, sum(inputs))
                change = spend(inputs, payment)
                stats["sends"] += 1
                due -= payment
                if change:
                    heapq.heappush(wallet, -change)
            assert due == 0
        if strategy == "daily":
            while len(wallet) >= 2:
                pair = [-heapq.heappop(wallet), -heapq.heappop(wallet)]
                heapq.heappush(wallet, -spend(pair, 0))
                stats["merges"] += 1
    assert -sum(wallet) == opening + sum(value for _, value, _ in events)
    stats["notes"] = len(wallet)
    stats["proofs"] = stats["merges"] + stats["sends"]
    return stats


def crowded_inputs():
    """Two 100-unit notes. Every request needs both. Try every listed split."""
    sizes = range(2, 100, 4)
    for name, left, right in (("One each", "A", "B"), ("One and two", "A", "BC"),
                              ("Two each, disjoint", "AB", "CD"),
                              ("Two each, one shared", "AB", "BC"),
                              ("Two each, both shared", "AB", "AB")):
        def choices(labels):
            if len(labels) == 1:
                return [Note(lots=((labels, 100),))]
            return [Note(lots=((labels[0], v), (labels[1], 100 - v))) for v in sizes]

        total = ok = 0
        for x, y in product(choices(left), choices(right)):
            for q in range(101, 200):
                ok += can_pay_two((x, y), 2, q)
                total += 1
        yield name, total, ok


def table(head):
    print()
    print("| " + " | ".join(head) + " |")
    print("|---|" + "---:|" * (len(head) - 1))


def row(*values):
    print("| " + " | ".join(map(str, values)) + " |")


def span(values):
    return f"{min(values)} / {median(values):g} / {max(values)}"


def main():
    # Each policy replays exactly the same seeded event streams.
    samples = {trace: {seed: schedule(trace, seed) for seed in SEEDS} for trace in TRACES}
    print("# Paired sensitivity results")
    print()
    print("Generated by [sensitivity.py](sensitivity.py). See the [decision note]"
          "(../../docs/reviews/admission-recommendation.md) for methods and limits.")
    print("Each triple is the minimum / median / maximum across 32 synthetic 52-week runs.")
    print("\n## Opening reserve needed to meet every deadline, in units")
    table(["Trace", "Fresh probability", "Outage hours", "Entry", "1 h", "3 h", "24 h", "7 d"])
    for trace, fresh, outage in product(TRACES, (0, 25, 100), (0, 48)):
        results = []
        for delay in (0, 1, 3, 24, 168):
            values = []
            for seed, events in samples[trace].items():
                start = (seed % 8) * WEEK
                outages = [(start, start + outage)] if outage else []
                values.append(reserve(events, fresh, delay, outages))
            results.append(span(values))
        row(trace, f"{fresh}%", outage, *results)
    print("\n## Final notes with no admission delay")
    table(["Trace", "Reserve", "Strategy", "Orders", "Ready", "One send", "Sends",
           "Merges", "Total proofs", "End notes"])
    for trace in TRACES:
        for opening in (0, TRACES[trace][3]):
            for strategy in ("split", "spare", "cap2", "daily", "prepare"):
                trials = [replay(events, strategy, opening) for events in samples[trace].values()]
                if strategy == "prepare":
                    plans = trials
                row(trace, opening, strategy, trials[0]["orders"],
                    *(span([r[k] for r in trials]) for k in
                      ("ready", "one_send", "sends", "merges", "proofs", "notes")))
            # Compare input widths on exactly the same single-send payment plans.
            # Keep the prepare strategy's input selection fixed across widths.
            for width in (4, 8):
                row(trace, opening, f"Bound for {width} inputs", plans[0]["orders"], "—",
                    "—", "—", "—", span([r[f"atomic{width}"] for r in plans]), "—")
    print("\n## Two notes worth 100 each, with two origins allowed per note")
    table(["Origins", "Requests", "One send with two slots", "One send with three slots"])
    for name, total, ok in crowded_inputs():
        row(name, total, ok, total)


if __name__ == "__main__":
    main()
