"""One-year, single-wallet accounting experiment. No proofs, network or protocol changes.

Run python3 -I bench/provenance/year.py > /tmp/templar-year.csv from the repo root.
"""
import csv
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import combinations, product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from model import Note, Origin, balances, check, partition, plan_payment

DAYS = 365
OUTAGES = {61, 62, 181, 182, 301, 302}
TRACES = ("consumer", "merchant", "payroll", "dust", "returns_proxy")


def activity(trace, day):
    """Identical exogenous inflows and one-payee orders across policies."""
    if trace in ("consumer", "dust"):
        receipts = [700] if day % 7 == 0 else []
        if trace == "dust":
            receipts += [1] * 8
        return receipts, [[70, 90, 120, 75, 105, 90, 100][day % 7]]
    if trace == "merchant":
        return [10] * 10, [637] if day % 7 == 6 else []
    if trace == "payroll":
        return ([100] * 12 if day % 28 == 0 else [],
                [155] * 7 if day % 28 == 3 else [])
    if trace == "returns_proxy":
        # Hypothetical direct receipts only. No credit via a DeFi adapter.
        return [24] * 3, [199] if day % 3 == 2 else []
    raise ValueError(trace)


@dataclass(frozen=True)
class Policy:
    mode: str
    window: int | None
    k: int
    slots: int


def policies():
    yield Policy("entry", 1, 0, 2)  # positive clock placeholder, no labeled notes
    for window in (1, 7, 30):
        yield Policy("hold", window, 0, 2)
    for w, k, slots in product((1, 7, 30, None), (1, 2), (2, 3)):
        yield Policy("transfer", w, k, slots)


def timeline(day, serial, window, stress):
    """One-based serials. The same deposit gets the same flag in every run."""
    if not stress:
        return Origin(day)
    lag = (1, 4, 14, 45)[(serial // 31 - 1) % 4]
    flag = day + lag if serial % 31 == 0 else None
    if serial % 211 == 0:
        return Origin(day, flag, None)
    delay = 3 if serial % 23 == 0 else 0
    if window:
        while day + window + delay in OUTAGES:
            delay += 1
    return Origin(day, flag, delay)


def pack(mature, lots, k):
    """Compact one side of a small payment. Total fixture supply fits in a u128."""
    pairs = sorted((h, v) for h, v in lots.items() if v)
    if not pairs:
        return (Note(mature),) if mature else ()
    return tuple(Note(mature if i == 0 else 0, tuple(pairs[i:i + k]))
                 for i in range(0, len(pairs), k))


def allocate(inputs, book, day, policy, amount, live=True):
    """Use the K=2 planner, then try another split if two outputs are required.

    Return None if the selected inputs require multiple sends. The caller checks
    every resulting payment with model.check before recording it.
    """
    k = max(1, policy.k)  # entry and hold have only unlabeled mature notes
    pay, change = plan_payment(inputs, book, day=day, window=policy.window, q=amount, live=live)
    pay = pack(*balances(pay), k)
    change = pack(*balances(change), k)
    if len(pay) + len(change) <= policy.slots:
        return pay, change
    if policy.slots != 2:
        raise AssertionError("unexpected three-output overflow")

    # A partial two-output transfer has one note on either side. Move enough
    # whole active lots to fit change. Held lots cannot be among those moved.
    mature, active, held = partition(inputs, book, day, policy.window, live)
    minimum = max(0, len(active) + len(held) - k)
    for whole in combinations(active, minimum):
        sent = {h: active[h] for h in whole}
        need = amount - sum(sent.values())
        if need < 0:
            continue
        take = min(need, mature)
        need -= take
        for h, size in active.most_common():
            if not need or len(sent) >= k:
                break
            if h not in sent:
                sent[h] = min(size, need)
                need -= sent[h]
        if need == 0:
            residual = active + held
            residual.subtract(sent)
            return pack(take, sent, k), pack(mature - take, residual, k)
    return None


class Wallet:
    def __init__(self, policy, book):
        self.policy = policy
        self.book = book
        self.notes = []
        self.paid = []  # passive recipients hold their outputs to the end of the run
        self.merges = self.sends = self.owned_records = 0

    def credit(self, n):
        self.notes.append(n)
        self.owned_records += 1

    def transact(self, inputs, pay, change, day, live):
        check(inputs, tuple(range(len(inputs))), self.book, day=day, window=self.policy.window,
              k=max(1, self.policy.k), slots=self.policy.slots, mixed_change=True,
              pay=pay, change=change, live=live)
        self.paid.extend(pay)
        self.owned_records += len(change)
        self.sends += int(bool(pay))
        self.merges += int(not pay)

    def liquidity(self, n, day, live):
        """Return transferable amount, final amount and active label count."""
        free = final = n.mature
        count = 0
        for h, value in n.lots:
            status = self.book[h].status(day, self.policy.window, live)
            if status == "mature":
                final += value
                free += value
            elif status == "active":
                free += value
                count += 1
        return free, final, count

    def compact(self, day, live):
        """Combine final notes and pair single active lots. Skip held notes."""
        remaining, final, single = [], None, None
        for n in self.notes:
            free, _, count = self.liquidity(n, day, live)
            if free != n.total or (count and count >= self.policy.k):
                remaining.append(n)
                continue
            other = single if count else final
            if other is None:
                if count:
                    single = n
                else:
                    final = n
                continue
            pair = (other, n)
            m, active, held = partition(pair, self.book, day, self.policy.window, live)
            assert not held
            merged = Note(m, tuple(sorted(active.items())))
            self.transact(pair, (), (merged,), day, live)
            if count:
                remaining.append(merged)
                single = None
            else:
                final = merged
        self.notes = remaining + [n for n in (final, single) if n is not None]

    def pay(self, amount, day, live):
        """Reserve the full amount first. Return proof count and final-only coverage."""
        candidates = []
        final = total = 0
        for i, n in enumerate(self.notes):
            free, mature, _ = self.liquidity(n, day, live)
            final += mature
            total += free
            if free:
                candidates.append((free, i))
        if total < amount:
            return 0, False

        candidates.sort(key=lambda pair: pair[0])  # pop largest, then last in wallet
        used, returned = set(), []
        before, due = self.sends, amount
        while due:
            first = candidates.pop()
            selected = [first]
            if first[0] < due:
                selected.append(candidates.pop())
            inputs = [self.notes[i] for _, i in selected]
            q = min(due, sum(v for v, _ in selected))
            plan = allocate(inputs, self.book, day, self.policy, q, live)
            if plan is None:
                # The two-output constraint requires another transfer for this pair.
                candidates.append(selected.pop())
                inputs = inputs[:1]
                q = first[0]
                plan = allocate(inputs, self.book, day, self.policy, q, live)
            pay, change = plan
            assert sum(n.total for n in pay) == q
            self.transact(inputs, pay, change, day, live)
            used.update(i for _, i in selected)
            returned.extend(change)
            due -= q
        self.notes = [n for i, n in enumerate(self.notes) if i not in used] + returned
        return self.sends - before, final >= amount


def simulate(trace, policy, daily, stress):
    book, credits, supply = {}, defaultdict(list), {}
    serials = Counter()
    pending = []
    for day in range(DAYS):
        for value in activity(trace, day)[0]:
            # Keep the consumer's funding decisions unchanged when adding dust.
            stream = "dust" if trace == "dust" and value == 1 else "regular"
            serials[stream] += 1
            label = str(len(book) + 1)
            origin = timeline(day, serials[stream], policy.window, stress)
            book[label] = origin
            supply[label] = value
            if policy.mode == "transfer":
                credits[day].append(Note(lots=((label, value),)))
            elif policy.mode == "entry":
                credits[day].append(Note(value))
            elif origin.status(DAYS - 1, policy.window) == "mature":
                credits[day + policy.window + origin.seal_delay].append(Note(value))
            else:
                pending.append(label)  # outside the wallet, includes refused funding

    wallet = Wallet(policy, book)
    queue = []
    orders = retries = missed = one = multi = covered = peak = 0
    on_time = on_time_one = 0
    for day in range(DAYS):
        live = not stress or day not in OUTAGES
        for n in credits[day]:
            wallet.credit(n)
        if daily:
            wallet.compact(day, live)
        requests = activity(trace, day)[1]
        orders += len(requests)
        queue.extend((day, value) for value in requests)
        delayed = []
        for start, amount in queue:
            proofs, final = wallet.pay(amount, day, live)
            covered += int(start == day and final)
            retries += int(start != day)
            if proofs:
                one += int(proofs == 1)
                multi += int(proofs > 1)
                on_time += int(start == day)
                on_time_one += int(start == day and proofs == 1)
            elif day - start < 2:
                delayed.append((start, amount))
            else:
                missed += 1
        queue = delayed
        peak = max(peak, len(wallet.notes))

    end = DAYS - 1
    assert orders == one + multi + missed + len(queue)
    combined = wallet.notes + wallet.paid
    assert sum(n.total for n in combined) + sum(supply[h] for h in pending) == sum(supply.values())
    if policy.mode == "transfer":
        # Reconcile the original labels across both sides, including late flags.
        original = [Note(lots=((h, v),)) for h, v in supply.items()]
        assert partition(combined, book, end, policy.window) == partition(original, book, end, policy.window)
    final, active, held = partition(wallet.notes, book, end, policy.window)
    downstream = partition(wallet.paid, book, end, policy.window)[2]
    flagged = sum(supply[h] for h, o in book.items() if o.flag is not None and o.flag <= end)
    restricted = held + downstream
    restricted.update({h: supply[h] for h in pending})
    blocked = sum(v for h, v in restricted.items() if book[h].status(end, policy.window) == "blocked")
    issued = len(supply) - len(pending)
    assert 0 <= blocked <= flagged
    assert covered <= on_time <= one + multi
    return dict(
        trace=trace, stress=int(stress), daily=int(daily), mode=policy.mode,
        days=0 if policy.mode == "entry" else policy.window or "forever", k=policy.k, slots=policy.slots,
        receipts=len(supply), inflow=sum(supply.values()), orders=orders, final_cover=covered,
        on_time=on_time, on_time_one=on_time_one, one=one, multi=multi,
        retries=retries, missed=missed, queued=len(queue),
        sends=wallet.sends, merges=wallet.merges, recipient_notes=len(wallet.paid),
        paid=sum(n.total for n in wallet.paid),
        provisional_paid=sum(n.total - n.mature for n in wallet.paid),
        peak_notes=peak, end_notes=len(wallet.notes),
        final=final, provisional=sum(active.values()), held=sum(held.values()),
        held_by_payees=sum(downstream.values()), unissued=sum(supply[h] for h in pending),
        flagged=flagged, blocked=blocked,
        owned_bytes=310 * wallet.owned_records,
        history_bytes=310 * (issued + policy.slots * (wallet.sends + wallet.merges)),
        live_lot_bytes=48 * sum(len(n.lots) for n in wallet.notes),
    )


def main():
    writer = None
    for args in product(TRACES, policies(), (False, True), (False, True)):
        row = simulate(*args)
        if writer is None:
            writer = csv.DictWriter(sys.stdout, fieldnames=row, lineterminator="\n")
            writer.writeheader()
        writer.writerow(row)


if __name__ == "__main__":
    main()
