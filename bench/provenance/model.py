"""Research only. Integer accounting for one asset and one holder's input notes.

No cryptography, network, persistent ledger or implementation of a Templar spend.
Run python3 -I bench/provenance/model.py to reproduce the tables.
"""
from collections import Counter
from dataclasses import dataclass
from itertools import combinations
from math import ceil, comb

MAX = 2**128 - 1


def positive_int(n):
    return type(n) is int and n > 0


@dataclass(frozen=True)
class Note:
    mature: int = 0
    lots: tuple[tuple[str, int], ...] = ()

    def __post_init__(self):
        if type(self.mature) is not int or self.mature < 0:
            raise ValueError("invalid mature amount")
        if type(self.lots) is not tuple or any(type(pair) is not tuple for pair in self.lots):
            raise ValueError("lots must be a tuple of pairs")
        previous = ""
        for label, amount in self.lots:
            if type(label) is not str or label <= previous:
                raise ValueError("expected unique, sorted nonempty labels")
            if type(amount) is not int or amount <= 0:
                raise ValueError("invalid lot")
            previous = label
        if not 0 < self.total <= MAX:
            raise ValueError("note must have a positive u128 value")

    @property
    def total(self):
        return self.mature + sum(v for _, v in self.lots)


@dataclass(frozen=True)
class Origin:
    """Trusted timeline of an admitted deposit. A flag is terminal in this model."""
    admitted: int
    flag: int | None = None
    seal_delay: int | None = 0  # None means the cutoff result is unavailable.

    def __post_init__(self):
        if any(t is not None and (type(t) is not int or t < 0)
               for t in (self.admitted, self.flag, self.seal_delay)):
            raise ValueError("invalid timeline")
        if self.admitted is None or (self.flag is not None and self.flag < self.admitted):
            raise ValueError("invalid admission")

    def status(self, day, window, live=True):
        validate_policy(day, window, live)
        if day < self.admitted:
            raise ValueError("deposit not yet admitted")
        if window is not None and day >= self.admitted + window:
            cutoff = self.admitted + window
            if self.seal_delay is None or day < cutoff + self.seal_delay:
                return "unknown"
            # Final decisions include flags effective through the cutoff, inclusive.
            return "blocked" if self.flag is not None and self.flag <= cutoff else "mature"
        if not live:
            return "unknown"
        return "blocked" if self.flag is not None and self.flag <= day else "active"


def validate_policy(day, window, live):
    if type(day) is not int or day < 0 or type(live) is not bool:
        raise ValueError("invalid clock or liveness")
    if window is not None and not positive_int(window):
        raise ValueError("invalid window")


def balances(notes):
    mature = 0
    lots = Counter()
    for note in notes:
        mature += note.mature
        lots.update(dict(note.lots))
    return mature, lots


def partition(notes, registry, day, window, live=True):
    """Distinguish freely mergeable, conditionally transferable and unavailable value."""
    validate_policy(day, window, live)
    mature, lots = balances(notes)
    if window is None and mature:
        raise ValueError("indefinite policy has no mature bucket")
    active, held = Counter(), Counter()
    for label, amount in lots.items():
        state = registry[label].status(day, window, live) if label in registry else "unknown"
        if state == "mature":
            mature += amount
        elif state == "active":
            active[label] = amount
        else:
            held[label] = amount
    return mature, active, held


def check(wallet, indices, registry, *, day, window, k, pay=(), change=(), carry=(),
          exit_amount=0, live=True, slots=3, mixed_change=False):
    """One transition. Indices model distinct leaves of a single owner and asset.

    'carry' can only go back to that owner. Under mixed_change, 'change' itself
    has the same owner constraint and carries all held lots. Outputs exclude
    value-free padding. The registry and effective day come from settlement.
    """
    if not positive_int(k) or not positive_int(slots):
        raise ValueError("invalid capacity")
    if not 1 <= len(indices) <= 2 or len(set(indices)) != len(indices):
        raise ValueError("bad input count or duplicate leaf")
    if any(type(i) is not int or not 0 <= i < len(wallet) for i in indices):
        raise ValueError("bad position")
    inputs = tuple(wallet[i] for i in indices)
    outputs = pay + change + carry
    if len(outputs) > slots or any(len(n.lots) > k for n in inputs + outputs):
        raise ValueError("capacity")
    mature, active, held = partition(inputs, registry, day, window, live)
    if type(exit_amount) is not int or not 0 <= exit_amount <= MAX:
        raise ValueError("invalid public exit")
    if type(mixed_change) is not bool:
        raise ValueError("invalid change policy")
    if mixed_change:
        if carry or held.keys() & balances(pay)[1].keys():
            raise ValueError("held lots must stay in owner change")
        expected = active + held
    else:
        if balances(carry) != (0, held):
            raise ValueError("restricted or unknown value must stay with holder")
        expected = active
    if exit_amount > mature or balances(pay + change) != (mature - exit_amount, expected):
        raise ValueError("unapproved exit, value change or relabeling")


def plan_payment(notes, registry, *, day, window, q, live=True):
    """Construct a K=2 payment with at most three outputs and owner-bound change.

    Both inputs belong to one wallet. Minimize recipient count, then spend mature
    funds first within a split. No separate exits or fees. Check the plan with
    check(..., k=2, mixed_change=True). Returns (recipient_notes, owner_notes).
    """
    if not 1 <= len(notes) <= 2 or any(len(n.lots) > 2 for n in notes):
        raise ValueError("expected one or two K=2 inputs")
    mature, active, held = partition(notes, registry, day, window, live)
    if not positive_int(q) or q > min(MAX, mature + sum(active.values())):
        raise ValueError("invalid or unavailable payment")

    def output(m, lots):
        pairs = tuple(sorted((o, v) for o, v in lots.items() if v))
        return (Note(m, pairs),) if m or pairs else ()

    pay = change = ()
    selected = active.most_common(2)
    if q > mature + sum(v for _, v in selected):
        # At least three active labels among four slots. At most one held slot.
        free = next(i for i, n in enumerate(notes) if all(o not in held for o, _ in n.lots))
        m, lots, _ = partition([notes[free]], registry, day, window, live)
        pay = output(m, lots)
        q -= notes[free].total
        notes = (notes[1 - free],)
        mature, active, _ = partition(notes, registry, day, window, live)
        selected = active.most_common(2)

    # Allocate one recipient note, then return each input's residual separately.
    send_m = min(q, mature)
    need = q - send_m
    send = Counter()
    for label, amount in selected:
        send[label] = min(need, amount)
        need -= send[label]
    assert need == 0
    pay += output(send_m, send)
    for n in notes:
        m, available, held_here = partition([n], registry, day, window, live)
        take_m = min(send_m, m)
        send_m -= take_m
        take = available & send
        send -= take
        change += output(m - take_m, (available - take) + held_here)
    return pay, change


def can_pay_two(notes, k, q):
    """Exact 2-in / 2-out one-payee feasibility for 1-2 fully eligible notes.

    Free allocation, any input subset, one asset, no fees or other outputs.
    Try each required set of labels that must move entirely to the recipient.
    """
    if not positive_int(k) or type(q) is not int:
        raise ValueError("invalid capacity or amount")
    if not 1 <= len(notes) <= 2 or any(len(n.lots) > k for n in notes):
        raise ValueError("invalid shape")
    total = sum(n.total for n in notes)
    if not 0 < q <= total:
        return False
    if q <= max(n.total for n in notes) or q == total:
        return True  # split just one input, or pass through both in full
    if q > MAX or total - q > MAX:
        return False  # partial payment needs one recipient note and one change note
    mature, lots = balances(notes)
    must_move = max(0, len(lots) - k)
    for whole in combinations(lots, must_move):
        base = sum(lots[o] for o in whole)
        rest = sorted((v for o, v in lots.items() if o not in whole), reverse=True)
        if base <= q <= base + mature + sum(rest[:k - must_move]):
            return True
    return False


def ranges(values):
    parts = []
    for value in values:
        if parts and value == parts[-1][1] + 1:
            parts[-1][1] = value
        else:
            parts.append([value, value])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in parts)


def report():
    print("Two notes of 200 each. Feasible integer payments out of 400 under 2/2")
    for k in (1, 2, 4):
        for mature in (0, 100):
            notes = tuple(Note(mature, tuple((f"{i}:{j}", (200 - mature) // k)
                                            for j in range(k))) for i in range(2))
            amounts = [q for q in range(1, 401) if can_pay_two(notes, k, q)]
            print(f"K={k} mature/note={mature:3}   {ranges(amounts)}")
    skew = (Note(0, (("A", 2), ("D", 8))), Note(0, (("B", 4), ("C", 6))))
    print("K=2 [2,8] + [4,6]  ", ranges(q for q in range(1, 21) if can_pay_two(skew, 2, q)))

    print("\n600 distinct receipts, 10/day for days 0..59, snapshot after day 59 arrivals")
    print("window   active  mature   separate  mixed-K1  mixed-K2  mixed-K4  unbounded")
    book = {str(i): Origin(i // 10) for i in range(600)}
    wallet = [Note(0, ((o, 1),)) for o in book]
    for window in (None, 30, 7, 1):
        m, lots, held = partition(wallet, book, 59, window)
        assert not held
        n = len(lots)
        counts = [n + int(m > 0), *(max(1, ceil(n / k)) for k in (1, 2, 4)), 1]
        print(f"{str(window):>6} {n:8} {m:7} " + "".join(f"{c:10}" for c in counts))
    print("\nExact subset information, 1,000,000 possible labels, unit contributions")
    for n in (4, 100, 1000, 10000):
        bits = (comb(1_000_000, n) - 1).bit_length()
        print(f"{n:5} contributors: {(bits + 7) // 8} bytes minimum")


if __name__ == "__main__":
    report()
