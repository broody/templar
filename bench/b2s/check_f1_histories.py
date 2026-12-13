"""Reproducible, synthetic F1 payment histories through the executable relation.

Each case begins with a fresh note tree. Decisions and time are supplied
snapshots, not simulated contract writes. See verify_f1_release.py for the
separate test of pool settlement. No network or private wallet data.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import random
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_f1 as check
from f1_vectors import (CUTOFF, ZERO, Decisions, Input, Lot, Status, Value, TOKEN,
                        account, build_checks, commitment, lean_batch, output, path, prepare)
from reference.recovery import compute_merkle_root


def require(ok, message):
    if not ok:
        raise ValueError(message)


def history(seed, hops):
    # Alice pays Bob, Bob forwards to Carol, then Bob settles twice. Each
    # wallet is a public deterministic fixture. Quantities are in base units.
    rng = random.Random(seed)
    limit = (1 << (8, 32, 64, 126)[seed % 4]) - 1
    deposits = [rng.randint(6, limit) for _ in range(2)]
    cutoffs = [CUTOFF, CUTOFF + rng.choice((0, 1, 3600, 86400))]
    deadline = max(cutoffs)
    transferred = [rng.randint(3, x - 1) for x in deposits]
    forwarded = [rng.randint(1, x - 1) for x in transferred]
    residual = [x - y for x, y in zip(transferred, forwarded, strict=True)]
    tree, owners, live, spent = [], [], set(), set()
    book = Decisions()
    retired = Counter()
    paid = 0

    def value(parts, final=0):
        lots = tuple(Lot(n, i, cutoffs[i]) for i, n in enumerate(parts) if n)
        return Value(sum(parts) + final, lots)

    def append(owner, amount, deposit=False):
        pos = len(tree)
        tree.append(output(owner, pos, amount, deposit=deposit))
        owners.append(owner)
        if amount.total:
            live.add(pos)

    for i, amount in enumerate(deposits):
        append(1, value([amount if j == i else 0 for j in range(2)]), deposit=True)

    def spend(label, owner, indices, send, through, withdrawal=0, carry=False):
        nonlocal paid
        leaves = list(map(commitment, tree))
        inputs = []
        for pos in indices:
            require(pos in live and owners[pos] == owner, 'wrong input or already spent')
            src = tree[pos]
            inputs.append(Input(src.value, src.rho, pos, path(leaves, pos)))
            for lot in src.value.lots:
                if not carry and book.status(lot.origin, book.root) == Status.SEALED:
                    retired[lot.origin] += lot.amount
                elif carry or through >= lot.cutoff:
                    require(all(who == owner for who, v in send
                                if any(x.origin == lot.origin for x in v.lots)), 'restricted owner')
            live.remove(pos)
        for who, v in send:
            append(who, v)
        for _ in range(3 - len(send)):
            append(owner, Value(0))
        plan = prepare(account(owner), TOKEN, tuple(inputs), tuple(tree[-3:]), book,
                       ZERO if carry else book.root, through, 2500,
                       recipient=67 if withdrawal else 0, withdrawal=withdrawal,
                       carry={0, 1} if carry else set())
        require(plan.root == compute_merkle_root(leaves), 'note tree mismatch')
        require(plan.commitments == tuple(map(commitment, tree[-3:])), 'commitment mismatch')
        require(len(spent | set(plan.nullifiers)) == len(spent) + 2, 'nullifier mismatch')
        spent.update(plan.nullifiers)
        paid += withdrawal
        totals = retired.copy()
        for pos in live:
            for lot in tree[pos].value.lots:
                require(lot.cutoff == cutoffs[lot.origin], 'cutoff drift')
                totals[lot.origin] += lot.amount
        require([totals[i] for i in range(2)] == deposits, 'origin conservation')
        require(sum(tree[i].value.total for i in live) + paid == sum(deposits), 'custody mismatch')
        return f'{seed}/{label}', plan.private_words, plan.binding

    change = [x - y for x, y in zip(deposits, transferred, strict=True)]
    yield spend('payment', 1, [0, 1], [(2, value(transferred)), (1, value(change))], CUTOFF - 2)
    yield spend('forward', 2, [2], [(3, value(forwarded)), (2, value(residual))], CUTOFF - 1)
    # Optional longer paths alternate between Bob and a fourth fixture
    # wallet. Recombine the last two notes and split them again, keeping
    # the full original labels on each part. Every second hop returns to Bob.
    positions = [6]
    for hop in range(hops):
        owner, recipient = (2, 4) if hop % 2 == 0 else (4, 2)
        left = [rng.randint(1, n - 1) if n > 1 else i for i, n in enumerate(residual)]
        right = [x - y for x, y in zip(residual, left, strict=True)]
        start = len(tree)
        yield spend('repartition', owner, positions,
                    [(recipient, value(left)), (recipient, value(right))], CUTOFF - 1)
        positions = [start, start + 1]
    retained_pos = len(tree)
    first, other = (seed // 4) % 2, 1 - (seed // 4) % 2
    mode = (seed // 8) % 4
    if mode == 0:  # Both overdue. No evidence available until review catches up.
        yield spend('overdue', 2, positions, [(2, value(residual))], deadline, carry=True)
        for origin in range(2):
            book.record(origin, Status.SEALED)
        yield spend('catch-up', 2, [retained_pos], [], deadline + 1, sum(residual))
    else:
        if mode in (1, 2):
            book.record(other, Status.FLAGGED)
        book.record(first, Status.SEALED)
        hold = residual.copy()
        hold[first] = 0
        # Some transactions leave unlabelled final change as well as a hold.
        retained = residual[first] // 2 if mode == 2 else 0
        yield spend('partial-exit', 2, positions, [(2, value(hold, retained))],
                    deadline + 1, residual[first] - retained)
        if mode == 3:
            book.record(other, Status.SEALED)
            yield spend('later-seal', 2, [retained_pos], [], deadline + 2, sum(hold))
        else:
            yield spend('retain', 2, [retained_pos], [(2, value(hold))], deadline + 2, retained, carry=True)
    require(len(tree) == 14 + 3 * hops and len(spent) == 8 + 2 * hops, 'incomplete history')


def run(start, count, jobs, hops):
    counts = Counter()
    size = min(16, max(1, 128 // (4 + hops)))
    for lo in range(start, start + count, size):
        batch = []
        for seed in range(lo, min(start + count, lo + size)):
            try:
                for case in history(seed, hops):
                    batch.append(case)
                    counts[case[0].split('/')[1]] += 1
            except Exception:
                print(f'Replay with --start {seed} --histories 1 --hops {hops}', file=sys.stderr)
                raise
        results = lean_batch(check.SENDER, check.CLASS, [raw for _, raw, _ in batch])
        if check.compare(batch, results, HERE / 'cairo', jobs):
            raise ValueError('replay the failing seed with --start SEED --histories 1 and the same --hops')
        print(f'Completed through seed {lo + len(batch) // (4 + hops) - 1}', flush=True)
    require(sum(counts.values()) == count * (4 + hops), 'incomplete comparison')
    return dict(first_seed=start, histories=count, extra_hops=hops, steps=dict(counts), mismatches=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--start', type=int, default=0)
    parser.add_argument('--histories', type=int, default=16)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--hops', type=int, default=0, help='extra private transfers, in pairs')
    args = parser.parse_args()
    if args.hops < 0 or args.hops % 2:
        parser.error('hops must be even and nonnegative')
    if args.start < 0 or min(args.histories, args.jobs) < 1:
        parser.error('expected a nonnegative start and positive histories and jobs')
    build_checks(statement=False)
    print(json.dumps(run(args.start, args.histories, args.jobs, args.hops), sort_keys=True))
