"""Replay the same admission histories in the F1 Lean model and on PoolV4.

The oracle sums the original receipts with overlapping time intervals.
It shares no ring buffers or state update code with the Cairo implementation.
No RPC, proofs, test accounts or wallet data are used.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
LEAN = HERE.parents[1] / 'formal/lean'
sys.path.insert(0, str(HERE.parent / 'wallet-formats'))
from reference.encoding import digest_to_felts
from reference.provisional import Decisions, Status

START = 108000
NORMAL, STRICT, PAUSED = range(3)


class Oracle:
    def __init__(self):
        self.now, self.mode, self.version, self.serial = START, NORMAL, 1, 0
        self.charges = []
        self.pending = {}
        self.reviews = {}
        self.book = Decisions()
        self.latch = False
        self.flagged = 0
        self.counts = Counter()

    def usage(self):
        # A deposit stays charged while its bucket ends after the window start.
        hour = sum(n for t, n in self.charges if t - t % 300 + 300 > self.now - 3600)
        day = sum(n for t, n in self.charges if t - t % 3600 + 3600 > self.now - 86400)
        unresolved = self.flagged + sum(v[1] for v in self.pending.values())
        return (hour, day, unresolved, self.latch and (hour > 450 or day > 1125),
                self.mode, self.version)

    def act(self, delta, kind, value, who=200, enhanced=False):
        self.now += delta
        serial = amount = 0
        error = ''
        if kind == 'mode':
            self.mode = value
            self.version += 1
        elif kind in ('seal', 'flag'):
            serial = value
            origin, principal, cutoff = self.pending.pop(serial)
            if (self.now > cutoff) != (kind == 'seal'):
                raise ValueError('review time incompatible with outcome')
            self.book.record(origin, Status.SEALED if kind == 'seal' else Status.FLAGGED)
            if kind == 'flag':
                self.flagged += principal
            else:
                self.reviews[serial] = (origin, 0, 0)
        else:
            amount = value
            hour, day, remaining, latch, mode, _ = self.usage()
            strict = latch or hour + amount > 600 or day + amount > 1500
            if mode != PAUSED:
                self.serial += 1
                serial = self.serial
            if mode == PAUSED:
                error = 'GATE_PAUSED'
            elif hour + amount > 1000 or day + amount > 1800:
                error = 'GATE_FLOW_CAP'
            elif remaining + amount > 2000:
                error = 'GATE_OPEN_CAP'
            elif (strict or mode == STRICT) and not enhanced:
                error = 'GATE_ENDORSEMENT'
            else:
                self.pending[serial] = (len(self.charges), amount, self.now + 3600)
                self.reviews[serial] = self.pending[serial]
                self.charges.append((self.now, amount))
                self.latch = strict
        self.counts[error or kind] += 1
        held = sum(n for _, n in self.charges)
        origin, charge, deadline = self.reviews.get(serial, (0, 0, 0))
        return (self.now, ('deposit', 'mode', 'flag', 'seal').index(kind), serial, who, amount,
                enhanced, int.from_bytes(error.encode(), 'big'), *self.usage(), held,
                len(self.charges), *digest_to_felts(self.book.root), charge, deadline, origin)


def trace(seed, steps):
    g = Oracle()
    rng = random.Random(seed)
    # Cover exact thresholds, cutoff equality and pause with active reviews.
    prelude = [
        (0, 'deposit', 600), (1, 'deposit', 1, 201),
        (0, 'deposit', 400, 201, True), (0, 'mode', PAUSED),
        (1, 'deposit', 10, 202), (3599, 'flag', 3),
        (0, 'seal', 1), (0, 'mode', STRICT),
        (299, 'deposit', 100, 203), (0, 'deposit', 800, 203, True),
        (1, 'mode', NORMAL), (1, 'deposit', 1, 202, True),
        (90000, 'deposit', 801, 200, True),
    ]
    rows = [g.act(*args) for args in prelude[:steps]]
    while len(rows) < steps:
        delta = rng.choice([0, 1, 299, 300, 3600, 3900, 86400, 90000])
        event = rng.randrange(10)
        if event < 2:
            frame = g.act(delta, 'mode', rng.randrange(3))
        elif event < 5 and g.pending:
            serial = rng.choice(sorted(g.pending))
            cutoff = g.pending[serial][2]
            kind = 'flag' if g.now + delta <= cutoff else 'seal'
            frame = g.act(delta, kind, serial)
        else:
            frame = g.act(delta, 'deposit', rng.choice([1, 49, 100, 450, 600, 601, 700, 1000]),
                          rng.randrange(200, 204), bool(rng.getrandbits(1)))
        rows.append(frame)
    return rows, g.counts


def check_lean(histories):
    """Only action parameters go to the Lean executable. Check every response."""
    tags = ('', 'GATE_PAUSED', 'GATE_FLOW_CAP', 'GATE_OPEN_CAP', 'GATE_ENDORSEMENT')
    codes = {int.from_bytes(name.encode(), 'big'): i for i, name in enumerate(tags)}
    frames, expected = [], []
    for seed, rows in histories:
        for index, row in enumerate(rows):
            now, action, serial, who, amount, enhanced, error, *state = row
            arg = (amount, state[4], serial, serial)[action]
            frames.append((int(index == 0), now, action, arg, who, int(enhanced)))
            expected.append((seed, index, [serial, codes[error], *map(int, state)]))
    data = ''.join(' '.join(map(str, frame)) + '\n' for frame in frames)
    lake = shutil.which('lake') or Path.home() / '.elan/bin/lake'
    subprocess.run([lake, 'build', 'F1GateCheck'], cwd=LEAN, check=True)
    output = subprocess.check_output([LEAN / '.lake/build/bin/F1GateCheck'], cwd=LEAN,
                                     text=True, input=data).splitlines()
    for (seed, index, want), line in zip(expected, output, strict=True):
        got = list(map(int, line.split()))
        if got != want:
            raise ValueError(f'Lean gate mismatch at seed {seed}, step {index}: {got} != {want}')
    print(f'Lean matched {len(expected)} gate actions', flush=True)


def run(start, count, steps):
    with tempfile.TemporaryDirectory(prefix='templar-gate-') as temp:
        work = Path(temp)
        for folder in ('pool', 'cairo'):
            shutil.copytree(HERE / folder, work / folder,
                            ignore=shutil.ignore_patterns('target', '.snfoundry_cache'))
        pool = work / 'pool'
        tests = pool / 'src/tests/test_pool_v4'
        harness = (HERE / 'gate_history.cairo').read_text()
        totals = Counter()
        histories = []
        for seed in range(start, start + count):
            rows, counts = trace(seed, steps)
            histories.append((seed, rows))
            totals.update(counts)
            name = f'gate_history_{seed}'
            path = tests / (name + '.txt')
            path.write_text(''.join(f'{int(word)}\n' for row in rows for word in row))
            harness += f'\n#[test]\nfn {name}() {{ run_history("{path.relative_to(pool)}"); }}\n'
        check_lean(histories)
        with (tests / 'spigot.cairo').open('a') as source:
            source.write('\n' + harness)
        result = subprocess.run(['snforge', 'test', 'gate_history_'], cwd=pool, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env={**os.environ, 'SCARB_OFFLINE': 'true'})
        print(result.stdout)
        if result.returncode or f'Tests: {count} passed, 0 failed' not in result.stdout:
            raise SystemExit('Retry the reported seed with --start SEED --histories 1 --steps N')
        if sum(totals.values()) != count * steps:
            raise ValueError('incomplete gate run')
        print(json.dumps({'first_seed': start, 'histories': count, 'steps': steps,
                          'counts': totals}, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--start', type=int, default=0)
    parser.add_argument('--histories', type=int, default=4)
    parser.add_argument('--steps', type=int, default=32)
    args = parser.parse_args()
    if args.start < 0 or args.histories < 1 or not 1 <= args.steps <= 64:
        parser.error('expected a nonnegative start, positive histories and 1 to 64 steps')
    run(args.start, args.histories, args.steps)
