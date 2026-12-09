"""Standalone Cairo checks of the packed-calldata bridge against the baseline bridge, on real R0 V6
client proofs. No OS, no large or small proof.

For every shape and both `valid_until` extremes, the packed bridge must accept the packed proof and
return exactly what the baseline bridge returns for the standard proof: `[chain, pool, token_out,
binding]`, the binding recomputed independently (bench/adr8/ref_poseidon.py). It must refuse:
- each of the circuit's eleven admitted forgeries, by the same named check as the baseline;
- tampered statement limbs (packed after tampering), a flipped bit in the packed proof body, a
  trailing felt and a missing felt;
- encodings the standard form could never produce: a QM31 slot equal to P, a QM31 felt at or above
  2^128, a QM31 whose last slot is 2^32, and a hash felt at or above 2^128.

It also records each run's resource usage for both bridges.

    validate_packed.py BASE_WORK PACKED_WORK PROOFS OUT
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'm31-private-wrapper/client-port'))
from validate_bridge_proving import CHAIN, run  # noqa: E402
import validate_bridge_r6 as r6  # noqa: E402
import pack  # noqa: E402

P = 2**31 - 1


def packed(data):
    """`[len, *proof]` in the standard encoding to the same in the packed encoding."""
    felts = pack.pack(data[1:])
    return [len(felts), *felts]


def statement_args(pub, chain=CHAIN, **over):
    return r6.args(pub, [], chain=chain, **over)


def usage(line):
    return line.strip() if line else None


def main():
    base, work, proofs, out = map(Path, sys.argv[1:5])
    out.mkdir(parents=True, exist_ok=False)
    cases = []   # (name, bridge, arguments, expected output or None, expected rejection reason or None)
    for name in r6.SHAPES + ['valid-until-1', 'valid-until-max']:
        pub, data = r6.load(proofs / name)
        expect = [CHAIN, int(pub['pool'], 16), int(pub['token_out'], 16), r6.binding(pub)]
        cases.append((f'{name}-baseline', base, statement_args(pub) + data, expect, None))
        cases.append((f'{name}-packed', work, statement_args(pub) + packed(data), expect, None))
    for kind, reason in r6.FORGERIES.items():
        pub, data = r6.load(proofs / f'forge-{kind}', forged=True)
        cases.append((f'forge-{kind}', work, statement_args(pub, chain=int(pub['chain'], 16)) + packed(data), None, reason))
    pub, data = r6.load(proofs / 'transfer')
    good = packed(data)
    head = statement_args(pub)
    for label, at, reason in [('tag', 0, 'statement tag'), ('nullifier', 38, None), ('padding-129', 129, 'statement padding'),
                              ('valid-until', r6.VALID_UNTIL_AT, None)]:
        bad = data.copy()
        bad[2 + at] = (bad[2 + at] + 1) % P
        cases.append((f'tampered-{label}', work, head + packed(bad), None, reason))
    bad = good.copy()
    bad[len(bad) // 2] ^= 1
    cases.append(('proof-body', work, head + bad, None, None))
    cases.append(('trailing', work, head + [good[0] + 1, *good[1:], 0], None, 'trailing proof data'))
    cases.append(('truncated', work, head + [good[0] - 1, *good[1:-1]], None, 'INVALID_PROOF_ENCODING'))
    cases.append(('wrong-pool', work, statement_args(pub, pool=hex(int(pub['pool'], 16) + 1)) + good, None, 'context'))
    # Encodings outside the packed form. Packed felt 1 is the first statement output, a QM31
    # (felt 0 is the output count); the first hash is the first commitment, located by walking
    # the packed layout.
    q = good[2]
    slots = [(q >> (31 * i)) & P for i in range(3)] + [q >> 93]
    with_p = q - slots[0] + P
    cases.append(('qm31-slot-equals-p', work, head + [*good[:2], with_p, *good[3:]], None, 'INVALID_PROOF_ENCODING'))
    cases.append(('qm31-at-2^128', work, head + [*good[:2], q + 2**128, *good[3:]], None, 'INVALID_PROOF_ENCODING'))
    cases.append(('qm31-last-slot-2^32', work, head + [*good[:2], (q & (2**93 - 1)) + (2**32 << 93), *good[3:]], None,
                  'INVALID_PROOF_ENCODING'))
    n_out = good[1]
    first_hash = 2 + n_out + 1 + pack.N_COMPONENTS + pack.N_FRI_CONFIG + 1  # after the commitments' length
    assert good[first_hash - 1] == 4, 'four tree commitments'
    cases.append(('hash-at-2^128', work, head + [*good[:first_hash], good[first_hash] + 2**128, *good[first_hash + 1:]], None,
                  'INVALID_PROOF_ENCODING'))
    report = {'scope': 'standalone Cairo execution of the baseline and packed R0 V6 bridges on real client proofs; '
                       'no OS, no small or large proof', 'cases': []}
    ok = True
    for name, bridge, arguments, expect, reason in cases:
        code, output, use = run(bridge, out, name, arguments)
        log = (out / f'{name}.log').read_text()
        # The runner prints the returned array with its length first, and felts as signed values.
        accepted = code == 0 and output is not None and [v % r6.ref.P for v in output] == [len(expect), *expect] \
            if expect else False
        refused = expect is None and code != 0 and (reason is None or reason in log)
        passed = accepted if expect else refused
        ok &= passed
        report['cases'].append({'name': name, 'bridge': 'baseline' if bridge == base else 'packed', 'passed': passed,
                                'exit': code, 'expected_reason': reason, 'usage': usage(use),
                                'calldata_felts': len(arguments)})
        print(json.dumps(report['cases'][-1]), flush=True)
    report['all_passed'] = ok
    (out / 'report.json').write_text(json.dumps(report, indent=1) + '\n')
    raise SystemExit(0 if ok else 1)


if __name__ == '__main__':
    main()
