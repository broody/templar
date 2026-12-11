"""Standalone checks for Templar's Blake2s R0 and P1 spend relations.

Builds both executables once up front, generates valid shapes and
negative cases with `reference.py`, runs each through its executable using
`scarb execute --no-build`, and compares the program output or panic reason
against the independent Python reference.

Run from the repository root:
    python3 -I bench/b2s/check.py
"""
import json
import random
from copy import deepcopy
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reference  # noqa: E402

MANIFEST = str(HERE / 'cairo/Scarb.toml')
P = reference.P


def build():
    """Build both relation executables once up front; fail immediately on build error."""
    cmd = ['scarb', '--manifest-path', MANIFEST, 'build', '-p', 'templar_b2s_relation']
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        log = (r.stdout + r.stderr).strip()
        print(f'[FAIL] build code={r.returncode} {log[-400:]}', flush=True)
        print('Tests: 0 passed, 1 failed', flush=True)
        raise SystemExit(1)


def run(chain, data, executable='r0'):
    args = ','.join(str(x) for x in [chain, len(data), *data])
    cmd = [
        'scarb',
        '--json',
        '--manifest-path',
        MANIFEST,
        'execute',
        '--no-build',
        '-p',
        'templar_b2s_relation',
        '--executable-name',
        executable,
        '--arguments',
        args,
        '--print-program-output',
        '--print-resource-usage',
        '--output',
        'none',
    ]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    log = r.stdout + r.stderr
    lines = [
        json.loads(line)
        for line in r.stdout.splitlines()
        if line.startswith('{') and '"program_output"' in line
    ]
    output = [int(v) % P for v in lines[-1]['program_output'].split()] if lines else None
    usage = lines[-1].get('resources') if lines else None
    return r.returncode, output, usage, log


def check_generated_files():
    """Confirm checked-in generated Cairo files match `reference.py` byte-for-byte."""
    pairs = [
        ('zeros.cairo', HERE / 'pool/src/zeros.cairo', reference.zeros_cairo()),
        (
            'statement_vectors.cairo',
            HERE / 'pool/src/tests/statement_vectors.cairo',
            reference.statement_vectors_cairo(),
        ),
        (
            'policy_statement_vectors.cairo',
            HERE / 'pool/src/tests/policy_statement_vectors.cairo',
            reference.policy_statement_vectors_cairo(),
        ),
    ]
    failed = 0
    for label, path, expect in pairs:
        got = path.read_text() if path.exists() else None
        if got != expect:
            print(f'[FAIL] generated-{label} out of sync with reference.py', flush=True)
            failed += 1
    return failed


def check_policy_hashes():
    """Pin the draft policy hash encodings independently of the R0 Cairo executable."""
    b = reference.PolicyBlake
    outcome = b.outcome(1, 7, [(1, 2, 3, 4, 5), (0, 0, 0, 0, 0)], 6, 8)
    rest = b.orest(1, 2, 3)
    policy = b.policy(4, 5, 6, 7, 8, outcome, rest)
    cases = [
        ('pnk', b.pnk(1), 0xd237b8ec8cdc5359869edacf4b60aebe1dcfd3e944e1e48ba6e485b4e7644e32),
        ('precv', b.precv(2, 3), 0x778b54c530d7d89147eb1663653b686e5ee46f520e244525c34471be89aea3a0),
        ('orest', rest, 0xeb0e4f084ed5f4f82a62f5ff88d0b6ed87da7b46ab24fab5e0efef90f05eac12),
        ('outcome', outcome, 0x916b26ac9bd9e4df135e75f63267d0ac4d7da276f4e7308631dcd5fdc454b76f),
        ('policy', policy, 0xc6721442cee8977196b2cb653e81d6ee2004bcad9d39016be423e420877d7a01),
        ('policy-id', b.policy_id(9, 10, 11, 12, policy),
         0x36765c8d017f17ce1d1a80045731c99287dbe1cdded3e5cca3460d2422b9fd21),
    ]
    passed = 0
    for name, actual, expected in cases:
        if actual == expected:
            print(f'[PASS] policy-hash-{name}', flush=True)
            passed += 1
        else:
            print(f'[FAIL] policy-hash-{name}: got {actual:#x}', flush=True)
    return passed, len(cases) - passed


def check_policy_relation():
    """Compare P1 Cairo results with the Python relation and reject malformed witnesses."""
    rng = random.Random(0x5031)
    shapes = ('refund', 'fixed', 'partial', 'withdrawal', 'split', 'split-all', 'slot3', 'boundary')
    witnesses = {shape: reference.policy_witness(shape, rng) for shape in shapes}
    passed = failed = 0
    for shape, witness in witnesses.items():
        code, output, usage, log = run(witness['chain'], reference.policy_calldata(witness), 'p1')
        expected = [3, *reference.policy_expected(witness)]
        ok = code == 0 and output == expected and usage is not None
        if ok:
            print(f"[PASS] p1-{shape} ({usage['n_steps']} steps)", flush=True)
            passed += 1
        else:
            print(f'[FAIL] p1-{shape}: {output}, {log[-300:]}', flush=True)
            failed += 1

    # Offsets belong to policy_calldata. R0's separate negative suite remains unchanged.
    cases = []
    def case(name, shape, edits, reason, chain=None, trim=0, extra=None):
        w = witnesses[shape]
        data = reference.policy_calldata(w)
        for offset, value in edits:
            data[offset] = value
        if trim:
            data = data[:-trim]
        if extra is not None:
            data.append(extra)
        cases.append((name, w['chain'] if chain is None else chain, data, reason))

    case('zero-chain', 'fixed', [], 'zero context', chain=0)
    case('zero-pool', 'fixed', [(0, 0)], 'zero context')
    case('zero-token', 'fixed', [(1, 0)], 'zero context')
    for name, pos in [('pool', 0), ('token', 1), ('controller', 2), ('recipient', 11)]:
        case('range-' + name, 'fixed', [(pos, 2**251)], 'address range')
    case('deadline-range', 'fixed', [(5, 2**64)], 'u64 range')
    case('not-before-range', 'fixed', [(8, 2**64)], 'u64 range')
    case('index-range', 'fixed', [(6, 4)], 'index')
    case('index-u8-range', 'fixed', [(6, 256)], 'index')
    case('kind-zero', 'fixed', [(7, 0)], 'kind')
    case('kind-three', 'fixed', [(7, 3)], 'kind')
    case('x-range', 'fixed', [(9, 2**128)], 'u128 range')
    case('amount-range', 'fixed', [(17, 2**128)], 'u128 range')
    case('withdrawal-range', 'partial', [(12, 2**128)], 'u128 range')
    case('output-amount-range', 'fixed', [(36, 2**128)], 'u128 range')
    case('position-range', 'fixed', [(18, 2**32)], 'position')
    case('digest-low-range', 'fixed', [(13, 2**128)], 'digest range')
    case('digest-high-range', 'fixed', [(14, 2**128)], 'digest range')
    case('sibling-range', 'fixed', [(45, 2**128)], 'digest range')
    case('zero-cap', 'fixed', [(13, 0), (14, 0)], 'input encoding')
    case('zero-input-rho', 'fixed', [(15, 0), (16, 0)], 'input encoding')
    case('zero-input-amount', 'fixed', [(17, 0)], 'input encoding')
    case('bad-output-flag', 'fixed', [(31, 2)], 'output flag')
    case('zero-output-receiver', 'fixed', [(32, 0), (33, 0)], 'output encoding')
    case('zero-output-rho', 'fixed', [(34, 0), (35, 0)], 'output encoding')
    case('zero-output-delivery', 'fixed', [(37, 0)], 'output delivery')
    case('zero-fixed-amount', 'fixed', [(36, 0)], 'fixed amount')
    case('second-zero-receiver', 'fixed', [(39, 0), (40, 0)], 'output encoding')
    case('second-zero-rho', 'fixed', [(41, 0), (42, 0)], 'output encoding')
    case('second-zero-delivery', 'fixed', [(44, 0)], 'output delivery')
    case('second-zero-amount', 'fixed', [(43, 0)], 'fixed amount')
    for name, pos in [('receiver', 32), ('rho', 34), ('amount', 36), ('delivery', 37)]:
        case('inactive-first-' + name, 'withdrawal', [(pos, 1)], 'inactive output')
    for name, pos in [('receiver', 39), ('rho', 41), ('amount', 43), ('delivery', 44)]:
        case('inactive-' + name, 'refund', [(pos, 1)], 'inactive output')
    case('withdrawal-no-amount', 'fixed', [(11, 42)], 'withdrawal')
    case('withdrawal-no-recipient', 'partial', [(11, 0)], 'withdrawal')
    case('fixed-x', 'fixed', [(9, 1)], 'fixed x')
    case('conservation-under', 'fixed', [(36, 39)], 'conservation')
    case('conservation-over', 'fixed', [(36, 41)], 'conservation')
    case('conservation-wrapped', 'fixed', [(36, 2**128 - 1), (43, 101)], 'conservation')
    case('empty-output', 'withdrawal', [(11, 0), (12, 0)], 'empty output')
    case('split-amount', 'split', [(36, 1)], 'split amount')
    case('split-inactive', 'split', [(38, 0), (39, 0), (40, 0), (41, 0), (42, 0), (44, 0)], 'split active')
    case('split-withdrawal', 'split', [(11, 42), (12, 1)], 'split withdrawal')
    case('split-zero-x', 'split', [(9, 0)], 'split x')
    case('split-too-large', 'split', [(9, 101)], 'split x')
    case('refund-split', 'split', [(6, 0)], 'refund')
    case('refund-not-before', 'refund', [(8, 1)], 'refund')
    case('refund-inactive', 'refund', [(31, 0), (32, 0), (33, 0), (34, 0), (35, 0), (36, 0), (37, 0)], 'refund')
    case('refund-withdrawal', 'partial', [(6, 0), (8, 0)], 'refund')
    case('short', 'fixed', [], 'short data', trim=1)
    case('trailing', 'fixed', [], 'trailing data', extra=1)
    for name, chain, data, reason in cases:
        code, _, _, log = run(chain, data, 'p1')
        if code != 0 and f"('{reason}')" in log:
            print(f'[PASS] p1-{name}', flush=True)
            passed += 1
        else:
            print(f'[FAIL] p1-{name}: expected {reason}; {log[-250:]}', flush=True)
            failed += 1
    # Every bound field must affect the independently computed binding. Changes to a path or
    # policy witness are valid relations with a different public statement, not panic cases.
    fixed = witnesses['fixed']
    refund = witnesses['refund']
    mutations = []
    for field in ('chain', 'pool', 'token', 'controller', 'class', 'handle', 'deadline',
                  'not_before', 'data', 'cap', 'rho', 'position', 'salt'):
        altered = deepcopy(fixed)
        altered[field] ^= 1
        mutations.append((field, fixed, altered))
    for field in ('receiver', 'rho', 'delivery'):
        altered = deepcopy(fixed)
        out = list(altered['outputs'][0])
        out[{'receiver': 1, 'rho': 2, 'delivery': 4}[field]] ^= 1
        altered['outputs'][0] = tuple(out)
        mutations.append(('out-' + field, fixed, altered))
    for slot in (0, 2, 3):
        altered = deepcopy(fixed)
        altered['slots'][slot] ^= 1
        mutations.append((f'slot-{slot}', fixed, altered))
    altered = deepcopy(fixed)
    altered['siblings'][0] ^= 1
    mutations.append(('sibling', fixed, altered))
    altered = deepcopy(refund)
    altered['rest'] ^= 1
    mutations.append(('refund-rest', refund, altered))
    altered = deepcopy(witnesses['split'])
    altered['x'] += 1
    mutations.append(('split-x', witnesses['split'], altered))
    altered = deepcopy(fixed)
    altered['index'] = 3
    mutations.append(('index-selection', fixed, altered))
    partial = witnesses['partial']
    altered = deepcopy(partial)
    altered['recipient'] += 1
    mutations.append(('withdrawal-recipient', partial, altered))
    altered = deepcopy(partial)
    altered['withdrawal'] += 1
    out = list(altered['outputs'][0])
    out[3] -= 1
    altered['outputs'][0] = tuple(out)
    mutations.append(('withdrawal-amount', partial, altered))
    altered = deepcopy(fixed)
    first, second = map(list, altered['outputs'])
    first[3] += 1
    second[3] -= 1
    altered['outputs'] = [tuple(first), tuple(second)]
    mutations.append(('fixed-amounts', fixed, altered))
    for name, original, altered in mutations:
        expected = reference.policy_expected(altered)
        honest = reference.policy_expected(original)
        code, output, _, log = run(altered['chain'], reference.policy_calldata(altered), 'p1')
        if code == 0 and output == [3, *expected] and expected[-1] != honest[-1]:
            print(f'[PASS] p1-binding-{name}', flush=True)
            passed += 1
        else:
            print(f'[FAIL] p1-binding-{name}: {output}, {log[-200:]}', flush=True)
            failed += 1
    for name, original, field, slot in [('selected-slot', fixed, 'slots', 1),
                                         ('other-slots-on-refund', refund, 'slots', 2)]:
        altered = deepcopy(original)
        altered[field][slot] ^= 1
        expected = reference.policy_expected(original)
        code, output, _, log = run(altered['chain'], reference.policy_calldata(altered), 'p1')
        if code == 0 and output == [3, *expected]:
            print(f'[PASS] p1-ignored-{name}', flush=True)
            passed += 1
        else:
            print(f'[FAIL] p1-ignored-{name}: {output}, {log[-200:]}', flush=True)
            failed += 1
    altered = deepcopy(fixed)
    altered['rest'] ^= 1
    code, output, _, log = run(altered['chain'], reference.policy_calldata(altered), 'p1')
    if code == 0 and output == [3, *reference.policy_expected(fixed)]:
        print('[PASS] p1-ignored-nonrefund-rest', flush=True)
        passed += 1
    else:
        print(f'[FAIL] p1-ignored-nonrefund-rest: {output}, {log[-200:]}', flush=True)
        failed += 1
    return passed, failed


def main():
    build()
    valid, neg = reference.generate_vectors()
    passed, failed = 0, check_generated_files()

    for case in valid:
        code, output, usage, log = run(case['chain'], case['calldata'])
        expect = [3, *case['expected']]
        steps = usage.get('n_steps') if usage else None
        if code == 0 and output == expect and steps is not None and steps < 25000:
            print(f"[PASS] {case['name']} ({steps} steps)", flush=True)
            passed += 1
        elif code == 0 and output == expect:
            print(f"[FAIL] {case['name']} steps={steps} exceeds 25000", flush=True)
            failed += 1
        else:
            reason = (
                f'code={code} output={output}'
                if output is not None
                else f'code={code} {log.strip()[-200:]}'
            )
            print(f"[FAIL] {case['name']} {reason}", flush=True)
            failed += 1

    for case in neg:
        code, output, _, log = run(case['chain'], case['calldata'])
        if case['reason'] is not None:
            want = f"('{case['reason']}')"
            ok = code != 0 and want in log
            detail = f'expected panic {want}, got code={code} {log.strip()[-200:]}'
        else:
            rule, honest = case['binding']
            got = output[3] if code == 0 and output is not None and len(output) == 4 else None
            ok = got is not None and ((got != honest) if rule == 'differs' else (got == honest))
            detail = f'expected binding {rule} {hex(honest)}, got code={code} output={output}'
        if ok:
            print(f"[PASS] {case['name']}", flush=True)
            passed += 1
        else:
            print(f"[FAIL] {case['name']} {detail}", flush=True)
            failed += 1

    policy_passed, policy_failed = check_policy_hashes()
    passed += policy_passed
    failed += policy_failed
    relation_passed, relation_failed = check_policy_relation()
    passed += relation_passed
    failed += relation_failed
    print(f'Tests: {passed} passed, {failed} failed', flush=True)
    raise SystemExit(0 if failed == 0 else 1)


if __name__ == '__main__':
    main()
