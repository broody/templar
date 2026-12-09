"""Standalone checks for Templar's Blake2s R0 spend relation.

Builds the `r0` executable once up front, generates the valid shapes and
negative cases with `reference.py`, runs each through `r0` using
`scarb execute --no-build`, and compares the program output or panic reason
against the independent Python reference.

Run from the repository root:
    python3 -I bench/b2s/check.py
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import reference  # noqa: E402

MANIFEST = str(HERE / 'cairo/Scarb.toml')
P = reference.P


def build():
    """Build `templar_b2s_relation` (`r0`) once up front; fail immediately on build error."""
    cmd = ['scarb', '--manifest-path', MANIFEST, 'build', '-p', 'templar_b2s_relation']
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        log = (r.stdout + r.stderr).strip()
        print(f'[FAIL] build code={r.returncode} {log[-400:]}', flush=True)
        print('Tests: 0 passed, 1 failed', flush=True)
        raise SystemExit(1)


def run(chain, data):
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
        'r0',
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
    ]
    failed = 0
    for label, path, expect in pairs:
        got = path.read_text() if path.exists() else None
        if got != expect:
            print(f'[FAIL] generated-{label} out of sync with reference.py', flush=True)
            failed += 1
    return failed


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

    print(f'Tests: {passed} passed, {failed} failed', flush=True)
    raise SystemExit(0 if failed == 0 else 1)


if __name__ == '__main__':
    main()
