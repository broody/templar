"""Standalone checks of the direct statement: run each suite's executable on its test vectors with
`scarb execute` and compare with `reference.py`.

Every valid shape must return exactly the reference's `[chain, pool, binding]`. Every negative case
must panic with its named reason. The two path cases under a dummy input name none: changing the
real input's path must change the binding from that spend's honest one, and changing the dummy's
path must leave it equal. Also records each run's resource usage.

    check.py VECTORS_DIR OUT_DIR
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCARB = '/home/broody/.asdf/installs/scarb/2.18.0/bin/scarb'
P = 2**251 + 17 * 2**192 + 1


def run(suite, out, name, chain, data):
    path = out / f'{suite}-{name}.arguments.json'
    path.write_text(json.dumps([hex(chain), hex(len(data)), *data]))
    r = subprocess.run([SCARB, '--json', '--manifest-path', str(HERE / 'cairo/Scarb.toml'), 'execute', '--no-build',
                        '-p', 'templar_direct_relation', '--executable-name', suite, '--arguments-file', str(path),
                        '--print-program-output', '--print-resource-usage', '--output', 'none'],
                       capture_output=True, text=True, timeout=600)
    log = r.stdout + r.stderr
    (out / f'{suite}-{name}.log').write_text(log)
    lines = [json.loads(line) for line in r.stdout.splitlines() if line.startswith('{') and '"program_output"' in line]
    output = [int(v) % P for v in lines[-1]['program_output'].split()] if lines else None
    usage = lines[-1].get('resources') if lines else None
    return r.returncode, output, usage, log


def main():
    vectors, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=False)
    report, ok = {'cases': []}, True
    for suite in ('blake', 'poseidon'):
        v = json.loads((vectors / f'{suite}.json').read_text())
        chain = int(v['chain'], 16)
        honest = {}
        for case in v['valid']:
            code, output, usage, _ = run(suite, out, case['name'], chain, case['calldata'])
            expect = [int(x, 16) for x in case['expected']]
            passed = code == 0 and output == [3, *expect]
            honest[case['name']] = expect
            ok &= passed
            report['cases'].append({'suite': suite, 'name': case['name'], 'valid': True, 'passed': passed,
                                    'steps': usage and usage.get('n_steps'), 'usage': usage})
            print(suite, case['name'], 'PASS' if passed else f'FAIL {code} {output}', usage and usage.get('n_steps'), flush=True)
        for case in v['negative']:
            code, output, usage, log = run(suite, out, case['name'], chain, case['calldata'])
            if case['reason']:
                # The panic as the runner prints it: `Panicked with 0x… ('reason')`.
                passed = code != 0 and f"('{case['reason']}')" in log
            else:
                rule, want = case['binding']['rule'], int(case['binding']['honest'], 16)
                got = output[3] if code == 0 and output is not None else None
                passed = got is not None and ((got != want) if rule == 'differs' else (got == want))
            ok &= passed
            report['cases'].append({'suite': suite, 'name': case['name'], 'valid': False, 'reason': case['reason'],
                                    'passed': passed})
            print(suite, case['name'], 'PASS' if passed else f'FAIL {code} {log[-300:]}', flush=True)
    report['all_passed'] = ok
    (out / 'report.json').write_text(json.dumps(report, indent=1) + '\n')
    raise SystemExit(0 if ok else 1)


if __name__ == '__main__':
    main()
