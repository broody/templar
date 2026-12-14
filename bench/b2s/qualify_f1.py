"""Reproduce the two offline F1 compiler profiles without sharing build output.

Use --full for the extended histories. Each profile receives a private copy
of one source snapshot. Logs survive failures in target/f1.
See docs/reviews/f1-qualification.md for prerequisites and evidence boundaries.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PY = [sys.executable, '-I', '-B', '-u']
TOOLS = {
    '1.8': ('2.18.0', '0.63.0', '2.10.3'),
    '1.10': ('2.22.0', '0.64.1', '2.12.0'),
}


def copy_sources(dest):
    for folder in ('bench/b2s', 'bench/wallet-formats', 'bench/provenance', 'formal/lean'):
        shutil.copytree(ROOT / folder, dest / folder, ignore=shutil.ignore_patterns(
            'target', '.lake', '.snfoundry_cache', '__pycache__', '.venv'))
    for src in ('direct-statement/os_direct', 'm31-small-path/components',
                'm31-small-path/os_fixture', 'm31-small-path/pack'):
        path = Path('bench') / (src + '.py')
        (dest / path).parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / path, dest / path)
    for artifact in ('state-fixture-target/release/templar-state-fixture',
                     'prove-outis-target/release/prove-outis'):
        path = Path('target/m31-small-path') / artifact
        (dest / path).parent.mkdir(parents=True, exist_ok=True)
        (dest / path).symlink_to((ROOT / path).resolve(strict=True))


def environment(work, profile, prefix):
    env = dict(os.environ, SCARB_OFFLINE='true')
    if prefix:
        env['PATH'] = prefix + os.pathsep + env['PATH']
    versions = {}
    scarb, foundry, compiler = TOOLS[profile]
    for tool, expect in [('scarb', scarb), ('sncast', foundry), ('snforge', foundry),
                         ('universal-sierra-compiler', compiler)]:
        version = subprocess.check_output([tool, '--version'], env=env, cwd=work, text=True)
        if version.split()[:2] != [tool, expect]:
            raise RuntimeError(f'{profile} requires {tool} {expect}, saw {version.strip()}')
        versions[tool] = expect
    return env, versions


def run_profile(work, profile, prefix, args, logs, report):
    env, versions = environment(work, profile, prefix)
    record = report[profile] = dict(tools=versions, passed=[])
    folder = logs / profile
    folder.mkdir()

    def run(name, command, cwd='.', required=()):
        path = folder / (name + '.log')
        print(profile, name, flush=True)
        with path.open('w') as stream:
            proc = subprocess.run(command, cwd=work / cwd, env=env, stdout=stream,
                                  stderr=subprocess.STDOUT)
        output = path.read_text()
        missing = [msg for msg in required if msg not in output]
        if proc.returncode or missing:
            raise RuntimeError(f'{path} exited {proc.returncode}, missing {missing!r}\n{output[-1100:]}')
        record['passed'].append(name)
        return output

    def python(name, path, *params, required=()):
        return run(name, [*PY, 'bench/' + path + '.py', *params], required=required)

    suite = ('Tests: 311 passed, 0 failed, 0 ignored, 0 filtered out',)
    refinement = ('F1SierraRoute.lean equations and 15 route operand checks passed',
                  'Checked 42 Cairo entry and helper bodies',
                  'Checked 12 Cairo source substitutions',
                  'Checked 9 gate and spend selectors and 13 Sierra operand slices',
                  'Checked 71 gate operand substitutions',
                  'Checked 50 lifecycle attempts in each of 2 storage modes',
                  'Checked note rounds, root stamps, decision leaf and path writes',
                  'Checked 10 Lean snapshots in each of 2 storage modes including rollback',
                  'Checked grant order, lifetime claims, release and retirement in both modes')
    if profile == '1.8':
        python('statement', 'b2s/verify_f1_sierra')
        python('pool', 'b2s/verify_f1_pool', '--storage', required=refinement)
        python('proofs', 'b2s/prove_f1', '--verify', 'bench/b2s/results/f1-native')
        run('pool-tests', ['snforge', 'test'], 'bench/b2s/pool', suite)
        run('lean-build', ['lake', 'build'], 'formal/lean')
        run('lean-tests', ['lake', 'test'], 'formal/lean')
    else:
        python('release', 'b2s/verify_f1_release', '--full',
               required=(*suite, *refinement, 'Four native proofs verified'))
    record['refinement'] = dict(route_operands=15, storage_effects=True, payout_retry=True,
                                cairo_bodies=42, source_controls=12, gate_slices=13,
                                gate_operands=71, selectors=9, lifecycle_attempts_per_mode=50,
                                lifetime_claims=True, out_of_order_grants=True,
                                storage_snapshots={'nodes': 10, 'frontier': 10})
    python('vectors', 'b2s/check_f1', '--jobs', str(args.jobs),
           required=('F1: 53 accepted, 79 rejected, 0 mismatches',))
    if profile == '1.8':
        python('wallet', 'wallet-formats/check')
        python('wallet-f1', 'wallet-formats/check_provisional')
        python('recovery', 'wallet-formats/check_f1_recovery')
        python('backlog-tests', 'provenance/check_reviewer_backlog')
        grid = python('backlog', 'provenance/reviewer_backlog')
        reference = work / 'bench/provenance/reviewer_backlog.json'
        if json.loads(grid) != json.loads(reference.read_text()):
            raise ValueError('reviewer backlog results differ')
        record['backlog_scenarios'] = len(json.loads(grid)['results'])
        return
    for name, count, start, hops in [('payments', 2048 if args.full else 32, 0, 0),
                                     ('long', 32 if args.full else 2, 2048, 32)]:
        results = python(name, 'b2s/check_f1_histories', '--jobs', str(args.jobs),
                         '--histories', str(count), '--start', str(start), '--hops', str(hops))
        record[name] = json.loads(results.splitlines()[-1])
    histories = 64 if args.full else 4
    gates = python('gates', 'b2s/check_gate_histories', '--histories', str(histories), '--steps', '32',
                   required=(f'Lean matched {histories*32} gate actions',))
    record['gates'] = json.loads(gates.splitlines()[-1])
    record['gates']['lean_actions'] = histories*32


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--legacy-path', default=os.getenv('TEMPLAR_F1_LEGACY_PATH'))
    parser.add_argument('--modern-path', default=os.getenv('TEMPLAR_F1_MODERN_PATH'))
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--full', action='store_true')
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('jobs must be positive')
    dest = ROOT / 'target/f1'
    dest.mkdir(exist_ok=True, parents=True)
    logs = Path(tempfile.mkdtemp(dir=dest, prefix='checks-'))
    print('Logs', logs, flush=True)
    report = dict(full=args.full, complete=False)
    try:
        with tempfile.TemporaryDirectory(prefix='templar-snapshot-') as tmp:
            snapshot = Path(tmp)
            copy_sources(snapshot)
            for profile, prefix in [('1.8', args.legacy_path), ('1.10', args.modern_path)]:
                with tempfile.TemporaryDirectory(prefix='templar-qualification-') as private:
                    work = Path(private) / 'templar'
                    # The two pinned Rust tools are shared through symlinks.
                    shutil.copytree(snapshot, work, symlinks=True)
                    run_profile(work, profile, prefix, args, logs, report)
        report['complete'] = True
    finally:
        (logs / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('Passed', logs / 'report.json')


if __name__ == '__main__':
    main()
