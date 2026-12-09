"""Gather this measurement's run directories into `results/summary.json`.

    collect.py RUN_DIR      RUN_DIR is ~/.local/share/templar/runs/client-side

Peak memory of the proving runs comes from `/usr/bin/time` and was not written to a file by the
runs themselves, so it is passed in here as recorded (`PEAKS`).
"""
import json
import shutil
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import components  # noqa: E402

# /usr/bin/time "Maximum resident set size", KiB, from the runs on 2026-12-09 (README, Proving).
PEAKS = {
    'small-proof-2b495a3/bound-full-16': 43_696_644,
    'outis-v0.3.1/sample-18': 2_196_580,
    'outis-v0.3.1/bound-full-18': 8_331_660,
    'outis-v0.3.1/bound-full-8': 8_302_412,
}


def load(p):
    return json.loads(Path(p).read_text())


def os_run(d):
    m = load(d / 'measure.json')
    sp = m.pop('small_path')
    return {**{k: m[k] for k in ('proof', 'encoding', 'calldata_felts', 'n_steps', 'message_ok')},
            **{k: sp[k] for k in ('over_limit', 'at_limit', 'max_log_size', 'blake_compressions', 'poseidon_instances',
                                  'assert_eq_double_deref_rows', 'add_opcode_small_rows', 'memory', 'base_trace_cells',
                                  'bootloader_steps', 'component_log_sizes')}}


def main():
    run = Path(sys.argv[1])
    out = HERE / 'results'
    out.mkdir(exist_ok=True)
    summary = {'date': '2026-12-09', 'scope': 'R0 V6 on the small privacy path: calldata packing and bytecode trims, '
               'virtual OS at sequencer 625929ac on a synthetic fixture (live Sepolia state for the baseline), '
               'component sizes from proving b54ed94f, proofs from b54ed94f and outis-v0.3.1 (e0035ffc)'}
    live = {}
    for case in ('transfer', 'full', 'nft'):
        m = load(run / 'baseline/measure' / case / 'measure-os.json')
        r = components.report(run / 'baseline/measure', case)
        live[case] = {'block': m['block'], 'message_ok': m['message_ok'], 'n_steps': m['resources']['n_steps'],
                      **{k: r[k] for k in ('over_limit', 'at_limit', 'blake_compressions', 'poseidon_instances',
                                           'assert_eq_double_deref_rows', 'base_trace_cells')}}
    summary['baseline_live_sepolia'] = live
    fixture = {}
    for d in sorted((run / 'fixture-runs').iterdir()):
        if (d / 'measure.json').exists():
            fixture[d.name] = os_run(d)
    summary['fixture_runs'] = fixture
    attribution = {}
    for name in ('base-full', 'packed-full', 'trim-full', 'bound-full'):
        s = load(run / 'fixture-runs' / name / 'blake-sites/blake-sites.json')
        attribution[name] = {'blake_total': s['blake_total'],
                             'by_segment': {k: sum(v) for k, v in s['blake_by_pc_segment_[compress,finalize]'].items()},
                             'account_visited_pcs': len(s['account_visited_pcs'])}
    summary['blake_attribution'] = attribution
    summary['standalone_checks'] = {}
    for name in ('packed', 'trim', 'bound'):
        r = load(run / f'validate-{name}' / 'report.json')
        summary['standalone_checks'][name] = {'all_passed': r['all_passed'], 'cases': len(r['cases'])}
    builds = {}
    for name in ('base', 'packed', 'trim', 'bound'):
        work = ROOT / 'target/m31-small-path' / f'bridge-{name}'
        rec = load(work / ('build-record.json' if name == 'base' else 'packed-build-record.json'))
        builds[name] = rec['account_felts']
    summary['account_felts'] = builds
    rows = [json.loads(line) for line in (run / 'size-sample.jsonl').read_text().splitlines()]
    packed = [r['packed'] for r in rows]
    summary['proof_size_sample'] = {'proofs': len(rows), 'shape': rows[0]['shape'],
                                    'standard': [min(r['standard'] for r in rows), max(r['standard'] for r in rows)],
                                    'packed_min_median_max': [min(packed), int(statistics.median(packed)), max(packed)],
                                    'packed_mean': round(statistics.mean(packed), 1),
                                    'packed_stdev': round(statistics.pstdev(packed), 1)}
    shutil.copy(run / 'size-sample.jsonl', out / 'size-sample.jsonl')
    proving = {}
    small = run / 'fixture-runs/bound-full/small-proof'
    proving['small-proof-2b495a3/bound-full-16'] = {**load(small / 'summary.json'), 'verify': load(small / 'verify.json')}
    for name in ('sample-18', 'bound-full-18', 'bound-full-8'):
        proving[f'outis-v0.3.1/{name}'] = load(run / 'outis-prover' / name / 'summary.json')
    for k, kib in PEAKS.items():
        proving[k]['peak_rss_kib'] = kib
        proving[k]['peak_rss_gib'] = round(kib / 2**20, 2)
    # The control: the trimmed build still has blake_g at 2^21, and the small path must refuse it.
    proving['outis-v0.3.1/trim-full-18'] = {'refused': True, 'exit_code': 101, 'wall_seconds': 6.81,
                                            'message': 'Not enough twiddles! (stwo core/poly/utils.rs:103)',
                                            'peak_rss_kib': 20_316_248, 'peak_rss_gib': round(20_316_248 / 2**20, 2),
                                            'memory_cap_gib': 64}
    summary['virtual_os_program_felts'] = {'625929ac (these runs)': 11422, '148de445 (Sepolia gateway)': 11426}
    sample = components.report(run, 'sample')
    proving['outis-v0.3.1/sample-18']['base_trace_cells'] = sample['base_trace_cells']
    proving['outis-v0.3.1/bound-full-18']['base_trace_cells'] = fixture['bound-full']['base_trace_cells']
    summary['proving'] = proving
    (out / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    print(json.dumps({k: (len(v) if isinstance(v, dict) else v) for k, v in summary.items()}))


if __name__ == '__main__':
    main()
