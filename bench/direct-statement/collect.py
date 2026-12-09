"""Gather this measurement's runs into `results/summary.json`.

    collect.py RUN_DIR      RUN_DIR is ~/.local/share/templar/runs/client-side/direct

Peak memory of the proving runs comes from `/usr/bin/time` and was not written to a file by the
runs themselves, so it is passed in here as recorded (`PEAKS`).
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# /usr/bin/time "Maximum resident set size", KiB, outis-v0.3.1 prove-outis runs on 2026-12-09.
PEAKS = {'blake-shadow-18': 2_186_464, 'blake-shadow-8': 2_130_992, 'poseidon-shadow-18': 2_214_936,
         'poseidon-shadow-8': 2_223_248, 'sample-18': 2_207_860}


# Mainnet prices read from the local node at block 19,219,056 (2026-12-09), fri per gas unit.
MAINNET_L2_GAS_FRI = 19_488_079_164
MAINNET_L1_DATA_GAS_FRI = 15_856_332_602
# September's measurements (`bench/m31-pool/README.md`), L2 gas per call on a warm pool.
SEPTEMBER = {'m31_single_permutation': {'deposit': 57_700_000, 'transfer': 53_340_000, 'withdrawal': 52_030_000},
             'felt252_reference': {'deposit': 6_270_000, 'transfer': 11_530_000, 'withdrawal': 6_750_000}}


def pool_gas(log_path):
    """L2 gas per call from the `GAS` lines, L1 data gas per call from the twin tests' totals."""
    text = log_path.read_text()
    l2, totals = {}, {}
    for line in text.splitlines():
        if line.startswith('GAS '):
            _, suite, op, gas = line.split()
            l2.setdefault(suite, {})[op] = int(gas)
        if '[PASS]' in line and '::l1_' in line:
            name = line.split('::l1_')[1].split(' ')[0]
            totals[name] = int(line.split('l1_data_gas: ~')[1].split(',')[0])
    out = {'source': str(log_path), 'tests_passed': text.count('[PASS]'), 'tests_failed': text.count('[FAIL]'),
           'mainnet_prices_fri': {'block': 19219056, 'l2_gas': MAINNET_L2_GAS_FRI, 'l1_data_gas': MAINNET_L1_DATA_GAS_FRI},
           'september_l2_gas': SEPTEMBER, 'suites': {}}
    for suite in ('blake', 'poseidon'):
        ops = {}
        for op in ('deposit', 'transfer', 'withdrawal'):
            l2_gas = l2[suite][op]
            l1 = totals[f'{suite}_{op}'] - totals[f'{suite}_base']
            fee = (l2_gas * MAINNET_L2_GAS_FRI + l1 * MAINNET_L1_DATA_GAS_FRI) / 1e18
            ops[op] = {'l2_gas': l2_gas, 'l1_data_gas': l1, 'strk_at_mainnet_prices': round(fee, 4)}
        out['suites'][suite] = {'ops': ops, 'path32_hashing_l2_gas': l2[suite]['path32']}
    return out


def main():
    run = Path(sys.argv[1])
    out = HERE / 'results'
    out.mkdir(exist_ok=True)
    summary = {'date': '2026-12-09', 'scope': 'R0 spend relation (V6 rules) proven directly in Cairo with Blake2s or '
               'felt252 Poseidon notes; virtual OS at sequencer 625929ac on a synthetic fixture; component sizes '
               'from proving b54ed94f; proofs from outis-v0.3.1 (e0035ffc small path)'}
    check = json.loads((run.parent / 'direct-check-2' / 'report.json').read_text())
    summary['standalone_checks'] = {
        s: {'valid_passed': sum(c['passed'] for c in check['cases'] if c['suite'] == s and c['valid']),
            'negative_passed': sum(c['passed'] for c in check['cases'] if c['suite'] == s and not c['valid']),
            'cases': sum(1 for c in check['cases'] if c['suite'] == s),
            'standalone_steps': sorted({c['steps'] for c in check['cases'] if c['suite'] == s and c['valid']})}
        for s in ('blake', 'poseidon')}
    summary['all_standalone_passed'] = check['all_passed']
    runs = {}
    for d in sorted((run / 'runs').iterdir()):
        m = json.loads((d / 'measure.json').read_text())
        sp = m['small_path']
        runs[d.name] = {'calldata_felts': m['calldata_felts'], 'message_ok': m['message_ok'], 'os_steps': m['n_steps'],
                        **{k: sp[k] for k in ('bootloader_steps', 'max_log_size', 'blake_compressions', 'poseidon_instances',
                                              'base_trace_cells', 'memory', 'component_log_sizes')}}
    summary['os_runs'] = runs
    summary['component_size_sets'] = {s: len({json.dumps(r['component_log_sizes'], sort_keys=True)
                                              for k, r in runs.items() if k.startswith(s)}) for s in ('blake', 'poseidon')}
    attribution = {}
    for s in ('blake', 'poseidon'):
        b = json.loads((run / 'runs' / f'{s}-shadow' / 'blake-sites/blake-sites.json').read_text())
        attribution[s] = {'blake_total': b['blake_total'],
                          'by_segment': {k: sum(v) for k, v in b['blake_by_pc_segment_[compress,finalize]'].items()}}
    summary['blake_attribution'] = attribution
    casm = {}
    for s, v in (('blake', 'Blake'), ('poseidon', 'Poseidon')):
        c = json.loads((HERE / 'cairo/target/contract' / f'templar_direct_account_{v}Statement.compiled_contract_class.json').read_text())
        casm[s] = {'scarb_2.18': len(c['bytecode'])}
    casm['blake']['scarb_2.22'], casm['poseidon']['scarb_2.22'] = 4631, 3140  # scratch build, Sierra 1.10.0
    summary['account_casm_felts'] = casm
    proving = {}
    for name, kib in PEAKS.items():
        p = json.loads((run / 'outis' / name / 'summary.json').read_text())
        proving[name] = {**p, 'peak_rss_kib': kib, 'peak_rss_gib': round(kib / 2**20, 2)}
    summary['proving_outis_v0.3.1'] = proving
    summary['pool_gas'] = pool_gas(run.parent / 'direct-pool' / 'snforge.log')
    summary['pool_gas']['frontier'] = 'only complete left nodes stored (pool/src/common.cairo)'
    # The first run, before the change: tree_v3.cairo's algorithm, a frontier write at every left
    # node on the path. Same pools otherwise; 15 leaves in the root tests.
    summary['pool_gas_every_left_write'] = pool_gas(run.parent / 'direct-pool' / 'snforge-all-left-writes.log')
    summary['pool_gas_every_left_write']['frontier'] = 'every left node on the path stored (tree_v3.cairo)'
    summary['pool_root_negative_control'] = ('with no frontier writes, both root tests fail with "root"; restored, '
                                             'all 16 pool tests pass')
    (out / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    print(json.dumps({k: (len(v) if isinstance(v, dict) else v) for k, v in summary.items()}))


if __name__ == '__main__':
    main()
