"""Small-path fit of virtual-OS runs: each Cairo component's log size from `prove-small trace`,
and the counts that drive the components nearest the 2^20 limit.

    components.py RUN_DIR CASE...     RUN_DIR/CASE/trace holds the trace mode's output
"""
import json
import sys
from pathlib import Path

LIMIT = 20


def report(run, case):
    t = Path(run) / case / 'trace'
    claim = json.loads((t / 'claim.json').read_text())
    boot = json.loads((t / 'boot.json').read_text())
    small = json.loads((t / 'small-path.json').read_text())
    sizes = {k: v['log_size'] for k, v in claim.items() if isinstance(v, dict) and 'log_size' in v}
    rows = boot['opcode_rows']
    return {
        'case': case,
        'bootloader_steps': boot['n_steps'],
        'over_limit': {k: v for k, v in sorted(sizes.items()) if v > LIMIT},
        'at_limit': sorted(k for k, v in sizes.items() if v == LIMIT),
        'max_log_size': max(sizes.values()),
        'blake_compressions': rows['blake_compress_opcode'],
        'poseidon_instances': boot['builtin_instance_counter']['poseidon_builtin'],
        'assert_eq_double_deref_rows': rows['assert_eq_opcode_double_deref'],
        'add_opcode_small_rows': rows['add_opcode_small'],
        'memory': boot['memory'],
        'base_trace_cells': small['base_trace_cells'],
        'base_columns_by_log_size': small['base_columns_by_log_size'],
        'component_log_sizes': sizes,
    }


def main():
    run, cases = sys.argv[1], sys.argv[2:]
    for case in cases:
        r = report(run, case)
        print(json.dumps({k: v for k, v in r.items() if k not in ('component_log_sizes', 'base_columns_by_log_size')}))


if __name__ == '__main__':
    main()
