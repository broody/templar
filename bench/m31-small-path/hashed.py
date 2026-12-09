"""Which functions of the statement account the OS hashes whole, and how much of each runs.

The virtual OS hashes the bytecode of every function the transaction visits (one leaf of the
compiled class's `bytecode_segment_lengths` per Sierra function), so code that sits in a visited
function but never runs still costs Blake compressions.

    hashed.py BLAKE_SITES_JSON CONTRACT [N]     CONTRACT is scarb's target/contract (one class), or a
                                                 class's `.compiled_contract_class.json`
"""
import json
import sys
from pathlib import Path


def main():
    sites, contract = json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2])
    top = int(sys.argv[3]) if len(sys.argv) > 3 else 20
    visited = set(sites['account_visited_pcs'])
    if contract.is_file():  # one class's `.compiled_contract_class.json`, its Sierra beside it
        casm_path = contract
        sierra_path = contract.with_name(contract.name.replace('.compiled_contract_class.json', '.contract_class.json'))
    else:
        casm_path = next(contract.glob('*.compiled_contract_class.json'))
        sierra_path = next(p for p in contract.glob('*.contract_class.json') if 'compiled' not in p.name)
    casm = json.loads(casm_path.read_text())
    sierra = json.loads(sierra_path.read_text())
    names = dict((i, n) for i, n in sierra['sierra_program_debug_info']['user_func_names'])
    code = [int(x, 16) for x in casm['bytecode']]
    rows, start, hashed, words = [], 0, 0, 0
    for i, n in enumerate(casm['bytecode_segment_lengths']):
        ran = sum(1 for pc in range(start, start + n) if pc in visited)
        if ran:
            hashed += n
            words += sum(8 if v >= 2**63 else 2 for v in code[start:start + n])
            rows.append((n - ran, n, ran, i, names.get(i, '(no user function)')))
        start += n
    rows.sort(reverse=True)
    by_seg = sites['blake_by_pc_segment_[compress,finalize]']
    print(json.dumps({'bytecode_felts': len(code), 'hashed_felts': hashed, 'hashed_words_div_16': round(words / 16),
                      'unexecuted_hashed_felts': sum(r[0] for r in rows), 'blake_total': sites['blake_total'],
                      'blake_by_segment': {k: sum(v) for k, v in by_seg.items()}}))
    for r in rows[:top]:
        print('%5d unexecuted of %5d (%4d run) [%3d] %s' % r)


if __name__ == '__main__':
    main()
