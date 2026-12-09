"""Decode a compiled class's CASM enough to list, for one function, the calls each region makes.

    casm_calls.py CONTRACT_DIR FUNCTION_INDEX [FROM TO]     offsets relative to the function
"""
import collections
import json
import sys
from pathlib import Path

P = 2**251 + 17 * 2**192 + 1


def decode(word):
    flags = word >> 48
    op1_src = (flags >> 2) & 7
    pc_update = (flags >> 7) & 7
    opcode = (flags >> 12) & 7
    return {'imm': op1_src == 1, 'pc_update': pc_update, 'opcode': opcode}


def main():
    contract, fn = Path(sys.argv[1]), int(sys.argv[2])
    casm = json.loads(next(contract.glob('*.compiled_contract_class.json')).read_text())
    sierra = json.loads(next(p for p in contract.glob('*.contract_class.json') if 'compiled' not in p.name).read_text())
    names = dict((i, n) for i, n in sierra['sierra_program_debug_info']['user_func_names'])
    lengths = casm['bytecode_segment_lengths']
    starts = [sum(lengths[:i]) for i in range(len(lengths))]
    code = [int(x, 16) for x in casm['bytecode']]
    lo = starts[fn] + (int(sys.argv[3]) if len(sys.argv) > 3 else 0)
    hi = starts[fn] + (int(sys.argv[4]) if len(sys.argv) > 4 else lengths[fn])
    calls, kinds, pc = collections.Counter(), collections.Counter(), lo
    while pc < hi:
        d = decode(code[pc])
        kind = {1: 'call', 2: 'ret', 4: 'assert_eq'}.get(d['opcode'], {1: 'jmp_abs', 2: 'jmp_rel', 4: 'jnz'}.get(d['pc_update'], 'other'))
        kinds[kind] += 1
        if d['opcode'] == 1 and d['imm']:
            off = code[pc + 1]
            off = off - P if off > P // 2 else off
            target = pc + off if d['pc_update'] == 2 else off
            seg = max(i for i, s in enumerate(starts) if s <= target)
            calls[names.get(seg, f'segment {seg}')] += 1
        pc += 2 if d['imm'] else 1
    print(json.dumps({'instructions': dict(kinds)}))
    for name, n in calls.most_common(30):
        print(f'{n:4d}  {name}')


if __name__ == '__main__':
    main()
