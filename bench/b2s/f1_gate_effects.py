"""Follow selected grant, origin and review operands through both pinned classes.

Closed data-flow slices, complementary to the Cairo grammar and tree checks.
A merge keeps only terms on which all incoming edges agree. Opaque results
from other operations cannot discharge a concrete operand check.
"""
from f1_sierra import integer, require, sites, SierraFunction
from f1_wire import Flow, Wire, target

# Starknet selectors and storage bases (starkli selector NAME).
BASES = {
    0x3612efc4d9bd0ca7b03d735de1ac4495927bc398140dbf6c82f62b417ae504c: "gate_config",
    0x16e4e5bdcd37935a0857c82724e58d204706dbe999a2039bd7ec8bdf9408e00: "gate_grants",
    0x3c0d10698ac65811fb0721d67af98eca0bb18a9bd994e50098e9afd110f9a5c: "gate_reviews",
    0x2fdf6bc5f8e0730db01c960ef717ac5ad0e61d60d1c3962853a7eb25b423f19: "gate_open",
    0x1efd547056ae50062e4e9692e231526a30dbb66da1dcbbde49df0cd42873ed7: "gate_mode",
    0x1c8532a4ed46c52459b6b66716d53933eab1d119978e9ed822c75a5473ed693: "gate_tight",
    0x13e5a73452ec60bed379521023e211a070ce377b6d129c7cbcf18b3fddb027b: "gate_version",
    0x2f773fd5234cb4518565fea6028d5c51378fb38a0d6ae5c2160e7be5c900b06: "gate_serial",
    0x117df4aafddb1dd72e6a198314a53f378bce53349474bab9d2e70d5fac6248b: "gate_last",
    0x1e8ceda3862525bc388ff49f3a1cb57137b15a78fa092488c8d38222317094c: "gate_buckets",
    0x12b84daa7c05d8faa4e09e8438cf0c8799a019599b63737b5bb1a2d66b3a0c0: "origins",
    0x304e84bba98f215f06acc3fcbac3b53a5c0a0291c34d205a03c4bca02f40d96: "tree_count",
    0x399c6d7581cbb37d2e578d3097bfdd3323e05447f1fd7670b6c3a3fb9d9ff79: "locked",
    0x3429e44014d88a2d9be83e3db931cb5b3aa8489a1f7509853f45261e4bf909b: "verifiers",
    0x34a3e3c6d5d516a635cba760af371241a4847b82058493c7447a286655255dc: "held",
}
ENTRY = {
    0xc73f681176fc7b3f9693986fd7b14581e8d540519e27400e88b8713932be01: (0, 53),  # deposit
    0x1a5e68c8cad8478e09f5067744dcd458d4ae7e0374b4132aa13d3ae67c91c33: (33, 95),  # set_incident_mode
    0x8730062cc4f47a607b4c9ba1acacc62a8891c227b909fedb33c2bdbd4aaa4d: (34, 96),  # authorize_deposit
    0x31a00ae51c907918e03492046e741dc82b900a0acd62b5956674fc94d73d28f: (35, 97),  # endorse_deposit
    0x294bd2081020a3f5c4c2ce2ae5bbb39678e95f3a007bb67f0291eb6c87fa6ba: (36, 98),  # revoke_deposit
    0x26646c64918be738f3b05f01bb00f1b6b24aeff8df04b1e0d7b91737a16eea0: (37, 99),  # resolve_review
    0x3e0788d39afa54f2ab6a8c8dcf0f161840e3f87688b0e00d36419dc778572a9: (38, 100),  # initialize_provisional
    0x334bacf05ab3e03867e13589aa7815ae29dad5ca569a2f48931a5448cb6538d: (39, 101),  # flag_review
    0x2f253b18c75ddb0463b48030a5af0bbc15ce2fb99a24efe6a5a487eebff085e: (41, 107),  # apply_provisional
}

UNKNOWN = '?'
# Number of trailing arguments to observe for each selected helper.
CALLS = {66: 1, 81: 1, 90: 1, 91: 2, 93: 1, 94: 1, 102: 0, 122: 1, 126: 2,
         127: 2, 129: 2, 130: 5, 131: 4, 134: 1, 135: 5, 216: 2, 237: 0,
         242: 3, 254: 2, 281: 4, 282: 4, 335: 1}


class Gate(Wire):
    def __init__(self, program):
        self.d = program
        self.at = sites(program)

    def trace(self, fid, same_epoch=False):
        flow = Flow(self.d, fid, (254,) if fid == 101 else ())
        state = {flow.start: {v: f'p{v}' for v in flow.params}}
        events = []
        for pc, (op, gen, ids, branches) in flow.ops.items():
            if pc in state and op == 'return' and fid == 129:
                events.append((pc, 'result', state[pc][ids[-1]]))
            if pc not in state or op == 'return':
                continue
            env = state.pop(pc)
            args = tuple(env[i] for i in ids)
            # Specialize only the mode bits of a configured F1 instance.
            # Reject an operand change even if the remaining path looks valid.
            if flow.edges[pc] == {0, 1}:
                if fid == 53 and op == 'u64_is_zero':
                    require(args == ('read:gate_version',), 'wrong gate switch')
                    flow.edges[pc] = {1}
                elif fid in (53, 99) and op == 'enum_match':
                    require(args == ('c102.0',), f'wrong F1 switch {args}')
                    flow.edges[pc] = {1}
                elif fid == 282 and op == 'u64_eq':
                    require(args == ('c335.0.0', '(p5/p6)'), 'wrong epoch comparison')
                    flow.edges[pc] = {int(same_epoch)}
            for k in flow.edges[pc]:
                branch = branches[k]
                names = [x['id'] for x in branch['results']]
                n = len(names)
                out = (UNKNOWN,) * n
                if op in ('store_temp', 'rename', 'store_local', 'snapshot_desnap', 'unbox',
                          'upcast', 'u8_to_felt252', 'local_into_box', 'storage_address_from_base',
                          'contract_address_to_felt252', 'bool_to_felt252', 'u64_to_felt252',
                          'u32_to_felt252', 'u128_to_felt252', 'enum_match'):
                    out = (args[-1],)
                elif op in ('dup', 'snapshot_take'):
                    out = args * 2
                elif op == 'array_new':
                    out = ((),)
                elif op == 'array_append':
                    out = (args[0] + (args[1],),)
                elif op == 'struct_construct':
                    out = (args,)
                elif op == 'struct_deconstruct':
                    x, = args
                    out = x if isinstance(x, tuple) else tuple(f'{x}.{j}' for j in range(n))
                elif op == 'enum_init':
                    out = (integer(gen[1]),) if args == ((),) else args
                elif op == 'const_as_immediate':
                    out = (self.const(gen[0]),)
                elif op == 'storage_base_address_const':
                    out = (integer(gen[0]),)
                elif op == 'storage_address_from_base_and_offset':
                    out = (f'{args[0]}+{args[1]}',)
                elif op in ('u64_try_from_felt252', 'storage_base_address_from_felt252',
                            'u128s_from_felt252', 'downcast', 'u32_try_from_felt252') and k == 0:
                    out = (UNKNOWN, args[-1])
                elif op == 'get_execution_info_v3_syscall':
                    out = (UNKNOWN, UNKNOWN, (('height','now','sequencer'),'tx','caller','pool','sel'))
                elif op in ('bounded_int_trim_max', 'u64_is_zero') and k == 1:
                    out = args
                elif op == 'felt252_sub' and fid in (95,96,97,98,99,101,129):
                    events.append((pc, 'compare', *args))
                elif op in ('bounded_int_add', 'felt252_mul', 'felt252_add'):
                    out = (f'({args[0]}{"*" if op == "felt252_mul" else "+"}{args[1]})',)
                elif op == 'pedersen':
                    out = (UNKNOWN, f'{args[1]}[{args[2]}]')
                elif op == 'storage_read_syscall':
                    out = (UNKNOWN, UNKNOWN, f'read:{args[-1]}')
                elif op == 'storage_write_syscall':
                    events.append((pc, 'write', *args[2:]))
                elif op in ('u64_overflowing_add', 'u128_overflowing_add', 'u128_overflowing_sub'):
                    sign = '+' if op.endswith('add') else '-'
                    out = (UNKNOWN, f'({args[-2]}{sign}{args[-1]})')
                elif op == 'u64_safe_divmod':
                    out = (UNKNOWN, f'({args[1]}/{args[2]})', f'({args[1]}%{args[2]})')
                elif op == 'function_call':
                    callee = gen[0]['UserFunc']['id']
                    if callee in CALLS:
                        count = CALLS[callee]
                        events.append((pc, callee, *args[len(args)-count:]))
                        result = f'c{callee}'
                        if callee == 122:
                            result = (tuple(f'{args[-1]}.{j}' for j in range(4)),)
                        out = out[:-1] + (result,)
                out = tuple(BASES.get(x, x) for x in out)
                require(len(out) == n, f'unexpected result at {fid}/{pc}: {op}')
                path = env | dict(zip(names, out))
                nxt = target(pc, branch)
                if nxt in state:
                    old = state[nxt]
                    path = {i: x if x == old[i] else UNKNOWN
                            for i, x in path.items() if i in old}
                state[nxt] = path
        return flow, events


def grant(key, value):
    return 242, (('gate_grants',),), tuple(f'{key}.{i}' for i in range(4)), value


def order(base, key):
    return base + ''.join(f'[{key}.{i}]' for i in ('0','1','2.0','2.1','3'))


def write(slot, value):
    return 'write', 0, slot, value


def pack(half):
    # read_u256 (66), u128 split (122), then recombine the eight u32 words.
    x = f'c66.0.{half}'
    acc = x + '.0'
    for i in range(1, 4):
        acc = f'({acc}+({x}.{i}*{2**(32*i)}))'
    return acc


EMPTY = (0,0,0,0)
SCREEN = ('compare', 'caller', 'c237.1.1')
REVIEW = ('compare', 'caller', 'c237.1.2')
GRANT = (93, order('gate_grants', 'p5'))
SERIAL = '(read:gate_serial+1)'
SLOT = 'gate_reviews[c93.0.0]'
CUTOFF = '(now+c90.0.7)'
BUCKET = 'gate_buckets[p6][((p5/p6)%p7)]'

# pN = function parameter. cN = return of helper N. Numeric suffixes
# select struct fields. Runtime gas, implicit builtins and error data are
# excluded. For the two u256 held writes only their keys are tracked.
EXPECTED = {
    53: [(66, 'p9'), (122, 'c66.0.0'), (122, 'c66.0.1'),
         (126, ('p10',), (int.from_bytes(b'CTRL_DELIVERY_V1', 'big'), 310)),
         (127, (0,0,0), ('c126.1',)),
         (129, 'p7', ('caller', 'p8', (pack(0), pack(1)), 'c127.1')),
         (102,), write('origins[c129.1.0]', 'read:tree_count'),
         (130, 'tx.5', 'pool', 'p7', tuple(f'c66.0.{i}.{j}' for i in range(2) for j in range(4)),
          ('p8', ('p8', 'read:tree_count', 'c129.1.1'), (0,0,0))),
         (131, 'p7', 'caller', 'p8', int.from_bytes(b'DEPOSIT_AMOUNT', 'big')),
         ('held', 'held[p7]'), ('held', 'held[p7]+1'),
         (134, 'c130.0'), (135, ('c134.0',), 'c134.1', 'c130.0', 'c127.1', 'p10'), write('locked', 0)],
    81: [(216, 'gate_config', 'p4'), write('gate_version', 1), write('gate_last', 'now')],
    95: [(237,), ('compare', 'caller', 'c237.1.3'),
         write('gate_version', '(p4+1)'), write('gate_mode', 'p5')],
    96: [(237,), SCREEN, write('gate_serial', SERIAL), grant('p5', (SERIAL, 'p6', 'p7', 0))],
    97: [(237,), REVIEW, GRANT, grant('p5', ('c93.0.0','c93.0.1','c93.0.2',1))],
    98: [(237,), SCREEN, REVIEW, GRANT, grant('p5', EMPTY)],
    99: [(237,), REVIEW, (94, 'gate_reviews[p6]'), (102,), (254, 'p6', 2),
         write('gate_reviews[p6]', 0), write('gate_reviews[p6]+1', 0),
         write('gate_open', '(read:gate_open-c94.0.0)')],
    100: [(81, 'p6'), write(f'verifiers[{0x4631}]', 'p5')],
    101: [(237,), (102,), REVIEW, (94, 'gate_reviews[p6]'), (254, 'p6', 1)],
    129: [(90, 'gate_config'), ('compare', 'p5', 'c90.0.0'),
          (93, order('gate_grants', 'p6')), (91, 'c90.0', 'now'),
          (281, 'c90.0', 'c91.0', 'p6.1', 'c93.0.3'), grant('p6', EMPTY),
          (282, 'now', 300, 13, 'p6.1'), (282, 'now', 3600, 25, 'p6.1'),
          write('gate_tight','c281.0'), write('gate_last','now'),
          write('gate_open','(c91.0.2+p6.1)'), write(SLOT,'p6.1'), write(SLOT+'+1', CUTOFF),
          ('result', ('c282.0', ('c93.0.0', CUTOFF)))],
    237: [write('gate_last','now'), (90,'gate_config')],
    242: [write(order('p4.0.0', 'p5') + suffix, f'p6.{i}')
          for i,suffix in enumerate(('', '+1', '+2', '+3'))],
    282: [(335, BUCKET), write(BUCKET, '(p5/p6)'),
          write(BUCKET+'+1', 'p8')],
}


def observe(evt):
    if evt[0] == 'write' and evt[1] == 0 and str(evt[2]).startswith('held['):
        return 'held', evt[2]
    return evt


def check(gate, fid, same_epoch=False):
    flow, events = gate.trace(fid, same_epoch)
    actual = [observe(e[1:]) for e in events]
    expected = EXPECTED[fid]
    if fid == 282:
        if same_epoch:
            expected = expected[:-1] + [write(BUCKET+'+1', '(c335.0.1+p8)')]
        else:
            check(gate, fid, True)
    require(actual == expected, f'gate operands in {fid}: {actual}')
    # Only the second arm of the short-circuit revoker role test is optional.
    required = {e[0] for e in events if not (fid == 98 and e[1:] == REVIEW)}
    seen = {flow.start: set()}
    for pc, (op, _, _, branches) in flow.ops.items():
        if pc not in seen:
            continue
        path = seen.pop(pc) | {pc}
        if op == 'return':
            require(required <= path, f'gate operation skipped in {fid}: {required - path}')
        for k in flow.edges.get(pc, ()):
            nxt = target(pc, branches[k])
            seen[nxt] = seen.get(nxt, path) & path
    return events


def verify(program, artifact):
    external = artifact['entry_points_by_type']['EXTERNAL']
    lookup = {int(x['selector'], 16): x['function_idx'] for x in external}
    require(len(lookup) == len(external), 'duplicate PoolV4 selector')
    for selector, (wrapper, body) in ENTRY.items():
        require(lookup[selector] == wrapper, 'wrong entry point for ' + hex(selector))
        fn = SierraFunction(program, wrapper)
        calls = []
        for pc in range(fn.start, fn.stop):
            inv = program['statements'][pc].get('Invocation')
            if inv:
                op, gen = fn.op(inv)
                if op == 'function_call':
                    calls.append(gen[0]['UserFunc']['id'])
        require(calls.count(body) == 1, f'wrong body for wrapper {wrapper}')
    gate = Gate(program)
    # Mask actual operands in a fresh graph. An opaque gas argument must
    # never satisfy a required key, amount, grant or serial.
    controls = 0
    for fid in EXPECTED:
        events = check(gate, fid)
        for pc, op, *fields in events:
            if op not in (129, 131, 135, 242, 254, 281, 282, 'write'):
                continue
            for index in (-2, -1):
                if op == 131 and index == -1:  # static error message
                    continue
                if fid == 53 and op == 'write' and index == -1 and fields[1].startswith('held['):
                    continue
                rows = program['statements'].copy()
                inv = rows[pc]['Invocation']
                args = inv['args'].copy()
                args[index] = args[0]
                rows[pc] = {'Invocation': inv | {'args': args}}
                try:
                    check(Gate(program | {'statements': rows}), fid)
                except ValueError as exc:
                    require('gate operands in ' in str(exc), str(exc))
                    controls += 1
                else:
                    raise ValueError(f'unchecked Sierra operand {pc}/{index}')
    print(f'Checked {controls} gate operand substitutions', flush=True)
    print('Checked 9 gate and spend selectors and 13 Sierra operand slices', flush=True)
