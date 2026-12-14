"""Check logical storage effects in the pinned PoolV4 Sierra programs.

This checks the operands at the level of logical map operations. Runtime
storage, digest splitting, empty subtrees and the Blake compression are
trusted helpers. Successful paths must have exactly the effects below.
"""
from itertools import product
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "wallet-formats"))
from f1_sierra import integer, require, sites
from f1_wire import Flow, Wire, target, UNKNOWN as U
from reference.blake import domain_h0

COUNT = 0x304e84bba98f215f06acc3fcbac3b53a5c0a0291c34d205a03c4bca02f40d96
ORIGINS = 0x12b84daa7c05d8faa4e09e8438cf0c8799a019599b63737b5bb1a2d66b3a0c0
DECISIONS = 0x1214240b84c4670e82b0f52660ece438f13fb34e98dd1284a041ab69b83f543
HIGH = ('offset', 1)
FRONTIER = 0x233dd97c27182e82445945d5176f9e8f757598cf3cdc2b0d74eee7238b4c63b
NODES = 0x3c0d6e93ab8cbedc7ac6713892938ac552983fc1a798bed1a628c1571227
MODE = 0x34290f014e3593fbd50bebd6216f7be190c93722d82c5a4e430faecd915ee27


def words(value):
    return tuple((value, j) for j in range(8))


def halves(value):
    return (value, 'low'), (value, 'high')


def pack(expr):
    """Check every 32-bit operand and coefficient before abstracting the cast."""
    for offset in (0, 4):
        first = expr
        for _ in range(3):
            first = first[1]
        part = first[0]
        ws = words(part)
        acc = ws[offset]
        for j in range(1, 4):
            acc = ('add', acc, ('mul', ws[j+offset], 2**(32*j)))
        if expr == acc:
            return halves(part)[offset//4]
    raise ValueError('unrecognized u128 packing')


class Effects(Wire):
    def __init__(self, graph):
        self.at = sites(graph)
        self.d = graph
        self.flow = {fid: Flow(graph, fid, (354,) if fid == 306 else ())
                     for fid in (104, 134, 155, 254, 293, 294, 306, 338, 353, 354, 364, 365)}

    def paths(self, fid, params, nodes=None):
        flow = self.flow[fid]
        work = [(flow.start, dict(zip(flow.params, params, strict=True)), ())]
        while work:
            pc, env, trace = work.pop()
            op, gen, ids, branches = flow.ops[pc]
            args = tuple(env[i] for i in ids)
            if op == 'return':
                yield trace, args[-1]
                continue
            edges = flow.edges[pc]

            def branch(k, values, *events):
                if k not in edges:
                    return
                b = branches[k]
                names = [x['id'] for x in b['results']]
                require(len(names) == len(values), f'bad result at {pc}')
                work.append((target(pc, b), env | dict(zip(names,values)), trace + events))

            if op == 'int_range_pop_front':
                require(args == ('range',), 'iteration input')
                branch(0, (), 'done')
                branch(1, ('tail','level'), 'round')
                continue
            if op == 'int_range_try_new':
                require(args[1:] == (0,32), 'decision depth')
                branch(0, (U,'range'))
                continue
            if op in ('u32_is_zero', 'u64_is_zero', 'u128_is_zero'):
                branch(0, (), ('zero', args[0]))
                branch(1, (U,), ('nonzero', args[0]))
                continue
            if op in ('u32_overflowing_sub', 'u64_overflowing_sub'):
                if fid in (306,354):
                    branch(int(args[1] < args[2]), (U,U))
                    continue
                branch(0, (U,U), ('ge', *args[1:]))
                branch(1, (U,U), ('lt', *args[1:]))
                continue
            if op == 'felt252_is_zero':
                require(isinstance(args[0], bool), 'mode flag')
                branch(int(args[0]), (U,) if args[0] else ())
                continue
            if op == 'enum_match' and isinstance(args[0], bool):
                branch(int(args[0]), ((),))
                continue
            if op == 'function_call':
                call = gen[0]['UserFunc']['id']
                if fid == 155 and call == 306:
                    # Prefix through the append call. Subsequent event emission
                    # and the return to the pool are outside this projection.
                    yield trace, ('append', *args[5:])
                elif call == fid and fid in (293, 364, 365):
                    yield trace, ('loop', *args[5:])
                elif call == 257:
                    require(args[1:] == ('level',), 'empty node level')
                    branch(0, (U,words('empty')))
                elif call == 338:
                    # The suffix of decide only emits the event. Check that
                    # no additional storage effect or unmodeled call follows.
                    for i, (name, decl, _, _) in flow.ops.items():
                        if i > pc and flow.edges.get(i):
                            require(name != 'storage_write_syscall' and
                                    (name != 'function_call' or decl[0]['UserFunc']['id'] == 136),
                                    'after decision call')
                    yield trace, ('loop', *args[5:])
                elif call in (70,132):
                    key, = args[-1]
                    branch(0, (U,U,U, (halves(('read', key)),)), ('read', key))
                elif call == 104:
                    require(args[-2:] == ('level', ('xor','index',1)), 'decision sibling')
                    branch(0, (U,U,U,U, (halves('other'),)), 'sibling')
                elif call == 122:
                    value, side = args[-1]
                    require(side in ('low','high'), 'split input')
                    w = words(value)
                    branch(0, (U, (w[:4] if side == 'low' else w[4:],)))
                elif call == 287:
                    iv, left, right = args
                    want = domain_h0('NODE')
                    want[5] = ('xor', want[5], 'level')
                    require(iv == tuple(want), 'tree node domain')
                    require(left == words(left[0][0]) and right == words(right[0][0]),
                            'tree child order')
                    node = ('node', left[0][0], right[0][0])
                    branch(0, (words(node),), node)
                elif call in (293,365):
                    result = ('pathState','newRoot','endIndex','endSpan','endLevel',())
                    branch(0, (U,)*5 + (result,), (call,*args[5:]))
                elif call == 364:
                    result = ('joinState','joined',True,U,U,'joinIndex','joinSpan','joinLevel',())
                    branch(0, (U,)*5 + (result,), (call,*args[5:]))
                elif call == 294:
                    branch(0, (U,)*4 + (('recorded',()),), (call,*args[4:]))
                elif call in (134,353):
                    branch(0, (U,)*5 + ((('updated',args[5]),U),), (call,*args[5:]))
                elif call == 354:
                    child = args[5:]
                    require(0 < child[0] <= 3 and (fid == 306 or child[0] > params[5]),
                            'non-progressing output index')
                    for effects, result in self.paths(354, (U,)*5 + child):
                        branch(0, (U,)*5 + (result,), *effects)
                else:
                    raise ValueError(f'unexpected call {call} at {pc}')
                continue
            if op == 'bounded_int_trim_max':
                branch(1, args, ('checked successor', args[0]))
                continue
            if op == 'bounded_int_trim_min':
                branch(1, args, ('checked predecessor', args[0]))
                continue
            require(edges == {0}, f'unhandled branch at {pc}')
            values, events = (), ()
            if op in ('drop','branch_align','enable_ap_tracking','disable_ap_tracking','jump',
                      'finalize_locals'):
                pass
            elif op in ('alloc_local','redeposit_gas'):
                values = (U,)
            elif op == 'withdraw_gas':
                values = (U,U)
            elif op in ('dup','snapshot_take'):
                values = args*2
            elif op in ('store_temp','store_local','rename','upcast','unbox','local_into_box',
                        'u32_to_felt252','u64_to_felt252','u128_to_felt252','enum_match',
                        'storage_address_from_base'):
                values = (args[-1],)
            elif op == 'struct_construct':
                values = (args,)
            elif op == 'struct_deconstruct':
                values, = args
            elif op == 'const_as_immediate':
                values = (self.const(gen[0]),)
            elif op == 'storage_base_address_const':
                values = (integer(gen[0]),)
            elif op == 'bool_not_impl':
                require(isinstance(args[0], bool), 'merge flag')
                values = (not args[0],)
            elif op == 'enum_init' and args == ((),):
                values = (bool(integer(gen[1])),)
            elif op == 'enum_init':
                require(integer(gen[1]) == 0, 'unexpected success tag')
                values = args
            elif op == 'get_execution_info_v3_syscall':
                values = (U,U,(('height',U,U),U,U,U,U))
            elif op == 'pedersen':
                values = (U,args[1:])
            elif op == 'storage_address_from_base_and_offset':
                values = ((args[0], ('offset',args[1])),)
            elif op in ('storage_base_address_from_felt252','u32_try_from_felt252',
                        'u64_try_from_felt252','downcast'):
                values = (U,args[-1])
            elif op == 'storage_read_syscall':
                if fid == 254:
                    require(args[-2:] == (0, (ORIGINS,'serial')), 'origin lookup')
                    values, events = (U,U,'origin'), ('lookup',)
                else:
                    require(args[-2] == 0, 'read address domain')
                    values = (U,U,{MODE:nodes,COUNT:'index'}[args[-1]])
                    events = (('read',args[-1]),)
            elif op == 'storage_write_syscall':
                require(args[-3] == 0, 'storage address domain')
                values, events = (U,U), (('write',*args[-2:]),)
            elif op == 'u32_bitwise':
                values = (U,U,('xor',*args[1:]),U)
            elif op in ('u32_safe_divmod','u64_safe_divmod'):
                values = (U,('div',*args[1:]),('mod',*args[1:]))
            elif op in ('bounded_int_add','bounded_int_sub','felt252_add','felt252_mul','u64_wide_mul'):
                if fid in (306, 354):
                    require(op == 'bounded_int_add', 'unexpected output index arithmetic')
                    values = (sum(args),)
                else:
                    values = ((op.split('_')[-1], *args),)
            elif op in ('u64_overflowing_add','u32_overflowing_add'):
                value = sum(args[1:]) if fid in (306,354) else ('add', *args[1:])
                values = (U,value)
            elif op == 'array_len':
                values = (len(args[0]),)
            elif op == 'array_get':
                values = (U,args[1][args[2]])
            elif op == 'array_snapshot_pop_front':
                values = (args[0][1:],args[0][0])
            elif op == 'u128s_from_felt252':
                values = (U,pack(args[1]))
            else:
                raise ValueError(f'unexpected operation {op} at {pc}')
            branch(0, values, *events)


def traces(model, current, superseded):
    root, = model.paths(294, (U,U,U,U,'state',words('new'),'count'))
    low, high = halves(('read',current))
    expected = (('read', current), ('checked successor', 'height'),
                ('write', ((superseded, low), high), ('add','height',1)),
                ('write', current, halves('new')[0]),
                ('write', (current,HIGH), halves('new')[1]),
                ('write', COUNT, 'count'))
    require(root == (expected, ('state', ())), 'replacement, root or count write')
    read = ('read', ((DECISIONS, 'level'), 'index'))
    lo, hi = halves(read)
    paths = list(model.paths(104, (U,)*5 + ('level', 'index')))
    require(len(paths) == 3 and set(paths) == {
        ((read, ('nonzero', lo)), (halves(read),)),
        ((read, ('zero', lo), ('nonzero', hi)), (halves(read),)),
        ((read, ('zero', lo), ('zero', hi)), (halves('empty'),)),
    }, 'decision zero sentinel')
    entry, = model.paths(254, (U,)*5 + ('state','serial','code'))
    key = ((DECISIONS,0),'origin')
    lo, hi = halves(('read',key))
    require(entry == (('lookup', ('read',key), ('zero',lo), ('zero',hi),
                       ('write',key,'code'), ('write',(key,HIGH),0)),
                      ('loop','range','origin',('code',0),'state')), 'decision leaf write')
    rounds = list(model.paths(338, (U,)*5 + ('range','index',halves('cur'),'state')))
    expected = [(('done',), ('range',halves('cur'),'index','state',()))]
    parent = ('div','index',2)
    key = ((DECISIONS,('add','level',1)),parent)
    for test, node in [('zero',('node','cur','other')), ('nonzero',('node','other','cur'))]:
        lo, hi = halves(node)
        for check in [(('nonzero',lo),), (('zero',lo),('nonzero',hi))]:
            effects = ('round','sibling',(test,('mod','index',2)),node,*check,
                       ('checked successor','level'),('write',key,lo),('write',(key,HIGH),hi))
            expected.append((effects, ('loop','tail',parent,(lo,hi),'state')))
    require(len(rounds) == len(expected) and set(rounds) == set(expected), 'decision path writes')


def node_key(level, index):
    return NODES, ('add', ('mul', level, 2**64), index)


def write(key, value):
    low, high = halves(value)
    return ('write', key, low), ('write', (key, HIGH), high)


def frontier(index, value):
    # Both arms of (index+1) * span <= count in Patch.update.
    successor = ('checked successor', index)
    end = ('mul', ('add',index,1), 'span')
    yield successor, ('lt','count',end)
    yield successor, ('ge','count',end), *write((FRONTIER,'level'),value)


def left_child(nodes, pair):
    if nodes:
        slot = node_key('level', ('sub','index',1))
        loaded = ('read',slot)
        before = (('checked predecessor','index'), loaded)
        low, high = halves(loaded)
        yield (*before, ('nonzero',low)), loaded
        yield (*before, ('zero',low), ('nonzero',high)), loaded
        yield (*before, ('zero',low), ('zero',high)), 'empty'
    else:
        left = ('read',(FRONTIER,'level'))
        if pair:
            for effect in frontier(('add','index',1), 'y'):
                yield (left, ('checked successor','index'), *effect), left
        else:
            yield (left,), left


def note_rounds(nodes, pair):
    """Expected one-round effects corresponding to Patch.update and Patch.rise."""
    level = ('add','level',1)
    parity = ('mod','index',2)
    parent = ('div','index',2)
    common = (parent,nodes,('mul','span',2),'count','state')
    stop = ('state', words('cur'), *((False,words('x'),words('y')) if pair else ()),
            'index','span','level',())
    yield (('ge','level',32),), stop
    step = ('lt','level',32)
    advance = ('checked successor','level')
    x = 'x' if pair else 'cur'
    merged = ('node',x,'y' if pair else 'empty')
    for effect in [()] if nodes else frontier('index',x):
        tail = write(node_key(level,parent),merged) if nodes else ()
        values = (words('x'),words('y'),words(merged)) if pair else (words(merged),)
        yield ((step, ('zero',parity), *effect, merged, advance, *tail),
               ('loop',level,*((True,) if pair else ()),*common,*values))
    for effect, left in left_child(nodes, pair):
        p = ('node',left,x)
        q = ('node','y','empty')
        tail = write(node_key(level,parent),p) if nodes else ()
        if nodes and pair:
            tail += (('checked successor',parent), *write(node_key(level,('add',parent,1)),q))
        values = (words(p),words(q),words('cur')) if pair else (words(p),)
        yield ((step, ('nonzero',parity), *effect, p, *((q,) if pair else ()), advance, *tail),
               ('loop',level,*((False,) if pair else ()),*common,*values))


def nonzero(value):
    for j, word in enumerate(words(value)):
        yield (*(('zero', w) for w in words(value)[:j]), ('nonzero', word))


def note_entries(model, nodes):
    """Check each possible first nonzero limb, both insertions and their handoff."""
    for fid, width in [(134, 1), (353, 2)]:
        params = ('s', words('x')) if width == 1 else ('s', words('x'), words('y'))
        paths = list(model.paths(fid, (U,)*5 + params, nodes))
        new = ('add', 'index', width)
        successor = ('checked successor', 'index')
        second = ('add', 'index', 1)
        tail = [('read', MODE), ('read', COUNT)]
        if width == 1:
            tail.extend([('lt', 'index', 2**32), successor])
        else:
            tail.extend([successor, ('lt', second, 2**32)])
        if nodes:
            tail.extend(write((NODES, 'index'), 'x'))
            if width == 2:
                tail.extend([successor, *write((NODES, second), 'y')])
        if width == 1:
            tail.append((293, 0, 'index', nodes, 1, new, *params))
        else:
            tail.append((364, 0, False, 'index', nodes, 1, new, *params, words('x')))
            tail.append((365, 'joinLevel', 'joinIndex', nodes, 'joinSpan', new,
                         'joinState', 'joined'))
        tail.append((294, 'pathState', 'newRoot', new))
        guards = product(nonzero('x'), nonzero('y') if width == 2 else [()])
        expected = {((*a, *b, *tail), ('recorded', 'index')) for a, b in guards}
        require(len(paths) == len(expected) and set(paths) == expected,
                f'note insertion trace in {fid}, nodes={nodes}')


def check_effects(model, current, superseded):
    traces(model, current, superseded)
    notes = (tuple((x, U, U) for x in 'xyz'),)
    entry, = model.paths(155, (U,)*6 + (('s',), notes))
    require(entry == ((('read', COUNT),), ('append', notes, 's')), 'append span or state')
    outputs, = model.paths(306, (U,)*5 + (notes, 's'))
    expected = ((353, 's', 'x', 'y'), ('checked successor', 2),
                (134, ('updated', 's'), 'z'), ('checked successor', 2))
    require(outputs == (expected, (('updated', ('updated', 's')), 3, ())),
            'three-output order or state handoff')
    for nodes in (True, False):
        note_entries(model, nodes)
    for fid in (293, 364, 365):
        for nodes in (True, False):
            if fid == 364:
                args = ('level',False,'index',nodes,'span','count','state',
                        words('x'),words('y'),words('cur'))
                finished = list(model.paths(fid, (U,)*5 + ('level',True,*args[2:])))
                stop = ('state',words('cur'),True,words('x'),words('y'),'index','span','level',())
                require(set(finished) == {((('ge','level',32),),stop), ((('lt','level',32),),stop)},
                        'merged loop did not stop')
            else:
                args = ('level','index',nodes,'span','count','state',words('cur'))
            actual = list(model.paths(fid, (U,)*5 + args))
            expect = list(note_rounds(nodes, fid == 364))
            require(len(actual) == len(expect) and set(actual) == set(expect),
                    f'unexpected note path effects in {fid}, nodes={nodes}')


def verify(graph, current, superseded):
    model = Effects(graph)
    check_effects(model, current, superseded)
    print('Checked note rounds, root stamps, decision leaf and path writes', flush=True)

    # Check the checker. Mask just the address or value with the opaque gas
    # operand in the symbolic flow. The decoded Sierra stays untouched.
    errors = {254: 'decision leaf write', 294: 'replacement, root or count write',
              338: 'decision path writes'}
    for fid in (134, 353):
        errors[fid] = f'note insertion trace in {fid}, nodes='
    for fid in (293, 364, 365):
        errors[fid] = f'unexpected note path effects in {fid}, nodes='
    count = 0
    for fid, flow in model.flow.items():
        for pc, original in flow.ops.items():
            op, gen, ids, branches = original
            if op != 'storage_write_syscall' or not flow.edges.get(pc):
                continue
            for index in (-2, -1):
                masked = ids.copy()
                require(masked[index] != ids[0], f'unchanged write operand at {pc}')
                masked[index] = ids[0]
                flow.ops[pc] = (op, gen, masked, branches)
                try:
                    check_effects(model, current, superseded)
                except ValueError as error:
                    if not str(error).startswith(errors[fid]):
                        raise
                else:
                    raise ValueError(f'unobserved write operand at {pc}, index {index}')
                finally:
                    flow.ops[pc] = original
                count += 1
    require(count == 64, 'wrong number of storage write operands')
    print('Checked 64 address and value operands at 32 storage write sites', flush=True)
