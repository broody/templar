"""Extract the singleton F1 route from the two pinned RoutingAdapter classes.

Walk verifier 11 and loop 33, including the no-match exits after advancing
to index one. Route deserialization, syscall representation, Pedersen map
addressing, Poseidon and the installed singleton are explicit boundaries.
"""
from pathlib import Path

from f1_sierra import integer, require, sites
from f1_wire import Flow, Wire, target

GENERATED = Path(__file__).resolve().parents[2] / 'formal/lean/Templar/F1SierraRoute.lean'
LEGACY = '90d096bcca8fc4c226b824306b85498feabe5f33c612788a768d25f8cd19a3c5'
POOL = 0x35b2940ca10a9581573918a0d9ed2422f97cc9196f63510c77f5a0ed5393cfd
COUNT = 0x5408a468989b7e92e07f5aece34f5231887fc0de74ce3a39c90faac1600467
KEYS = 0xd475fa9aa94c8c23358be2a9f93aaef42821748c80c2865447f5b8f79cdc6e
ROUTES = 0x31c6008ef8bdc50e7142b1825fbfaee8f59042c1a429975da90673d10c82446
ROUTE = ('r.statement', 'r.statementClass', 'r.accountTag', 'r.header.programHash',
         'r.header.proofVersion', 'r.header.proofVariant', 'r.header.outputVersion', 'r.maxAge.val')
U = object()
INFO = (('a.currentBlock.val', U, U), (U,)*5 + ('a.chain',) + (U,)*7 + (('facts',),),
        'a.caller', U, U)
ARRAYS = {'public': ('chain', 'pool', 'binding'),
          'facts': ('v', 'variant', 'program', 'output', 'base', 'blockHash', 'config', 'n', 'digest')}
PASS = {'store_temp', 'store_local', 'rename', 'unbox', 'upcast', 'contract_address_to_felt252',
        'class_hash_to_felt252', 'u32_to_felt252', 'storage_address_from_base'}


class Route(Wire):
    def __init__(self, graph):
        self.at = sites(graph)
        self.d = graph
        self.flow = {fid: Flow(graph, fid) for fid in (11, 33)}
        self.misses = 0

    def paths(self, fid, params, depth=0):
        require(depth <= 2, 'route loop did not stop')
        flow = self.flow[fid]
        pending = [(flow.start, dict(zip(flow.params, params, strict=True)), ())]
        while pending:
            pc, env, guards = pending.pop()
            op, gen, ids, branches = flow.ops[pc]
            args = tuple(env[i] for i in ids)
            if op == 'return':
                yield args, guards
                continue
            edges = flow.edges[pc]

            def follow(k, values=(), extra=()):
                if k not in edges:
                    return
                branch = branches[k]
                names = [x['id'] for x in branch['results']]
                require(len(names) == len(values), f'result width at {pc}')
                pending.append((target(pc, branch), env | dict(zip(names, values)), guards + extra))

            if op == 'function_call':
                call = gen[0]['UserFunc']['id']
                if call == 33:
                    for result, inside in self.paths(call, args, depth+1):
                        follow(0, result, inside)
                elif call == 44:
                    require(args[-2:] == (0, (ROUTES, 'r.statement')), 'route key')
                    follow(0, (U,U,U,(0, ((0, ROUTE),))))
                else:
                    require(call == (76 if self.at.modern else 78) and args[-2] == (0,0,0),
                            'unexpected Poseidon call')
                    message, = args[-1]
                    follow(0, (U,U,U,(0, (U, ('hash', message)))))
                continue
            if op == 'felt252_is_zero':
                pair, = args
                follow(0, (), (('eq', *pair),))
                follow(1, (U,), (('ne', *pair),))
                continue
            if op == 'u32_overflowing_sub':
                require(args[-2:] == (depth-1, 1), 'singleton loop counter')
                follow(int(args[-2] < args[-1]), (U,U))
                continue
            if op == 'enum_match':
                (kind, value), = args
                if kind not in edges:
                    require(kind == 1 and fid == 11, 'unexpected enum rejection')
                    self.misses += 1
                follow(kind, (value,))
                continue
            require(len(edges) == 1, f'unknown branching at {pc}')
            k, = edges
            values, extra = (), ()
            if op in PASS:
                values = (args[-1],)
            elif op in ('drop', 'branch_align', 'disable_ap_tracking', 'enable_ap_tracking',
                        'finalize_locals', 'jump'):
                pass
            elif op in ('alloc_local', 'get_builtin_costs', 'redeposit_gas'):
                values = (U,)
            elif op == 'withdraw_gas':
                values = (U,U)
            elif op in ('snapshot_take', 'dup'):
                values = args * 2
            elif op == 'struct_construct':
                values = (args,)
            elif op == 'struct_deconstruct':
                values, = args
            elif op == 'enum_init':
                values = ((integer(gen[1]), args[0]),)
            elif op == 'const_as_immediate':
                values = (self.const(gen[0]),)
            elif op == 'storage_base_address_const':
                values = (integer(gen[0]),)
            elif op == 'storage_read_syscall':
                require(args[-2] == 0, 'storage domain')
                values = (U,U,{POOL:'a.pool', COUNT:1, (KEYS,0):'r.statement'}[args[-1]])
            elif op == 'get_execution_info_v3_syscall':
                values = (U,U,INFO)
            elif op == 'get_class_hash_at_syscall':
                values = (U,U,('class', args[-1]))
            elif op == 'pedersen':
                values = (U, args[-2:])
            elif op in ('contract_address_try_from_felt252', 'u32_try_from_felt252',
                        'storage_base_address_from_felt252', 'bounded_int_add'):
                if op == 'bounded_int_add':
                    values = (sum(args),)
                else:
                    values = (U,args[-1])
            elif op == 'bounded_int_trim_max':
                require(k == 1 and args == (0,), 'singleton increment')
                values = args
            elif op == 'array_snapshot_pop_front':
                if k:
                    require(args == ('proof',), 'expected empty proof')
                    extra, values = (('empty', 'proof'),), (U,)
                else:
                    values = (U, ARRAYS[args[0]][0])
            elif op == 'array_get':
                values = (U, ARRAYS[args[-2]][args[-1]])
            elif op == 'array_len':
                values = (('length', args[0]),)
            elif op == 'array_new':
                values = ((),)
            elif op == 'array_append':
                values = (args[0] + (args[1],),)
            elif op == 'felt252_sub':
                values = (args,)
            elif op == 'u32_eq':
                require(k == 1, 'length equality arm')
                extra = (('eq', *args),)
            elif op == 'u64_try_from_felt252':
                extra, values = (('u64', args[-1]),), (U,args[-1])
            elif op == 'u64_overflowing_sub':
                extra = (('lt' if k else 'ge', *args[-2:]),)
                values = (U, ('sub', *args[-2:]))
            else:
                raise ValueError(f'unexpected {op} at {pc}')
            if op not in ('array_snapshot_pop_front','bounded_int_trim_max','u32_eq','u64_overflowing_sub'):
                require(k == 0, f'unexpected exit at {pc}')
            follow(k, values, extra)

    def guards(self):
        results = list(self.paths(11, (U,)*6 + (('proof',), ('public',))))
        require(self.misses == 5 and len(results) == 1, 'route exits')
        (out, guards), = results
        require(out[-1] == (0, ((1, ()),)), 'verifier must return true')
        return guards


def term(x):
    if isinstance(x, (str, int)):
        return str(x)
    if x[0] == 'hash':
        return 'hash [' + ', '.join(map(term, x[1])) + ']'
    if x[0] == 'class':
        return 'a.liveClass ' + term(x[1])
    if x[0] == 'sub':
        return '(' + term(x[1]) + ' - ' + term(x[2]) + ')'
    raise ValueError('unknown operand')


def predicate(guard):
    op, x, *args = guard
    if op == 'u64':
        return term(x) + ' < 2^64'
    y, = args
    if op == 'ge':
        return term(y) + ' ≤ ' + term(x)
    return term(x) + {'eq': ' = ', 'lt': ' < '}[op] + term(y)


def generate(graph):
    guards = list(Route(graph).guards())
    shapes = [('empty', 'proof'), ('eq', ('length','public'), 3),
              ('eq', ('length','facts'), 9), ('eq', 'n', 1)]
    for shape in shapes:
        require(shape in guards, 'route span or message count')
        guards.remove(shape)
    body = ' ∧\n        '.join(map(predicate, guards))
    return f"""-- Generated from both pinned RoutingAdapter classes by bench/b2s/f1_route.py.
import Templar.ProofFacts

namespace Templar.F1.Sierra.Route
open R0.OS

-- Successful paths of verifier 11 and loop 33 with one installed F1 route.
def check (hash : List Nat → Nat) (a : Adapter) (r : Pin) :
    List Nat → List Nat → List Nat → Bool
  | [], [chain, pool, binding], [v, variant, program, output, base, _, _, 1, digest] =>
      decide ({body})
  | _, _, _ => false

end Templar.F1.Sierra.Route
"""


def verify(graph):
    expected = GENERATED.read_text()
    require(generate(graph) == expected, 'Sierra route differs from Lean equations')
    # Repeat the projection after substituting one comparison input for the
    # other. Length and message-count changes must fail structural checks.
    count = 0
    for flow in Route(graph).flow.values():
        for pc, (op, _, ids, _) in flow.ops.items():
            if not flow.edges.get(pc) or op not in ('u32_eq', 'felt252_sub', 'u64_overflowing_sub'):
                continue
            require(ids[-1] != ids[-2], 'unchanged route operand')
            rows = graph['statements'].copy()
            inv = rows[pc]['Invocation']
            operands = inv['args'].copy()
            operands[-1] = operands[-2]
            rows[pc] = {'Invocation': inv | {'args': operands}}
            try:
                changed = generate(graph | {'statements': rows})
            except ValueError as error:
                if str(error) != 'route span or message count':
                    raise
            else:
                require(changed != expected, f'unobserved comparison at {pc}')
            count += 1
    require(count == 15, 'wrong number of route comparisons')
    print('F1SierraRoute.lean equations and 15 route operand checks passed', flush=True)
