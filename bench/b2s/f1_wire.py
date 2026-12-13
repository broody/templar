"""Structural projection of the pinned F1 Sierra program.

Run the acyclic CFG of each function in instruction order. Keep every edge
that can return success, joining non-structural data to UNKNOWN. Require the
same stream of reads and narrowing casts at every join. Unroll constant ranges
and the published-output iterator. Crypto operations are opaque. This checks
layout and dataflow, not the predicates abstracted away here.
"""
from dataclasses import dataclass

from f1_sierra import PIN, check_operands, SierraFunction, integer, require, sites

UNKNOWN = object()


@dataclass(frozen=True)
class Cursor:
    offset: int


@dataclass(frozen=True)
class Word:
    offset: int


@dataclass(frozen=True)
class Chunk:
    half: object
    index: int


@dataclass(frozen=True)
class Packed:
    """The sum of weighted chunks 0 through index, inclusive."""
    half: object
    index: int


def split(half):
    return tuple(Chunk(half, i) for i in range(4))


def digest(name):
    return split(name + ".lo") + split(name + ".hi")


def halves(d):
    lo, hi = d[0].half, d[4].half
    require(d == split(lo) + split(hi), "unexpected digest limb order")
    return lo, hi


def join(a, b):
    if a == b:
        return a
    if isinstance(a, tuple) and isinstance(b, tuple) and len(a) == len(b):
        return tuple(map(join, a, b))
    require(not isinstance(a, Cursor) and not isinstance(b, Cursor), "different cursors")
    return UNKNOWN


def target(pc, branch):
    nxt = branch["target"]
    return pc + 1 if nxt == "Fallthrough" else nxt["Statement"]


class Flow:
    """Success successors, with checked failure tags for all omitted exits."""
    def __init__(self, program, fid, tail_calls=()):
        fn = SierraFunction(program, fid)
        self.start = fn.start
        self.params = [p["id"]["id"] for p in program["funcs"][fid]["params"]]
        self.ops = {}
        self.edges = {}
        for pc in range(fn.start, fn.stop):
            row = program["statements"][pc]
            if "Return" in row:
                self.ops[pc] = ("return", [], [x["id"] for x in row["Return"]], [])
            else:
                inv = row["Invocation"]
                self.ops[pc] = (*fn.op(inv), [x["id"] for x in inv["args"]], inv["branches"])
        live = set()
        for pc in reversed(self.ops):
            op, _, args, branches = self.ops[pc]
            if op == "return":
                # All functions in scope end each return block in an explicit
                # Option/PanicResult constructor or a recursive tail call.
                var = args[-1]
                for j in range(pc - 1, fn.start - 1, -1):
                    instr, generic, ids, bs = self.ops[j]
                    require(len(bs) == 1 and target(j, bs[0]) == j + 1, "unexpected return block")
                    if var not in [x["id"] for x in bs[0]["results"]]:
                        continue
                    if instr in ("store_temp", "store_local", "rename"):
                        var = ids[-1]
                        continue
                    if instr == "function_call":
                        require(generic[0]["UserFunc"]["id"] in (fid, *tail_calls), "unexpected tail call")
                        live.add(pc)
                    else:
                        require(instr == "enum_init" and integer(generic[1]) in (0, 1), "return tag")
                        if integer(generic[1]) == 0:
                            live.add(pc)
                    break
                else:
                    raise ValueError("missing return tag")
                continue
            successors = [target(pc, b) for b in branches]
            require(all(pc < x < fn.stop for x in successors), "nonlocal control flow")
            self.edges[pc] = {i for i, nxt in enumerate(successors) if nxt in live}
            if self.edges[pc]:
                live.add(pc)
        require(fn.start in live, "no successful path")


class Wire:
    def __init__(self, program):
        self.at = sites(program)
        self.d = program
        self.flow = {i: Flow(program, i) for i in (7, 9, 11, 13, 18, 23, 24, 30, 31, 35, 37, 40, 48, 54, 56)}
        self.inputs = []
        self.outputs = []
        self.paths = []
        self.claims = []
        self.path_sizes = []
        self.digests = set()
        self.bindings = []
        self.absorbed = []
        self.sponge = (0, 0, 0)
        self.messages = []
        self.blocks = {}
        self.visited = set()

    def const(self, arg):
        if "Value" in arg:
            return integer(arg)
        decl = self.d["type_declarations"][arg["Type"]["id"]]["long_id"]
        require(decl["generic_id"] == "Const", "expected constant")
        values = tuple(map(self.const, decl["generic_args"][1:]))
        if self.at.modern:
            underlying = decl["generic_args"][0]["Type"]["id"]
            ty = self.d["type_declarations"][underlying]["long_id"]
            if ty["generic_id"] == "Struct":
                require(len(values) == len(ty["generic_args"]) - 1, "constant struct arity")
                return values
        return values[0] if len(values) == 1 else values

    def call(self, pc, fid, args, widths):
        u = UNKNOWN
        if fid in self.flow:
            if fid == 24 and pc == self.at(2065):
                require(args[4] == self.sponge, "nonzero sponge state")
                self.bindings.append(args[5][0])
            if fid == 35:
                self.paths.append((args[3], args[4], args[5][0].offset))
            elif fid == 37:
                self.claims.append(args[4])
            result, widths = self.run(fid, args, widths)
            if fid == 24 and pc == self.at(2065):
                require(tuple(self.absorbed) == args[5][0] + (1,), "Poseidon rate or padding")
                require(result[-1] == (((),), self.sponge[0]), "Poseidon output lane")
                result = (*result[:-1], (((),), "binding"))
            if fid == 56:
                require(result == (((0, 0, 0, 0),),), "high half of decision code")
                result = ((split(0),),)
            if fid == 48:
                require(result[-1] == (split(args[1]),), "split limb order")
            if fid == 11:
                self.context = result[-1]
            if fid == 18 and pc == self.at(1826):
                self.published = result[-1][4]
            if fid == 35:
                self.path_sizes.append(result[-1][0][0].offset - args[5][0].offset)
                # The value at this boundary is an opaque eight-limb path digest.
                span, _ = result[-1]
                result = (*result[:-1], (span, digest(f"path{len(self.paths) - 1}")))
            if fid == 30:
                start = args[1][0].offset
                self.digests.add(start)
                require(halves(result[-1][1]) == (Word(start), Word(start + 1)), "digest order")
            return result, widths
        if fid in (20, 21):  # covered by F1Equivalence
            out = u, u, u
        elif fid == 32:
            # Hash results are opaque. Track which operands reach the key,
            # owner and randomness inputs at each BLAKE2s call.
            self.blocks[pc] = args
            out = (digest(f"blake{pc}"),)
        elif fid == 33:
            _, _, chain, pool, token, inner, value = args
            require((chain, pool, token) == ("chain", Word(0), Word(1)), "commitment context")
            if pc == self.at(2908):
                _, owner, rho = self.blocks[self.at(2889)]
                _, auth, nk = self.blocks[self.at(2880)]
                require((inner, owner, auth, nk) == tuple(digest(f"blake{i}") for i in
                         (self.at(2889), self.at(2880), self.at(2871), self.at(2865))), "input inner operands")
                sk = self.blocks[self.at(2865)][1]
                require(sk == self.blocks[self.at(2871)][1], "inconsistent key")
                note = f"in{len(self.inputs)}"
                self.inputs.append((halves(sk), halves(rho), value))
            else:
                require(pc == self.at(5294) and inner == digest(f"blake{self.at(5276)}"), "output inner operands")
                _, receiver, rho = self.blocks[self.at(5276)]
                note = f"out{len(self.outputs)}"
                self.outputs.append((halves(receiver), halves(rho), value))
            out = u, u, (digest(note),)
        elif fid == 36:
            index = len(self.inputs) - 1
            require(args[2] == digest(f"blake{self.at(2865)}") and args[3][:8] == digest(f"in{index}")
                    and args[3][8] == self.paths[-1][1], "nullifier inputs")
            out = u, (digest(f"nf{index}"),)
        else:
            raise ValueError(f"unhandled call {fid} at {pc}")
        return out, widths

    def observe(self, pc, env):
        """Optional dataflow checks at joins with other extracted slices."""

    def run(self, fid, params, widths=()):
        flow = self.flow[fid]
        pending = {flow.start: (dict(zip(flow.params, params, strict=True)), widths)}
        result = None
        for pc, (op, generic, ids, branches) in flow.ops.items():
            if pc not in pending:
                continue
            self.visited.add(pc)
            env, widths = pending.pop(pc)
            self.observe(pc, env)
            if op == "return":
                values = tuple(env[x] for x in ids)
                if result is not None:
                    require(result[1] == widths, "return paths read different fields")
                    values = join(result[0], values)
                result = values, widths
                continue
            edges = flow.edges[pc]
            args = tuple(env[x] for x in ids) if op != "drop" else ()
            options, widths = self.step(pc, op, generic, args, edges, branches, widths)
            for i, out in options.items():
                require(i in edges, f"failed branch at {pc}")
                branch = branches[i]
                nxt = target(pc, branch)
                bindings = env | {x["id"]: v for x, v in zip(branch["results"], out, strict=True)}
                if nxt in pending:
                    prev, previous = pending[nxt]
                    require(previous == widths, f"inconsistent reads at {nxt}")
                    bindings = {k: join(prev[k], bindings[k]) for k in prev.keys() & bindings.keys()}
                pending[nxt] = bindings, widths
        require(result is not None and not pending, "incomplete walk")
        return result

    def step(self, pc, op, gen, args, edges, branches, widths):
        u = UNKNOWN

        def narrow(field, bits):
            require(isinstance(field, Word) and widths[field.offset] == "felt", "cast source")
            return widths[:field.offset] + (bits,) + widths[field.offset + 1:]

        if op in ("drop", "disable_ap_tracking", "enable_ap_tracking", "finalize_locals",
                  "branch_align", "jump"):
            out = ()
        elif op in ("alloc_local", "get_builtin_costs", "bool_not_impl"):
            out = (u,)
        elif op in ("store_temp", "rename", "unbox", "upcast", "local_into_box",
                    "redeposit_gas", "contract_address_to_felt252", "class_hash_to_felt252",
                    "u128_to_felt252", "u64_to_felt252", "u32_to_felt252"):
            out = args
        elif op == "store_local":
            out = (args[1],)
        elif op in ("snapshot_take", "dup"):
            out = args * 2
        elif op == "const_as_immediate":
            out = (self.const(gen[0]),)
        elif op == "struct_construct":
            out = (args,)
        elif op == "struct_deconstruct":
            out = args[0]
        elif op == "function_call":
            out, widths = self.call(pc, gen[0]["UserFunc"]["id"], args, widths)
        elif op == "enum_init":
            out = (u,) if gen[0]["Type"]["id"] == self.at.boolean else args
        elif op == "enum_match" and gen[0]["Type"]["id"] != self.at.boolean:
            require(edges == {0}, "fallible call not propagated")
            out = args
        elif op == "array_new":
            out = ((),)
        elif op == "array_append":
            out = (args[0] + (args[1],),)
        elif op == "array_len":
            out = (len(args[0]),)
        elif op == "array_snapshot_pop_front":
            a, = args
            if isinstance(a, Cursor):
                require(a.offset == len(widths), "nonlinear witness cursor")
                if pc == self.at(1836):
                    require(edges == {1}, "trailing data not rejected")
                    return {1: args}, widths
                require(edges == {0}, "truncated input permitted")
                widths += ("felt",)
                out = Cursor(a.offset + 1), Word(a.offset)
            else:
                require(pc in (self.at(3896), self.at(4005), self.at(4009)) and edges == {0, 1}, "iterator branches")
                return ({0: (a[1:], a[0])} if a else {1: ((),)}), widths
        elif op == "int_range_try_new":
            require(0 == args[1] < args[2] <= 32, "unsupported range")
            return {0: (u, tuple(range(args[2])))}, widths
        elif op == "int_range_pop_front":
            a, = args
            return ({1: (a[1:], a[0])} if a else {0: ()}), widths
        elif op == "u32_bitwise":
            out = (u, u, u, u)
        elif op == "u128_safe_divmod":
            require(args[2] == 2**32, "unexpected split divisor")
            limbs = split(args[1]) if isinstance(args[1], Word) else args[1]
            require(1 < len(limbs) <= 4, "invalid limb split")
            out = u, limbs[1:], limbs[0]
        elif op == "downcast":
            cast = (102, 44) if self.at.modern else (104, 50)
            require(tuple(a["Type"]["id"] for a in gen) == cast, "expected u128 to u32")
            part = args[1]
            if isinstance(part, tuple):
                part, = part
            require(isinstance(part, Chunk), "expected u32 limb")
            out = u, part
        elif op == "u32_safe_divmod":
            require(args[2] == 2, "path radix")
            out = u, u, u
        elif op == "felt252_mul":
            chunk, radix = args
            require(isinstance(chunk, Chunk) and radix == 2**(32*chunk.index), "limb weight")
            out = (("shifted", chunk),)
        elif op == "felt252_add" and self.at(4002) <= pc < self.at(4086):
            out = (args,)
        elif op == "hades_permutation":
            _, (a, x), (b, y), c = args
            require((a, b, c) == self.sponge, "incorrect sponge feedback")
            self.absorbed.extend((x, y))
            self.sponge = tuple(f"round{pc}_{len(self.absorbed)}_{lane}" for lane in range(3))
            out = (u, *self.sponge)
        elif op == "felt252_add":
            x, y = args
            if isinstance(y, tuple) and y[0] == "shifted":
                chunk = y[1]
                prior = Chunk if chunk.index == 1 else Packed
                require(x == prior(chunk.half, chunk.index - 1), "digest packing order")
                out = (Packed(chunk.half, chunk.index),)
            else:
                out = (u,)
        elif op == "felt252_sub":
            out = (args,)
        elif op == "u128s_from_felt252" or op.endswith("_try_from_felt252"):
            field = args[1]
            require(edges == {0}, "cast failure not propagated")
            if not isinstance(field, Word):
                require(op == "u128s_from_felt252" and isinstance(field, Packed)
                        and field.index == 3, "incomplete digest")
                field = field.half
            else:
                bits = 128 if op == "u128s_from_felt252" else int(op[1:op.index("_")])
                widths = narrow(field, bits)
            out = u, field
        elif op == "u8_overflowing_sub":
            _, limit, field = args
            require(pc == self.at(4607) and limit == 3 and edges == {0} and widths[field.offset] == 8,
                    "status bound")
            widths = widths[:field.offset] + (2,) + widths[field.offset + 1:]
            out = u, u
        elif op == "get_execution_info_v3_syscall":
            tx = (u,) * 5 + ("chain",) + (u,) * 8
            out = u, u, (u, tx, "caller", "self", u)
        elif op == "get_class_hash_at_syscall":
            require(args[2] == "self", "unexpected class lookup")
            out = u, u, "cls"
        elif op == "send_message_to_l1_syscall":
            self.messages.append((args[2], args[3][0]))
            out = u, u
        elif op in ("withdraw_gas", "withdraw_gas_all"):
            out = u, u
        elif op.endswith(("_eq", "_is_zero", "_overflowing_sub")) or op == "enum_match":
            if pc == self.at(897):
                require(args == (Word(8),) and edges == {0, 1}, "dummy zero")
                widths = narrow(args[0], 1)
            if pc == self.at(908):
                require(args == ((Word(8), 1),) and edges == {0}, "dummy one")
            if pc == self.at(1986):
                require(args == (3, 3) and edges == {1}, "publication count")
            # Retain all potentially successful edges of semantic guards. Both
            # path-bit branches must feed the same cursor to the recursive call.
            return {i: (u,) * len(branches[i]["results"]) for i in edges}, widths
        else:
            raise ValueError(f"unsupported {op} at {pc}")
        require(edges == {0}, f"unexpected successors of {op} at {pc}")
        return {0: out}, widths


class Emit:
    """Translate the data reaching each typed consumer to a sequential reader.

    A producer cannot be substituted for another of the same width. Each raw
    index must occur at exactly the next cursor location in the projected ABI.
    """
    def __init__(self, flow, widths):
        self.f = flow
        self.widths = widths
        self.index = 0
        self.defs = {}

    def word(self, x):
        require(x == Word(self.index), f"unexpected source at witness offset {self.index}")
        self.index += 1
        width = self.widths[x.offset]
        return "word Hash.prime" if width == "felt" else f"word (2^{width})"

    def register(self, name, constructor, *terms):
        expr = f"{constructor} <$> {terms[0]}"
        for term in terms[1:]:
            if len(expr.splitlines()[-1]) + len(term) > 78:
                expr += "\n   "
            expr += " <*> " + term
        require(self.defs.setdefault(name, expr) == expr, f"nonuniform {name}")
        return name

    def digest(self, pair):
        return self.register("readDigest", "(fun a b => a + 2^128 * b)", *map(self.word, pair))

    def path(self, number):
        start = self.f.paths[number][2]
        size = self.f.path_sizes[number]
        require(size > 0 and size % 2 == 0 and self.index == start, "unexpected path")
        for j in range(start, start + size, 2):
            require(j in self.f.digests, "missing sibling read")
            self.digest((Word(j), Word(j + 1)))
        return f"many readDigest {size // 2}"

    def slot(self, x):
        return self.register("readSlot", "Slot.mk", *map(self.word, x))

    def value(self, v):
        return self.register("readValue", "Value.mk", self.word(v[0]), self.slot(v[1]), self.slot(v[2]))

    def evidence(self, n, lot):
        leaf, origin, _ = self.f.paths[n]
        code, high = halves(leaf)
        require(origin == lot[1] and high == 0, "evidence path input")
        return self.register("readProof", "Evidence.mk", self.word(code), self.path(n))

    def source(self, i):
        sk, rho, v = self.f.inputs[i]
        leaf, position, _ = self.f.paths[3 * i]
        require(leaf == digest(f"in{i}") and self.f.claims[2 * i:2 * i + 2] == list(v[1:]),
                "input path or claim mismatch")
        return self.register("readSource", "Wire.Source.mk", self.digest(sk), self.digest(rho),
                             self.value(v), self.word(position), self.path(3 * i),
                             self.evidence(3 * i + 1, v[1]), self.evidence(3 * i + 2, v[2]))

    def destination(self, i):
        receiver, rho, v = self.f.outputs[i]
        cm, delivery = self.f.published[i]
        require(cm == halves(digest(f"out{i}")), "published commitment order")
        return self.register("readDest", "Destination.mk", self.digest(receiver), self.digest(rho),
                             self.value(v), self.word(delivery))

    def render(self):
        f = self.f
        require((len(f.inputs), len(f.outputs), len(f.claims), len(f.paths)) == (2, 3, 4, 6),
                "unexpected statement shape")
        required = (897, 908, 1836, 4607, 6477, 6497, 6509)
        require(set(map(f.at, required)) <= f.visited, "missing control flow")
        pool, token, decisions, through, expiry, recipient, withdrawal = f.context
        ctx = self.register("readContext", "Context.mk", self.word(pool), self.word(token),
                            self.digest(decisions), self.word(through), self.word(expiry),
                            self.word(recipient), self.word(withdrawal))
        self.register("reader", "Witness.mk", ctx, self.word(Word(8)), self.source(0), self.source(1),
                      *(self.destination(i) for i in range(3)))
        require(self.index == len(self.widths), "unaccounted witness data")
        names = {"chain": "p.chain", "cls": "cls", "binding": "binding",
                 pool: "p.ctx.pool", token: "p.ctx.token", through: "p.ctx.through",
                 expiry: "p.ctx.expiry", recipient: "p.ctx.recipient", withdrawal: "p.ctx.withdrawal"}

        def limbs(pair, term):
            names[pair[0]] = term + " % 2^128"
            names[pair[1]] = term + " / 2^128"

        limbs(decisions, "p.ctx.decisions")
        limbs(halves(digest("path0")), "p.root")
        limbs(halves(digest("nf0")), "p.nf0")
        limbs(halves(digest("nf1")), "p.nf1")
        for (cm, delivery), label in zip(f.published, "xyz", strict=True):
            limbs(cm, f"p.{label}.cm")
            names[delivery] = f"p.{label}.delivery"

        def term(x):
            return hex(x) if isinstance(x, int) else names[x]

        def words(fields, n):
            lines = [", ".join(map(term, fields[i:i + n])) for i in range(0, len(fields), n)]
            return "[" + ",\n   ".join(lines) + "]"

        preimage, = f.bindings
        (to, body), = f.messages
        definitions = "\n\n".join(f"def {name} :=\n  {expr}" for name, expr in self.defs.items())
        return f"""-- Generated by bench/b2s/verify_f1_sierra.py from F1Statement, SHA-256
-- {PIN}
import Templar.F1Wire

namespace Templar.F1.Sierra.WitnessIO
open Wire

-- Successful structural reads from the private data span.
{definitions}

def decode := finish reader

-- Input to Sierra function 24 with zero initial sponge state.
def preimage (p : Public) : List Nat :=
  {words(preimage, 4)}

-- Arguments to send_message_to_l1_syscall at statement 572.
def destination : Nat := {term(to)}
def payload (p : Public) (cls binding : Nat) : List Nat :=
  {words(body, 5)}

end Templar.F1.Sierra.WitnessIO
"""


def generate_wire(program):
    flow = Wire(program)
    _, widths = flow.run(7, (UNKNOWN,) * 6 + ((Cursor(0),),))
    return Emit(flow, widths).render()


def check_wire_sensitivity(program, expected):
    # Independently substitute operands in memory. A field permutation must
    # change the generated reader/serializer or fail a specific invariant.
    check_operands(generate_wire, program, expected, (
        (2410, 3, 43, "unexpected source"),       # expiry in the through field
        (4222, 1, 26, "unexpected source"),       # lot index
        (6001, 0, 18, "split limb order"),        # swapped low limb
        (4607, 1, 20, "status bound"),            # missing decision-code limit
        (3140, 4, 19, "input path or claim"),     # second lot as first
        (6509, 4, 4, "nonlinear witness"),        # stale path cursor
        (1921, 0, 399, "digest packing order"),  # skipped the first sum
        (1929, 1, 401, "incomplete digest"),     # last limb alone
        (2033, 1, 463, None),                     # first root
        (2038, 1, 464, None),                     # second nullifier
        (3975, 1, 50, None),                      # delivery
        (4055, 1, 41, "Poseidon rate or padding"),
        (4062, 1, 47, "Poseidon output lane"),
        (550, 2, 67, "unexpected class lookup"),
        (563, 1, 79, None),                       # chain in message
        (572, 2, 84, None),                       # L1 destination
    ))
