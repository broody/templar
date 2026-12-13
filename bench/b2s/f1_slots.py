"""Extract F1 note, decision and slot checks from the pinned Sierra graph.

Use the structural reader for span provenance. Within the selected guards
evaluate both branches separately, retaining their predicates and panic tags.
Hash calls denote the corresponding opaque functions at the Lean boundary.
"""
from typing import NamedTuple

from f1_sierra import PIN, check_operands, integer, require
from f1_wire import Wire, Flow, Cursor, Emit, Word, digest, halves, split, target, UNKNOWN as U


# BLAKE2s initialization for NODE with level zero. Sierra XORs in the level.
NODE = (1795745351, 3144134277, 1013904242, 2773480762,
        1616387883, 2600822924, 1406375167, 514097751)


def node(args):
    iv, left, right = args
    zero, level = iv[5]
    require(iv[:5] + (zero,) + iv[6:] == NODE, "unexpected NODE domain")
    return f"(Hash.node {level} {left} {right})"


def cond(test, yes, no):
    if yes == no:
        return yes
    if (yes, no) == ("true", "false"):
        return f"decide ({test})"
    if (yes, no) == ("false", "true"):
        return f"decide (¬ ({test}))"
    if no == "false":
        return f"(decide ({test}) && {yes})"
    if yes == "false":
        return f"(decide (¬ ({test})) && {no})"
    return f"(if {test} then {yes} else {no})"


def slot(name):
    return tuple(f"{name}.{s}" for s in ("amount", "origin", "cutoff"))


class FeltDifference(NamedTuple):
    left: object
    right: object


class Guards(Wire):
    """Symbolic slices ending in a serializer, a validated join or a return."""
    def __init__(self, program):
        super().__init__(program)
        self.flow[33] = Flow(program, 33, tail_calls=(52,))
        self.flow[51] = Flow(program, 51)
        self.terms = {}

    def record(self, key, value):
        require(self.terms.setdefault(key, value) == value, f"inconsistent {key} at join")

    def walk(self, fid, pc, env, stop=None):
        flow = self.flow[fid]
        while True:
            if pc == stop:
                return "true"
            if fid == 37 and pc in (self.at(4814), self.at(4924)):
                # The status returned from these blocks is extracted by F1Sierra.
                require(env[16] == "code" and env[18] == 3 and
                        (pc == self.at(4924) or env[66] == "through"), "classification arguments")
                return "true"
            if fid == 40 and pc == self.at(5432):
                return "true" if env[162 if self.at.modern else 169] else "false"
            op, gen, ids, branches = flow.ops[pc]
            args = tuple(env[x] for x in ids) if op != "drop" else ()
            if op == "return":
                if fid == 51:
                    packed, = args[-1]
                    lo, hi = packed[0].half, packed[4].half
                    require(packed == split(lo) + split(hi), "encoded limbs")
                    self.record("pack", f"{lo} + 2^128 * {hi}")
                elif fid == 33:
                    self.record("commitment", args[-1])
                else:
                    raise ValueError(f"unexpected return at {pc}")
                return "true"
            edges = flow.edges[pc]

            def advance(i, out):
                b = branches[i]
                return target(pc, b), env | {x["id"]: v for x, v in zip(b["results"], out, strict=True)}

            def follow(i, *out):
                return self.walk(fid, *advance(i, out), stop) if i in edges else "false"

            if op.endswith(("_is_zero", "_eq", "_overflowing_sub")):
                operands = args[1:] if op.endswith("_overflowing_sub") else args
                if op == "felt252_is_zero" and isinstance(args[0], FeltDifference):
                    operands = args[0]
                require(all(isinstance(x, (str, int)) for x in operands),
                        f"unknown comparison operand at {pc}")
            if op == "felt252_is_zero" and isinstance(args[0], FeltDifference):
                # A difference of canonical felts is zero exactly on equality.
                a, b = args[0]
                return cond(f"{a} = {b}", follow(0), follow(1, U))
            if op.endswith("_is_zero"):
                return cond(f"{args[0]} = 0", follow(0), follow(1, U))
            if op in ("u8_eq", "u32_eq", "u128_eq"):
                return cond(f"{args[0]} = {args[1]}", follow(1), follow(0))
            if op.endswith("_overflowing_sub"):
                _, a, b = args
                return cond(f"{a} < {b}", follow(1, U, U), follow(0, U, f"({a} - {b})"))
            if op == "felt252_sub":
                out = (FeltDifference(*args),)
            elif op == "u128_guarantee_mul":
                prod = f"({args[0]} * {args[1]})"
                out = f"({prod} / 2^128)", f"({prod} % 2^128)", U
            elif op == "u128_mul_guarantee_verify":
                out = (U,)
            elif op == "u128_overflowing_add":
                _, a, b = args
                total = f"({a} + {b})"
                return cond(f"{total} < 2^128", follow(0, U, total), follow(1, U, U))
            elif op == "enum_init" and gen[0]["Type"]["id"] == self.at.boolean:
                out = (bool(integer(gen[1])),)
            elif op == "enum_match" and gen[0]["Type"]["id"] == self.at.boolean:
                require(isinstance(args[0], bool), "unknown Boolean")
                return follow(int(args[0]), ())
            elif op == "bool_not_impl":
                require(isinstance(args[0], bool), "unknown negation")
                out = (not args[0],)
            elif op == "u32_bitwise":
                out = U, U, args[1:], U
            elif op == "u32_safe_divmod":
                out = U, f"({args[1]} / {args[2]})", f"{args[1]} % {args[2]}"
            elif op == "function_call":
                callee = gen[0]["UserFunc"]["id"]
                if callee == 48:  # little-endian split checked in the wire traversal
                    out = U, (split(args[1]),)
                elif callee == 51:
                    name = {slot("v.first"): "v.first", slot("v.second"): "v.second"}[args[1]]
                    self.record(pc, name)
                    out = U, (f"(pack {name})",)
                elif callee == 32:
                    out = (node(args),)
                elif callee == 52:
                    out = U, "Hash.note " + " ".join(args[1:])
                elif callee == 54:
                    require(args[3:5] == ("tail", "rest"), "path tail arguments")
                    return f"path (level + 1) {args[5]} {args[6]} rest"
                else:
                    raise ValueError(f"unexpected call at {pc}")
            else:
                options, _ = self.step(pc, op, gen, args, edges, branches, ())
                out = options[0]
            require(edges == {0}, f"unexpected guard at {pc}")
            pc, env = advance(0, out)

    def equations(self):
        enc = self.walk(51, self.at(6043), {0: U, 1: slot("s")})
        valid = self.walk(33, self.at(4278), {0: U, 1: U, 2: "chain", 3: "ctx.pool", 4: "ctx.token",
                                     5: "(Hash.inner owner rho)",
                                     6: ("v.total", slot("v.first"), slot("v.second"))})
        context = (U, U, ("(decisions % 2^128)", "(decisions / 2^128)"), "through", U, U, U)
        carry = self.const(self.flow[37].ops[self.at(4603)][1][0])
        proof = self.walk(37, self.at(4640), {3: context, 16: "code", 18: carry,
                                     35: "amount", 50: U, 51: U, 52: U,
                                     57: split("(root % 2^128)") + split("(root / 2^128)")})
        path = self.walk(54, self.at(6457), {2: U, 8: U, 5: "pos", 6: "leaf", 12: "tail", 13: "level",
                                     18: U, 20: ("rest", "sib"), 29: U, 50: U})
        def limbs(n):
            return tuple(f"(limb {n} {i})" for i in range(8))

        if self.at.modern:
            change_env = {4: limbs("owner"), 131: (U,)}
            change_env.update(zip(RECEIVER, limbs("receiver"), strict=True))
        else:
            change_env = {4: limbs("owner"), 12: limbs("receiver"), 126: (U,)}
        change = self.walk(40, self.at(5297), change_env)
        return enc, valid, proof, path, change


# 1.10 reuses the already unpacked receiver at the change comparison.
RECEIVER = (31, 22, 23, 24, 25, 26, 27, 28)


class Assembly(Wire):
    """Keep occurrence identities across the joins abstracted by the reader."""
    def observe(self, pc, env):
        if pc == self.at(4640):
            leaf, origin, _ = self.paths[-1]
            require(env[3] == self.context and env[4] == self.claims[-1] ==
                    (env[35], origin, env[37]) and halves(leaf) == (env[16], 0) and
                    env[18] == 3 and env[57] == digest(f"path{len(self.paths) - 1}"),
                    "decision arguments")
        if pc == self.at(6457):
            start = self.paths[-1][2]
            pos = start + 2 * env[13]
            require(env[12] == tuple(range(env[13] + 1, 32)) and
                    env[20][0] == (Cursor(pos + 2),) and
                    halves(env[20][1]) == (Word(pos), Word(pos + 1)), "path sibling")
        if pc == self.at(5297):
            receiver = tuple(env[k] for k in RECEIVER) if self.at.modern else env[12]
            require(env[4] == digest("owner0") and halves(receiver) == self.outputs[-1][0],
                    "change operands")

    def call(self, pc, fid, args, widths):
        if fid == 20:
            require(pc == self.at(1888) and args[2][0] == args[3], "input span mismatch")
            self.src, self.dst = args[3][0], args[4][0]
        if fid == 37:
            require(args[3] == self.context, "decision context")
        if fid == 40:
            require(args[4] == digest("owner0"), "wrong change owner")
        if fid == 54 and pc == self.at(4528):
            leaf, position, start = self.paths[-1]
            require(args[3] == tuple(range(32)) and args[4][0].offset == start
                    and args[5:] == (position, leaf), "wrong path arguments")
        result, widths = super().call(pc, fid, args, widths)
        if fid == 54 and not args[3]:
            require(result[-1][1:4] == (args[4], args[6], args[5]), "wrong path base")
        if fid == 54 and pc == self.at(4528):
            bounds, span, _, position, unit = result[-1]
            result = (*result[:-1], (bounds, span, digest("fold"), position, unit))
        if fid == 37:
            span, (lot, _) = result[-1]
            require(lot == args[4], "wrong source lot")
            result = (*result[:-1], (span, (lot, len(self.claims) - 1)))
        if fid == 13:
            span, sources, (owner, root, nf, total) = result[-1]
            require(owner == digest(f"blake{self.at(2880)}"), "input owner")
            tagged = digest(f"owner{len(self.inputs) - 1}")
            result = (*result[:-1], (span, sources, (tagged, root, nf, total)))
        return result, widths

    def step(self, pc, op, gen, args, edges, branches, widths):
        if pc == self.at(4536):
            require(args[1] == digest("fold"), "path return")
        if pc == self.at(5487):
            # The change slice ends with a Boolean. Both appends
            # must use the comparison for this exact receiver.
            require(op == "dup" and self.flow[40].ops[pc][2] == [162 if self.at.modern else 169], "wrong change result")
            tag = ("change", len(self.outputs) - 1)
            return {0: (tag, tag)}, widths
        if pc in (self.at(3558), self.at(1867)):
            require(op == "felt252_add", "total operation")
            return {0: (args,)}, widths
        if pc == self.at(1869):
            require(op == "felt252_sub", "total comparison")
            self.paid, self.supply = args
        return super().step(pc, op, gen, args, edges, branches, widths)

    def verify(self):
        _, widths = self.run(7, (U,) * 6 + ((Cursor(0),),))
        Emit(self, widths).render()  # require all field roles and offsets
        require(self.src == tuple((x, i) for i, x in enumerate(self.claims)), "source order")
        require(self.dst == tuple((x, ("change", i)) for i, (_, _, v) in enumerate(self.outputs)
                                  for x in v[1:]), "destination or change order")
        require(self.supply == tuple(v[0] for _, _, v in self.inputs), "input totals")
        paid = self.context[-1]
        for _, _, v in self.outputs:
            paid = paid, v[0]
        require(self.paid == paid, "output totals")


def wrap(expr):
    return expr.replace(" && ", " &&\n    ").replace(" else ", "\n   else ")


def generate_slots(program):
    Assembly(program).verify()
    g = Guards(program)
    enc, valid, proof, path, change = g.equations()
    return f"""-- Generated by bench/b2s/verify_f1_sierra.py from F1Statement, SHA-256
-- {PIN}
import Templar.F1Equivalence

namespace Templar.F1.Sierra.Slots
open Provisional

-- Functions 51 and 33. Overflowing arithmetic rejects at the branch.
def pack (s : Wire.Slot) : Nat :=
  {g.terms["pack"]}

def encodable (s : Wire.Slot) : Bool :=
  {wrap(enc)}

def valid (v : Wire.Value) : Bool :=
  {wrap(valid)} &&
  encodable {g.terms[g.at(4369)]} && encodable {g.terms[g.at(4374)]}

def commitment (chain : Nat) (ctx : Context) (owner rho : Nat) (v : Wire.Value) :=
  {g.terms["commitment"]}

-- Functions 35 and 54. The reader supplies exactly 32 siblings.
def path (level pos leaf : Nat) : List Nat → Nat
  | [] => leaf
  | sib :: rest =>
    {wrap(path)}

-- Function 37, after the status range check and before statusBranch.
def auth (code amount decisions root : Nat) : Bool :=
  {wrap(proof)}

def evidence (ctx : Context) (a : Entry) :=
  auth a.proof.code a.slot.amount ctx.decisions (path 0 a.slot.origin a.proof.code a.proof.siblings)

-- Function 40 compares all eight u32 limbs.
def limb (n i : Nat) := (n / 2^(32*i)) % 2^32

def change (owner receiver : Nat) : Bool :=
  {wrap(change)}

-- Functions 13, 40, 18 and 9. These templates require the exact appends,
-- receiver comparison, full spans and total operands checked by Assembly.
def entries (w : Wire.Witness) : List Entry :=
  [⟨w.first.value.first, Hash.owner w.first.sk, w.first.first⟩,
   ⟨w.first.value.second, Hash.owner w.first.sk, w.first.second⟩,
   ⟨w.second.value.first, Hash.owner w.second.sk, w.second.first⟩,
   ⟨w.second.value.second, Hash.owner w.second.sk, w.second.second⟩]

def source (a : Entry) : Source :=
  ⟨⟨⟨a.slot.origin, a.slot.cutoff⟩, a.owner, a.slot.amount⟩, a.proof.code != 3⟩

def destinations (owner : Nat) (d : Wire.Destination) : List Lot :=
  let receiver := if change owner d.receiver then owner else d.receiver
  [⟨⟨d.value.first.origin, d.value.first.cutoff⟩, receiver, d.value.first.amount⟩,
   ⟨⟨d.value.second.origin, d.value.second.cutoff⟩, receiver, d.value.second.amount⟩]

def frame (w : Wire.Witness) : Frame :=
  let owner := Hash.owner w.first.sk
  ⟨owner, (entries w).map source,
   destinations owner w.x ++ destinations owner w.y ++ destinations owner w.z,
   w.first.value.total, w.second.value.total,
   w.x.value.total + w.y.value.total + w.z.value.total, w.ctx.withdrawal⟩

end Templar.F1.Sierra.Slots
"""


def check_slot_sensitivity(program, expected):
    # A substituted operand must reach a generated equation or fail at its
    # checked boundary. The compiled class and native fixtures stay unchanged.
    check_operands(generate_slots, program, expected, (
        (6050, 0, 7, None),     # zero padding origin
        (6077, 0, 7, None),     # positive cutoff
        (6094, 1, 19, None),    # cutoff shift
        (6099, 1, 20, None),    # packed origin
        (4314, 1, 12, None),    # strict origin order
        (4363, 2, 20, None),    # remaining total
        (4401, 2, 86, None),    # second packed slot
        (4414, 2, 102, None),   # inner and labels
        (6477, 1, 44, None),    # left path
        (6497, 2, 64, None),    # right path
        (6509, 5, 5, None),     # position shift
        (4645, 0, 16, None),    # nonzero witnessed amount
        (4779, 1, 73, None),    # low root half
        (4796, 1, 74, None),    # high root half
        (5422, 1, 164, None),   # last owner limb
        (3158, 1, 9, "source order"),
        (5493, 1, 222, "destination or change order"),
        (3558, 1, 9, "output totals"),
        (1867, 1, 363, "input totals"),
    ))
