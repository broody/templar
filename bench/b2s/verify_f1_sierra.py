"""Extract F1 decoding, opening, decision, slot, accounting and public binding equations from Sierra.

The trusted front end is deliberately narrow. It executes the SSA graph on symbolic
values, preserving both sides of data-dependent branches. It erases gas and RC
plumbing under a sufficient-resources assumption. Only the pinned program is in
scope. Keeping the emitted equations in the repo makes the translation reviewable.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from f1_sierra import PIN, SierraFunction, integer, require, sites
from f1_wire import generate_wire, check_wire_sensitivity
from f1_slots import generate_slots, check_slot_sensitivity
from f1_openings import generate_openings, check_opening_sensitivity

ROOT = HERE.parents[1]
CLASS = HERE / "cairo/target/contract/templar_b2s_statement_F1Statement.contract_class.json"
REPORT = HERE / "results/f1-native/report.json"
LEAN = ROOT / "formal/lean"
GENERATED = LEAN / "Templar/F1Sierra.lean"
WIRE = LEAN / "Templar/F1SierraWire.lean"
SLOTS = LEAN / "Templar/F1SierraSlots.lean"
OPENINGS = LEAN / "Templar/F1SierraOpenings.lean"
FIXTURE = ROOT / "target/m31-small-path/state-fixture-target/release/templar-state-fixture"

# Function indices, input types and boundary projections for this exact Sierra class.
# SpanIter(Span(snapshot array)) has two one-field wrappers.
@dataclass(frozen=True)
class Loop:
    name: str
    params: str
    inputs: tuple
    types: tuple
    result: str
    context: str

    @property
    def sources(self):
        return self.types[0] == 81


LOOPS = {
    41: Loop("scanIn", "(acc origin cutoff state : Nat)",
             ("acc", "origin", "cutoff", "state"), (81, 92, 50, 30, 42), "Option Nat", "r"),
    42: Loop("scanOut", "(acc origin cutoff state : Nat)",
             ("acc", "origin", "cutoff", "state"), (91, 92, 50, 30, 42), "Option Nat", "owner"),
    45: Loop("findOrigin", "(found : Bool) (origin : Nat)",
             ("found", "origin"), (81, 82, 50), "Option Bool", ""),
    20: Loop("checkInputs", "(src : List Source) (dst : List Lot)",
             (("src",), ("dst",)), (81, 80, 90), "Bool", "r owner"),
    21: Loop("checkOutputs", "(src : List Source)", (("src",),), (91, 80), "Bool", ""),
}
# The result of a panic helper is opaque. The *caller's* enum_init decides failure.
PANICS = {6, 26, 27, 43, 44, 46, 61, 62, 63}
GAS = object()
OPAQUE = object()


def indent(s):
    return textwrap.indent(s, "  ")


def atom(x):
    require(isinstance(x, str), "expected scalar")
    return f"({x})" if " " in x else x


@dataclass(frozen=True)
class Call:
    target: int
    term: str


@dataclass(frozen=True)
class PanicResult:
    tag: int
    value: object


@dataclass(frozen=True)
class Difference:
    left: str
    right: str


class Extract(SierraFunction):
    def __init__(self, program, fid):
        super().__init__(program, fid)
        self.visited = set()
        self.recursive = False

    def call(self, target, values):
        if target in PANICS:
            require(not values, "unexpected panic signature")
            return (OPAQUE,)
        loop = LOOPS[target]
        require(values[:2] == [GAS, GAS] and len(values) == len(loop.types) + 2, "bad call")
        (seq,), = values[2]
        args = [seq] + [a[0] if isinstance(a, tuple) else a for a in values[3:]]
        if target == self.fid:
            require(seq == "tail", "non-decreasing loop")
            self.recursive = True
        term = " ".join([loop.name, *loop.context.split(), *map(atom, args)])
        return GAS, GAS, Call(target, term)

    def finish(self, val):
        if isinstance(val, Call):
            require(val.target == self.fid, "expected tail call")
            return val.term
        require(isinstance(val, PanicResult), "expected panic enum")
        if self.fid == 37:
            require(val.tag == 0 and val.value[1][0] == "lot", "unexpected status result")
            return atom(val.value[1][1])
        if self.fid in (20, 21, 9):
            return "false" if val.tag else "true"
        return "none" if val.tag else "some " + atom(val.value[1])

    def execute(self, pc, env):
        # Each branch starts from a copy of the current bindings. A join is visited
        # once per incoming path, so overwritten variable IDs keep their right values.
        while True:
            if self.fid == 9 and pc == self.at(1901):  # continuation into the public binding
                return "true"
            if self.fid == 37 and pc == self.at(4643):
                # Assume the evidence checks between these blocks succeed.
                pc = self.at(4814)
            require(self.start <= pc < self.stop, f"target outside function: {pc}")
            self.visited.add(pc)
            row = self.d["statements"][pc]
            if "Return" in row:
                return self.finish(env[row["Return"][-1]["id"]])
            inv = row["Invocation"]
            op, generic = self.op(inv)
            branches = inv["branches"]

            def advance(index, results):
                branch = branches[index]
                nxt = branch["target"]
                nxt = pc + 1 if nxt == "Fallthrough" else nxt["Statement"]
                require(nxt > pc, f"unexpected cycle at {pc}")
                bindings = {x["id"]: v for x, v in zip(branch["results"], results, strict=True)}
                return nxt, env | bindings

            def follow(index, *values):
                return self.execute(*advance(index, values))

            def cond(test, yes, no):
                return f"if {test} then\n{indent(yes)}\nelse\n{indent(no)}"

            args = [env[x["id"]] for x in inv["args"]] if op != "drop" else []
            if op in ("drop", "disable_ap_tracking", "enable_ap_tracking", "finalize_locals",
                      "branch_align", "jump"):
                out = ()
            elif op == "alloc_local":
                out = (OPAQUE,)
            elif op in ("store_temp", "rename", "unbox", "u128_to_felt252", "redeposit_gas"):
                out = args
            elif op == "store_local":
                out = (args[1],)
            elif op in ("snapshot_take", "dup"):
                out = (args[0], args[0])
            elif op == "withdraw_gas":
                require(follow(1, GAS, GAS) in ("none", "false"), "gas error path")
                return follow(0, GAS, GAS)
            elif op == "struct_construct":
                out = (tuple(args),)
            elif op == "struct_deconstruct":
                out = args[0]
                require(isinstance(out, tuple), "struct required")
            elif op == "array_snapshot_pop_front":
                require(args == ["xs"], "unexpected iteration source")
                slot = ("x.amount", "x.label.origin", "x.label.cutoff")
                meta = "stateOf r x" if LOOPS[self.fid].sources else "decide (x.owner = owner)"
                nil = follow(1, "[]")
                step = follow(0, "tail", (slot, meta))
                return f"match xs with\n| [] => {nil}\n| x :: tail =>\n{indent(step)}"
            elif op == "const_as_immediate":
                typ = self.d["type_declarations"][generic[0]["Type"]["id"]]["long_id"]
                require(typ["generic_id"] == "Const", "constant type")
                out = (str(integer(typ["generic_args"][1])),)
            elif op == "felt252_add":
                out = (f"({atom(args[0])} + {atom(args[1])}) % Hash.prime",)
            elif op == "felt252_sub":
                out = (Difference(*args),)
            elif op in ("u128_is_zero", "u8_is_zero", "felt252_is_zero"):
                x = args[0]
                # Subtraction is used only for a field zero test. Both operands
                # are canonical residues (including the accumulators at return).
                test = (f"{atom(x.left)} = {atom(x.right)}" if isinstance(x, Difference)
                        else f"{atom(x)} = 0")
                return cond(test, follow(0), follow(1, OPAQUE))
            elif op in ("u8_eq", "u32_eq", "u64_eq"):
                return cond(f"{atom(args[0])} = {atom(args[1])}", follow(1), follow(0))
            elif op == "u64_overflowing_sub":
                return cond(f"{atom(args[1])} < {atom(args[2])}",
                            follow(1, GAS, OPAQUE), follow(0, GAS, OPAQUE))
            elif op == "function_call":
                out = self.call(generic[0]["UserFunc"]["id"], args)
            elif op == "enum_init":
                tag = integer(generic[1])
                require(tag in (0, 1), "bad tag")
                out = (("true" if tag else "false") if generic[0]["Type"]["id"] == self.at.boolean
                       else PanicResult(tag, args[0]),)
            elif op == "enum_match":
                arg = args[0]
                if generic[0]["Type"]["id"] == self.at.boolean:
                    return cond(atom(arg), follow(1, ()), follow(0, ()))
                require(isinstance(arg, Call), "unexpected match input")
                fail = follow(1, OPAQUE)
                if arg.target in (20, 21):
                    return cond(arg.term, follow(0, OPAQUE), fail)
                name = {41: "prior", 42: "post", 45: "present"}[arg.target]
                ok = follow(0, (OPAQUE, name, ()))
                return f"match {arg.term} with\n| none => {fail}\n| some {name} =>\n{indent(ok)}"
            else:
                raise ValueError(f"unsupported Sierra op {op} at {pc}")
            require(len(branches) == 1, f"branch lost at {pc}")
            pc, env = advance(0, out)

    def loop(self):
        loop = LOOPS[self.fid]
        params = self.d["funcs"][self.fid]["params"]
        types = loop.types
        if self.at.modern:
            types = {20: (79, 78, 88), 21: (89, 78), 41: (79, 90, 44, 24, 36),
                     42: (89, 90, 44, 24, 36), 45: (79, 80, 44)}[self.fid]
        require(tuple(p["ty"]["id"] for p in params) == (218, 217, *types), "wrong ABI")
        values = (GAS, GAS, (("xs",),), *loop.inputs)
        body = self.execute(self.start, {p["id"]["id"]: v for p, v in zip(params, values, strict=True)})
        require(self.recursive and self.visited == set(range(self.start, self.stop)), "incomplete loop")
        context = "".join({"r": " (r : Registry)", "owner": " (owner : Nat)"}[x]
                          for x in loop.context.split())
        element = "Source" if loop.sources else "Lot"
        return (f"-- Sierra function {self.fid}, statements {self.start}..{self.stop - 1}\n"
                f"def {loop.name}{context} (xs : List {element}) {loop.params} : {loop.result} :=\n{indent(body)}\n")


def generate(program):
    at = sites(program)
    status = Extract(program, 37)
    const = program["statements"][at(4603)]["Invocation"]
    op, args = status.op(const)
    require(op == "const_as_immediate" and const["branches"][0]["results"][0]["id"] == 18,
            "expected carry constant")
    typ = program["type_declarations"][args[0]["Type"]["id"]]["long_id"]
    carry = integer(typ["generic_args"][1])
    classification = status.execute(at(4640), {
        136: GAS, 83: GAS, 4: "lot", 56: "span", 52: GAS, 50: GAS, 51: GAS,
        16: "code", 18: str(carry), 37: "cutoff", 66: "through",
    })
    loops = "\n".join(Extract(program, fid).loop() for fid in LOOPS)
    spend = Extract(program, 9)
    gate = spend.execute(at(1865), {
        348: GAS, 349: GAS, 3: GAS, 6: GAS,
        16: "src", 18: "dst", 139: "left", 20: "right", 355: "paid % Hash.prime",
    })
    require(status.visited == set(range(at(4640), at(4643))) | set(range(at(4814), at(4879))) |
            set(range(at(4924), at(4939))), "unexpected status control flow")
    require(spend.visited == set(range(at(1865), at(1901))) | set(range(at(2147), at(2207))),
            "unexpected accounting control flow")
    return f"""-- Generated by bench/b2s/verify_f1_sierra.py from F1Statement, SHA-256
-- {PIN}
import Templar.F1

namespace Templar.F1.Sierra
open Provisional

-- Boundary projections. Witnessed statuses are authenticated at the origin.
structure Registry where
  status : Nat → Status
  through : Nat

structure Source extends Lot where
  witnessed : Bool

-- Function 37, after parsing and conditional on successful evidence checks.
def statusBranch (code through cutoff : Nat) : Nat :=
{indent(classification)}

def stateOf (r : Registry) (x : Source) : Nat :=
  statusBranch (if x.witnessed then code (r.status x.label.origin) else {carry})
    r.through x.label.cutoff

{loops}
-- Function 9, from statement 1865 until public binding at 1901 or panic.
def gate (r : Registry) (owner : Nat) (src : List Source) (dst : List Lot) (left right paid : Nat) : Bool :=
{indent(gate)}

end Templar.F1.Sierra
"""


def check_sensitivity(program, expected):
    # Replace a binary operation's last operand with the preceding one in
    # memory. Each independent change must survive into the Lean equations.
    # This tests the extractor only. No altered class is compiled or executed.
    for pc in (1867, 3682, 4823, 5688, 5704, 5724, 5807, 5827, 5856, 5932):
        pc = sites(program)(pc)
        rows = program["statements"].copy()
        inv = rows[pc]["Invocation"]
        args = inv["args"].copy()
        args[-1] = args[-2]
        rows[pc] = {"Invocation": inv | {"args": args}}
        changed = generate(program | {"statements": rows})
        require(changed != expected, f"lost an operand at Sierra statement {pc}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, default=FIXTURE)
    parser.add_argument("--write", action="store_true", help="regenerate the pinned Lean files")
    args = parser.parse_args()
    subprocess.run(["scarb", "--profile", "contract", "build", "-p", "templar_b2s_statement"],
                   cwd=HERE / "cairo", check=True)
    digest = hashlib.sha256(CLASS.read_bytes()).hexdigest()
    require(digest == PIN == json.loads(REPORT.read_text())["class_sha256"],
            "unexpected F1 class, review the extraction boundaries and native report")
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "program.json"
        subprocess.run([args.fixture, "decode", CLASS, path], check=True)
        program = json.loads(path.read_text())
        equations = generate(program)
        check_sensitivity(program, equations)
        wire = generate_wire(program)
        check_wire_sensitivity(program, wire)
        slots = generate_slots(program)
        check_slot_sensitivity(program, slots)
        openings = generate_openings(program)
        check_opening_sensitivity(program, openings)
    for path, generated in ((GENERATED, equations), (WIRE, wire), (SLOTS, slots), (OPENINGS, openings)):
        if args.write:
            path.write_bytes(generated.encode())
        else:
            require(path.read_bytes() == generated.encode(), f"extracted equations differ from {path.name}")
    if not args.write:
        lake = shutil.which("lake") or Path.home() / ".elan/bin/lake"
        subprocess.run([lake, "build", "Templar.F1Projection"], cwd=LEAN, check=True)
        print(f"F1 witness, openings, notes, decisions, slots, accounting and binding checked for {digest}")


if __name__ == "__main__":
    main()
