"""Check selected F1 settlement slices of a freshly built PoolV4 class.

Storage layout, successful calls to other components, typed inputs and
syscall semantics are trusted boundaries.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from f1_sierra import check_operands, integer, require, sites
from f1_slots import cond, wrap
from f1_wire import Flow, Wire, UNKNOWN as U, join, target
from verify_f1_sierra import FIXTURE, LEAN
import f1_effects
import f1_entry
import f1_gate_effects
import f1_route
import f1_storage

CLASS = HERE / "pool/target/dev/templar_b2s_pool_PoolV4.contract_class.json"
PIN = "384997a9762d57b160e6392905f6099d2641fa3ff3cb2dc05107621b2038a0b7"
GENERATED = LEAN / "Templar/F1SierraPool.lean"

# Pinned Starknet storage bases. Map addressing below also checks the order
# of the Pedersen inputs and the read and write keys.
LAST = 0x117df4aafddb1dd72e6a198314a53f378bce53349474bab9d2e70d5fac6248b
QUANTUM = 0xc7d4ce0753cda8765bbcf6f3fc4426ff3fb6f1070dbf155b5d117daf22a8fb
EXPIRY = 0x83df0f716fa6e3c3274ec69924b1fea91c4a8eee3489945fb3c93a70da1604
CURRENT = 0x446cea98bdaf297fa7767116429873f94471594e660f9d6f294ed60d44092
WINDOW = 0x14067e0e2f60ea628507dd0614c50f2568851140e773146ed1d4e66e4e2dcab
SUPERSEDED = 0x101d6b434789b3b2471342fa776b5197d74ed1c476ad62ac66479a9c91f09fa
SPENT = 0x91f972307e26c000d9a3500e4a64daae4758d20b557e3077f6e762a2c93b72
CONFIG = 1528646993444960207164178208075791367029766073540998280549030815047521030220
ROUTES = 1474642761361546626394953851099497801263789149337230593297246928143982235803
VERIFY = 1128370487341822910811257174011899350806662346304832862371973332144530454483


def halves(x):
    return f"({x} % 2^128)", f"({x} / 2^128)"


def key(base, value):
    lo, hi = halves(value)
    return (base, lo), hi


READS = {LAST: "last", QUANTUM: "q", EXPIRY: "ahead", WINDOW: "window",
         key(SUPERSEDED, "root"): "stamp", key(SPENT, "nf"): "used",
         (ROUTES, 0x4631): "verifier"}
PUBLISHED = tuple((halves(f"p.{x}.cm"), f"p.{x}.delivery") for x in "xyz")


def mandatory(flow, sites):
    """Each specified site must dominate every potentially successful return."""
    seen = {flow.start: set()}
    for pc, (op, _, _, branches) in flow.ops.items():
        if pc not in seen:
            continue
        path = seen.pop(pc)
        if op == "return":
            require(path == sites, f"missing required guards at {pc}: {sites - path}")
            continue
        if pc in sites:
            path = path | {pc}
        for i in flow.edges[pc]:
            nxt = target(pc, branches[i])
            seen[nxt] = seen.get(nxt, path) & path


class Pool(Wire):
    def __init__(self, program):
        self.at = sites(program)
        self.d = program
        self.flow = {i: Flow(program, i, (254,) if i == 101 else ())
                     for i in (99, 101, 107, 115, 147, 262)}
        self.visited = set()
        self.effects = []

    def step(self, pc, op, gen, args, edges, branches, widths):
        # Structural projection of the binding iterator, as in F1SierraWire.
        if pc == self.at(47074):
            items, = args
            require(op == "array_snapshot_pop_front" and edges == {0, 1}, "binding iterator")
            return ({0: (items[1:], items[0])} if items else {1: ((),)}), widths
        if pc == self.at(47127):
            require(op == "enum_match" and edges == {1}, "publication check")
            return {1: (U,)}, widths
        return super().step(pc, op, gen, args, edges, branches, widths)

    def call(self, pc, fid, args, widths):
        if fid == 262:
            return self.run(fid, args, widths)
        raise ValueError(f"unexpected binding call at {pc}")

    def invoke(self, pc, fid, args):
        if (pc, fid) == (self.at(32055), 70):
            require(args[-1] == (CURRENT,), "current root read")
            return U, U, U, (halves("current"),)
        if (pc, fid) == (self.at(27589), 115):
            require(args[-1] == halves("p.root"), "wrong note root")
            return U, U, U, U, ("known",)
        if (pc, fid) == (self.at(27674), 104):
            require(args[-2:] == (32, 0), "decision root coordinates")
            return U, U, U, U, (halves("live"),)
        if (pc, fid) == (self.at(27880), 90):
            require(args[-2:] == (0, CONFIG), "gate configuration")
            return U, U, U, (("p.ctx.token",) + (U,) * 8,)
        if (pc, fid) == (self.at(27967), 261):
            require(args[3:] == (((PUBLISHED,),), (), ()), "publication input")
            return U, U, U, (U, PUBLISHED, "notes", ())
        if (pc, fid) == (self.at(28128), 262):
            return self.run(fid, args)[0]
        if (pc, fid) == (self.at(28148), 127):
            require(args[-2] == (0, 0, 0), "sponge state")
            self.preimage, = args[-1]
            return U, U, U, ((), "binding")
        if fid == 114 and pc in (self.at(28191), self.at(28212)):
            span, dest = args[-2:]
            require(dest[-1] == len(span[0]), "serialized length")
            return U, U, (dest + span[0], ())
        if fid == 147 and pc in (self.at(28286), self.at(28297)):
            self.effects.append(args[-1])
            return U, U, U, U, U, (U, ())
        if (pc, fid) == (self.at(28312), 155):
            require(args[-1] == ("notes",), "append span")
            self.effects.append("append")
            return U, U, U, U, U, U, (U, U)
        if (pc, fid) == (self.at(28341), 157):
            require(args[-3:] == ("p.ctx.token", "p.ctx.recipient", "p.ctx.withdrawal"),
                    "payout fields")
            self.effects.append("payout")
            return U, U, U, U, (U, ())
        raise ValueError(f"unhandled call {fid} at {pc}")

    def walk(self, fid, pc, stop, env):
        flow = self.flow[fid]
        while pc != stop:
            op, gen, ids, branches = flow.ops[pc]
            args = tuple(env[i] for i in ids) if op != "drop" else ()
            if op == "return":
                require(fid == 115 and args[-1] in ((True,), (False,)), "root predicate result")
                return str(args[-1][0]).lower()
            edges = flow.edges[pc]

            def advance(i, out):
                branch = branches[i]
                return target(pc, branch), env | {r["id"]: x for r, x in
                                                  zip(branch["results"], out, strict=True)}

            def follow(i, *out):
                if i not in edges:
                    return "false"
                nxt, new = advance(i, out)
                return self.walk(fid, nxt, stop, new)

            if op in ("u64_overflowing_sub", "u64_overflowing_add", "u64_safe_divmod"):
                require(all(isinstance(x, str) for x in args[1:]), f"unbound arithmetic at {pc}")
            if op.endswith("_is_zero") or op in ("u128_eq", "u32_eq"):
                require(all(isinstance(x, (str, int)) for x in args), f"unbound guard at {pc}")
            if op == "get_execution_info_v3_syscall":
                tx = (U,) * 5 + ("p.chain",) + (U,) * 8
                out = U, U, (("height", "now", U), tx, U, "p.ctx.pool", U)
            elif op == "storage_base_address_const":
                out = (integer(gen[0]),)
            elif op == "storage_address_from_base":
                out = args
            elif op == "storage_base_address_from_felt252":
                out = U, args[1]
            elif op == "pedersen":
                out = U, args[1:]
            elif op == "storage_read_syscall":
                require(args[2] == 0 and args[3] in READS, f"unknown storage read at {pc}")
                out = U, U, READS[args[3]]
            elif op == "storage_write_syscall":
                writes = {self.at(27431): (0, LAST, "now"), self.at(38175): (0, key(SPENT, "nf"), True)}
                require(args[2:] == writes[pc], f"storage write at {pc}")
                self.effects.append(pc)
                out = U, U
            elif op in ("u64_try_from_felt252", "contract_address_try_from_felt252"):
                out = U, args[1]
            elif op == "u64_overflowing_sub":
                _, a, b = args
                return cond(f"{a} < {b}", follow(1, U, U), follow(0, U, U))
            elif op == "u64_overflowing_add":
                total = f"({args[1]} + {args[2]})"
                return cond(f"{total} < 2^64", follow(0, U, total), follow(1, U, U))
            elif op == "u64_safe_divmod":
                out = U, U, f"({args[1]} % {args[2]})"
            elif op.endswith("_is_zero"):
                if pc == self.at(28320):
                    require(args == ("p.ctx.withdrawal",) and edges == {0, 1} and
                            target(pc, branches[1]) == self.at(28332), "payout branch")
                return cond(f"{args[0]} = 0", follow(0), follow(1, args[0]))
            elif op in ("u128_eq", "u32_eq"):
                if all(isinstance(x, int) for x in args):
                    require(args == (3, 3) and edges == {1}, "output count")
                    return follow(1)
                return cond(f"{args[0]} = {args[1]}", follow(1), follow(0))
            elif op == "enum_init":
                tag = integer(gen[1])
                out = (bool(tag),) if gen[0]["Type"]["id"] == 13 else args
            elif op == "enum_match":
                if gen[0]["Type"]["id"] == 13:
                    if args == ("known",):
                        return cond("known = true", follow(1, ()), follow(0, ()))
                    require(isinstance(args[0], bool), "unknown boolean")
                    return follow(int(args[0]), ())
                out = args
            elif op in ("bool_not_impl", "bool_to_felt252"):
                require(isinstance(args[0], bool), "unknown boolean")
                out = (not args[0],) if op == "bool_not_impl" else args
            elif op == "function_call":
                out = self.invoke(pc, gen[0]["UserFunc"]["id"], args)
            elif op == "call_contract_syscall":
                require(args[2:] == ("verifier", VERIFY, ((0, 3, "p.chain", "p.ctx.pool", "binding"),)),
                        "wrong route or verifier arguments")
                out = U, U, (("verdict",),)
            elif op == "array_snapshot_pop_front":
                require(pc == self.at(28226) and args == (("verdict",),), "verifier response")
                out = (), "verdict"
            else:
                options, _ = super().step(pc, op, gen, args, edges, branches, ())
                out = options[0]
            require(edges == {0}, f"unexpected branch at {pc}")
            pc, env = advance(0, out)
        prev = self.result
        self.result = env if prev is None else {i: join(prev[i], env[i]) for i in prev.keys() & env.keys()}
        return "true"

    def segment(self, fid, start, stop, env):
        self.result = None
        term = self.walk(fid, start, stop, env)
        require(self.result is not None, f"missing join at {stop}")
        return term, self.result

    def equations(self):
        # Initialized, unlocked F1 pool. Start immediately after the mode check.
        env = dict.fromkeys(range(58), U)
        env[7] = (halves("p.root"), halves("p.ctx.decisions"), "p.ctx.through", "p.ctx.expiry",
                  halves("p.nf0"), halves("p.nf1"), (PUBLISHED,),
                  ("p.ctx.recipient", "p.ctx.withdrawal"))
        # The fixed routing adapter takes an empty proof span and reads OS facts.
        env[8], env[48] = ((),), (U,)
        parts = []
        stops = tuple(map(self.at, (27382, 27581, 27635, 27768, 27863, 28229, 28352)))
        checks = (27589, 28148, 28222, 28286, 28297, 28312, 28320)
        mandatory(self.flow[107], set(stops) | set(map(self.at, checks)))
        mandatory(self.flow[147], {self.at(38066), self.at(38129), self.at(38175)})
        mandatory(self.flow[115], {self.at(32047), self.at(32055)})
        mandatory(self.flow[101], {self.at(26315), self.at(26347), self.at(26360)})
        mandatory(self.flow[99], {self.at(25337), self.at(25377)})
        for start, stop in zip(stops, stops[1:]):
            term, env = self.segment(107, start, stop, env)
            parts.append(term)
        require(self.effects == [self.at(27431), halves("p.nf0"), halves("p.nf1"), "append", "payout"],
                "unexpected settlement order")
        require(parts[1] == "decide (known = true)" and parts[4] == "true", "missing pool guards")
        env = dict.fromkeys(range(6), U)
        env[5] = halves("root")
        known = self.walk(115, self.at(32047), None, env)
        env = dict.fromkeys(range(17), U)
        env[6] = halves("nf")
        fresh, _ = self.segment(147, self.at(38066), self.at(38177), env)
        # Both nonzero branches reach the same map write.
        require(self.effects[-2:] == [self.at(38175), self.at(38175)], "missing nullifier write")
        flag_var = 78 if self.at.modern else 79
        flag, f = self.segment(101, self.at(26315), self.at(26360),
                               dict.fromkeys(range(flag_var), U) | {flag_var: ("amount", "cutoff")})
        seal_var = 75 if self.at.modern else 76
        seal, _ = self.segment(99, self.at(25337), self.at(25399),
                               dict.fromkeys(range(seal_var), U) | {seal_var: ("amount", "cutoff")})
        for fid, pc, code in ((101, self.at(26360), 1), (99, self.at(25430), 2)):
            op, gen, args, _ = self.flow[fid].ops[pc]
            require(op == "function_call" and gen[0]["UserFunc"]["id"] == 254,
                    "decision call")
            if fid == 101:
                require(f[args[-1]] == code, "flag code")
            else:
                op, gen, _, branches = self.flow[fid].ops[self.at(25421)]
                require(op == "const_as_immediate" and self.const(gen[0]) == code and
                        branches[0]["results"][0]["id"] == args[-1], "seal code")
        return parts, known, fresh, flag, seal, self.preimage


def generate(program):
    parts, known, fresh, flag, seal, words = Pool(program).equations()
    encoded = [hex(t) if isinstance(t, int) else t for t in words]
    lines = [", ".join(encoded[i:i + 4]) for i in range(0, len(encoded), 4)]
    body = ",\n   ".join(lines)
    return f"""-- Generated by bench/b2s/verify_f1_pool.py from PoolV4, SHA-256
-- {PIN}
import Templar.F1Wire

namespace Templar.F1.Sierra.Pool

-- Function 107, after the lock and F1 mode check.
def clock (p : Public) (last now height q ahead : Nat) : Bool :=
  {wrap(parts[0])}

-- Function 115. stamp is the replacing block plus one or zero.
def rootOK (root current stamp window height : Nat) : Bool :=
  {wrap(known)}

def decision (p : Public) (live : Nat) : Bool :=
  {wrap(parts[2])}

def withdrawal (p : Public) : Bool :=
  {wrap(parts[3])}

-- Public fields at the pool's Poseidon boundary (107 and 262).
def preimage (p : Public) : List Nat :=
  [{body}]

def verified (verdict : Nat) : Bool :=
  {parts[5]}

-- Function 147, up to and including the spent-bit write.
def fresh (nf used : Nat) : Bool :=
  {wrap(fresh)}

-- Functions 101 and 99 at the review amount and cutoff guards.
def flag (amount cutoff now : Nat) : Bool :=
  {wrap(flag)}

def approve (amount cutoff now : Nat) : Bool :=
  {wrap(seal)}

end Templar.F1.Sierra.Pool
"""


def sensitivity(program, expected):
    check_operands(generate, program, expected, (
        (27415, 2, 96, None), (27421, 2, 109, None),  # both timestamp bounds
        (27431, 4, 84, "storage write"),
        (27454, 0, 103, None), (27506, 2, 162, None),
        (27553, 2, 172, None), (27573, 2, 159, None), (27578, 2, 199, None),
        (27589, 5, 102, "wrong note root"),
        (27674, 5, 245, "decision root coordinates"),
        (27682, 1, 227, None), (27718, 1, 261, None),
        (27792, 0, 268, None), (27974, 3, 104, None), (28119, 1, 412, None),
        (28198, 1, 27, "verifier arguments"),
        (28297, 6, 105, "settlement order"),
        (28320, 0, 268, "payout branch"), (28341, 6, 335, "payout fields"),
        (32076, 1, 29, None), (32140, 2, 63, None), (32155, 1, 94, None),
        (38072, 0, 23, None), (38163, 2, 79, "storage write"),
        (25377, 2, 78, None), (26347, 2, 82, None),
    ))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, default=FIXTURE)
    parser.add_argument("--write", action="store_true", help="regenerate the pinned Lean file")
    parser.add_argument("--storage", action="store_true", help="run both storage replays in a temporary copy")
    args = parser.parse_args()
    subprocess.run(["scarb", "build"], cwd=HERE / "pool", check=True)
    require(hashlib.sha256(CLASS.read_bytes()).hexdigest() == PIN, "unexpected PoolV4 class")
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "pool.json"
        subprocess.run([args.fixture, "decode", CLASS, path], check=True)
        program = json.loads(path.read_text())
        expected = generate(program)
        sensitivity(program, expected)
        f1_entry.verify(HERE)
        f1_gate_effects.verify(program, json.loads(CLASS.read_text()))
        f1_effects.verify(program, CURRENT, SUPERSEDED)
        adapter = CLASS.with_name("templar_b2s_pool_RoutingAdapter.contract_class.json")
        require(hashlib.sha256(adapter.read_bytes()).hexdigest() == f1_route.LEGACY,
                "unexpected RoutingAdapter class")
        route_path = Path(temp) / "adapter.json"
        subprocess.run([args.fixture, "decode", adapter, route_path], check=True)
        route = json.loads(route_path.read_text())
        if args.write:
            f1_route.GENERATED.write_text(f1_route.generate(route))
        f1_route.verify(route)
    if args.write:
        GENERATED.write_bytes(expected.encode())
    else:
        require(GENERATED.read_bytes() == expected.encode(), "F1SierraPool.lean differs")
        lake = shutil.which("lake") or Path.home() / ".elan/bin/lake"
        subprocess.run([lake, "build", "F1Lifecycle", "F1Replay"], cwd=LEAN, check=True)
        if args.storage:
            f1_storage.legacy()
        print(f"Checked F1 settlement slices of {PIN}")


if __name__ == "__main__":
    main()
