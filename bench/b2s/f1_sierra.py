"""Pinned class and Sierra declaration access shared by the F1 extractors."""

PIN = "1742eed1918d1158489fae6e3720ac2160374a3da111300ae8a68e86e709d3c4"


def require(b, msg):
    if not b:
        raise ValueError(msg)


def integer(arg):
    sign, limbs = arg["Value"]
    require(sign in (0, 1) and all(0 <= n < 2**32 for n in limbs), "bad constant")
    require(sign or not any(limbs), "bad zero")
    return sum(x << (32 * i) for i, x in enumerate(limbs))


class SierraFunction:
    def __init__(self, program, fid):
        self.d = program
        self.fid = fid
        self.start = program["funcs"][fid]["entry_point"]
        self.stop = program["funcs"][fid + 1]["entry_point"]

    def op(self, inv):
        decl = self.d["libfunc_declarations"][inv["libfunc_id"]["id"]]["long_id"]
        return decl["generic_id"], decl["generic_args"]


def check_operands(generate, program, expected, cases):
    """An in-memory substitution must change the equations or fail at the named boundary."""
    for pc, index, var, error in cases:
        rows = program["statements"].copy()
        inv = rows[pc]["Invocation"]
        args = inv["args"].copy()
        require(args[index]["id"] != var, f"unchanged substitution at {pc}")
        args[index] = args[index] | {"id": var}
        rows[pc] = {"Invocation": inv | {"args": args}}
        try:
            changed = generate(program | {"statements": rows})
        except ValueError as exc:
            if error is None or error not in str(exc):
                raise
        else:
            require(error is None and changed != expected, f"{generate.__name__} missed change at {pc}")
