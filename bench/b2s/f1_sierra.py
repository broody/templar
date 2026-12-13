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
        self.at = sites(program)
        self.d = program
        self.fid = fid
        self.start = program["funcs"][fid]["entry_point"]
        self.stop = program["funcs"][fid + 1]["entry_point"]

    def op(self, inv):
        decl = self.d["libfunc_declarations"][inv["libfunc_id"]["id"]]["long_id"]
        name, args = decl["generic_id"], decl["generic_args"]
        if name == "enum_match_v2":
            # Only the two-variant form in the selected functions. The branch
            # index is the variant index under the trusted libfunc semantics.
            require(self.at.modern and len(args) == 1 and len(inv["args"]) == 1,
                    "unexpected enum_match_v2 signature")
            typ = self.d["type_declarations"][args[0]["Type"]["id"]]["long_id"]
            branches = inv["branches"]
            require(typ["generic_id"] == "Enum" and len(typ["generic_args"]) == 3
                    and "UserType" in typ["generic_args"][0]
                    and all("Type" in x for x in typ["generic_args"][1:])
                    and len(branches) == 2 and branches[0]["target"] == "Fallthrough"
                    and "Statement" in branches[1]["target"]
                    and all(len(b["results"]) == 1 for b in branches),
                    "unsupported enum_match_v2 shape")
            name = "enum_match"
        return name, args


def check_operands(generate, program, expected, cases):
    """An in-memory substitution must change the equations or fail at the named boundary."""
    at = sites(program)
    for pc, index, var, error in cases:
        if at.modern:
            var = OPERANDS.get(pc, var)
        pc = at(pc)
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

# Sites in the two pinned builds. Keys identify a check by its original
# instruction number. Only extractor constants are translated. Actual
# branch targets, instructions, values and traversal use the new graph.
# The pool's selected sites are disjoint from the statement's sites.
SITES = {
    550: 473, 563: 486, 572: 495, 706: 629, 733: 656,
    775: 698, 815: 738, 833: 756, 886: 809, 887: 810,
    897: 820, 908: 831, 940: 863, 944: 867, 976: 899,
    986: 909, 1035: 958, 1294: 1217, 1340: 1263, 1592: 1515,
    1628: 1551, 1638: 1561, 1677: 1600, 1732: 1655, 1742: 1665,
    1789: 1712, 1790: 1713, 1826: 1749, 1836: 1759, 1865: 1788,
    1867: 1790, 1869: 1792, 1888: 1811, 1901: 1824, 1921: 1844,
    1929: 1852, 1986: 1909, 2033: 1955, 2038: 1960, 2065: 1988,
    2147: 2070, 2207: 2130, 2410: 2333, 2555: 2478, 2592: 2508,
    2684: 2600, 2691: 2607, 2826: 2735, 2865: 2773, 2871: 2778,
    2880: 2787, 2889: 2795, 2908: 2814, 2911: 2817, 2921: 2827,
    3044: 2944, 3140: 3037, 3158: 3055, 3558: 3455, 3682: 3581,
    3896: 3795, 3898: 3797, 3904: 3803, 3926: 3825, 3965: 3864,
    3966: 3865, 3975: 3874, 4002: 3901, 4005: 3904, 4009: 3908,
    4055: 3954, 4062: 3961, 4086: 3985, 4222: 4121, 4278: 4177,
    4314: 4213, 4363: 4248, 4369: 4254, 4374: 4259, 4401: 4292,
    4414: 4305, 4528: 4419, 4536: 4427, 4603: 4494, 4607: 4498,
    4640: 4531, 4643: 4534, 4645: 4536, 4779: 4670, 4796: 4687,
    4814: 4705, 4823: 4714, 4879: 4770, 4924: 4815, 4939: 4830,
    5038: 4929, 5046: 4938, 5135: 5007, 5170: 5035, 5248: 5121,
    5276: 5146, 5294: 5164, 5297: 5167, 5422: 5279, 5432: 5289,
    5487: 5347, 5493: 5353, 5688: 5584, 5704: 5600, 5724: 5620,
    5807: 5703, 5827: 5723, 5856: 5752, 5932: 5828, 6001: 5897,
    6043: 5939, 6050: 5946, 6077: 5973, 6094: 5990, 6099: 5995,
    6457: 6353, 6477: 6379, 6497: 6405, 6509: 6417, 25337: 25128,
    25377: 25168, 25399: 25190, 25421: 25212, 25430: 25221, 26315: 26092,
    26347: 26124, 26360: 26137, 27382: 27151, 27415: 27184, 27421: 27190,
    27431: 27200, 27454: 27223, 27506: 27276, 27553: 27324, 27573: 27344,
    27578: 27349, 27581: 27352, 27589: 27360, 27635: 27408, 27674: 27447,
    27682: 27455, 27718: 27491, 27768: 27544, 27792: 27568, 27863: 27639,
    27880: 27656, 27967: 27743, 27974: 27750, 28119: 27894, 28128: 27904,
    28148: 27924, 28191: 27966, 28198: 27973, 28212: 27987, 28222: 27997,
    28226: 28001, 28229: 28004, 28286: 28061, 28297: 28072, 28312: 28087,
    28320: 28095, 28332: 28107, 28341: 28116, 28352: 28127, 32047: 31774,
    32055: 31782, 32076: 31805, 32140: 31868, 32155: 31883, 38066: 37715,
    38072: 37723, 38129: 37779, 38163: 37813, 38175: 37825, 38177: 37827,
    47074: 46623, 47127: 46676,
}

# Replacement registers for the operand sensitivity checks (keyed by site).
OPERANDS = {
    2921: 194, 4401: 77, 4414: 93, 6477: 43, 6497: 62,
    5422: 157, 5493: 218, 5046: 23, 5170: 79,
    25377: 77, 26347: 81, 27415: 97, 27421: 110, 27431: 85,
    27454: 104, 27506: 163, 27553: 173, 27573: 160, 27578: 200,
    27589: 103, 27674: 244, 27682: 229, 27718: 260, 27792: 270,
    27974: 105, 28119: 414, 28297: 106, 28320: 270, 28341: 337,
    32076: 30, 38072: 22,
}


class Sites:
    def __init__(self, modern):
        self.modern = modern
        self.boolean = 80 if modern else 82  # F1Statement only; PoolV4 uses 13.

    def __call__(self, pc):
        return SITES[pc] if self.modern else pc


def sites(program):
    return Sites(program.get("sierra_110", False))
