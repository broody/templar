"""Compare Lean and the actual Cairo F1 executable on identical synthetic witness words."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from f1_vectors import (CHAIN, POOL, TOKEN, TAG, CUTOFF, Decisions, Input, Lot, Status, Value,
                        account, build_checks, commitment, lean_batch, output, path, poseidon,
                        prepare, scenarios)
from reference import blake
from reference.encoding import STARK_PRIME, digest_to_felts

# Private data, zero-based. One context, flag, two 206-word inputs, three 12-word outputs.
A, B, OUT = 9, 215, 421
STATUS = 76
HIGH = 2**128
SENDER, CLASS = 1001, 1002


def changed(raw, updates):
    words = list(raw)
    for i, value in updates.items():
        words[i] = value
    return tuple(words)


def joint(values, dests, book, through):
    src = [output(7, i, v) for i, v in enumerate(values)]
    leaves = list(map(commitment, src))
    inputs = tuple(Input(n.value, n.rho, i, path(leaves, i)) for i, n in enumerate(src))
    outputs = tuple(output(who, i + 5, v) for i, (who, v) in enumerate(dests))
    return prepare(account(7), TOKEN, inputs, outputs, book, book.root, through, 2500)


def vectors():
    plans = scenarios()
    p = plans["payment"].private_words
    f = plans["forward"].private_words
    e = plans["partial-exit"].private_words
    o = plans["offline-carry"].private_words
    for name, plan in plans.items():
        yield name, plan.private_words, plan.binding
    # Valid alternatives where the statement deliberately exposes a new binding.
    for name, words, patch in [
        ("different-expiry", p, {5: 2600}), ("different-destination", e, {6: 68}),
        ("different-output", p, {OUT: 1}), ("different-delivery", p, {OUT+11: 2}),
        ("different-time", p, {4: CUTOFF-2}), ("different-dummy", f, {B: 1}),
        ("single-note-new-root", f, {A+12: 123}),
        ("max-expiry", p, {5: 2**64-1}),
        ("delivery-middle", p, {OUT+23: STARK_PRIME-1}),
        ("delivery-last", p, {OUT+35: STARK_PRIME-1}),
        ("receiver-high", p, {OUT+1: HIGH-1}),
        ("receiver-last-limb-only", p, {OUT: 0, OUT+1: 1 << 96}),
        ("dummy-key-last-limb-only", f, {B: 0, B+1: 1 << 96}),
        ("dummy-rho-last-limb-only", f, {B+2: 0, B+3: 1 << 96}),
        ("rho-high", p, {OUT+3: HIGH-1}),
        ("dummy-index", f, {B+11: 2**32-1}),
    ]:
        yield name, changed(words, patch), ("different", words)
    yield "reorder-inputs", p[:A]+p[B:OUT]+p[A:B]+p[OUT:], ("different", p)
    yield "reorder-outputs", p[:OUT]+p[OUT+12:OUT+24]+p[OUT:OUT+12]+p[OUT+24:], ("different", p)
    for name, words, patch in [
        ("dummy-last-sibling", f, {OUT-1: HIGH-1}),
        ("dummy-path", f, {B+12: 27}), ("carry-path", o, {A+STATUS+3: 77}),
        ("padding-path", p, {A+STATUS+66: 10}),
    ]:
        yield name, changed(words, patch), ("same", words)

    for name, words, updates, error in [
        ("pool-zero", p, {0: 0}, "F1_CONTEXT"), ("asset-zero", p, {1: 0}, "F1_CONTEXT"),
        ("oversize-clock", p, {4: 2**64}, "F1_CONTEXT"),
        ("oversize-root-half", p, {2: HIGH}, "F1_CONTEXT"),
        ("no-destination", e, {6: 0}, "F1_WITHDRAWAL"),
        ("no-withdrawal", p, {6: 31}, "F1_WITHDRAWAL"),
        ("bad-dummy", p, {8: 2}, "F1_DUMMY"), ("nonempty-dummy", p, {8: 1}, "F1_DUMMY"),
        ("secret-zero", p, {A: 0, A+1: 0}, "F1_INPUT"),
        ("rho-zero", p, {A+2: 0, A+3: 0}, "F1_INPUT"),
        ("second-secret-zero", p, {B: 0, B+1: 0}, "F1_INPUT"),
        ("second-rho-zero", p, {B+2: 0, B+3: 0}, "F1_INPUT"),
        ("dummy-secret-zero", f, {B: 0, B+1: 0}, "F1_INPUT"),
        ("dummy-rho-zero", f, {B+2: 0, B+3: 0}, "F1_INPUT"),
        ("oversize-index", p, {A+11: 2**32}, "F1_POSITION"),
        ("oversize-amount", p, {A+4: HIGH}, "F1_VALUE"),
        ("oversize-origin", p, {A+6: 2**32}, "F1_VALUE"),
        ("oversize-cutoff", p, {A+7: 2**64}, "F1_VALUE"),
        ("digest-high", p, {A+1: HIGH}, "digest range"),
        ("dummy-path-high", f, {B+13: HIGH}, "digest range"),
        ("carry-path-high", o, {A+STATUS+2: HIGH}, "digest range"),
        ("bad-note-sibling", p, {A+12: 1}, "F1_ROOT"),
        ("bad-code", p, {A+STATUS: 4}, "F1_STATUS"),
        ("new-seal", p, {A+STATUS: 2}, "F1_STATUS_PATH"),
        ("bad-decision-sibling", p, {A+STATUS+1: 1}, "F1_STATUS_PATH"),
        ("decision-root-low", p, {2: p[2] ^ 1}, "F1_STATUS_PATH"),
        ("decision-root-high", p, {3: p[3] ^ 1}, "F1_STATUS_PATH"),
        ("zero-evidence-root", p, {2: 0, 3: 0}, "F1_EVIDENCE"),
        ("unused-status", p, {A+STATUS+65: 0}, "F1_EVIDENCE"),
        ("cutoff", p, {4: CUTOFF}, "F1_HELD"),
        ("late", p, {4: CUTOFF+1}, "F1_HELD"),
        ("carry-to-new-owner", p, {A+STATUS: 3}, "F1_HELD"),
        ("held-to-new-owner", e, {OUT: 42}, "F1_HELD"),
        ("held-owner-first-limb", e, {OUT: e[OUT] ^ 1}, "F1_HELD"),
        ("held-owner-last-limb", e, {OUT+1: e[OUT+1] ^ (1 << 96)}, "F1_HELD"),
        ("early-exit", f, {6: 1, 7: 100, OUT+4: 0, OUT+5: 0, OUT+7: 0, OUT+8: 0,
                           OUT+9: 0, OUT+10: 0}, "F1_LOT_SUM"),
        ("no-receiver", p, {OUT: 0, OUT+1: 0}, "F1_RECEIVER"),
        ("no-output-rho", p, {OUT+2: 0, OUT+3: 0}, "F1_RECEIVER"),
        ("no-middle-receiver", p, {OUT+12: 0, OUT+13: 0}, "F1_RECEIVER"),
        ("no-last-rho", p, {OUT+26: 0, OUT+27: 0}, "F1_RECEIVER"),
        ("repeated-origin", p, {OUT+9: 0}, "F1_ORDER"),
        ("second-only", p, {OUT+5: 0, OUT+6: 0, OUT+7: 0}, "F1_ORDER"),
        ("unsorted", p, {OUT+6: 2}, "F1_ORDER"),
        ("missing-cutoff", p, {OUT+7: 0}, "F1_CUTOFF"),
        ("wrong-cutoff", p, {OUT+7: CUTOFF+1}, "F1_RELABEL"),
        ("excess", p, {OUT+5: 351}, "F1_VALUE"),
        ("unbalanced", p, {OUT+4: 401}, "F1_SUM"),
        ("bad-padding", p, {OUT+24+6: 1}, "F1_PADDING"),
        ("padded-cutoff", p, {OUT+24+7: 1}, "F1_PADDING"),
        ("lot-loss", p, {OUT+5: 349}, "F1_LOT_SUM"),
        ("label-retired-value", e, {OUT+4: 26, OUT+5: 1, OUT+6: 0, OUT+8: 25,
                                      OUT+9: 1, OUT+10: CUTOFF, 7: 274}, "F1_RETIRE"),
        ("invent-label", e, {OUT+4: 26, OUT+8: 1, OUT+9: 2, OUT+10: CUTOFF, 7: 274}, "F1_NEW_LOT"),
        ("withdraw-held", e, {OUT+4: 24, OUT+5: 24, 7: 276}, "F1_LOT_SUM"),
        ("zero-delivery", p, {OUT+11: 0}, "F1_OUTPUT"),
        ("zero-middle-delivery", p, {OUT+23: 0}, "F1_OUTPUT"),
        ("zero-last-delivery", p, {OUT+35: 0}, "F1_OUTPUT"),
        ("oversize-expiry", p, {5: 2**64}, "F1_CONTEXT"),
        ("oversize-withdrawal", e, {7: HIGH}, "F1_CONTEXT"),
        ("last-status", f, {OUT-65: 256}, "F1_STATUS"),
        ("last-sibling", f, {OUT-1: HIGH}, "digest range"),
        ("last-receiver", p, {OUT+25: HIGH}, "digest range"),
        ("last-rho", p, {OUT+27: HIGH}, "digest range"),
        ("last-total", p, {OUT+28: HIGH}, "F1_VALUE"),
        ("last-origin", p, {OUT+33: 2**32}, "F1_VALUE"),
        ("last-cutoff", p, {OUT+34: 2**64}, "F1_VALUE"),
    ]:
        yield name, changed(words, updates), error
    yield "truncated", p[:-1], "short data"
    yield "trailing", p + (1,), "F1_TRAILING"
    yield "duplicate-nf", p[:B] + p[A:B] + p[OUT:], "F1_NF"
    yield "empty-first", f[:A] + f[B:OUT] + f[B:], "F1_EMPTY"
    # Compute authentic paths for two different owners in one tree. A mere key
    # edit would exercise the root check before reaching the ownership check.
    v = Value(10)
    pairs = [(7, output(7, 0, v)), (8, output(8, 1, v))]
    leaves = [commitment(note) for _, note in pairs]
    both = list(p)
    for i, (seed, note) in enumerate(pairs):
        pos = (A, B)[i]
        both[pos:pos+206] = [*digest_to_felts(account(seed).sk), *digest_to_felts(note.rho),
                             *v.words(), i,
                             *(n for d in path(leaves, i) for n in digest_to_felts(d)),
                             *([3] + [0] * 64) * 2]
    yield "different-owners", tuple(both), "F1_OWNER"

    # A real second input may have zero total. Construct its membership path
    # directly since the wallet selects positive inputs only.
    who = account(2)
    rho = bytes([7]) * 32
    zero = Value(0).commitment(CHAIN, POOL, TOKEN, blake.inner(who.receiver, rho))
    leaves = [plans["payment"].commitments[0], zero]
    real = list(f)
    real[8] = 0
    real[B:B+4] = [*digest_to_felts(who.sk), *digest_to_felts(rho)]
    for i, start in enumerate((A, B)):
        real[start+11:start+STATUS] = [i, *(x for d in path(leaves, i) for x in digest_to_felts(d))]
    real = tuple(real)
    yield "real-zero-second", real, ("different", f)
    yield "real-zero-wrong-root", changed(real, {B+12: real[B+12] ^ 1}), "F1_ROOT"
    yield "dummy-zero-same-binding", changed(real, {8: 1, B+12: real[B+12] ^ 1}), ("same", real)

    # Partial final value coexists with a pending lot at the upper index/time boundaries.
    k = Lot(HIGH - 2, 2**32 - 1, 2**64 - 1)
    full = Value(HIGH - 1, (k,))
    mixed = joint([full], [(9, Value(k.amount, (k,))), (8, Value(1)), (7, Value(0))],
                  Decisions(), k.cutoff - 1)
    yield "high-index", mixed.private_words, mixed.binding
    yield "last-second", changed(mixed.private_words, {4: k.cutoff}), "F1_HELD"
    yield "high-bit-sibling", changed(mixed.private_words, {A+STATUS+64: 0}), "F1_STATUS_PATH"

    # Same origin in both inputs. Test time boundaries, status agreement and wide sums.
    for amount in (1, HIGH - 1):
        v = Value(amount, (Lot(amount, 0, CUTOFF),))
        dests = [(7, v), (7, v), (7, Value(0))]
        for status in (Status.PENDING, Status.FLAGGED):
            book = Decisions()
            if status == Status.FLAGGED:
                book.record(0, status)
            for dt in (-1, 0, 1):
                plan = joint([v, v], dests, book, CUTOFF + dt)
                name = f"repeat-{amount.bit_length()}-{status.name}-{dt}"
                yield name, plan.private_words, plan.binding
                want = "F1_INCONSISTENT" if status == Status.PENDING and dt < 0 else plan.binding
                yield name + "-carry", changed(plan.private_words, {A+STATUS: 3}), want
        name = f"repeat-{amount.bit_length()}"
        different_cutoff = Value(amount, (Lot(amount, 0, CUTOFF + 1),))
        plan = joint([v, different_cutoff], dests, Decisions(), CUTOFF - 1)
        yield name + "-cutoff", plan.private_words, "F1_INCONSISTENT"
        sealed = Decisions()
        sealed.record(0, Status.SEALED)
        retired = [(7, Value(amount)), (8, Value(amount)), (7, Value(0))]
        plan = joint([v, v], retired, sealed, CUTOFF + 1)
        yield name + "-sealed", plan.private_words, plan.binding
        yield name + "-sealed-carry", changed(plan.private_words, {A+STATUS: 3}), "F1_INCONSISTENT"


def execute(raw, workspace):
    args = ",".join(map(str, (CHAIN, len(raw), *raw)))
    run = subprocess.run(["scarb", "--json", "execute", "--no-build", "-p", "templar_b2s_relation",
                          "--executable-name", "f1", "--arguments", args, "--print-program-output",
                          "--output", "none"], cwd=workspace, text=True,
                         capture_output=True, timeout=60)
    if run.returncode:
        return None, run.stdout + run.stderr
    outputs = [json.loads(line)["program_output"] for line in run.stdout.splitlines()
               if line.startswith("{") and '"program_output"' in line]
    return [int(x) % STARK_PRIME for x in outputs[-1].split()], ""


def cairo(raw, workspace=HERE / "cairo"):
    result, log = execute(raw, workspace)
    if result is None:
        return None, log
    if len(result) != 4 or result[:3] != [3, CHAIN, POOL]:
        raise ValueError("wrong public triple")
    return result[-1], ""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-j", "--jobs", type=int, default=min(4, os.cpu_count() or 1),
                        help="concurrent Cairo executions (default: %(default)s, use 1 for serial)")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    build_checks(statement=False)
    cases = list(vectors())
    witnesses = [raw for _, raw, _ in cases]
    results = lean_batch(SENDER, CLASS, witnesses)
    return compare(cases, results, HERE / "cairo", args.jobs)


def compare(cases, results, workspace, jobs):
    # Each Scarb run reads the same built executable and writes no artifacts.
    # map preserves vector order so comparisons can reference earlier bindings.
    with ThreadPoolExecutor(max_workers=jobs) as workers:
        executions = list(workers.map(lambda case: cairo(case[1], workspace), cases))
    passed = rejected = 0
    bindings = {}
    for (name, raw, expected), lean, (got, log) in zip(cases, results, executions, strict=True):
        if isinstance(expected, str):
            if lean is None and got is None and f"('{expected}')" in log:
                rejected += 1
                continue
        elif got is not None and lean == (got, poseidon.poseidon_hash_span(
                [SENDER, 0, 5, CLASS, TAG, CHAIN, POOL, got])):
            if isinstance(expected, tuple):
                rule, original = expected
                match = (bindings[original] == got) == (rule == "same")
            else:
                match = got == expected
            if match:
                passed += 1
                bindings[raw] = got
                continue
        print(f"[FAIL] {name} Lean={lean} Cairo={got} {log[-240:]}", flush=True)
    print(f"F1: {passed} accepted, {rejected} rejected, {len(cases)-passed-rejected} mismatches")
    return int(passed + rejected != len(cases))


if __name__ == "__main__":
    sys.exit(main())
