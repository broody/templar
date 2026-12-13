"""Check the isolated F1 path study against Lean on synthetic witnesses."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_f1 as f
from path_study import CODES, MODES, RELATION, native, patch, read, require, samples, sha, variant, write


def cases():
    common = list(f.vectors())
    yield from common
    plans = samples()
    for name in ("four-flags", "four-carries"):
        plan = plans[name]
        yield name, plan.private_words, plan.binding

    # All four CARRY slots and a dummy second input in one accepted witness.
    raw = plans["offline-carry"].private_words
    require(raw[8] == 1 and raw[2:4] == (0, 0) and all(raw[i] == 3 for i in CODES),
            "expected five discarded paths")
    starts = [code + 1 for code in CODES] + [f.B + 12]
    positions = [j for i in starts for j in range(i, i + 64)]
    require(len(set(positions)) == 320, "expected five disjoint paths")
    for pos in positions:
        yield f"width-{pos}", f.changed(raw, {pos: f.HIGH}), "digest range"
    for start in starts:
        for i in (start, start + 63):
            yield f"short-{i}", raw[:i], "short data"
    yield "max-skipped", f.changed(raw, dict.fromkeys(positions, f.HIGH - 1)), ("same", raw)
    for code in CODES:
        yield f"zero-root-{code}", f.changed(raw, {code: 0}), "F1_EVIDENCE"
    for name, witness in (
        ("flagged", plans["four-flags"].private_words),
        ("overdue", f.changed(plans["payment"].private_words, {4: f.CUTOFF})),
    ):
        # Both statuses lead to retention but their supplied evidence must still be checked.
        pos = CODES[0] + 1
        yield name + "-path", f.changed(witness, {pos: witness[pos] ^ 1}), "F1_STATUS_PATH"
    for half in (2, 3):
        yield f"half-{half}", f.changed(raw, {half: 1}), ("different", raw)

    # A real zero-value note still needs the same owner. Change its key and
    # rebuild both membership proofs so this reaches the ownership comparison.
    real = list(next(words for name, words, _ in common if name == "real-zero-second"))
    other = f.account(8)
    rho = bytes([7]) * 32
    zero = f.Value(0).commitment(f.CHAIN, f.POOL, f.TOKEN, f.blake.inner(other.receiver, rho))
    leaves = [plans["payment"].commitments[0], zero]
    real[f.B:f.B+4] = [*f.digest_to_felts(other.sk), *f.digest_to_felts(rho)]
    for i, start in enumerate((f.A, f.B)):
        real[start+12:start+f.STATUS] = [x for d in f.path(leaves, i) for x in f.digest_to_felts(d)]
    yield "real-zero-different-owner", tuple(real), "F1_OWNER"


def lean_words(accepted):
    lake = shutil.which("lake") or Path.home() / ".elan/bin/lake"
    data = "".join(" ".join(map(str, (f.CHAIN, *raw))) + "\n" for _, raw in accepted)
    result = subprocess.run([lake, "env", "lean", "--run", HERE / "path_words.lean"],
                            cwd=native.ROOT / "formal/lean", input=data, text=True,
                            stdout=subprocess.PIPE, check=True)
    words = [list(map(int, line.split())) for line in result.stdout.splitlines()]
    require(len(words) == len(accepted) and all(len(w) == 25 for w in words), "Lean words")
    return words


def inspect(workspace, accepted, expected, jobs):
    # Instrument a disposable *second* copy after checking the actual executable.
    # This exports the existing serializer's buffer just before Poseidon.
    with tempfile.TemporaryDirectory(dir=workspace.parent) as temp:
        dest = Path(temp) / "inspect"
        shutil.copytree(workspace, dest, ignore=shutil.ignore_patterns("target"))
        file = dest / RELATION
        src = patch(file.read_text(), ") -> felt252 {\n    let mut b", ") -> Array<felt252> {\n    let mut b")
        src = patch(src, "    poseidon_hash_span(b.span())", "    b")
        src = patch(src, "use core::poseidon::poseidon_hash_span;\n", "")
        src = patch(src, ") -> [felt252; 3] {", ") -> Array<felt252> {")
        file.write_text(patch(src, "    [chain, ctx.pool, b]", "    b"))
        lib = dest / "relation/src/lib.cairo"
        lib.write_text(patch(lib.read_text(),
                             "let [c, p, b] = provisional::spend(chain, data);\n    array![c, p, b]",
                             "provisional::spend(chain, data)"))
        subprocess.run(["scarb", "build", "-p", "templar_b2s_relation"], cwd=dest, check=True)
        with ThreadPoolExecutor(max_workers=jobs) as workers:
            outputs = workers.map(lambda pair: f.execute(pair[1], dest), accepted)
            for (name, _), (got, log), words in zip(accepted, outputs, expected, strict=True):
                require(got == [25, *words], f"{name}: public fields differ {log[-200:]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    suite = list(cases())
    results = f.lean_batch(f.SENDER, f.CLASS, [raw for _, raw, _ in suite])
    accepted = [(name, raw) for (name, raw, _), r in zip(suite, results, strict=True) if r is not None]
    expected = lean_words(accepted)
    checked = {}
    for mode in MODES:
        folder = args.out.resolve() / mode
        workspace = folder / "cairo"
        cls = workspace / native.CLASS.relative_to(HERE / "cairo")
        build = read(folder / "build.json")
        require(sha(cls) == build["class_sha256"], "unexpected class")
        require((workspace / RELATION).read_text() == variant((HERE / "cairo" / RELATION).read_text(), mode),
                "changed experiment source")
        print(mode, flush=True)
        require(f.compare(suite, results, workspace, args.jobs) == 0, "Cairo mismatch")
        inspect(workspace, accepted, expected, args.jobs)
        checked[mode] = dict(class_sha256=sha(cls), accepted=len(accepted),
                             rejected=len(suite)-len(accepted), preimages=len(expected))
        write(args.out / "checks.json", checked)


if __name__ == "__main__":
    main()
