"""Isolated F1 Merkle path experiment. Only synthetic keys, never install these classes."""
import argparse
from dataclasses import replace
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_f1 as f
import prove_f1 as native
from f1_sierra import PIN
from prove_f1 import num, read, require, sha, write

FIXTURE = native.BIN / "state-fixture-target/release/templar-state-fixture"
PROVER = native.BIN / "prove-outis-target/release/prove-outis"
TRACE = PROVER.parent / "examples/path_trace"
RUNNER = native.os_direct.OS_RUNNER
MODES = ("baseline", "private-read", "private-width", "public-read", "public-width")
RELATION = Path("relation/src/provisional.cairo")
CODES = (85, 150, 291, 356)


def patch(source, old, new):
    require(source.count(old) == 1, f"unexpected Cairo source at {old}")
    return source.replace(old, new)


def variant(source, mode):
    """Replace only the path code in a fresh copy. The statement API is unchanged."""
    if mode == "baseline":
        return source
    skip = ("    for _ in 0..32_u32 {\n        let _ = blake::read(ref data);\n    }"
            if mode.endswith("-read") else
            "    for _ in 0..64_u32 {\n"
            "        let _: u128 = next(ref data).try_into().expect('digest range');\n    }")
    source = patch(source, "#[inline(never)]\nfn path(", f"""#[inline(never)]
fn consume_path(ref data: Span<felt252>) {{
{skip}
}}

#[inline(never)]
fn path(""")
    if mode.startswith("public-"):
        # A zero decision root forces CARRY in every accepted slot.
        return patch(source, "    let root = path(blake::from_u256(code.into()),", """    if ctx.decisions == 0 {
        consume_path(ref data);
        assert(code == CARRY, 'F1_EVIDENCE');
        return Source { lot, state: CARRY };
    }
    let root = path(blake::from_u256(code.into()),""")
    source = patch(source, """    let root = path(blake::from_u256(code.into()), lot.origin, ref data);
    if code == CARRY {
        return Source { lot, state: CARRY };
    }""", """    if code == CARRY {
        consume_path(ref data);
        return Source { lot, state: CARRY };
    }
    let root = path(blake::from_u256(code.into()), lot.origin, ref data);""")
    source = patch(source, "fn input(\n", "fn input(\n    dummy: bool,\n")
    source = patch(source, "let first = input(chain,", "let first = input(false, chain,")
    source = patch(source, "let second = input(chain,", "let second = input(dummy == 1, chain,")
    return patch(source, "    let root = path(cm, position, ref data);", """    let root = if dummy {
        consume_path(ref data);
        cm
    } else {
        path(cm, position, ref data)
    };""")


def samples():
    plans = f.scenarios()
    # Same pair of input notes, outputs, decision root, expiry and nullifiers.
    # Only the four evidence records differ. All four lots stay with their owner.
    book = f.Decisions()
    for origin in range(4):
        book.record(origin, f.Status.FLAGGED)
    notes = [f.Value(20, tuple(f.Lot(10, i, f.CUTOFF) for i in (j, j+1))) for j in (0, 2)]
    full = f.joint(notes, [(7, v) for v in notes] + [(7, f.Value(0))], book, f.CUTOFF + 1)
    words = list(full.private_words)
    for code in CODES:
        require(words[code] == 1, "expected a flagged slot")
        words[code:code+65] = [3] + [0] * 64
    plans["four-flags"] = full
    plans["four-carries"] = replace(full, private_words=tuple(words))
    return plans


def prepare(out):
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    lake = shutil.which("lake") or Path.home() / ".elan/bin/lake"
    subprocess.run([lake, "build", "F1Check"], cwd=native.ROOT / "formal/lean", check=True)
    for mode in MODES:
        folder = out / mode
        workspace = folder / "cairo"
        shutil.copytree(HERE / "cairo", workspace, ignore=shutil.ignore_patterns("target"))
        shutil.copyfile(HERE / ".tool-versions", folder / ".tool-versions")
        file = workspace / RELATION
        file.write_text(variant(file.read_text(), mode))
        for args in (["build", "-p", "templar_b2s_relation"],
                     ["--profile", "contract", "build", "-p", "templar_b2s_statement"]):
            subprocess.run(["scarb", *args], cwd=workspace, check=True)
        cls = workspace / native.CLASS.relative_to(HERE / "cairo")
        require((sha(cls) == PIN) == (mode == "baseline"), "unexpected baseline class")
        state = folder / "state.json"
        subprocess.run([FIXTURE, "make", cls, state], check=True)
        subprocess.run([FIXTURE, "check", state, folder / "check.json"], check=True)
        fx = read(state)
        require(read(folder / "check.json")["canonical_reconstruction"]
                and num(fx["chain_id"]) == f.CHAIN and num(fx["authority"]["pool"]) == f.POOL
                and num(fx["authority"]["os_config_hash"]) == native.CONFIG, "fixture mismatch")
        casm = cls.with_name(cls.name.replace(".contract_class.", ".compiled_contract_class."))
        write(folder / "build.json", dict(class_sha256=sha(cls), state_sha256=sha(state),
                                          casm_words=len(read(casm)["bytecode"])))


def outputs(folder, plans):
    fx = read(folder / "state.json")
    sender = num(fx["authority"]["statement"])
    cls = num(fx["authority"]["statement_class"])
    results = f.lean_batch(sender, cls, [p.private_words for p in plans.values()])
    return {name: (sender, *native.public_output(fx, sender, cls, plan, lean))
            for (name, plan), lean in zip(plans.items(), results, strict=True)}


def trace(out):
    version = json.loads(subprocess.check_output([RUNNER, "version"]))
    require(version["sequencer"] == native.REVISION and num(version["virtual_os_program"]) == native.OS,
            "unexpected virtual OS")
    plans = samples()
    report = dict(threads=os.environ["RAYON_NUM_THREADS"], runner=version, modes={})
    for mode in MODES:
        folder = out / mode
        messages = outputs(folder, plans)
        require(messages["four-flags"] == messages["four-carries"], "public messages differ")
        info = read(folder / "build.json")
        report["modes"][mode] = info
        cases = info["cases"] = {}
        for name, plan in plans.items():
            dest = folder / name
            sender, payload, expected = messages[name]
            steps = native.run_statement(RUNNER, folder / "state.json", dest, plan, sender, payload)
            pie = dest / "os.pie.zip"
            metrics = json.loads(subprocess.check_output([TRACE, pie]))
            require(list(map(num, metrics.pop("preimage"))) == expected, "bootloader output differs")
            raw = plan.private_words
            skipped = 0
            if mode.startswith("private-"):
                skipped = raw[8] + sum(raw[i] == 3 for i in CODES)
            elif mode.startswith("public-") and raw[2:4] == (0, 0):
                skipped = 4
            cases[name] = dict(metrics, os_steps=steps, skipped=skipped, binding=hex(plan.binding),
                               pie_sha256=sha(pie))
            print(mode, name, steps, metrics["blake"], metrics["cells"], flush=True)
        write(out / "trace.json", report)


def prove(out, modes, rounds):
    plans = samples()
    traces = read(out / "trace.json")
    require(traces["threads"] == os.environ["RAYON_NUM_THREADS"], "changed thread count")
    wanted = {m: outputs(out / m, plans) for m in modes}
    report = dict(threads=traces["threads"], prover_sha256=sha(PROVER), trials=[])
    for r in range(rounds):
        for i, name in enumerate(plans):
            # Rotate which class runs first across trials and cases.
            first = (r + i) % len(modes)
            for mode in modes[first:] + modes[:first]:
                info = traces["modes"][mode]
                folder = out / mode
                pie = folder / name / "os.pie.zip"
                require(sha(folder / "state.json") == info["state_sha256"]
                        and sha(pie) == info["cases"][name]["pie_sha256"], "changed fixture")
                dest = folder / name / f"trial-{r}"
                dest.mkdir()
                result = native.prove_pie(PROVER, pie, dest, wanted[mode][name][2])
                report["trials"].append(dict(mode=mode, case=name, trial=r, **result))
                print(r, name, mode, round(result["prove_seconds"], 3), result["proof_bytes"],
                      flush=True)
                write(out / "trials.json", report)


def report(out, modes, rounds):
    """Keep the raw measurements. Omit private calldata, traces and proof files."""
    data = read(out / "trace.json")
    runs = read(out / "trials.json")
    checks = read(out / "checks.json")
    require(data["threads"] == runs["threads"] and runs["prover_sha256"] == sha(PROVER),
            "prover settings differ")
    plans = samples()
    require(len(runs["trials"]) == len(modes) * rounds * len(plans), "trial count")
    reference = data["modes"]["baseline"]["cases"]
    print("mode case os_steps blake cells median_seconds median_bytes median_peak_GiB")
    for mode in MODES:
        info = data["modes"][mode]
        require(info["class_sha256"] == checks[mode]["class_sha256"], "unchecked class")
        for name, plan in plans.items():
            path = out / mode / name
            case = info["cases"][name]
            require(case["binding"] == hex(plan.binding) == reference[name]["binding"],
                    "different spend binding")
            counters = read(path / "os-result.json")["resources"]["builtin_instance_counter"]
            case["bitwise"] = counters["bitwise_builtin"]
            case["range_check"] = counters["range_check_builtin"]
            # Each node includes one bitwise XOR with the tree level. Total
            # bootloader BLAKE counts additionally depend on the compiled class.
            require(reference[name]["bitwise"] - case["bitwise"] == 32 * case["skipped"],
                    "unexpected node count")
            if mode not in modes:
                continue
            trials = [r for r in runs["trials"] if r["mode"] == mode and r["case"] == name]
            require([r["trial"] for r in trials] == list(range(rounds)), "missing trial")
            for r in trials:
                proof = path / f"trial-{r['trial']}" / "proof.bin"
                require(sha(proof) == r["proof_sha256"] and proof.stat().st_size == r["proof_bytes"]
                        and all(r[k] for k in ("valid", "truncated_rejected", "flipped_byte_rejected",
                                               "changed_output_rejected")), "proof evidence")
            print(mode, name, case["os_steps"], case["blake"], case["cells"],
                  round(median(r["prove_seconds"] for r in trials), 3),
                  median(r["proof_bytes"] for r in trials),
                  round(median(r["peak_rss_kib"] for r in trials) / 2**20, 3))
    write(out / "report.json", dict(**data, checks=checks, prover_sha256=runs["prover_sha256"],
                                    trials=runs["trials"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("prepare", "trace", "prove", "report"))
    parser.add_argument("out", type=Path)
    parser.add_argument("--modes", choices=MODES, nargs="+",
                        default=["baseline", "private-width", "public-width"])
    parser.add_argument("--rounds", type=int, default=3)
    args = parser.parse_args()
    if args.rounds <= 0 or len(set(args.modes)) != len(args.modes):
        parser.error("use positive rounds and distinct modes")
    folder = args.out.resolve()
    os.environ.setdefault("RAYON_NUM_THREADS", "16")
    if args.stage == "report":
        report(folder, args.modes, args.rounds)
    elif args.stage == "prove":
        prove(folder, args.modes, args.rounds)
    elif args.stage == "trace":
        trace(folder)
    else:
        prepare(folder)
