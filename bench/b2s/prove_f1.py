"""Local F1 virtual-OS proofs, pinned to the test fixtures in f1_vectors.

This tool has no live RPC or user key input. It writes synthetic private data under target/.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(HERE.parent / "direct-statement")]
import os_direct
from f1_vectors import CHAIN, POOL, TAG, build_checks, lean_batch, poseidon, scenarios, short_string_to_felt

CLASS = HERE / "cairo/target/contract/templar_b2s_statement_F1Statement.contract_class.json"
BIN = ROOT / "target/m31-small-path"
OS = 0x53F6C9FCFD31D27279FF7D7E422B44623550A732B59FE193354A7316A96DAA1
CONFIG = 0x57ED4D5E20D617D8CC087A5882EAE4F71D005172326BE6439B2E1FD8B4DC57
REVISION = "broody/sequencer@625929ac645c399f2481fb2b65ffdd14702aa525"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path):
    return json.loads(path.read_text())


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def num(x):
    return int(x, 0) if isinstance(x, str) else x


def run_statement(runner, fixture, run, plan, sender, payload):
    _, code, _, _ = os_direct.run_os(fixture, plan.private_words, run, runner)
    require(code == 0, (run / "os.log").read_text()[-1200:])
    res = read(run / "os-result.json")
    messages = res["l2_to_l1_messages"]
    require(len(messages) == 1 and num(messages[0]["from_address"]) == sender
            and num(messages[0]["to_address"]) == 0
            and list(map(num, messages[0]["payload"])) == payload, "wrong F1 emission")
    return res["resources"]["n_steps"]


def prove_pie(prover, pie, run, expected):
    write(run / "expected.json", list(map(hex, expected)))
    code, _, peak = os_direct.timed([prover, pie, run], run / "prover.log")
    require(code == 0, (run / "prover.log").read_text()[-1200:])
    proof = run / "proof.bin"
    require(list(map(num, read(run / "output-preimage.json"))) == expected,
            f"{run.name}: proof preimage differs from the expected OS output")
    result = read(run / "summary.json")
    require(all(result[k] is True for k in ("valid", "flipped_byte_rejected", "truncated_rejected",
                                            "changed_output_rejected")), "proof controls failed")
    require(proof.stat().st_size == result["proof_bytes"] > 0, "missing proof")
    subprocess.run([prover, "verify", proof, run / "expected.json"], check=True)
    return dict(result, peak_rss_kib=peak, proof_sha256=sha(proof))


def prove(args, fixture, name, plan, sender, payload, expected):
    run = args.out / name
    steps = run_statement(args.runner, fixture, run, plan, sender, payload)
    result = prove_pie(args.prover, run / "os.pie.zip", run, expected)
    print(f"{name}: verified {result['proof_bytes']} bytes, {result['prove_seconds']:.2f} s", flush=True)
    return dict(result, os_steps=steps, lean_match=True, binding=hex(plan.binding),
                message_hash=hex(expected[-1]))


def public_output(fx, sender, statement_class, plan, lean_result):
    payload = [statement_class, TAG, CHAIN, POOL, plan.binding]
    digest = poseidon.poseidon_hash_span([sender, 0, len(payload), *payload])
    require(lean_result == (plan.binding, digest),
            "Lean disagrees with the OS message or wallet binding")
    block = fx["block"]
    expected = [1, 8, OS, short_string_to_felt("VIRTUAL_SNOS0"), block["block_number"],
                num(block["block_hash"]), CONFIG, 1, digest]
    return payload, expected


def check_run(args, work):
    state = work / "state.json"
    check = work / "check.json"
    subprocess.run([args.fixture, "make", CLASS, state], check=True)
    subprocess.run([args.fixture, "check", state, check], check=True)
    fx = read(state)
    require(read(check)["canonical_reconstruction"] and num(fx["chain_id"]) == CHAIN
            and num(fx["authority"]["pool"]) == POOL
            and num(fx["authority"]["os_config_hash"]) == CONFIG, "wrong synthetic state")
    if args.verify:
        data = read(args.out / "report.json")
        require(data["class_sha256"] == sha(CLASS) and data["fixture_sha256"] == sha(state)
                and data["authority"] == fx["authority"] and data["base_hash"] == fx["block"]["block_hash"]
                and data["base_block"] == fx["block"]["block_number"], "wrong report context")
    else:
        version = json.loads(subprocess.check_output([args.runner, "version"]))
        require(version["sequencer"] == REVISION and num(version["virtual_os_program"]) == OS,
                "wrong virtual OS program")
        data = dict(scope="Synthetic F1 virtual OS, local Outis small verifier", os=version,
                    class_sha256=sha(CLASS), authority=fx["authority"], base_hash=fx["block"]["block_hash"],
                    base_block=fx["block"]["block_number"], fixture_sha256=sha(state),
                    threads=os.environ.get("RAYON_NUM_THREADS", "default"), cases={})
    spends, facts = [], []
    plans = scenarios(spends)
    if args.verify:
        require(set(plans) == set(data["cases"]), "wrong case list")
    sender = num(fx["authority"]["statement"])
    statement_class = num(fx["authority"]["statement_class"])
    results = lean_batch(sender, statement_class, [p.private_words for p in plans.values()])
    for (name, plan), result_pair in zip(plans.items(), results, strict=True):
        payload, expected = public_output(fx, sender, statement_class, plan, result_pair)
        if args.verify:
            # Rebuild each preimage from source. Never trust an accompanying report.
            write(work / "expected.json", list(map(hex, expected)))
            proof = args.out / name / "proof.bin"
            subprocess.run([args.prover, "verify", proof, work / "expected.json"], check=True)
            result = data["cases"][name]
            require(result["proof_sha256"] == sha(proof) and result["binding"] == hex(plan.binding)
                    and result["message_hash"] == hex(expected[-1])
                    and result["proof_bytes"] == proof.stat().st_size > 0
                    and list(map(num, read(proof.parent / "output-preimage.json"))) == expected,
                    f"{name}: inconsistent saved evidence")
            print(f"{name}: verified saved proof")
        else:
            data["cases"][name] = prove(args, state, name, plan, sender, payload, expected)
        facts.extend(expected[2:])
    # The two framing words (one task, eight remaining words) are internal to
    # the bootloader. The pool test supplies its own external route labels.
    words = [sender, statement_class, *facts, *spends]
    replay = work / "f1_public.txt"
    replay.write_text("".join(f"{x}\n" for x in words))
    if args.verify:
        checked = HERE / "pool/src/tests/test_pool_v4/f1_public.txt"
        require(replay.read_bytes() == checked.read_bytes() and data["replay_sha256"] == sha(replay),
                "pool replay differs from verified bundle")
    else:
        data["replay_sha256"] = sha(replay)
        write(work / "report.json", data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory or saved bundle for --verify")
    parser.add_argument("--runner", type=Path, default=os_direct.OS_RUNNER)
    parser.add_argument("--fixture", type=Path,
                        default=BIN / "state-fixture-target/release/templar-state-fixture")
    parser.add_argument("--prover", type=Path, default=BIN / "prove-outis-target/release/prove-outis")
    parser.add_argument("--verify", action="store_true",
                        help="recheck saved proofs and the pool replay offline")
    args = parser.parse_args()
    build_checks(statement=True)
    if args.verify:
        with tempfile.TemporaryDirectory() as tmp:
            check_run(args, Path(tmp))
    else:
        args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
        check_run(args, args.out)


if __name__ == "__main__":
    main()
