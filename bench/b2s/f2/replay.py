"""Generate the synthetic public replay, optionally proving every transaction locally."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from vectors import CHAIN, HERE, POOL, scenarios
import prove_f1 as native
from reference.encoding import short_string_to_felt as tag
from reference.poseidon import poseidon_hash_span

F2 = HERE / "target/dev/templar_f2_F2Statement.contract_class.json"
FIXTURE = native.BIN / "state-fixture-target/release/templar-state-fixture"
PROVER = native.BIN / "prove-outis-target/release/prove-outis"
META = HERE / "fixtures.json"
MESSAGES = {"f1": tag("TMPZF1_DIRECT_B2S"), "f2": tag("TMPZF2P_DIRECT_B2S")}


def statement(name):
    return "f1" if name in ("fund", "exit") else "f2"


def authority(work, name, contract):
    state = work / (name + ".json")
    check = work / (name + "-check.json")
    subprocess.run([FIXTURE, "make", contract, state], check=True)
    subprocess.run([FIXTURE, "check", state, check], check=True)
    fx = native.read(state)
    a = fx["authority"]
    native.require(native.read(check)["canonical_reconstruction"]
                   and native.num(fx["chain_id"]) == CHAIN and native.num(a["pool"]) == POOL
                   and native.num(a["os_config_hash"]) == native.CONFIG, "wrong synthetic state")
    return dict(address=a["statement"], cls=a["statement_class"], block=fx["block"]["block_number"],
                block_hash=fx["block"]["block_hash"])


def replay(out, work=None, *, shared=None):
    """The quick path derives facts from the reference. The native path also verifies each proof."""
    header, cases = scenarios()
    if shared:
        meta = shared.meta
        if work:
            shared.prepare(work, cases)
    elif work:
        version = json.loads(subprocess.check_output([native.os_direct.OS_RUNNER, "version"]))
        native.require(version["sequencer"] == native.REVISION
                       and native.num(version["virtual_os_program"]) == native.OS, "wrong OS")
        meta = {"f1": authority(work, "f1", native.CLASS), "f2": authority(work, "f2", F2)}
    else:
        meta = native.read(META)
    if work:
        from differential import check
        check(meta["f2"], cases)
    words, payments = [], {}
    for key in ("f1", "f2"):
        words.extend(map(native.num, (meta[key]["address"], meta[key]["cls"])))
    words.extend(header)
    for name, (plan, args) in cases.items():
        key = statement(name)
        fx = meta[key]
        sender = native.num(fx["address"])
        payload = [native.num(fx["cls"]), MESSAGES[key], CHAIN, POOL, plan.binding]
        digest = poseidon_hash_span([sender, 0, len(payload), *payload])
        facts = [shared.os if shared else native.OS, tag("VIRTUAL_SNOS0"),
                 fx["block"], native.num(fx["block_hash"]),
                 native.CONFIG, 1, digest]
        proof_facts = [tag("PROOF2"), tag("VIRTUAL_SNOS"), *facts]
        if work:
            run = work / name
            if shared:
                steps = shared.run_os(run, plan, digest)
            else:
                steps = native.run_statement(native.os_direct.OS_RUNNER, work / (key + ".json"),
                                             run, plan, sender, payload)
            result = native.prove_pie(PROVER, run / "os.pie.zip", run, [1, 8, *facts])
            if shared:
                other = MESSAGES["f2" if key == "f1" else "f1"]
                wrong = poseidon_hash_span([sender, 0, len(payload), payload[0], other, *payload[2:]])
                shared.verify(run, proof_facts, wrong)
            print(f"{name} verified, {steps} OS steps, {result['proof_bytes']} bytes", flush=True)
        words.extend([*facts, *args])
        if key == "f2":
            payments[name] = (proof_facts, args)
    if work and not shared:
        native.require(meta == native.read(META), "unexpected statement or OS fixture")
    out.write_text("".join(f"{x}\n" for x in words))
    return payments


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--prove", action="store_true")
    opts = parser.parse_args()
    if opts.prove:
        with tempfile.TemporaryDirectory() as tmp:
            replay(opts.out, Path(tmp))
    else:
        replay(opts.out)
