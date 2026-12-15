"""One fixed synthetic 0.14.4 block for both freshly built statements."""
import json
import subprocess

from replay import HERE, native, statement


class SharedBlock:
    os = 0x1C7BE3225DFB33359B3BA9FFBE1542B7DA27879B6D89F47B967E512463FD324

    def __init__(self, pool, sdk, prover):
        self.sdk, self.prover = sdk, prover
        self.artifacts = pool / "target/dev"
        pins = native.read(HERE / "shared-pins.json")
        f1 = native.read(HERE.parent / "results/f1-sierra110/pins.json")["classes"]["F1Statement"]
        self.meta = {}
        for key, expected in (("f1", f1), ("f2", pins["artifacts"])):
            base = self.artifacts / f"templar_b2s_pool_{key.upper()}Statement"
            sierra = base.with_suffix(".contract_class.json")
            casm = base.with_suffix(".compiled_contract_class.json")
            native.require(native.sha(sierra) == expected["sierra"] and native.sha(casm) == expected["casm"],
                           f"unexpected Sierra/CASM pair for {key}")
            result = subprocess.check_output(
                ["sncast", "--json", "utils", "class-hash", "--sierra-file", sierra], cwd=pool)
            native.require(native.num(json.loads(result)["class_hash"]) == native.num(pins[key]["cls"]),
                           f"unexpected {key} class hash")
            self.meta[key] = dict(pins[key], block=pins["block"], block_hash=pins["global_roots"]["block_hash"])

    def prepare(self, work, cases):
        deps = self.prover / "target/release/deps"
        subprocess.run(["rustc", "+nightly-2026-01-15", "--edition", "2021", HERE / "os.rs",
                        "-L", f"dependency={deps}", "--extern", f"os_wasm_probe={deps}/libos_wasm_probe.rlib",
                        "-o", work / "os"], check=True)
        subprocess.run(["lake", "build", "F1Check"], cwd=HERE.parents[2] / "formal/lean", check=True)
        requests = []
        for name, (plan, _) in cases.items():
            (work / name).mkdir()
            requests.append(dict(key=statement(name), words=list(map(hex, plan.private_words)),
                                 output=str(work / name / "os-input.json")))
        subprocess.run(["node", HERE / "shared_block.mjs", self.sdk, self.prover, self.artifacts],
                       input=json.dumps(requests), text=True, check=True)

    def run_os(self, run, plan, digest):
        if statement(run.name) == "f1":
            fx = self.meta["f1"]
            lean = native.lean_batch(native.num(fx["address"]), native.num(fx["cls"]), [plan.private_words])
            native.require(lean == [(plan.binding, digest)], "unexpected F1 binding or OS digest")
        with (run / "os-input.json").open() as source:
            return int(subprocess.check_output([run.parent / "os"], stdin=source, cwd=run))

    def verify(self, run, facts, swapped_digest):
        # Independent check of the actual PROOF2 handoff, including the version and variant.
        data = dict(facts=list(map(hex, facts)), swapped=hex(swapped_digest))
        subprocess.run(["node", HERE / "verify.mjs", self.prover, run / "proof.bin"],
                       input=json.dumps(data), text=True, check=True)
