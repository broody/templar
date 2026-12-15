"""Optional integration with an adjacent Outis 0.6.0 source checkout, compiled with Scarb 2.22."""
import argparse
import base64
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from sandbox import HERE, ROOT, amend, assemble
from replay import replay
from shared import SharedBlock
from vectors import GRANT


def sdk_fixture(sdk, payment, work):
    facts, args = payment
    data = dict(chain=hex(GRANT.chain), agent=hex(GRANT.agent), pool=hex(GRANT.pool),
                facts=list(map(hex, facts)), args=list(map(hex, args)))
    if work:
        data["proof"] = base64.b64encode((work / "pay/proof.bin").read_bytes()).decode("ascii")
    return subprocess.check_output(["node", HERE / "sdk_fixture.mjs", sdk],
                                   text=True, input=json.dumps(data))


def check(account, sdk, prover):
    if 'version = "0.6.0"' not in (account / "Scarb.toml").read_text():
        raise ValueError("expected Outis account 0.6.0")
    target = ROOT / "target/f2"
    target.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        pool = Path(tmp) / "pool"
        public = assemble(pool)
        m = pool / "Scarb.toml"
        amend(m, '[dependencies]', f'[dependencies]\noutis = {{ path = "{account}" }}')
        amend(m, '"templar_f2::F2Statement"]',
              '"templar_f2::F2Statement", "outis::multiowner_account::outis_account::OutisAccount"]')
        # Outis uses OZ 4. The two OZ 3 NFT mocks are unrelated to the ERC20-only tests.
        for dep in ("openzeppelin_token", "openzeppelin_introspection"):
            amend(m, f'{dep} = "3.0.0"', "")
        nft = pool / "src/test_nft.cairo"
        nft.write_text(nft.read_text().split("#[starknet::contract]", 1)[0])
        amend(m, '"0.63.0"', '"0.64.1"')
        tests = public.parent
        dest = tests / "f2_native"
        dest.mkdir()
        shutil.copy(HERE / "outis.cairo", dest)
        with (tests / "f2_native.cairo").open("a") as f:
            f.write("\nmod outis;\n")
        subprocess.run(["scarb", "--offline", "build"], cwd=pool, check=True)
        shared = SharedBlock(pool, sdk, prover)
        work = Path(tmp) if prover else None
        payments = replay(public, work, shared=shared)
        if sdk:
            (tests / "f2_sdk.txt").write_text(sdk_fixture(sdk, payments["pay"], work))
            shutil.copy(HERE / "sdk.cairo", dest)
            with (tests / "f2_native.cairo").open("a") as f:
                f.write("mod sdk;\n")
        subprocess.run(["snforge", "test", "f2_native"], cwd=pool, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("account", type=Path)
    parser.add_argument("--sdk", type=Path, help="optional built Outis agent checkout")
    parser.add_argument("--prover", type=Path, help="prove on a shared block with a built Outis prover")
    args = parser.parse_args()
    if args.prover and not args.sdk:
        parser.error("--prover requires --sdk for the shared block and signed payment")
    check(args.account.resolve(), args.sdk, args.prover)
