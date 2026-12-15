"""Build and exercise a separate local pool without editing the pinned F1 sources."""
import argparse
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path

from replay import HERE, replay
from vectors import channel, scenarios
from differential import mutations

ROOT = HERE.parents[2]


def amend(path, before, after, count=1):
    original = path.read_text()
    if original.count(before) != count:
        raise ValueError(f"unexpected upstream source in {path}: {before!r}")
    path.write_text(original.replace(before, after))


def assemble(pool):
    base = HERE.parent / "pool"
    src = pool / "src"
    tests = src / "tests/test_pool_v4"
    shutil.copytree(base / "src", src)
    shutil.copytree(base / "vectors", pool / "vectors")
    for name in ("Scarb.toml", "Scarb.lock"):
        shutil.copy(base / name, pool)
    manifest = pool / "Scarb.toml"
    amend(manifest, '../cairo/', f'{HERE.parent}/cairo/', 2)
    amend(manifest, '[dependencies]', f'[dependencies]\ntemplar_f2 = {{ path = "{HERE}" }}')
    amend(manifest, '"templar_b2s_statement::F1Statement"]',
          '"templar_b2s_statement::F1Statement", "templar_f2::F2Statement"]')
    shutil.copy(HERE / "agents.cairo", src)
    amend(src / "lib.cairo", "pub mod assets;", "pub mod agents;\npub mod assets;")
    impl = src / "pool_v4.cairo"
    amend(impl, "pub struct Storage {",
          "pub struct Storage {\n        agent_grants: Map<felt252, AgentGrant>,")
    amend(impl, "pub enum Event {", "pub enum Event {\n        GrantUpdated: GrantUpdated,"
          "\n        AgentSettled: AgentSettled,")
    amend(impl, "is_kind(kind) || kind == F1", "is_kind(kind) || kind == F1 || kind == F2")
    marker = "    #[abi(embed_v0)]\n    impl ProvisionalImpl"
    extra = textwrap.indent((HERE / "agent_pool.cairo").read_text(), "    ")
    amend(impl, marker, extra + "\n" + marker)
    router = src / "routing_adapter.cairo"
    amend(router, "    const NONE: u8", "    use crate::agents::F2;\n    const NONE: u8")
    amend(router, "|| kind == F1,", "|| kind == F1 || kind == F2,")
    amend(router, "        if kind == F1 {", """        if kind == F2 {
            assert(routes.len() == 1, 'F2_ONE_ROUTE');
            assert(*routes.at(0).account_tag == templar_f2::relation::MESSAGE, 'F2_TAG');
        }
        if kind == F1 {""")
    frozen = "assert(self.kind.read() != F1, 'F1_FROZEN');"
    amend(router, frozen, frozen + "\n            assert(self.kind.read() != F2, 'F2_FROZEN');", 2)
    amend(tests.with_suffix(".cairo"), "mod f1_native;", "mod f1_native;\nmod f2_native;")
    for fn in ("deposit_native", "deploy_at"):
        amend(tests / "f1_native.cairo", f"fn {fn}(", f"pub(crate) fn {fn}(")
    shutil.copy(HERE / "f2_native.cairo", tests)
    (tests / "f2_contact.txt").write_text("".join(f"{x}\n" for x in channel()[2]))
    # Private inputs are used only for direct relation tests. Never include them in public calldata.
    with (tests / "f2_private.txt").open("w") as fixture:
        for name, (plan, _) in scenarios()[1].items():
            if name in ("fund", "exit"):
                continue
            w = plan.private_words
            for binding, words in [(plan.binding, w), *((0, bad) for bad in mutations(w))]:
                fixture.write("".join(f"{x}\n" for x in [binding, len(words), *words]))
    return tests / "f2_public.txt"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prove", action="store_true", help="run virtual OS and native verifier")
    parser.add_argument("--all", action="store_true", help="also run the upstream pool tests")
    opts = parser.parse_args()
    target = ROOT / "target/f2"
    target.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        work = Path(tmp)
        pool = work / "pool"
        public = assemble(pool)
        if opts.prove:
            subprocess.run(["scarb", "build"], cwd=HERE, check=True)
            subprocess.run(["scarb", "--profile", "contract", "build", "-p", "templar_b2s_statement"],
                           cwd=HERE.parent / "cairo", check=True)
        replay(public, work if opts.prove else None)
        subprocess.run(["snforge", "test", *([] if opts.all else ["f2_native"])], cwd=pool, check=True)


if __name__ == "__main__":
    main()
