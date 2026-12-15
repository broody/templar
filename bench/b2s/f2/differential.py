"""Compare the independent Lean F2 reader, relation and OS payload to the wallet."""
import shutil
import subprocess
from pathlib import Path

from vectors import CHAIN, HERE, scenarios
from reference.poseidon import _ARK
from reference.encoding import short_string_to_felt


def mutations(w):
    yield w[:-1]
    yield (*w, 0)
    for i, invalid in ((2, 0), (3, w[3] + 1), (4, 2), (4, 255), (4, 256), (5, 1 << 64), (6, 0),
                       (6, w[12] + 1), (6, 1 << 128), (7, 1 << 128),
                       (7, 1 if w[4] else w[6] - 1), (8, w[8] + 1), (12, 1 << 128),
                       (13, 1 << 32), (14, 1 << 128), (82, 0), (83, 0)):
        yield (*w[:i], invalid, *w[i+1:])


def expected_digest(sender, cls, pool, binding):
    from reference.poseidon import poseidon_hash_span
    tag = short_string_to_felt("TMPZF2P_DIRECT_B2S")
    return poseidon_hash_span([sender, 0, 5, cls, tag, CHAIN, pool, binding])


def check(meta, cases):
    lean = HERE.parents[2] / "formal/lean"
    lake = shutil.which("lake") or Path.home() / ".elan/bin/lake"
    subprocess.run([lake, "build", "F2Check"], cwd=lean, check=True)
    sender, cls = (int(meta[k], 0) for k in ("address", "cls"))
    lines = [" ".join(map(str, _ARK))]
    expected = []

    def add(words, result="reject"):
        lines.append(" ".join(map(str, (sender, cls, CHAIN, *words))))
        expected.append(result)

    for name, (plan, _) in cases.items():
        if name in ("fund", "exit"):
            continue
        w = plan.private_words
        digest = expected_digest(sender, cls, w[0], plan.binding)
        add(w, f"accept {plan.binding} {digest}")
        for invalid in mutations(w):
            add(invalid)
    result = subprocess.run([lean / ".lake/build/bin/F2Check"], input="\n".join(lines) + "\n",
                            text=True, check=True, stdout=subprocess.PIPE, timeout=120)
    if result.stdout.splitlines() != expected:
        raise ValueError("Lean disagrees with the expected F2 binding, OS digest or rejection")
    print(f"Lean checked {len(expected)} F2 cases", flush=True)


if __name__ == "__main__":
    import json
    check(json.loads((HERE / "fixtures.json").read_text())["f2"], scenarios()[1])
