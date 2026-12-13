"""Synthetic, reproducible F1 payments for Lean, Cairo and native virtual-OS checks.

All keys, rhos and nonces are public fixtures. Never use this generator for live funds.
"""
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "wallet-formats"))
from check_provisional import path
from reference import blake, keys, notes, poseidon
from reference.encoding import digest_to_felts, short_string_to_felt
from reference.provisional import Decisions, Input, Lot, Output, Status, Value, ZERO, plaintext, prepare

CHAIN = short_string_to_felt("SN_SEPOLIA")
POOL, TOKEN = 0x456, 0x789
TAG = short_string_to_felt("TMPZF1_DIRECT_B2S")
CUTOFF = 1_789_977_600 + 3600


def build_checks(*, statement):
    """Rebuild the executable under test to avoid silently comparing stale binaries."""
    lake = shutil.which("lake") or Path.home() / ".elan/bin/lake"
    subprocess.run([lake, "build", "F1Check"], cwd=HERE.parents[1] / "formal/lean", check=True)
    target = (["--profile", "contract", "build", "-p", "templar_b2s_statement"] if statement
              else ["build", "-p", "templar_b2s_relation"])
    subprocess.run(["scarb", *target], cwd=HERE / "cairo", check=True)


def account(seed):
    return keys.WalletRoot(keys.outis_root_from_seed(bytes([seed]) * 16)).account(CHAIN, POOL, 0)


def output(seed, index, value, *, deposit=False):
    owner = account(seed)
    def data(tag, n=32):
        return hashlib.shake_256(f"F1-test/{seed}/{index}/{tag}".encode()).digest(n)

    rho = data("rho")
    if value.total == 0:
        dummy = notes.create_dummy_output(
            CHAIN, POOL, TOKEN, receiver=data("receiver"), rho=rho, tag=data("tag", 16),
            nonce=data("nonce", 24), ephemeral_key=data("key"), dummy_plaintext=data("pt", 254))
        return Output(value, dummy.receiver, rho, dummy.encrypted)
    pt = plaintext(TOKEN, owner.receiver, rho, Value(value.total) if deposit else value,
                   deposit=deposit)
    enc = notes.encrypt_note(owner.k_change_enc, owner.k_change_tag, CHAIN, POOL,
                             index, pt, nonce=data("nonce", 24))
    return Output(value, owner.receiver, rho, enc)


def commitment(note):
    return note.value.commitment(CHAIN, POOL, TOKEN, blake.inner(note.receiver, note.rho))


def scenarios(replay=None, *, expiry=2500):
    """One note tree, fresh paths and a progressing registry across two hops and a flag."""
    a = Value(350, (Lot(350, 0, CUTOFF),))
    b = Value(250, (Lot(250, 1, CUTOFF),))
    tree = [output(1, 0, a, deposit=True), output(1, 1, b, deposit=True)]
    if replay is not None:
        for note in tree:
            replay.extend([*digest_to_felts(blake.inner(note.receiver, note.rho)),
                           *note.encrypted.to_felts()])
    book = Decisions()
    plans = {}

    def spend(name, seed, positions, outputs, through, amount=0, carry=()):
        leaves = [commitment(o) for o in tree]
        ins = tuple(Input(tree[i].value, tree[i].rho, i, path(leaves, i)) for i in positions)
        outs = tuple(output(user, len(tree) + i, v) for i, (user, v) in enumerate(outputs))
        plan = prepare(account(seed), TOKEN, ins, outs, book, ZERO if carry else book.root,
                       through, expiry, recipient=67 if amount else 0, withdrawal=amount, carry=carry)
        if plan.commitments != tuple(map(commitment, outs)):
            raise ValueError("inconsistent fixture")
        plans[name] = plan
        if replay is not None:
            # Serialize only the public ProvisionalSpend, in Cairo Serde order.
            replay.extend([*digest_to_felts(plan.root), *digest_to_felts(ZERO if carry else book.root),
                           through, expiry, *digest_to_felts(plan.nullifiers[0]),
                           *digest_to_felts(plan.nullifiers[1]), 3])
            for cm, dst in zip(plan.commitments, outs, strict=True):
                replay.extend([2, *digest_to_felts(cm), 10, *dst.encrypted.to_felts()])
            replay.extend([67 if amount else 0, amount])
        tree.extend(outs)

    blank = (1, Value(0))
    def mix(x, y):
        return Value(x + y, (Lot(x, 0, CUTOFF), Lot(y, 1, CUTOFF)))

    spend("payment", 1, [0, 1], [(2, mix(350, 50)), (1, Value(200, (Lot(200, 1, CUTOFF),))),
                                 blank], CUTOFF - 1)
    spend("forward", 2, [2], [(3, mix(75, 25)), (2, mix(275, 25)), blank], CUTOFF - 1)
    book.record(1, Status.FLAGGED)
    book.record(0, Status.SEALED)
    retained = Value(25, (Lot(25, 1, CUTOFF),))
    spend("partial-exit", 2, [6], [(2, retained), blank, blank], CUTOFF + 50, 275)
    spend("offline-carry", 2, [8], [(2, retained), blank, blank], CUTOFF + 100, carry=(1,))
    return plans


def lean_batch(statement, cls, raw_cases):
    """The Lean executable receives only constants, the envelope and raw calldata."""
    binary = HERE.parents[1] / "formal/lean/.lake/build/bin/F1Check"
    lines = [" ".join(map(str, poseidon._ARK))]
    lines += [" ".join(map(str, (statement, cls, CHAIN, *raw))) for raw in raw_cases]
    reply = subprocess.run([binary], input="\n".join(lines) + "\n", text=True, check=True,
                           stdout=subprocess.PIPE, timeout=180).stdout.splitlines()
    if len(reply) != len(raw_cases):
        raise ValueError("missing Lean results")
    results = []
    for line in reply:
        if line == "reject":
            results.append(None)
        else:
            status, binding, digest = line.split()
            if status != "accept":
                raise ValueError("unexpected Lean result")
            results.append((int(binding), int(digest)))
    return results
