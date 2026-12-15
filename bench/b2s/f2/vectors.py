"""Synthetic grant lifecycle. All secrets in this module are public test fixtures."""
from pathlib import Path
from functools import cache
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from f1_vectors import (
    CHAIN, CUTOFF, POOL, TOKEN, Decisions, Input, Lot, Output, Status, Value, account,
    blake, commitment, digest_to_felts, notes, output, path, plaintext, prepare,
)
from reference import agent, kem
from reference.provisional import restore

SECRET = bytes([0x53]) * 32
GRANT = agent.Grant(CHAIN, POOL, TOKEN, 0xA01, agent.key_id(SECRET), 0xA02,
                    agent.budget_commitment(SECRET, 100), CUTOFF + 600)
VALID = 2500


@cache
def channel():
    """Synthetic registry and contact. Only account 2 decapsulates. Account 4 is agent-only."""
    recipient = account(2)
    keys = kem.derive_combined_keypair(recipient)
    entry = keys.registry_entry(recipient.receiver)
    address = 67
    registry = kem.AuthenticatedCommitmentSource(CHAIN, POOL, 100, {address: entry.commitment(address)})
    sender = kem.open_contact(account(4), address, entry, registry)
    record = sender.record.to_felts()
    incoming = kem.detect_contact_record(CHAIN, POOL, recipient.receiver, keys, record)
    receiver, pk = entry.to_felts()
    public = [address, entry.commitment(address), len(receiver), *receiver, len(pk), *pk,
              len(record), *record]
    return sender, incoming, public


def payment(contact, amount, counter):
    # Fixed rhos and nonces are for reproducible public fixtures only.
    rho = bytes([0x81 + counter]) * 32
    value = Value(amount)
    pt = plaintext(TOKEN, contact.receiver, rho, value)
    enc = notes.encrypt_note(contact.k_enc, contact.k_tag, CHAIN, POOL, counter, pt,
                             nonce=bytes([0x91 + counter]) * 24)
    return Output(value, contact.receiver, rho, enc)


def funding(amount, index):
    receiver = GRANT.receiver(SECRET)
    rho = bytes([index]) * 32
    owner = account(1)
    value = Value(amount)
    # Controller retains the original note. Give only its grant opening to the agent.
    pt = plaintext(TOKEN, receiver, rho, value)
    enc = notes.encrypt_note(owner.k_change_enc, owner.k_change_tag, CHAIN, POOL, index,
                             pt, nonce=bytes([index]) * 24)
    return Output(value, receiver, rho, enc)


def source(tree, index):
    return Input(tree[index].value, tree[index].rho, index, path(list(map(commitment, tree)), index))


def f1(tree, index, user, outputs, exit_amount=0):
    book = Decisions()
    book.record(0, Status.SEALED)
    plan = prepare(account(user), TOKEN, (source(tree, index),), outputs, book, book.root,
                   CUTOFF + 100, VALID, recipient=67 if exit_amount else 0, withdrawal=exit_amount)
    args = [*digest_to_felts(plan.root), *digest_to_felts(book.root), CUTOFF + 100, VALID,
            *digest_to_felts(plan.nullifiers[0]), *digest_to_felts(plan.nullifiers[1]), 3]
    for cm, dst in zip(plan.commitments, outputs, strict=True):
        args.extend([2, *digest_to_felts(cm), 10, *dst.encrypted.to_felts()])
    args.extend([67 if exit_amount else 0, exit_amount])
    return plan, args


def scenarios():
    deposit = output(1, 0, Value(350, (Lot(350, 0, CUTOFF),)), deposit=True)
    initial = GRANT.open_initial(SECRET, 100, GRANT.id)
    header = [GRANT.key_id, GRANT.id, GRANT.initial_budget,
              *digest_to_felts(blake.inner(deposit.receiver, deposit.rho)),
              *deposit.encrypted.to_felts()]
    tree = [deposit]
    funded = (funding(200, 1), funding(150, 2), output(1, 3, Value(0)))
    cases = {"fund": f1(tree, 0, 1, funded)}
    GRANT.check_funding(SECRET, cases["fund"][0], funded, 350)
    tree.extend(funded)

    outgoing, incoming, _ = channel()

    def send(name, index, amount, budget=None, counter=0):
        src = source(tree, index)
        recovery = budget is None
        dst = (output(1, len(tree) + amount, Value(amount)) if recovery
               else payment(outgoing, amount, counter))
        padding = output(3, len(tree) + amount, Value(0)).encrypted
        tx = agent.prepare(GRANT, SECRET, src, dst, padding, VALID, budget=budget, recovery=recovery)
        plan = tx.proof_plan
        cases[name] = (plan, tx.calldata)
        event = agent.Settlement(GRANT.id, recovery, plan.nullifiers[0], plan.commitments[1],
                                 len(tree) + 1, *tx.calldata[2:4])
        value, rho = agent.recover_change(GRANT, SECRET, src, event)
        return dst, Output(value, GRANT.receiver(SECRET), rho, padding), event

    pay, change, receipt = send("pay", 1, 60, initial)
    # Competing proof, different input, same budget. It passes only if it settles first.
    send("stale", 2, 41, initial, counter=1)
    current = initial.advance(GRANT, SECRET, receipt)
    tree.extend([pay, change])
    # Authenticate the recipient's opening before exercising it in an ordinary F1 spend.
    if incoming is None or notes.note_tag(incoming.k_tag, 0) != pay.encrypted.tag:
        raise ValueError("missing recipient contact")
    pt = notes.decrypt_note(incoming.k_enc, CHAIN, POOL, 0, pay.encrypted)
    if pt is None or restore(pt, CHAIN, POOL, TOKEN, 4, cases["pay"][0].commitments[0],
                             receiver=account(2).receiver) != Value(60):
        raise ValueError("F1 delivery mismatch")
    cases["exit"] = f1(tree, 4, 2, tuple(output(2, i, Value(0)) for i in range(6, 9)), 60)
    _, _, last = send("last", 2, 40, current, counter=2)
    if current.advance(GRANT, SECRET, last).remaining != 0:
        raise ValueError("unexpected remaining amount")
    send("recover", 5, 140)
    send("conflict", 2, 150)
    return header, cases
