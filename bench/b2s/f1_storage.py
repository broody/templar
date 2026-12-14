"""Replay the same public fixture against Lean and both Cairo storage modes.

Run only in an isolated copy. The native proofs are checked by prove_f1.py
or verify_f1_release.py. Foundry provides their nine public fact words.
"""
from pathlib import Path
import shutil
import subprocess
import tempfile

import f1_vectors as vec
from f1_sierra import require
from reference.encoding import felts_to_digest

HERE = Path(__file__).resolve().parent
LEAN = HERE.parents[1] / 'formal/lean'
TESTS = Path('src/tests/test_pool_v4')


def snapshots(public, block, expiry):
    # Rebuild every field from public test seeds before asking the Lean
    # executable for expected storage. No private words are written to disk.
    statement, cls, *words = map(int, public.read_text().split())
    fields = []
    plans = vec.scenarios(fields, expiry=expiry)
    require(words[28:] == fields, 'unexpected public F1 replay')
    owners = [int.from_bytes(vec.account(seed).receiver, 'little') for seed in (1, 2, 3)]
    deposits = []
    for i, n in enumerate((350, 250)):
        val = vec.Value(n, (vec.Lot(n, i, vec.CUTOFF),))
        inner = felts_to_digest(fields[12*i:12*i+2])
        cm = val.commitment(vec.CHAIN, vec.POOL, vec.TOKEN, inner)
        delivery = vec.notes.delivery_digest(fields[12*i+2:12*i+12])
        deposits.extend((int.from_bytes(inner, 'little'), delivery, int.from_bytes(cm, 'little')))
    rows = [[vec.CHAIN, statement, cls, words[0], block, *owners, *deposits]]
    # Feed the exact public fixture to the translated calls. Each spend has
    # 11 header fields, three length-prefixed output pairs and a withdrawal.
    width = 11 + 3 * (1 + 2 + 1 + 10) + 2
    require(len(fields) == 24 + width * len(plans), 'unexpected public packet length')
    rows.extend([fields[:12], fields[12:24]])
    for i, plan in enumerate(plans.values()):
        start = 24 + width * i
        rows += [words[i*7:i*7+7], fields[start:start+width], plan.private_words]
    request = ''.join(' '.join(map(str, row)) + '\n' for row in [vec.poseidon._ARK, *rows, *rows])
    lines = subprocess.check_output([LEAN / '.lake/build/bin/F1Replay'], input=request,
                                    text=True, timeout=120).splitlines()
    # Each frame contains a summary, stamps, nullifiers and all 33 levels.
    size = 10 * (3 + 33)
    require(len(lines) == 2*size, 'missing Lean state snapshots')
    return lines[:size], lines[size:]


def insert_checks(src):
    _, test = src.split('#[test]\nfn f1_native_public_replay() {')
    test = 'fn compare_storage(nodes: bool, path: ByteArray) {' + test
    points = [
        'live.initialize_provisional(router, config(e));',
        'let a = deposit_native(e, 350, ref data);',
        'let b = deposit_native(e, 250, ref data);',
        'live.flag_review(b);',
        'gate(e).resolve_review(a);',
        'live.apply_provisional(spend, array![].span());',
    ]
    require(test.count('test_address(), true, E') == 1, 'unexpected note storage mode')
    test = test.replace('test_address(), true, E', 'test_address(), nodes, E')
    for i, marker in enumerate(points):
        require(test.count(marker) == 1, 'unexpected fixture statement')
        read = 'let mut expected = read_txt(@FileTrait::new(path)).span();' if i == 0 else ''
        prefix = ''
        if marker == points[-1]:
            prefix = ('if spend.withdrawal.amount > 0 {\n'
                      '    check_reverted_payout(e, live, spend, ref expected);\n}\n')
        test = test.replace(marker, prefix + marker + '\n' + read + '\ncheck_snapshot(e, live, ref expected);')
    # Keep the native payload and note order. Only grant issuance order changes.
    test = test.replace(points[1], '''let (ra, rb) = prepare_grants(e, data);
    let a = consume_grant(e, ra, ref data);''')
    test = test.replace(points[2], 'let b = consume_grant(e, rb, ref data);')
    return test.replace('assert!(data.is_empty());', 'assert!(data.is_empty()); assert!(expected.is_empty());')


def lifecycle(tests):
    """Lean sees only actions and public Poseidon constants. Check both models
    and a fixed success mask before using each snapshot in the Cairo test."""
    owner, reviewer, guardian = 1, 0x432, 0x876
    issue, endorse, revoke, mode, flag, seal, fund, no_allowance, wrong_token = range(9)
    rows = []

    def step(ok, offset, action, actor, arg, aux=0, amount=600, inspect=2):
        rows.append((ok, [108000 + offset, action, actor, amount, arg, aux, inspect]))

    step(False, 0, issue, reviewer, 1, 600)
    step(False, 0, issue, owner, 1, 601)
    step(False, 0, issue, owner, 1, 0)
    step(False, 0, issue, owner, 2, 600)
    step(True, 0, issue, owner, 1, 600)
    step(False, 1, endorse, owner, 1)
    step(True, 1, endorse, reviewer, 1)
    step(True, 2, issue, owner, 1, 600)  # replacement loses endorsement
    step(False, 3, revoke, owner, 1)
    step(False, 3, endorse, reviewer, 1)
    step(False, 3, revoke, guardian, 2)
    step(False, 3, fund, 201, 7, 1)
    step(False, 3, fund, owner, 7, 1, 599)
    step(False, 3, fund, owner, 8, 1)
    step(False, 3, fund, owner, 7, 2)
    step(False, 3, wrong_token, owner, 7, 1)
    step(False, 3, no_allowance, owner, 7, 1)  # late failure after charging both rings
    step(True, 3, fund, owner, 7, 1)
    step(False, 3, fund, owner, 7, 1)
    step(False, 4, flag, reviewer, 0, inspect=0)
    step(False, 4, flag, reviewer, 1, inspect=1)
    step(False, 4, flag, owner, 2)
    step(True, 4, issue, owner, 1, 600, 400, 3)
    step(False, 5, fund, owner, 7, 1, 400, 3)
    step(True, 5, endorse, reviewer, 3, 0, 400, 3)
    step(True, 5, fund, owner, 7, 1, 400, 3)
    step(False, 4, flag, reviewer, 2)
    step(False, 4, mode, guardian, 1, 1)
    step(False, 6, mode, owner, 1, 1)
    step(True, 6, issue, owner, 1, 1)
    step(False, 7, endorse, reviewer, 4)  # exact expiry
    step(False, 7, fund, owner, 7, 1)
    step(True, 7, revoke, reviewer, 4)
    step(True, 8, issue, owner, 1, 600)
    step(True, 9, mode, guardian, 1, 2)
    step(False, 10, issue, owner, 2, 600)
    step(False, 10, mode, guardian, 1, 0)
    step(False, 10, endorse, reviewer, 5)
    step(True, 11, revoke, owner, 5)
    step(False, 3603, seal, reviewer, 2)
    step(True, 3603, flag, reviewer, 2)  # paused, cutoff equality
    step(False, 3603, flag, reviewer, 2)
    step(False, 3604, seal, reviewer, 2)  # flagged amount remains charged
    step(False, 3606, flag, reviewer, 3, inspect=3)
    step(False, 3606, seal, guardian, 3, inspect=3)
    step(True, 3606, seal, reviewer, 3, inspect=3)
    step(False, 3606, seal, reviewer, 3, inspect=3)
    step(True, 3900, mode, guardian, 2, 0)
    step(True, 3900, issue, owner, 3, 600, 100, 6)
    step(True, 3900, fund, owner, 7, 1, 100, 6)  # reused slot and cooled latch
    records = [' '.join(map(str, row)) for _, row in rows]
    request = '\n'.join([' '.join(map(str, vec.poseidon._ARK)), *records, ''])
    output = subprocess.check_output([LEAN / '.lake/build/bin/F1Lifecycle'], input=request,
                                     text=True, timeout=120).splitlines()
    data = tests / 'lifecycle.txt'
    frames = []
    for (ok, row), inp, out in zip(rows, records, output, strict=True):
        require(len(out.split()) == 21 and out.split()[0] == str(int(ok)),
                f'unexpected lifecycle result at {row}: {out}')
        frames.extend((inp + ' ' + out).split())
    data.write_text('\n'.join(frames) + '\n')
    src = tests / 'spigot.cairo'
    extra = (HERE / 'f1_lifecycle.cairo').read_text()
    for mode in ('nodes', 'frontier'):
        extra += (f'\n#[test]\nfn f1_storage_lifecycle_{mode}() {{\n'
                  f'    lifecycle({str(mode=="nodes").lower()}, "{data.relative_to(tests.parents[2])}");\n}}\n')
    src.write_text(src.read_text() + '\n' + extra)
    return len(rows)


def compare(work, block, expiry):
    pool = work / 'pool'
    tests = pool / TESTS
    fixture = tests / 'f1_native.cairo'
    source = fixture.read_text()
    extra = (HERE / 'f1_storage.cairo').read_text() + '\n' + insert_checks(source)
    for mode, rows in zip(('nodes','frontier'), snapshots(tests/'f1_public.txt', block, expiry),
                          strict=True):
        data = tests / f'snapshot_{mode}.txt'
        data.write_text('\n'.join(' '.join(rows).split()) + '\n')
        extra += (f'\n#[test]\nfn f1_storage_{mode}() {{\n'
                  f'    compare_storage({str(mode=="nodes").lower()}, "{data.relative_to(pool)}");\n}}\n')
    fixture.write_text(source + '\n' + extra)
    attempts = lifecycle(tests)
    proc = subprocess.run(['snforge', 'test', 'f1_storage_'], cwd=pool, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout, flush=True)
    require(proc.returncode == 0 and 'Tests: 4 passed, 0 failed' in proc.stdout,
            'Cairo storage comparison failed')
    print(f'Checked {attempts} lifecycle attempts in each of 2 storage modes', flush=True)
    print('Checked 10 Lean snapshots in each of 2 storage modes including rollback', flush=True)
    print('Checked grant order, lifetime claims, release and retirement in both modes', flush=True)


def legacy():
    with tempfile.TemporaryDirectory(prefix='templar-storage-') as tmp:
        work = Path(tmp)
        for folder in ('pool', 'cairo'):
            shutil.copytree(HERE / folder, work / folder, ignore=shutil.ignore_patterns(
                'target', '.snfoundry_cache'))
        compare(work, 1000, 2500)
