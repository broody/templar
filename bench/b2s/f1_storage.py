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
    for i, plan in enumerate(plans.values()):
        rows += [words[i*7:i*7+7], plan.private_words]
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
    proc = subprocess.run(['snforge', 'test', 'f1_storage_'], cwd=pool, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout, flush=True)
    require(proc.returncode == 0 and 'Tests: 2 passed, 0 failed' in proc.stdout,
            'Cairo storage comparison failed')
    print('Checked 10 Lean snapshots in each of 2 storage modes including rollback', flush=True)
    print('Checked grant order, lifetime claims, release and retirement in both modes', flush=True)


def legacy():
    with tempfile.TemporaryDirectory(prefix='templar-storage-') as tmp:
        work = Path(tmp)
        for folder in ('pool', 'cairo'):
            shutil.copytree(HERE / folder, work / folder, ignore=shutil.ignore_patterns(
                'target', '.snfoundry_cache'))
        compare(work, 1000, 2500)
