"""Offline Sierra 1.10 release check. Use Scarb 2.22, sncast/snforge 0.64.1.

Build in a private copy, re-extract from the exact published classes, compare
against the existing Lean definitions, and verify synthetic proofs for replay.
The historical block hashes are fixture inputs. No chain access is required.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import f1_vectors as vectors
import f1_effects
import f1_entry
import f1_gate_effects
import f1_route
import f1_storage
import verify_f1_pool as pool
import verify_f1_sierra as statement
from f1_sierra import require

DATA = HERE / 'results/f1-sierra110'
PROVER = HERE.parents[1] / 'target/m31-small-path/prove-outis-target/release/prove-outis'
CONFIG = 0x57ed4d5e20d617d8cc087a5882eae4f71d005172326be6439b2e1fd8b4dc57
OS = 0x1c7be3225dfb33359b3ba9ffbe1542b7da27879b6d89f47b967e512463fd324
EXPIRY = 19587500
CHECKS = {
    'F1Statement': [
        (statement.generate, statement.check_sensitivity, statement.GENERATED),
        (statement.generate_wire, statement.check_wire_sensitivity, statement.WIRE),
        (statement.generate_slots, statement.check_slot_sensitivity, statement.SLOTS),
        (statement.generate_openings, statement.check_opening_sensitivity, statement.OPENINGS),
    ],
    'PoolV4': [(pool.generate, pool.sensitivity, pool.GENERATED)],
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text())


def check_classes(work, pins, deployment):
    contracts = work / 'pool'
    subprocess.run(['scarb', '--offline', 'build'], check=True, cwd=contracts)
    classes = {}
    for name in ('F1Statement', 'PoolV4', 'RoutingAdapter', 'E2EToken'):
        reference = pins['classes'][name]
        base = contracts / 'target/dev' / ('templar_b2s_pool_' + name)
        sierra = base.with_suffix('.contract_class.json')
        casm = base.with_suffix('.compiled_contract_class.json')
        require(sha(sierra) == reference['sierra'] and sha(casm) == reference['casm'],
                name + ' artifact mismatch')
        require(read(sierra)['sierra_program'][:3] == ['0x1', '0xa', '0x0'], 'wrong Sierra version')
        result = subprocess.check_output(
            ['sncast', '--json', 'utils', 'class-hash', '--sierra-file', sierra], text=True, cwd=work)
        cls = int(json.loads(result)['class_hash'], 16)
        require(cls == int(reference['class_hash'], 16) == int(deployment['classes'][name], 16),
                name + ' class hash mismatch')
        classes[name] = sierra
        print(name, 'Sierra, CASM and class hash match', flush=True)
    return classes


def equations(work, classes, decoder):
    adapter = work / 'adapter.json'
    subprocess.run([decoder, 'decode', classes['RoutingAdapter'], adapter], check=True)
    f1_route.verify(read(adapter) | {'sierra_110': True})
    for name, checks in CHECKS.items():
        dest = work / (name + '.json')
        subprocess.run([decoder, 'decode', classes[name], dest], check=True)
        graph = read(dest)
        graph['sierra_110'] = True
        if name == 'PoolV4':
            f1_entry.verify(work)
            f1_gate_effects.verify(graph, read(classes[name]))
            f1_effects.verify(graph, pool.CURRENT, pool.SUPERSEDED)
        for generate, sensitivity, lean in checks:
            actual = generate(graph)
            # Original source metadata is retained as a reference. Only five
            # comments listing the accounting loop extents vary by compiler.
            expected = lean.read_bytes()
            if generate is statement.generate:
                ranges = {41: (5644, 5762), 42: (5763, 5894), 45: (5903, 5975),
                          20: (3606, 3790), 21: (3791, 3886)}
                for fid, (start, end) in ranges.items():
                    lo = graph['funcs'][fid]['entry_point']
                    hi = graph['funcs'][fid + 1]['entry_point'] - 1
                    prefix = f'-- Sierra function {fid}, statements '
                    old = (prefix + f'{start}..{end}\n').encode()
                    require(expected.count(old) == 1, 'unexpected reference header')
                    expected = expected.replace(old, (prefix + f'{lo}..{hi}\n').encode())
            require(actual.encode() == expected, 'different equations for ' + lean.name)
            sensitivity(graph, actual)
            print(lean.name, 'equations and sensitivity checks passed', flush=True)


def replay(work, pins, deployment, prover):
    # Rebuild public fields and the expected OS message independently of
    # the proof bytes, using the public synthetic seeds and two model paths.
    address = int(deployment['addresses']['statement'], 16)
    cls = int(deployment['classes']['F1Statement'], 16)
    require(int(deployment['os_program'], 16) == OS, 'wrong virtual OS')
    fields, facts = [], []
    plans = vectors.scenarios(fields, expiry=EXPIRY)
    lean = vectors.lean_batch(address, cls, [p.private_words for p in plans.values()])
    cases = pins['synthetic_replay']
    require(len(plans) == 4 and plans.keys() == cases.keys(), 'wrong fixture cases')
    block = max(case['base_block'] for case in cases.values()) + 1
    for (name, plan), result in zip(plans.items(), lean, strict=True):
        case = cases[name]
        base = case['base_block']
        require(0 < block - base <= 1024, 'wrong proof age')
        message = vectors.poseidon.poseidon_hash_span(
            [address, 0, 5, cls, vectors.TAG, vectors.CHAIN, vectors.POOL, plan.binding])
        require(result == (plan.binding, message), name + ' Lean output mismatch')
        expected = [1, 8, OS, int.from_bytes(b'VIRTUAL_SNOS0', 'big'), base,
                    int(case['base_hash'], 16), CONFIG, 1, message]
        proof = DATA / (name + '.bin')
        require(sha(proof) == case['proof_sha256'], name + ' proof artifact mismatch')
        path = work / (name + '.json')
        path.write_text(json.dumps(list(map(hex, expected))))
        subprocess.run([prover, 'verify', proof, path], check=True)
        facts.extend(expected[2:])
    # Adapt only test inputs and simulated height in the disposable copy.
    tests = work / 'pool/src/tests/test_pool_v4'
    words = [address, cls, *facts, *fields]
    (tests / 'f1_public.txt').write_text(''.join(f'{v}\n' for v in words))
    source = tests / 'f1_native.cairo'
    original = source.read_text()
    require(original.count('at_block(START);') == 1, 'unexpected replay fixture')
    source.write_text(original.replace('at_block(START);', f'at_block({block});')
                      .replace('Env, Q, START, T', 'Env, Q, T'))
    print('Four native proofs verified against rebuilt public outputs', flush=True)
    return block


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, default=statement.FIXTURE)
    parser.add_argument('--prover', type=Path, default=PROVER)
    parser.add_argument('--full', action='store_true', help='run the full pool suite after verification')
    args = parser.parse_args()
    pins = read(DATA / 'pins.json')
    deployment = read(HERE / 'results/f1-sepolia/report.json')
    os.environ['SCARB_OFFLINE'] = 'true'
    with tempfile.TemporaryDirectory(prefix='templar-1.10-') as tmp:
        work = Path(tmp)
        for folder in ('pool', 'cairo'):
            shutil.copytree(HERE / folder, work / folder,
                            ignore=shutil.ignore_patterns('target', '.snfoundry_cache'))
        version = subprocess.check_output(['scarb', '--version'], text=True, cwd=work)
        require(version.startswith('scarb 2.22.0 ') and 'sierra: 1.10.0' in version, version)
        require(pins['scarb'] == '2.22.0' and pins['sierra'] == '1.10.0', 'incorrect profile')
        classes = check_classes(work, pins, deployment)
        equations(work, classes, args.fixture)
        lake = shutil.which('lake') or Path.home() / '.elan/bin/lake'
        subprocess.run([lake, 'build', 'F1Lifecycle', 'F1Replay', 'F1Check'],
                       cwd=statement.LEAN, check=True)
        block = replay(work, pins, deployment, args.prover)
        if args.full:
            subprocess.run(['snforge', 'test'], cwd=work / 'pool', check=True)
            f1_storage.compare(work, block, EXPIRY)


if __name__ == '__main__':
    main()
