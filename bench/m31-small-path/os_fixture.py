"""Run an R0 V6 statement account's transaction in the server's pinned virtual OS against a
synthetic one-contract state, then measure the run's fit on the small proof path.

The fixture (made by `state-fixture make` from the account's Sierra) is served on loopback by
`bench/m31-append/fixture_server.py`, pinned by its SHA-256. The job is the one
`bench/adr27-d/measure_v6.py` builds on live state: an INVOKE_V3 from the statement account,
calldata `(proof_data)`, zero tip and prices, a 450M L2 gas bound. The run must emit exactly one
message, `[statement class, 'TMPZR0_PAYMENT_V6', chain, pool, binding]`, with the binding
recomputed by starknet.js (cairo-r6/kat/v6.cjs). Then `prove-small trace` writes the small-path
component sizes, which `components.py` summarises.

    os_fixture.py FIXTURE PROOF_DIR standard|packed OUT_DIR

Nothing touches a chain.
"""
import hashlib
import json
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import components  # noqa: E402
import pack  # noqa: E402

OS_RUNNER = ROOT / 'server/os-runner/target/release/templar-os-runner'
PROVE_SMALL = ROOT / 'target/m31-device-proof1/bin/prove-small'
SERVER = ROOT / 'bench/m31-append/fixture_server.py'
V6 = ROOT / 'bench/m31-private-wrapper/client-port/cairo-r6/kat/v6.cjs'
TAG = int.from_bytes(b'TMPZR0_PAYMENT_V6', 'big')
CHAIN = int.from_bytes(b'SN_SEPOLIA', 'big')
L2_GAS = 450_000_000


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def rpc(url, method, params):
    req = urllib.request.Request(url, json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode(),
                                 {'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def binding(proof_dir):
    js = f"const v=require({json.dumps(str(V6))});console.log(v.hex(v.binding(v.readPublic({json.dumps(str(proof_dir))}))))"
    return int(subprocess.check_output(['node', '-e', js], text=True).strip(), 16)


def timed(cmd, log):
    t = time.time()
    with open(log, 'w') as f:
        p = subprocess.run(['/usr/bin/time', '-v', *map(str, cmd)], stdout=f, stderr=subprocess.STDOUT)
    text = Path(log).read_text()
    rss = next((int(line.split()[-1]) for line in text.splitlines() if 'Maximum resident set size' in line), None)
    return p.returncode, round(time.time() - t, 1), rss


def main():
    fixture, proof_dir, encoding, out = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
    assert encoding in ('standard', 'packed')
    out.mkdir(parents=True, exist_ok=False)
    fx = json.loads(fixture.read_text())
    statement, cls = fx['authority']['statement'], fx['authority']['statement_class']
    data = [int(x, 16) for x in json.loads((proof_dir / 'cairo-arguments.json').read_text())]
    assert data[0] == len(data) - 1
    if encoding == 'packed':
        felts = pack.pack(data[1:])
        data = [len(felts), *felts]
    port = free_port()
    url = f'http://127.0.0.1:{port}'
    digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
    server = subprocess.Popen([sys.executable, '-I', str(SERVER), '--fixture', str(fixture), '--sha256', digest,
                               '--port', str(port), '--log', str(out / 'rpc.jsonl')],
                              stdout=open(out / 'server.log', 'w'), stderr=subprocess.STDOUT)
    try:
        for _ in range(120):
            try:
                rpc(url, 'starknet_specVersion', {})
                break
            except OSError:
                time.sleep(0.25)
        zero = {'max_amount': '0x0', 'max_price_per_unit': '0x0'}
        tx = {'type': 'INVOKE', 'version': '0x3', 'sender_address': statement, 'calldata': [hex(x) for x in data],
              'signature': [], 'nonce': '0x0',
              'resource_bounds': {'l1_gas': zero, 'l2_gas': {'max_amount': hex(L2_GAS), 'max_price_per_unit': '0x0'},
                                  'l1_data_gas': zero},
              'tip': '0x0', 'paymaster_data': [], 'account_deployment_data': [],
              'nonce_data_availability_mode': 'L1', 'fee_data_availability_mode': 'L1'}
        (out / 'os-job.json').write_text(json.dumps({'rpc_url': url, 'chain_id': 'SN_SEPOLIA',
                                                     'block_number': fx['block']['block_number'], 'transaction': tx}, indent=1))
        code, secs, rss = timed([OS_RUNNER, 'run', out], out / 'os.log')
    finally:
        server.terminate()
        server.wait()
    pub = json.loads((proof_dir / 'public.json').read_text())
    result = {'fixture_sha256': digest, 'proof': proof_dir.name, 'encoding': encoding, 'calldata_felts': len(data),
              'os_exit': code, 'os_wall_seconds': secs, 'os_max_rss_kib': rss}
    if code != 0:
        result['log_tail'] = (out / 'os.log').read_text()[-1500:]
        (out / 'measure.json').write_text(json.dumps(result, indent=1))
        raise SystemExit(json.dumps(result))
    res = json.loads((out / 'os-result.json').read_text())
    msgs = res['l2_to_l1_messages']
    num = lambda v: int(v, 16) if isinstance(v, str) else int(v)  # noqa: E731
    expected = [int(cls, 16), TAG, CHAIN, int(pub['pool'], 16), binding(proof_dir)]
    result.update(n_steps=res['resources']['n_steps'], builtins=res['resources'].get('builtin_instance_counter'),
                  message_ok=len(msgs) == 1 and num(msgs[0]['from_address']) == int(statement, 16)
                  and [num(x) for x in msgs[0]['payload']] == expected)
    (out / 'trace').mkdir()
    code, secs, rss = timed(['taskset', '-c', '0-15', PROVE_SMALL, 'trace', out / 'os.pie.zip', out / 'trace'], out / 'trace.log')
    assert code == 0, (out / 'trace.log').read_text()[-1500:]
    result['small_path'] = components.report(out.parent, out.name)
    (out / 'measure.json').write_text(json.dumps(result, indent=1))
    summary = {k: v for k, v in result.items() if k not in ('builtins', 'small_path')}
    summary.update({k: result['small_path'][k] for k in ('over_limit', 'at_limit', 'blake_compressions', 'poseidon_instances',
                                                          'assert_eq_double_deref_rows', 'bootloader_steps', 'memory')})
    print(json.dumps(summary), flush=True)
    raise SystemExit(0 if result['message_ok'] else 1)


if __name__ == '__main__':
    main()
