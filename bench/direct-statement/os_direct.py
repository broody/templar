"""Run a direct statement account's transaction in the server's pinned virtual OS against a
synthetic one-contract state, then measure the run's fit on the small proof path.

As `bench/m31-small-path/os_fixture.py`, for the direct statement: the job is an INVOKE_V3 from
the statement account with one test vector's calldata `(data)`, and the run must emit exactly one
message, `[statement class, tag, chain, pool, binding]`, the binding from `reference.py`. Then
`prove-small trace` writes the small-path component sizes.

    os_direct.py FIXTURE VECTORS_JSON CASE OUT_DIR

Nothing touches a chain.
"""
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'bench/m31-small-path'))
import components  # noqa: E402
from os_fixture import L2_GAS, OS_RUNNER, PROVE_SMALL, SERVER, free_port, rpc, timed  # noqa: E402


def run_os(fixture, data, out, runner=OS_RUNNER):
    """Run synthetic statement calldata on a loopback-only, immutable fixture."""
    out.mkdir(parents=True, exist_ok=False)
    fx = json.loads(fixture.read_text())
    statement = fx['authority']['statement']
    port = free_port()
    url = f'http://127.0.0.1:{port}'
    digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
    server = subprocess.Popen([sys.executable, '-I', str(SERVER), '--fixture', str(fixture), '--sha256', digest,
                               '--port', str(port), '--log', str(out / 'rpc.jsonl')],
                              stdout=open(out / 'server.log', 'w'), stderr=subprocess.STDOUT)
    try:
        for _ in range(120):
            if server.poll() is not None:
                raise RuntimeError((out / 'server.log').read_text()[-1200:])
            try:
                rpc(url, 'starknet_specVersion', {})
                break
            except OSError:
                time.sleep(0.25)
        else:
            raise TimeoutError("local fixture did not start")
        zero = {'max_amount': '0x0', 'max_price_per_unit': '0x0'}
        tx = {'type': 'INVOKE', 'version': '0x3', 'sender_address': statement,
              'calldata': [hex(len(data)), *[hex(x) for x in data]], 'signature': [], 'nonce': '0x0',
              'resource_bounds': {'l1_gas': zero, 'l2_gas': {'max_amount': hex(L2_GAS), 'max_price_per_unit': '0x0'},
                                  'l1_data_gas': zero},
              'tip': '0x0', 'paymaster_data': [], 'account_deployment_data': [],
              'nonce_data_availability_mode': 'L1', 'fee_data_availability_mode': 'L1'}
        (out / 'os-job.json').write_text(json.dumps({'rpc_url': url, 'chain_id': 'SN_SEPOLIA',
                                                     'block_number': fx['block']['block_number'], 'transaction': tx}, indent=1))
        code, secs, rss = timed([runner, 'run', out], out / 'os.log')
    finally:
        server.terminate()
        server.wait()
    return digest, code, secs, rss


def main():
    fixture, vectors, case, out = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
    fx = json.loads(fixture.read_text())
    statement, cls = fx['authority']['statement'], fx['authority']['statement_class']
    v = json.loads(vectors.read_text())
    vec = next(c for c in v['valid'] if c['name'] == case)
    data = [int(x, 16) for x in vec['calldata']]
    digest, code, secs, rss = run_os(fixture, data, out)
    result = {'fixture_sha256': digest, 'case': case, 'calldata_felts': len(data) + 1, 'os_exit': code,
              'os_wall_seconds': secs, 'os_max_rss_kib': rss}
    if code != 0:
        result['log_tail'] = (out / 'os.log').read_text()[-1500:]
        (out / 'measure.json').write_text(json.dumps(result, indent=1))
        raise SystemExit(json.dumps(result))
    res = json.loads((out / 'os-result.json').read_text())
    msgs = res['l2_to_l1_messages']
    num = lambda x: int(x, 16) if isinstance(x, str) else int(x)  # noqa: E731
    chain, pool, binding = (int(x, 16) for x in vec['expected'])
    expected = [int(cls, 16), int(vec['message_tag'], 16), chain, pool, binding]
    result.update(n_steps=res['resources']['n_steps'], builtins=res['resources'].get('builtin_instance_counter'),
                  message_ok=len(msgs) == 1 and num(msgs[0]['from_address']) == int(statement, 16)
                  and [num(x) for x in msgs[0]['payload']] == expected)
    (out / 'trace').mkdir()
    code, secs, rss = timed(['taskset', '-c', '0-15', PROVE_SMALL, 'trace', out / 'os.pie.zip', out / 'trace'], out / 'trace.log')
    assert code == 0, (out / 'trace.log').read_text()[-1500:]
    result['small_path'] = components.report(out.parent, out.name)
    (out / 'measure.json').write_text(json.dumps(result, indent=1))
    summary = {k: v for k, v in result.items() if k not in ('builtins', 'small_path', 'fixture_sha256')}
    summary.update({k: result['small_path'][k] for k in ('max_log_size', 'blake_compressions', 'poseidon_instances',
                                                          'bootloader_steps', 'base_trace_cells')})
    print(json.dumps(summary), flush=True)
    raise SystemExit(0 if result['message_ok'] else 1)


if __name__ == '__main__':
    main()
