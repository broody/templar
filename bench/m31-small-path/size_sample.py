"""How large R0 V6 client proofs get: prove the same shape many times with fresh randomness and
record each proof's standard and packed felt count. Query positions come from Fiat-Shamir over
blinded commitments, so each proof's Merkle decommitments differ, and with them its size.

    size_sample.py N OUT_JSONL [SHAPE]     uses the client-port production build
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pack  # noqa: E402

BINARY = HERE.parent / 'm31-private-wrapper/client-port/target/release/examples/prove_payment_r6'


def main():
    n, out = int(sys.argv[1]), Path(sys.argv[2])
    shape = sys.argv[3] if len(sys.argv) > 3 else 'transfer'
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp, out.open('a') as log:
        for i in range(n):
            d = Path(tmp) / str(i)
            r = subprocess.run([str(BINARY), str(d), '16', '--compress-nodes', '--shape', shape], capture_output=True, text=True)
            assert r.returncode == 0, r.stderr[-2000:]
            felts = pack.load(d)
            log.write(json.dumps({'shape': shape, 'standard': len(felts), 'packed': len(pack.pack(felts))}) + '\n')
            log.flush()
            shutil.rmtree(d)


if __name__ == '__main__':
    main()
