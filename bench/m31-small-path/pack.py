"""Packed calldata for the R0 V6 client proof.

The bridge reads the client proof with `Serde`. Today every Blake hash takes 8 felts (one per
32-bit word) and every QM31 takes 4 felts (one per M31 coordinate). The virtual OS hashes the
whole calldata with Poseidon for the transaction hash, at about one Poseidon instance per two
felts, so the 30k-felt proof costs about 15k Poseidon instances.

The packed encoding changes only those two leaf types:
- a Blake hash is 2 felts, each holding four 32-bit words as a u128 (word 0 in the low bits);
- a QM31 is 1 felt holding its four M31 coordinates in 31-bit slots (coordinate 0 in the low
  bits), below 2^124.

Every other felt (lengths, M31 values, u32 and u64 fields) stays as it is. The field order follows
the derived `Serde` of `CircuitProof` in the vendored `stwo_circuit_air` and `stwo_verifier_core`.

    pack.py stats PROOF_DIR...        what the standard proof's felts are, and the packed size
    pack.py check PROOF_DIR...        pack, unpack and compare with the original, for each proof

As a module: `pack(standard_felts)` and `unpack(packed_felts)` work on the proof's felts without
the leading span length.
"""
import json
import sys
from pathlib import Path

P = 2**31 - 1
N_COMPONENTS = 11  # PerComponent<QM31>: eq, qm31_ops, triple_xor, ..., range_check_16
N_FRI_CONFIG = 5   # FriConfig: pow_bits, log_blowup_factor, log_last_layer_degree_bound, n_queries, fold_step


class StandardReader:
    def __init__(self, felts):
        self.felts, self.at = felts, 0

    def felt(self):
        x = self.felts[self.at]
        self.at += 1
        return x

    def hash(self):
        words = [self.felt() for _ in range(8)]
        assert all(0 <= w < 2**32 for w in words), 'hash word range'
        return words

    def qm31(self):
        coords = [self.felt() for _ in range(4)]
        assert all(0 <= c < P for c in coords), 'M31 range'
        return coords

    def m31(self):
        x = self.felt()
        assert 0 <= x < P, 'M31 range'
        return x


class PackedReader(StandardReader):
    def hash(self):
        words = []
        for _ in range(2):
            x = self.felt()
            assert 0 <= x < 2**128, 'packed hash range'
            words += [(x >> (32 * i)) & 0xFFFFFFFF for i in range(4)]
        return words

    def qm31(self):
        x = self.felt()
        assert 0 <= x < 2**128, 'packed QM31 range'
        coords = [(x >> (31 * i)) & P for i in range(3)] + [x >> 93]
        assert all(c < P for c in coords), 'M31 range'
        return coords


class StandardWriter:
    def __init__(self):
        self.out = []
        self.kind = {'hash': 0, 'qm31': 0, 'm31': 0, 'other': 0}

    def felt(self, x):
        self.out.append(x)
        self.kind['other'] += 1

    def hash(self, words):
        self.out += words
        self.kind['hash'] += 8

    def qm31(self, coords):
        self.out += coords
        self.kind['qm31'] += 4

    def m31(self, x):
        self.out.append(x)
        self.kind['m31'] += 1


class PackedWriter(StandardWriter):
    def hash(self, words):
        for half in (words[:4], words[4:]):
            self.out.append(sum(w << (32 * i) for i, w in enumerate(half)))
        self.kind['hash'] += 2

    def qm31(self, coords):
        self.out.append(sum(c << (31 * i) for i, c in enumerate(coords)))
        self.kind['qm31'] += 1


def transcode(src, dst):
    """Walks one `CircuitProof` in derived-Serde order, reading from `src` and writing to `dst`."""
    def span(item):
        n = src.felt()
        dst.felt(n)
        for _ in range(n):
            item()

    def felt():
        dst.felt(src.felt())

    def qm31():
        dst.qm31(src.qm31())

    def hash():
        dst.hash(src.hash())

    def m31():
        dst.m31(src.m31())

    def fri_layer():
        span(qm31)  # fri_witness
        span(hash)  # decommitment.hash_witness
        hash()      # commitment

    span(qm31)                                   # claim.public_data.output_values
    felt()                                       # interaction_pow
    for _ in range(N_COMPONENTS):                # interaction_claim.claimed_sum
        qm31()
    for _ in range(N_FRI_CONFIG):                # commitment_scheme_proof.config
        felt()
    span(hash)                                   # commitments
    span(lambda: span(lambda: span(qm31)))       # sampled_values: tree, column, sample
    span(lambda: span(hash))                     # decommitments: tree, hash_witness
    span(lambda: span(m31))                      # queried_values: tree, value
    felt()                                       # proof_of_work_nonce
    fri_layer()                                  # fri_proof.first_layer
    span(fri_layer)                              # fri_proof.inner_layers
    span(qm31)                                   # fri_proof.last_layer_poly.coeffs
    felt()                                       # fri_proof.last_layer_poly.log_size
    felt()                                       # channel_salt
    assert src.at == len(src.felts), 'trailing felts'
    return dst


def pack(felts):
    return transcode(StandardReader(felts), PackedWriter()).out


def unpack(felts):
    return transcode(PackedReader(felts), StandardWriter()).out


def load(proof_dir):
    """The proof's felts from `cairo-arguments.json`, without the leading span length."""
    data = [int(x, 16) for x in json.loads((Path(proof_dir) / 'cairo-arguments.json').read_text())]
    assert data[0] == len(data) - 1, 'span length'
    return data[1:]


def main():
    mode, dirs = sys.argv[1], sys.argv[2:]
    for d in dirs:
        felts = load(d)
        if mode == 'stats':
            std = transcode(StandardReader(felts), StandardWriter())
            packed = transcode(StandardReader(felts), PackedWriter())
            print(json.dumps({'proof': Path(d).name, 'standard': len(felts), 'standard_by_kind': std.kind,
                              'packed': len(packed.out), 'packed_by_kind': packed.kind}))
        elif mode == 'check':
            packed = pack(felts)
            assert unpack(packed) == felts, f'{d}: round trip'
            print(f'{Path(d).name}: {len(felts)} -> {len(packed)} felts, round trip exact')
        else:
            raise SystemExit(__doc__)


if __name__ == '__main__':
    main()
