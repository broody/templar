"""Reference for the direct R0 spend statement: the R0 V6 relation
(`bench/m31-private-wrapper/client-port/src/payment6.rs`) proven directly in Cairo, with every
private hash in Blake2s or in felt252 Poseidon instead of Poseidon2-M31. It builds the statement's
calldata and expected output for both suites, every test shape and the negative cases.

The two suites:
- **Blake2s**: RFC 7693 BLAKE2s-256. The domain is in the personalisation field, the version and
  the tree level in the salt (`TMV1` and the level as a little-endian u32). `ak`, `nk`, the identity
  handle and the nullifier use keyed mode, the key being `sk`, `sk`, `ak₀` and `nk`. Values are
  encoded little-endian at fixed width: felts and digests 32 bytes, amounts 16, positions 4.
  Digests are 256 bits and travel as two felts (the low and the high u128).
- **Poseidon**: Starknet's Hades permutation. A two-input hash is one permutation with the domain
  in the capacity element, `hades(x, y, domain)[0]`. The note commitment and the nullifier use
  `poseidon_hash_span` with the domain first.

Calldata (felts): pool, delivery₀, delivery₁, withdrawal recipient, withdrawal amount, intent,
valid_until, then token, dummy flag, identity flag, identity scope, two inputs (sk, rho, amount,
position, 32 siblings) and two outputs (receiver, rho, amount). The statement returns
`[chain, pool, binding]`, where `binding` is a felt252 Poseidon hash of the public statement.

    reference.py consts             the Blake2s initial states, as Cairo constants
    reference.py vectors OUT_DIR    the test vectors, one JSON file per suite
    reference.py zeros OUT_FILE     both suites' empty-subtree digests, as Cairo (the pool's zeros.cairo)
"""
import hashlib
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'adr8'))
import ref_poseidon as rp  # noqa: E402

P = rp.P
DEPTH = 32
CHAIN = int.from_bytes(b'SN_SEPOLIA', 'big')
IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
SALT = b'TMV1'


def short(s):
    return int.from_bytes(s.encode(), 'big')


class Blake:
    name = 'blake'
    binding_tag = short('TMR0_BIND_B2S')
    message_tag = short('TMPZR0_DIRECT_B2S')
    DOMAINS = {'AUTH': b'TMPLAUTH', 'NK': b'TMPLNK__', 'OWNER': b'TMPLOWNR', 'IDENTITY': b'TMPLIDNT',
               'INNER': b'TMPLINNR', 'NOTE': b'TMPLNOTE', 'NODE': b'TMPLNODE', 'NF': b'TMPLNF__'}
    KEYED = {'AUTH', 'NK', 'IDENTITY', 'NF'}

    @staticmethod
    def b(x, n=32):
        return x.to_bytes(n, 'little')

    @classmethod
    def h(cls, domain, msg=b'', key=b'', level=0):
        d = hashlib.blake2s(msg, digest_size=32, key=key, salt=SALT + level.to_bytes(4, 'little'),
                            person=cls.DOMAINS[domain]).digest()
        return int.from_bytes(d, 'little')

    @classmethod
    def h0(cls, domain):
        """IV xor the parameter block: the chaining state a hash in this domain starts from."""
        kk = 32 if domain in cls.KEYED else 0
        p = bytes([32, kk, 1, 1]) + bytes(12) + SALT + bytes(4) + cls.DOMAINS[domain]
        words = [int.from_bytes(p[4 * i:4 * i + 4], 'little') for i in range(8)]
        return [iv ^ w for iv, w in zip(IV, words)]

    auth = classmethod(lambda c, sk: c.h('AUTH', key=c.b(sk)))
    nk = classmethod(lambda c, sk: c.h('NK', key=c.b(sk)))
    owner = classmethod(lambda c, ak, nk: c.h('OWNER', c.b(ak) + c.b(nk)))
    identity = classmethod(lambda c, ak, scope: c.h('IDENTITY', c.b(scope), key=c.b(ak)))
    inner = classmethod(lambda c, r, rho: c.h('INNER', c.b(r) + c.b(rho)))
    note = classmethod(lambda c, chain, pool, token, amount, inner:
                       c.h('NOTE', c.b(chain) + c.b(pool) + c.b(token) + c.b(amount, 16) + c.b(inner)))
    node = classmethod(lambda c, level, l, r: c.h('NODE', c.b(l) + c.b(r), level=level))
    nullifier = classmethod(lambda c, nk, cm, pos: c.h('NF', c.b(cm) + c.b(pos, 4), key=c.b(nk)))

    @staticmethod
    def encode(d):
        return [d & (2**128 - 1), d >> 128]

    @staticmethod
    def random(rng):
        return rng.getrandbits(256)


class Poseidon:
    name = 'poseidon'
    binding_tag = short('TMR0_BIND_PSN')
    message_tag = short('TMPZR0_DIRECT_PSN')

    @staticmethod
    def h2(domain, x, y):
        return rp.hades([x % P, y % P, domain])[0]

    auth = classmethod(lambda c, sk: c.h2(short('TMPL_AUTH'), sk, 0))
    nk = classmethod(lambda c, sk: c.h2(short('TMPL_NK'), sk, 0))
    owner = classmethod(lambda c, ak, nk: c.h2(short('TMPL_OWNER'), ak, nk))
    identity = classmethod(lambda c, ak, scope: c.h2(short('TMPL_IDENTITY'), ak, scope))
    inner = classmethod(lambda c, r, rho: c.h2(short('TMPL_INNER'), r, rho))
    note = classmethod(lambda c, chain, pool, token, amount, inner:
                       rp.poseidon_hash_span([short('TMPL_NOTE'), chain, pool, token, amount, inner]))
    node = classmethod(lambda c, level, l, r: c.h2(short('TMPL_NODE') + level, l, r))
    nullifier = classmethod(lambda c, nk, cm, pos: rp.poseidon_hash_span([short('TMPL_NF'), nk, cm, pos]))

    @staticmethod
    def encode(d):
        return [d]

    @staticmethod
    def random(rng):
        return rng.randrange(1, P)


SUITES = {'blake': Blake, 'poseidon': Poseidon}


def sparse_paths(S, leaves, rng):
    """Siblings for `leaves` [(position, leaf)] in one sparse depth-32 tree whose other subtrees
    are random, and its root (the algorithm of payment4.rs `sparse_paths`)."""
    known = dict(leaves)
    index = [p for p, _ in leaves]
    siblings = [[] for _ in leaves]
    for level in range(DEPTH):
        for i, idx in enumerate(index):
            if idx ^ 1 not in known:
                known[idx ^ 1] = S.random(rng)
            siblings[i].append(known[idx ^ 1])
        parents = {}
        for idx in index:
            parent = idx >> 1
            if parent not in parents:
                parents[parent] = S.node(level, known[parent << 1], known[(parent << 1) | 1])
        known = parents
        index = [idx >> 1 for idx in index]
    return known[index[0]], siblings


def climb(S, leaf, position, siblings):
    cur = leaf
    for level, sib in enumerate(siblings):
        cur = S.node(level, cur, sib) if (position >> level) & 1 == 0 else S.node(level, sib, cur)
    return cur


def spend(S, shape, rng):
    """A fresh valid spend of `shape`: its witness and public values."""
    token = 1 if shape == 'nft' else rng.randrange(1, 2**251)
    pool = rng.randrange(1, 2**251)
    amounts = {'nft': [1, 0]}.get(shape, [rng.randrange(1, 2**100), rng.randrange(1, 2**100)])
    dummy = shape in ('single', 'nft')
    if dummy:
        amounts[1] = 0
    total = sum(amounts)
    withdrawal, recipient, intent, identity = 0, 0, 0, False
    if shape in ('transfer', 'single'):
        outs = [total - total // 3, total // 3]
    elif shape == 'one-out':
        outs = [total, 0]
    elif shape == 'nft':
        outs = [1, 0]
    elif shape == 'full':
        outs, withdrawal = [0, 0], total
    else:  # partial, invoke, shadow: change, a dummy output and a withdrawal
        withdrawal = total // 4
        outs = [total - withdrawal, 0]
    if withdrawal:
        recipient = rng.randrange(1, 2**251)
    if shape in ('invoke', 'shadow'):
        intent = rng.randrange(1, P)
    identity = shape == 'shadow'
    inputs = []
    for k in range(2):
        sk, rho = S.random(rng), S.random(rng)
        cm = S.note(CHAIN, pool, token, amounts[k], S.inner(S.owner(S.auth(sk), S.nk(sk)), rho))
        inputs.append({'sk': sk, 'rho': rho, 'amount': amounts[k], 'position': rng.randrange(2**32), 'cm': cm})
    while inputs[1]['position'] == inputs[0]['position']:
        inputs[1]['position'] = rng.randrange(2**32)
    if dummy:
        _, (path0,) = sparse_paths(S, [(inputs[0]['position'], inputs[0]['cm'])], rng)
        _, (path1,) = sparse_paths(S, [(inputs[1]['position'], inputs[1]['cm'])], rng)
    else:
        _, (path0, path1) = sparse_paths(S, [(i['position'], i['cm']) for i in inputs], rng)
    inputs[0]['siblings'], inputs[1]['siblings'] = path0, path1
    outputs = [{'receiver': S.random(rng), 'rho': S.random(rng), 'amount': a} for a in outs]
    return {'shape': shape, 'pool': pool, 'deliveries': [rng.randrange(1, P), rng.randrange(1, P)],
            'recipient': recipient, 'withdrawal': withdrawal, 'intent': intent,
            'valid_until': rng.randrange(1, 2**56), 'token': token, 'dummy': dummy,
            'identity': identity, 'scope': S.random(rng), 'inputs': inputs, 'outputs': outputs}


def calldata(S, w):
    enc = S.encode
    data = [w['pool'], *w['deliveries'], w['recipient'], w['withdrawal'], w['intent'], w['valid_until'],
            w['token'], int(w['dummy']), int(w['identity']), *enc(w['scope'])]
    for i in w['inputs']:
        data += [*enc(i['sk']), *enc(i['rho']), i['amount'], i['position']]
        for s in i['siblings']:
            data += enc(s)
    for o in w['outputs']:
        data += [*enc(o['receiver']), *enc(o['rho']), o['amount']]
    return data


def expected(S, w):
    """`[chain, pool, binding]` for a valid spend, computed independently of the Cairo code."""
    roots, nfs = [], []
    for i in w['inputs']:
        nk = S.nk(i['sk'])
        cm = S.note(CHAIN, w['pool'], w['token'], i['amount'], S.inner(S.owner(S.auth(i['sk']), nk), i['rho']))
        roots.append(climb(S, cm, i['position'], i['siblings']))
        nfs.append(S.nullifier(nk, cm, i['position']))
    if not w['dummy']:
        assert roots[0] == roots[1]
    cms = [S.note(CHAIN, w['pool'], w['token'], o['amount'], S.inner(o['receiver'], o['rho'])) for o in w['outputs']]
    identity = S.identity(S.auth(w['inputs'][0]['sk']), w['scope']) if w['identity'] else 0
    token_out = w['token'] if w['withdrawal'] or w['intent'] else 0
    enc = S.encode
    b = [S.binding_tag, CHAIN, w['pool'], token_out, *enc(roots[0]), *enc(nfs[0]), *enc(nfs[1]),
         *enc(cms[0]), w['deliveries'][0], *enc(cms[1]), w['deliveries'][1], w['recipient'], w['withdrawal'],
         w['intent'], *enc(identity), w['valid_until']]
    return [CHAIN, w['pool'], rp.poseidon_hash_span(b)]


SHAPES = ['transfer', 'single', 'one-out', 'partial', 'full', 'invoke', 'shadow', 'nft']


def negatives(S, rng):
    """(name, calldata, expected panic reason, binding rule). A case with no reason must run, and its
    binding must differ from (`differs`) or equal (`same`) the given honest binding."""
    out = []
    base = spend(S, 'transfer', rng)

    def case(name, reason, mutate, shape='transfer'):
        w = json.loads(json.dumps(spend(S, shape, rng) if shape != 'transfer' else base))
        mutate(w)
        out.append((name, calldata(S, w), reason, None))

    case('conservation', 'conservation', lambda w: w['outputs'][0].update(amount=w['outputs'][0]['amount'] + 1))
    case('roots-differ', 'roots differ', lambda w: w['inputs'][1]['siblings'].__setitem__(5, S.random(rng)))
    case('dummy-value', 'dummy value', lambda w: (w['inputs'][1].update(amount=1),
                                                  w['outputs'][0].update(amount=w['outputs'][0]['amount'] + 1)),
         shape='single')
    case('zero-input', 'zero input', lambda w: w['inputs'][0].update(amount=0), shape='single')
    case('identity-no-intent', 'identity intent', lambda w: w.update(intent=0, withdrawal=0, recipient=0,
                                                                     outputs=[{**w['outputs'][0], 'amount': w['outputs'][0]['amount'] + w['withdrawal']}, w['outputs'][1]]),
         shape='shadow')
    case('recipient-only', 'withdrawal', lambda w: w.update(recipient=5))
    case('valid-until-zero', 'valid_until', lambda w: w.update(valid_until=0))
    case('valid-until-2^56', 'valid_until', lambda w: w.update(valid_until=2**56))
    case('zero-delivery', 'delivery', lambda w: w['deliveries'].__setitem__(1, 0))
    case('pool-range', 'address range', lambda w: w.update(pool=2**251))
    case('duplicate-nullifier', 'duplicate nullifier',
         lambda w: w['inputs'].__setitem__(1, json.loads(json.dumps(w['inputs'][0]))) or
         w['outputs'][0].update(amount=w['outputs'][0]['amount'] + w['inputs'][0]['amount'] - w['inputs'][1]['amount']))
    # Under a dummy input: input 0's path sets the root, so changing it must change the binding;
    # input 1's path is unchecked and enters nothing public, so changing it must not.
    single = spend(S, 'single', rng)
    single_binding = expected(S, single)[2]
    for k, name, rule in ((0, 'real-path', 'differs'), (1, 'dummy-path', 'same')):
        w = json.loads(json.dumps(single))
        w['inputs'][k]['siblings'][7] = S.random(rng)
        out.append((name, calldata(S, w), None, (rule, single_binding)))
    honest = calldata(S, base)
    out.append(('trailing', [*honest, 0], 'trailing data', None))
    out.append(('short', honest[:-1], 'short data', None))
    if S is Blake:
        bad = list(honest)
        bad[10] += 2**128  # the scope's low half, out of u128 range
        out.append(('digest-range', bad, 'digest range', None))
    return out


def zeros(S):
    """The empty-subtree digests: level 0 is the zero leaf, level `l + 1` is `node(l, z_l, z_l)`."""
    z = [0]
    for level in range(DEPTH):
        z.append(S.node(level, z[-1], z[-1]))
    return z


def zeros_cairo():
    """`zeros.cairo` for the measurement pool: both suites' tables, as match arms."""
    out = ['//! The empty-subtree digests of both suites (`reference.py zeros`): level 0 is the zero leaf,',
           '//! level `l + 1` is `node(l, z_l, z_l)`. Generated; do not edit.', '',
           'pub fn blake_zero(level: u32) -> [u32; 8] {', '    match level {']
    for level, z in enumerate(zeros(Blake)):
        words = ', '.join(f'0x{(z >> (32 * i)) & 0xFFFFFFFF:08x}' for i in range(8))
        out.append(f'        {level} => [{words}],' if level < DEPTH else f'        _ => [{words}],')
    out += ['    }', '}', '', 'pub fn poseidon_zero(level: u32) -> felt252 {', '    match level {']
    for level, z in enumerate(zeros(Poseidon)):
        out.append(f'        {level} => {hex(z)},' if level < DEPTH else f'        _ => {hex(z)},')
    out += ['    }', '}', '']
    return '\n'.join(out)


def main():
    if sys.argv[1] == 'consts':
        for d in Blake.DOMAINS:
            words = ', '.join(f'0x{w:08x}' for w in Blake.h0(d))
            print(f'const {d}: [u32; 8] = [{words}];')
        return
    if sys.argv[1] == 'zeros':
        Path(sys.argv[2]).write_text(zeros_cairo())
        return
    out = Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    for name, S in SUITES.items():
        rng = random.Random(f'direct-statement-{name}')
        valid = []
        for shape in SHAPES:
            w = spend(S, shape, rng)
            valid.append({'name': shape, 'calldata': [hex(x) for x in calldata(S, w)],
                          'expected': [hex(x) for x in expected(S, w)], 'message_tag': hex(S.message_tag)})
        neg = [{'name': n, 'calldata': [hex(x) for x in c], 'reason': r,
                'binding': b and {'rule': b[0], 'honest': hex(b[1])}} for n, c, r, b in negatives(S, rng)]
        (out / f'{name}.json').write_text(json.dumps({'chain': hex(CHAIN), 'valid': valid, 'negative': neg}, indent=1))
        print(name, len(valid), 'valid', len(neg), 'negative', 'calldata felts', [len(v['calldata']) for v in valid])


if __name__ == '__main__':
    main()
