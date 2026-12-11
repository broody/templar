"""Reference implementation for Templar's Blake2s R0 spend relation.

Implements the R0 V6 relation directly over RFC 7693 BLAKE2s-256 using Python's
`hashlib`, independently of the Cairo code. Each domain sits in the
personalisation field, while the version (`TMV1`) and tree level sit in the
salt. `auth`, `nk`, `identity`, and `nullifier` run in keyed mode. Values use
fixed-width little-endian encodings: felts and digests take 32 bytes, amounts
take 16 bytes, and positions take 4 bytes. Digests travel in calldata as two
felts, the low u128 half followed by the high u128 half.

Calldata layout (162 felts): pool, delivery0, delivery1, withdrawal recipient,
withdrawal amount, intent, valid_until, token, dummy flag, identity flag,
identity scope (2 felts), two inputs (sk, rho, amount, position, 32 siblings),
and two outputs (receiver, rho, amount). The relation returns
`[chain, pool, binding]`, where `binding` is a felt252 Poseidon hash of the
public statement.

Usage:
    reference.py consts                       print the Blake2s initial chaining states
    reference.py zeros [OUT_FILE]             generate the 33 empty-subtree digests as Cairo
    reference.py statement-vectors [OUT_FILE] generate R0Statement test vectors as Cairo
    reference.py vectors OUT_FILE             write the valid and negative test vectors as JSON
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
IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
SALT = b'TMV1'
SHAPES = ['transfer', 'single', 'one-out', 'partial', 'full', 'invoke', 'shadow', 'nft']


def short(s):
    return int.from_bytes(s.encode(), 'big')


class Blake:
    """RFC 7693 BLAKE2s-256 note-hash suite."""

    binding_tag = short('TMR0_BIND_B2S')
    message_tag = short('TMPZR0_DIRECT_B2S')
    DOMAINS = {
        'AUTH': b'TMPLAUTH',
        'NK': b'TMPLNK__',
        'OWNER': b'TMPLOWNR',
        'IDENTITY': b'TMPLIDNT',
        'INNER': b'TMPLINNR',
        'NOTE': b'TMPLNOTE',
        'NODE': b'TMPLNODE',
        'NF': b'TMPLNF__',
    }
    KEYED = {'AUTH', 'NK', 'IDENTITY', 'NF'}

    @staticmethod
    def b(x, n=32):
        return x.to_bytes(n, 'little')

    @classmethod
    def h(cls, domain, msg=b'', key=b'', level=0):
        d = hashlib.blake2s(
            msg,
            digest_size=32,
            key=key,
            salt=SALT + level.to_bytes(4, 'little'),
            person=cls.DOMAINS[domain],
        ).digest()
        return int.from_bytes(d, 'little')

    @classmethod
    def h0(cls, domain):
        """Return IV XOR the parameter block for `domain`."""
        kk = 32 if domain in cls.KEYED else 0
        p = bytes([32, kk, 1, 1]) + bytes(12) + SALT + bytes(4) + cls.DOMAINS[domain]
        words = [int.from_bytes(p[4 * i:4 * i + 4], 'little') for i in range(8)]
        return [iv ^ w for iv, w in zip(IV, words)]

    @classmethod
    def auth(cls, sk):
        return cls.h('AUTH', key=cls.b(sk))

    @classmethod
    def nk(cls, sk):
        return cls.h('NK', key=cls.b(sk))

    @classmethod
    def owner(cls, ak, nk):
        return cls.h('OWNER', cls.b(ak) + cls.b(nk))

    @classmethod
    def identity(cls, ak, scope):
        return cls.h('IDENTITY', cls.b(scope), key=cls.b(ak))

    @classmethod
    def inner(cls, receiver, rho):
        return cls.h('INNER', cls.b(receiver) + cls.b(rho))

    @classmethod
    def note(cls, chain, pool, token, amount, inner):
        msg = cls.b(chain) + cls.b(pool) + cls.b(token) + cls.b(amount, 16) + cls.b(inner)
        return cls.h('NOTE', msg)

    @classmethod
    def node(cls, level, left, right):
        return cls.h('NODE', cls.b(left) + cls.b(right), level=level)

    @classmethod
    def nullifier(cls, nk, cm, pos):
        return cls.h('NF', cls.b(cm) + cls.b(pos, 4), key=cls.b(nk))

    @staticmethod
    def encode(d):
        return [d & (2**128 - 1), d >> 128]

    @staticmethod
    def random(rng):
        v = 0
        while v == 0:
            v = rng.getrandbits(256)
        return v


class PolicyBlake(Blake):
    """Draft P1 hash primitives. These do not implement or validate the P1 relation."""

    DOMAINS = {
        **Blake.DOMAINS,
        'PNK': b'TMPLPNK_',
        'PRECV': b'TMPLPRCV',
        'POLICY': b'TMPLPOLI',
        'OUTCOME': b'TMPLOUTC',
        'OREST': b'TMPLORES',
        'POLICY_ID': b'TMPLPLID',
    }
    KEYED = Blake.KEYED | {'PNK'}

    @classmethod
    def pnk(cls, cap):
        return cls.h('PNK', key=cls.b(cap))

    @classmethod
    def precv(cls, pnk, policy):
        return cls.h('PRECV', cls.b(pnk) + cls.b(policy))

    @classmethod
    def orest(cls, o1, o2, o3):
        return cls.h('OREST', cls.b(o1) + cls.b(o2) + cls.b(o3))

    @classmethod
    def policy(cls, controller, controller_class, handle, deadline, salt, o0, orest):
        msg = (b'\x01\x01' + cls.b(controller) + cls.b(controller_class)
               + cls.b(handle) + cls.b(deadline, 8) + cls.b(salt) + cls.b(o0) + cls.b(orest))
        return cls.h('POLICY', msg)

    @classmethod
    def outcome(cls, kind, not_before, outputs, recipient, amount):
        if len(outputs) != 2:
            raise ValueError('an outcome must have two output slots')
        msg = cls.b(kind, 1) + cls.b(not_before, 8)
        for active, receiver, rho, value, delivery in outputs:
            msg += (cls.b(active, 1) + cls.b(receiver) + cls.b(rho)
                    + cls.b(value, 16) + cls.b(delivery))
        msg += cls.b(recipient) + cls.b(amount, 16)
        return cls.h('OUTCOME', msg)

    @classmethod
    def policy_id(cls, chain, pool, token, amount, policy):
        msg = cls.b(chain) + cls.b(pool) + cls.b(token) + cls.b(amount, 16) + cls.b(policy)
        return cls.h('POLICY_ID', msg)


def policy_witness(shape, rng):
    """Build a reproducible P1 witness for a policy outcome shape."""
    digest = lambda: PolicyBlake.random(rng)
    out = lambda amount: (1, digest(), digest(), amount, rng.randrange(1, P))
    zero = (0, 0, 0, 0, 0)
    index, kind, before, x, recipient, withdrawal = 1, 1, 7, 0, 0, 0
    amount = 100
    if shape == 'refund':
        index, before, outputs = 0, 0, [out(amount), zero]
    elif shape == 'fixed':
        outputs = [out(40), out(60)]
    elif shape == 'withdrawal':
        recipient, withdrawal, outputs = 123, amount, [zero, zero]
    elif shape == 'partial':
        recipient, withdrawal, outputs = 123, 40, [out(60), zero]
    elif shape in ('split', 'split-all'):
        index, kind, x = 2, 2, 40 if shape == 'split' else amount
        outputs = [out(0), out(0)]
    elif shape == 'slot3':
        index, outputs = 3, [out(amount), zero]
    elif shape == 'boundary':
        amount = 2**128 - 1
        index, outputs = 3, [out(amount), zero]
    else:
        raise ValueError('unknown policy shape')
    witness = {
        'chain': CHAIN, 'pool': 99, 'token': 88, 'controller': 77, 'class': 66,
        'handle': 55, 'deadline': 1000, 'index': index, 'kind': kind,
        'not_before': before, 'x': x, 'data': 44, 'recipient': recipient,
        'withdrawal': withdrawal, 'cap': digest(), 'rho': digest(), 'amount': amount,
        'position': rng.randrange(2**32), 'salt': digest(),
        'slots': [digest() for _ in range(4)], 'rest': digest(), 'outputs': outputs,
        'siblings': [digest() for _ in range(32)],
    }
    if shape == 'boundary':
        witness.update(chain=P - 4, pool=2**251 - 1, token=2**251 - 2, controller=2**251 - 3,
                       **{'class': P - 1}, handle=P - 2, data=P - 3,
                       deadline=2**64 - 1, not_before=2**64 - 1, position=2**32 - 1)
    return witness


def policy_calldata(w):
    enc = Blake.encode
    result = [w[k] for k in ('pool', 'token', 'controller', 'class', 'handle', 'deadline',
                              'index', 'kind', 'not_before', 'x', 'data', 'recipient', 'withdrawal')]
    result += [*enc(w['cap']), *enc(w['rho']), w['amount'], w['position'], *enc(w['salt'])]
    for slot in w['slots']:
        result += enc(slot)
    result += enc(w['rest'])
    for active, receiver, rho, amount, delivery in w['outputs']:
        result += [active, *enc(receiver), *enc(rho), amount, delivery]
    for sibling in w['siblings']:
        result += enc(sibling)
    return result


def policy_statement_vectors_cairo():
    witness = policy_witness('refund', random.Random(0x5031))
    data = policy_calldata(witness)
    binding = policy_expected(witness)[2]
    values = '\n'.join(f'        {value},' for value in data)
    return (f'//! Generated P1 statement vector.\n'
            f'pub const CHAIN: felt252 = {witness["chain"]};\n'
            f'pub const POOL: felt252 = {witness["pool"]};\n'
            f'pub const BINDING: felt252 = {binding};\n'
            f'pub fn calldata() -> Array<felt252> {{\n    array![\n{values}\n    ]\n}}\n')


def policy_expected(w):
    """Validate a P1 witness and independently compute the bound public statement."""
    b = PolicyBlake
    chain, pool, token = w['chain'], w['pool'], w['token']
    if not (0 < chain < P and 0 < pool < 2**251 and 0 < token < 2**251):
        raise ValueError('context')
    if not all(0 <= w[k] < 2**251 for k in ('controller', 'recipient')):
        raise ValueError('address')
    if not all(0 <= w[k] < P for k in ('class', 'handle', 'data')):
        raise ValueError('felt')
    if not all(0 <= w[k] < 2**64 for k in ('deadline', 'not_before')):
        raise ValueError('block')
    if not (0 < w['cap'] < 2**256 and 0 < w['rho'] < 2**256 and 0 < w['amount'] < 2**128):
        raise ValueError('input')
    if not (0 <= w['position'] < 2**32 and len(w['siblings']) == 32):
        raise ValueError('path')
    if not all(0 <= d < 2**256 for d in [w['salt'], w['rest'], *w['slots'], *w['siblings']]):
        raise ValueError('digest')
    index, kind, x = w['index'], w['kind'], w['x']
    if index not in range(4) or kind not in (1, 2) or not 0 <= x < 2**128:
        raise ValueError('selection')
    if not 0 <= w['withdrawal'] < 2**128 or bool(w['recipient']) != bool(w['withdrawal']):
        raise ValueError('withdrawal')
    if len(w['outputs']) != 2:
        raise ValueError('outputs')
    for active, receiver, rho, amount, delivery in w['outputs']:
        if active not in (0, 1) or not (0 <= receiver < 2**256 and 0 <= rho < 2**256):
            raise ValueError('output')
        if not (0 <= amount < 2**128 and 0 <= delivery < P):
            raise ValueError('output')
        if active:
            if not receiver or not rho or not delivery or (amount == 0) != (kind == 2):
                raise ValueError('active output')
        elif receiver or rho or amount or delivery:
            raise ValueError('inactive output')
    o0, o1 = w['outputs']
    if index == 0 and (kind != 1 or w['not_before'] != 0 or not o0[0] or w['withdrawal']):
        raise ValueError('refund')
    if kind == 2:
        if not o0[0] or not o1[0] or w['withdrawal'] or not 0 < x <= w['amount']:
            raise ValueError('split')
        amounts = [x, w['amount'] - x]
    else:
        if x or not (o0[0] or o1[0] or w['withdrawal']):
            raise ValueError('fixed')
        if o0[3] + o1[3] + w['withdrawal'] != w['amount']:
            raise ValueError('conservation')
        amounts = [o0[3], o1[3]]
    chosen = b.outcome(kind, w['not_before'], w['outputs'], w['recipient'], w['withdrawal'])
    slots = list(w['slots'])
    slots[index] = chosen
    rest = w['rest'] if index == 0 else b.orest(*slots[1:])
    policy = b.policy(w['controller'], w['class'], w['handle'], w['deadline'], w['salt'], slots[0], rest)
    pnk = b.pnk(w['cap'])
    cm = b.note(chain, pool, token, w['amount'], b.inner(b.precv(pnk, policy), w['rho']))
    root = climb(cm, w['position'], w['siblings'])
    nf = b.nullifier(pnk, cm, w['position'])
    if not nf:
        raise ValueError('zero nullifier')
    pid = b.policy_id(chain, pool, token, w['amount'], policy)
    cms, deliveries = [], []
    for j, (active, receiver, rho, _, delivery) in enumerate(w['outputs']):
        publish = bool(active) and (kind != 2 or amounts[j] != 0)
        cms.append(b.note(chain, pool, token, amounts[j], b.inner(receiver, rho)) if publish else 0)
        deliveries.append(delivery if publish else 0)
        if bool(cms[-1]) != bool(deliveries[-1]):
            raise ValueError('commitment and delivery')
    enc = b.encode
    binding = [short('TMP1_BIND_B2S'), chain, pool, token, *enc(root), *enc(nf),
               *enc(cms[0]), *enc(cms[1]), *deliveries, w['recipient'], w['withdrawal'],
               w['controller'], w['class'], w['handle'], *enc(pid), w['deadline'],
               w['not_before'], index, kind, x, w['data']]
    return [chain, pool, rp.poseidon_hash_span(binding)]


def sparse_paths(leaves, rng):
    """Build Merkle siblings for `leaves` [(position, leaf)] in one sparse depth-32 tree."""
    known = dict(leaves)
    index = [p for p, _ in leaves]
    siblings = [[] for _ in leaves]
    for level in range(DEPTH):
        for i, idx in enumerate(index):
            if idx ^ 1 not in known:
                known[idx ^ 1] = Blake.random(rng)
            siblings[i].append(known[idx ^ 1])
        parents = {}
        for idx in index:
            parent = idx >> 1
            if parent not in parents:
                parents[parent] = Blake.node(level, known[parent << 1], known[(parent << 1) | 1])
        known = parents
        index = [idx >> 1 for idx in index]
    return known[index[0]], siblings


def climb(leaf, position, siblings):
    cur = leaf
    for level, sib in enumerate(siblings):
        cur = Blake.node(level, cur, sib) if (position >> level) & 1 == 0 else Blake.node(level, sib, cur)
    return cur


def spend(shape, rng):
    """Generate a valid spend witness and public fields for `shape`."""
    token = 1 if shape == 'nft' else rng.randrange(1, 2**251)
    pool = rng.randrange(1, 2**251)
    amounts = {'nft': [1, 0]}.get(shape, [rng.randrange(1, 2**100), rng.randrange(1, 2**100)])
    dummy = shape in ('single', 'nft')
    if dummy:
        amounts[1] = 0
    total = sum(amounts)
    withdrawal, recipient, intent = 0, 0, 0
    if shape in ('transfer', 'single'):
        outs = [total - total // 3, total // 3]
    elif shape == 'one-out':
        outs = [total, 0]
    elif shape == 'nft':
        outs = [1, 0]
    elif shape == 'full':
        outs, withdrawal = [0, 0], total
    elif shape == 'collect-invoke':
        outs = [total - total // 3, total // 3]
    else:  # partial, invoke, shadow: change, a dummy output, and a withdrawal
        withdrawal = total // 4
        outs = [total - withdrawal, 0]
    if withdrawal:
        recipient = rng.randrange(1, 2**251)
    if shape in ('invoke', 'shadow', 'collect-invoke'):
        intent = rng.randrange(1, P)
    identity = shape == 'shadow'
    inputs = []
    for k in range(2):
        sk, rho = Blake.random(rng), Blake.random(rng)
        cm = Blake.note(CHAIN, pool, token, amounts[k], Blake.inner(Blake.owner(Blake.auth(sk), Blake.nk(sk)), rho))
        inputs.append({'sk': sk, 'rho': rho, 'amount': amounts[k], 'position': rng.randrange(2**32), 'cm': cm})
    while inputs[1]['position'] == inputs[0]['position']:
        inputs[1]['position'] = rng.randrange(2**32)
    if dummy:
        _, (path0,) = sparse_paths([(inputs[0]['position'], inputs[0]['cm'])], rng)
        _, (path1,) = sparse_paths([(inputs[1]['position'], inputs[1]['cm'])], rng)
    else:
        _, (path0, path1) = sparse_paths([(i['position'], i['cm']) for i in inputs], rng)
    inputs[0]['siblings'], inputs[1]['siblings'] = path0, path1
    outputs = [{'receiver': Blake.random(rng), 'rho': Blake.random(rng), 'amount': a} for a in outs]
    return {
        'shape': shape,
        'chain': CHAIN,
        'pool': pool,
        'deliveries': [rng.randrange(1, P), rng.randrange(1, P)],
        'recipient': recipient,
        'withdrawal': withdrawal,
        'intent': intent,
        'valid_until': rng.randrange(1, 2**56),
        'token': token,
        'dummy': dummy,
        'identity': identity,
        'scope': Blake.random(rng),
        'inputs': inputs,
        'outputs': outputs,
    }


def calldata(w):
    enc = Blake.encode
    data = [
        w['pool'], *w['deliveries'], w['recipient'], w['withdrawal'], w['intent'], w['valid_until'],
        w['token'], int(w['dummy']), int(w['identity']), *enc(w['scope']),
    ]
    for i in w['inputs']:
        data += [*enc(i['sk']), *enc(i['rho']), i['amount'], i['position']]
        for s in i['siblings']:
            data += enc(s)
    for o in w['outputs']:
        data += [*enc(o['receiver']), *enc(o['rho']), o['amount']]
    return data


def expected(w):
    """Compute `[chain, pool, binding]` independently of the Cairo code."""
    chain = w.get('chain', CHAIN)
    roots, nfs = [], []
    for i in w['inputs']:
        nk = Blake.nk(i['sk'])
        cm = Blake.note(chain, w['pool'], w['token'], i['amount'], Blake.inner(Blake.owner(Blake.auth(i['sk']), nk), i['rho']))
        roots.append(climb(cm, i['position'], i['siblings']))
        nfs.append(Blake.nullifier(nk, cm, i['position']))
    if not w['dummy']:
        assert roots[0] == roots[1]
    cms = [Blake.note(chain, w['pool'], w['token'], o['amount'], Blake.inner(o['receiver'], o['rho'])) for o in w['outputs']]
    identity = Blake.identity(Blake.auth(w['inputs'][0]['sk']), w['scope']) if w['identity'] else 0
    token_out = w['token'] if w['withdrawal'] or w['intent'] else 0
    enc = Blake.encode
    b = [
        Blake.binding_tag, chain, w['pool'], token_out,
        *enc(roots[0]), *enc(nfs[0]), *enc(nfs[1]),
        *enc(cms[0]), w['deliveries'][0], *enc(cms[1]), w['deliveries'][1],
        w['recipient'], w['withdrawal'], w['intent'], *enc(identity), w['valid_until'],
    ]
    return [chain, w['pool'], rp.poseidon_hash_span(b)]


def negatives(rng):
    """Return `(name, chain, calldata, expected_reason, binding_rule)` for every negative case.

    Cases with a reason must panic with that quoted reason. Cases with `reason=None`
    must succeed and compare their binding against the given honest binding.
    """
    out = []
    base = spend('transfer', rng)

    def clone(w):
        return json.loads(json.dumps(w))

    def case(name, reason, mutate, shape='transfer', chain=CHAIN):
        w = clone(spend(shape, rng) if shape != 'transfer' else base)
        mutate(w)
        out.append((name, chain, calldata(w), reason, None))

    # Every negative case from the prototype.
    case('conservation', 'conservation', lambda w: w['outputs'][0].update(amount=w['outputs'][0]['amount'] + 1))
    case('roots-differ', 'roots differ', lambda w: w['inputs'][1]['siblings'].__setitem__(5, Blake.random(rng)))
    case(
        'dummy-value',
        'dummy value',
        lambda w: (
            w['inputs'][1].update(amount=1),
            w['outputs'][0].update(amount=w['outputs'][0]['amount'] + 1),
        ),
        shape='single',
    )
    case('zero-input', 'zero input', lambda w: w['inputs'][0].update(amount=0), shape='single')
    case(
        'identity-no-intent',
        'identity intent',
        lambda w: w.update(
            intent=0,
            withdrawal=0,
            recipient=0,
            outputs=[
                {**w['outputs'][0], 'amount': w['outputs'][0]['amount'] + w['withdrawal']},
                w['outputs'][1],
            ],
        ),
        shape='shadow',
    )
    case('recipient-only', 'withdrawal', lambda w: w.update(recipient=5))
    case('valid-until-zero', 'valid_until', lambda w: w.update(valid_until=0))
    case('valid-until-2^56', 'valid_until', lambda w: w.update(valid_until=2**56))
    case('zero-delivery', 'delivery', lambda w: w['deliveries'].__setitem__(1, 0))
    case('pool-range', 'address range', lambda w: w.update(pool=2**251))
    case(
        'duplicate-nullifier',
        'duplicate nullifier',
        lambda w: w['inputs'].__setitem__(1, clone(w['inputs'][0]))
        or w['outputs'][0].update(amount=w['outputs'][0]['amount'] + w['inputs'][0]['amount'] - w['inputs'][1]['amount']),
    )

    # Under a dummy input, input 0's path sets the root so changing it changes the binding.
    # Input 1's path is unchecked and enters nothing public, so changing it leaves the binding equal.
    single = spend('single', rng)
    single_binding = expected(single)[2]
    for k, name, rule in ((0, 'real-path', 'differs'), (1, 'dummy-path', 'same')):
        w = clone(single)
        w['inputs'][k]['siblings'][7] = Blake.random(rng)
        out.append((name, CHAIN, calldata(w), None, (rule, single_binding)))

    honest = calldata(base)
    out.append(('trailing', CHAIN, [*honest, 0], 'trailing data', None))
    out.append(('short', CHAIN, honest[:-1], 'short data', None))

    bad_lo = list(honest)
    bad_lo[10] += 2**128  # scope low half, out of u128 range
    out.append(('digest-range', CHAIN, bad_lo, 'digest range', None))

    # Extra coverage for the remaining guards in spend.cairo.
    bad_hi = list(honest)
    bad_hi[11] += 2**128  # scope high half, out of u128 range
    out.append(('digest-range-high', CHAIN, bad_hi, 'digest range', None))

    case('withdrawal-only', 'withdrawal', lambda w: w.update(recipient=0), shape='partial')
    case('zero-chain', 'zero context', lambda w: None, chain=0)
    case('zero-pool', 'zero context', lambda w: w.update(pool=0))
    case('zero-token', 'zero context', lambda w: w.update(token=0))
    case('token-range', 'address range', lambda w: w.update(token=2**251))
    case('recipient-range', 'address range', lambda w: w.update(recipient=2**251), shape='partial')

    bad_flag = list(honest)
    bad_flag[8] = 2  # dummy flag neither 0 nor 1
    out.append(('bad-flag', CHAIN, bad_flag, 'flag', None))

    case('zero-sk', 'input encoding', lambda w: w['inputs'][0].update(sk=0))
    case('zero-rho-in', 'input encoding', lambda w: w['inputs'][0].update(rho=0))
    case('zero-receiver', 'output encoding', lambda w: w['outputs'][0].update(receiver=0))
    case('zero-rho-out', 'output encoding', lambda w: w['outputs'][0].update(rho=0))
    case('position-range', 'position', lambda w: w['inputs'][0].update(position=2**32))

    bad_amt = list(honest)
    bad_amt[4] = 2**128  # withdrawal amount out of u128 range
    out.append(('u128-range', CHAIN, bad_amt, 'u128 range', None))

    # Math-review additions: remaining guard paths.
    case('zero-delivery0', 'delivery', lambda w: w['deliveries'].__setitem__(0, 0))

    bad_id_flag = list(honest)
    bad_id_flag[9] = 2  # identity flag neither 0 nor 1
    out.append(('bad-identity-flag', CHAIN, bad_id_flag, 'flag', None))

    case('conservation-burn', 'conservation', lambda w: w['outputs'][0].update(amount=w['outputs'][0]['amount'] - 1))
    case('valid-until-2^64', 'valid_until', lambda w: w.update(valid_until=2**64))
    case('input1-amount-range', 'u128 range', lambda w: w['inputs'][1].update(amount=2**128))
    case('input1-position-range', 'position', lambda w: w['inputs'][1].update(position=2**32))

    bad_sib = list(honest)
    bad_sib[18] = 2**128  # input 0 level-0 Merkle sibling low half at 2^128
    out.append(('sibling-digest-range', CHAIN, bad_sib, 'digest range', None))

    return out


def zeros():
    """Return the 33 empty-subtree digests.

    Level 0 is the zero leaf, and level `l + 1` is `node(l, z_l, z_l)`.
    """
    z = [0]
    for level in range(DEPTH):
        z.append(Blake.node(level, z[-1], z[-1]))
    return z


def zeros_cairo():
    """Format the 33 empty-subtree digests as Cairo code for Pool V4."""
    out = [
        '//! The 33 Blake2s empty-subtree digests generated by `reference.py zeros`.',
        '//! Level 0 is the zero leaf, and level `l + 1` is `blake::node(l, z_l, z_l)`.',
        '',
        'pub fn blake_zero(level: u32) -> [u32; 8] {',
        '    match level {',
    ]
    for level, z in enumerate(zeros()):
        words = ', '.join(f'0x{(z >> (32 * i)) & 0xFFFFFFFF:08x}' for i in range(8))
        arm = f'        {level} => [{words}],' if level < DEPTH else f'        _ => [{words}],'
        out.append(arm)
    out += ['    }', '}', '']
    return '\n'.join(out)


def statement_vectors_cairo():
    """Format transfer, shadow, and bad-conservation vectors as Cairo for R0Statement tests."""
    valid, neg = generate_vectors()
    by_name = {v['name']: v for v in valid}
    bad = next(n for n in neg if n['name'] == 'conservation')

    def fmt_array(vals):
        return ', '.join(hex(x) for x in vals)

    tr = by_name['transfer']
    sh = by_name['shadow']
    lines = [
        '//! Statement account test vectors generated by `reference.py statement-vectors`.',
        '//! Do not edit by hand.',
        '',
        "pub const CHAIN: felt252 = 'SN_SEPOLIA';",
        f"pub const POOL_TRANSFER: felt252 = {hex(tr['expected'][1])};",
        f"pub const BINDING_TRANSFER: felt252 = {hex(tr['expected'][2])};",
        f"pub const POOL_SHADOW: felt252 = {hex(sh['expected'][1])};",
        f"pub const BINDING_SHADOW: felt252 = {hex(sh['expected'][2])};",
        '',
        'pub fn transfer_calldata() -> Array<felt252> {',
        f"    array![{fmt_array(tr['calldata'])}]",
        '}',
        '',
        'pub fn shadow_calldata() -> Array<felt252> {',
        f"    array![{fmt_array(sh['calldata'])}]",
        '}',
        '',
        'pub fn bad_conservation_calldata() -> Array<felt252> {',
        f"    array![{fmt_array(bad['calldata'])}]",
        '}',
        '',
    ]
    return '\n'.join(lines)


def generate_vectors(seed='b2s-r0'):
    """Generate all valid and negative test vectors in memory."""
    rng = random.Random(seed)
    valid = []
    for shape in [*SHAPES, 'collect-invoke']:
        w = spend(shape, rng)
        if shape == 'collect-invoke':
            w['valid_until'] = 1
        valid.append({
            'name': shape,
            'chain': CHAIN,
            'calldata': calldata(w),
            'expected': expected(w),
        })
    # Boundary values: max addresses (< 2^251), max valid_until (< 2^56), and u128-overflowing sum.
    b = spend('partial', rng)
    b['pool'] = 2**251 - 1
    b['token'] = 2**251 - 1
    b['recipient'] = 2**251 - 1
    b['valid_until'] = 2**56 - 1
    max_u128 = 2**128 - 1
    b['inputs'][0]['amount'] = max_u128
    b['inputs'][1]['amount'] = max_u128
    b['outputs'][0]['amount'] = max_u128
    b['outputs'][1]['amount'] = max_u128 - 1
    b['withdrawal'] = 1
    for i in b['inputs']:
        nk = Blake.nk(i['sk'])
        i['cm'] = Blake.note(CHAIN, b['pool'], b['token'], i['amount'], Blake.inner(Blake.owner(Blake.auth(i['sk']), nk), i['rho']))
    _, (path0, path1) = sparse_paths([(i['position'], i['cm']) for i in b['inputs']], rng)
    b['inputs'][0]['siblings'], b['inputs'][1]['siblings'] = path0, path1
    valid.append({
        'name': 'boundary',
        'chain': CHAIN,
        'calldata': calldata(b),
        'expected': expected(b),
    })
    neg = []
    for name, chain, data, reason, binding in negatives(rng):
        neg.append({
            'name': name,
            'chain': chain,
            'calldata': data,
            'reason': reason,
            'binding': binding,
        })
    return valid, neg


def main():
    if len(sys.argv) < 2:
        raise SystemExit(
            'usage: reference.py consts | zeros [OUT_FILE] | statement-vectors [OUT_FILE] | vectors OUT_FILE'
        )
    cmd = sys.argv[1]
    if cmd == 'consts':
        for d in Blake.DOMAINS:
            words = ', '.join(f'0x{w:08x}' for w in Blake.h0(d))
            print(f'const {d}: [u32; 8] = [{words}];')
        return
    if cmd == 'zeros':
        text = zeros_cairo()
        if len(sys.argv) >= 3:
            Path(sys.argv[2]).write_text(text)
        else:
            print(text, end='')
        return
    if cmd == 'statement-vectors':
        text = statement_vectors_cairo()
        if len(sys.argv) >= 3:
            Path(sys.argv[2]).write_text(text)
        else:
            print(text, end='')
        return
    if cmd == 'vectors':
        valid, neg = generate_vectors()
        payload = {
            'chain': hex(CHAIN),
            'message_tag': hex(Blake.message_tag),
            'valid': [
                {
                    'name': v['name'],
                    'chain': hex(v['chain']),
                    'calldata': [hex(x) for x in v['calldata']],
                    'expected': [hex(x) for x in v['expected']],
                }
                for v in valid
            ],
            'negative': [
                {
                    'name': n['name'],
                    'chain': hex(n['chain']),
                    'calldata': [hex(x) for x in n['calldata']],
                    'reason': n['reason'],
                    'binding': n['binding'] and {'rule': n['binding'][0], 'honest': hex(n['binding'][1])},
                }
                for n in neg
            ],
        }
        Path(sys.argv[2]).write_text(json.dumps(payload, indent=1) + '\n')
        print('blake', len(valid), 'valid', len(neg), 'negative')
        return
    raise SystemExit(f'unknown command: {cmd}')


if __name__ == '__main__':
    main()
