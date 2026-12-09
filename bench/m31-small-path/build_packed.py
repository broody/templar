"""Build the packed-calldata candidate of the R0 V6 bridge and statement account.

It starts from a baseline work directory made by
`bench/m31-private-wrapper/client-port/build_bridge_arith.py` with the R6 manifest, copies it, and
replaces two `Serde` impls in the copied `verifier_core`:
- `Blake2sHash`: 2 felts instead of 8, each four 32-bit words as a u128;
- `QM31`: 1 felt instead of 4, four 31-bit slots, each refused unless it is a canonical M31.

Every proof struct derives `Serde` from these leaves, so the whole proof decodes packed with no
other change. The client circuit, its pinned hash and the statement binding are unchanged. The
encoding is the one `pack.py` writes.

    build_packed.py BASE_WORK OUT_WORK [--trim | --bound]

`--trim` also cuts bytecode from functions the OS hashes whole (#8 of the Cairo performance
review): the bridge's checks panic with short strings instead of ByteArrays, and the nine
components absent from the arithmetic profile are built with empty lookup elements instead of
clones of the real ones.

`--bound` does the trim and also shrinks the failure exits: the account calls
`verify_payment_bound`, which returns only `[chain, pool, binding]` and reads the proof's fields
itself, so a failed check no longer pads a whole `Statement` or `CircuitProof`. The standalone
`main` checks claims through the same function.

This is a measurement candidate. It has had no Math Reviewer pass and is never to be deployed.
"""
import hashlib
import re
import json
import shutil
import subprocess
import sys
from pathlib import Path

SCARB = '/home/broody/.asdf/installs/scarb/2.18.0/bin/scarb'

HASH_OLD = '''impl Blake2sHashSerde of Serde<Blake2sHash> {
    fn serialize(self: @Blake2sHash, ref output: Array<felt252>) {
        let [w0, w1, w2, w3, w4, w5, w6, w7] = self.hash.unbox();
        output.append(w0.into());
        output.append(w1.into());
        output.append(w2.into());
        output.append(w3.into());
        output.append(w4.into());
        output.append(w5.into());
        output.append(w6.into());
        output.append(w7.into());
    }

    fn deserialize(ref serialized: Span<felt252>) -> Option<Blake2sHash> {
        let [w0, w1, w2, w3, w4, w5, w6, w7] = (*serialized.multi_pop_front()?).unbox();
        Some(
            Blake2sHash {
                hash: BoxImpl::new(
                    [
                        w0.try_into().unwrap(), w1.try_into().unwrap(), w2.try_into().unwrap(),
                        w3.try_into().unwrap(), w4.try_into().unwrap(), w5.try_into().unwrap(),
                        w6.try_into().unwrap(), w7.try_into().unwrap(),
                    ],
                ),
            },
        )
    }
}
'''

HASH_NEW = '''/// Packed calldata (bench/m31-small-path): two felts, each holding four 32-bit words as a u128
/// with the first word in the low bits. A felt at or above 2^128 is refused.
impl Blake2sHashSerde of Serde<Blake2sHash> {
    fn serialize(self: @Blake2sHash, ref output: Array<felt252>) {
        let [w0, w1, w2, w3, w4, w5, w6, w7] = self.hash.unbox();
        output.append(join_u32x4(w0, w1, w2, w3));
        output.append(join_u32x4(w4, w5, w6, w7));
    }

    fn deserialize(ref serialized: Span<felt252>) -> Option<Blake2sHash> {
        let [lo, hi] = (*serialized.multi_pop_front()?).unbox();
        let (w0, w1, w2, w3) = split_u32x4(lo.try_into()?);
        let (w4, w5, w6, w7) = split_u32x4(hi.try_into()?);
        Some(Blake2sHash { hash: BoxImpl::new([w0, w1, w2, w3, w4, w5, w6, w7]) })
    }
}

const SHIFT_32: NonZero<u128> = 0x100000000;

fn join_u32x4(w0: u32, w1: u32, w2: u32, w3: u32) -> felt252 {
    w0.into() + w1.into() * 0x100000000 + w2.into() * 0x10000000000000000
        + w3.into() * 0x1000000000000000000000000
}

fn split_u32x4(x: u128) -> (u32, u32, u32, u32) {
    let (q, w0) = DivRem::div_rem(x, SHIFT_32);
    let (q, w1) = DivRem::div_rem(q, SHIFT_32);
    let (w3, w2) = DivRem::div_rem(q, SHIFT_32);
    (w0.try_into().unwrap(), w1.try_into().unwrap(), w2.try_into().unwrap(), w3.try_into().unwrap())
}
'''

QM31_OLD = '''pub impl QM31Serde of Serde<QM31> {
    fn serialize(self: @QM31, ref output: Array<felt252>) {
        let [a, b, c, d] = self.to_fixed_array();
        output.append(a.into());
        output.append(b.into());
        output.append(c.into());
        output.append(d.into());
    }

    fn deserialize(ref serialized: Span<felt252>) -> Option<QM31> {
        let a: M31 = Serde::deserialize(ref serialized)?;
        let b: M31 = Serde::deserialize(ref serialized)?;
        let c: M31 = Serde::deserialize(ref serialized)?;
        let d: M31 = Serde::deserialize(ref serialized)?;
        Some(QM31Trait::from_fixed_array([a, b, c, d]))
    }
}
'''

QM31_NEW = '''/// Packed calldata (bench/m31-small-path): one felt holding the four coordinates in 31-bit slots,
/// the first coordinate in the low bits. Each slot must be a canonical M31, and the felt must be
/// below 2^128, so the last slot must be below 2^32 before the M31 check.
pub impl QM31Serde of Serde<QM31> {
    fn serialize(self: @QM31, ref output: Array<felt252>) {
        let [a, b, c, d] = self.to_fixed_array();
        let (a, b, c, d): (felt252, felt252, felt252, felt252) = (a.into(), b.into(), c.into(), d.into());
        output.append(a + b * 0x80000000 + c * 0x4000000000000000 + d * 0x200000000000000000000000);
    }

    fn deserialize(ref serialized: Span<felt252>) -> Option<QM31> {
        let x: u128 = (*serialized.pop_front()?).try_into()?;
        let (q, a) = DivRem::div_rem(x, SHIFT_31);
        let (q, b) = DivRem::div_rem(q, SHIFT_31);
        let (d, c) = DivRem::div_rem(q, SHIFT_31);
        Some(
            QM31Trait::from_fixed_array(
                [canonical_m31(a)?, canonical_m31(b)?, canonical_m31(c)?, canonical_m31(d)?],
            ),
        )
    }
}

const SHIFT_31: NonZero<u128> = 0x80000000;

/// The slot as an M31, or None unless it is below P.
fn canonical_m31(v: u128) -> Option<M31> {
    let v: u32 = v.try_into()?;
    v.try_into()
}
'''


ABSENT = ['triple_xor', 'm_31_to_u_32', 'blake_g_gate', 'verify_bitwise_xor_8', 'verify_bitwise_xor_12',
          'verify_bitwise_xor_4', 'verify_bitwise_xor_7', 'verify_bitwise_xor_9', 'range_check_16']
SIZED = {'triple_xor', 'm_31_to_u_32', 'blake_g_gate'}  # the others' Claim is empty

ABSENT_FN = '''
/// Arithmetic profile only (bench/m31-small-path trim): the absent components are never evaluated
/// (`evaluate_lookup_components` only checks that their log sizes are 0, and the claims check that
/// their claimed sums are 0), so they carry empty lookup elements instead of nine inlined clones of
/// the real ones.
fn absent_lookup_elements() -> CommonLookupElements {
    CommonLookupElements { z: Zero::zero(), alpha: Zero::zero(), alpha_powers: array![] }
}
'''


def absent_old(name):
    claim = f'@components::{name}::Claim {{ log_size: component_log_sizes.{name} }}' if name in SIZED \
        else f'@components::{name}::Claim {{}}'
    return (f'            {name}: components::{name}::NewComponentImpl::new(\n'
            f'                {claim},\n'
            f'                *claimed_sums.{name},\n'
            f'                common_lookup_elements,\n'
            f'            ),\n')


def absent_new(name):
    claim = f'components::{name}::Claim {{ log_size: component_log_sizes.{name} }}' if name in SIZED \
        else f'components::{name}::Claim {{}}'
    return (f'            {name}: components::{name}::Component {{\n'
            f'                claim: {claim},\n'
            f'                claimed_sum: *claimed_sums.{name},\n'
            f'                common_lookup_elements: absent_lookup_elements(),\n'
            f'            }},\n')


def trim(out):
    """Code-layout trim (#8 of the Cairo performance review): less bytecode in functions the OS
    hashes. Behaviour is unchanged: the same checks, with the same messages as short strings."""
    bridge = out / 'bridge/src/lib.cairo'
    text = bridge.read_text()
    body, sep, tests = text.partition('#[cfg(test)]\nmod tests {')
    assert sep, 'bridge tests module'
    n = len(re.findall(r'assert!\((.*), "([^"]{1,31})"\);', body))
    body = re.sub(r'assert!\((.*), "([^"]{1,31})"\);', r"assert(\1, '\2');", body)
    assert 'assert!(' not in body.replace('assert!(\n', 'X'), 'a one-line assert! was not converted'
    bridge.write_text(body + sep + tests)
    air = out / 'vendor/circuit_air/src/circuit_air.cairo'
    assert 'features = ["arithmetic_profile"]' in (out / 'bridge/Scarb.toml').read_text(), 'arithmetic profile only'
    for name in ABSENT:
        replace_once(air, absent_old(name), absent_new(name))
    air.write_text(air.read_text() + ABSENT_FN)
    return {'bridge_asserts_to_short_strings': n, 'absent_components_built_directly': len(ABSENT)}


PROOF_OLD = "    let proof: CircuitProof = Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING');\n"
PROOF_NEW = '''    // The proof's fields in `Serde` order, each refused here, so that a failure returns through
    // this function's three felts instead of padding a whole `CircuitProof`.
    let proof = CircuitProof {
        claim: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
        interaction_pow: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
        interaction_claim: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
        stark_proof: StarkProof {
            commitment_scheme_proof: CommitmentSchemeProof {
                config: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
                commitments: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
                sampled_values: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
                decommitments: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
                queried_values: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
                proof_of_work_nonce: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
                fri_proof: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
            },
        },
        channel_salt: Serde::deserialize(ref proof_data).expect('INVALID_PROOF_ENCODING'),
    };
'''
VERIFY_HEAD = '/// Verifies exactly one encoded client proof and returns the payment statement it proves.\npub fn verify_payment(mut proof_data: Span<felt252>) -> Statement {\n'
VERIFY_TAIL = '    verify_circuit(:proof, :circuit_hash);\n    statement\n}\n'
BOUND_HEAD = '''/// `verify_payment` for the statement account (bench/m31-small-path trim): the same checks, but it
/// returns only `[chain, pool, binding]`, so each failure exit pads three felts instead of a whole
/// `Statement`, and the OS hashes less of this function.
pub fn verify_payment_bound(mut proof_data: Span<felt252>) -> [felt252; 3] {
'''
BOUND_TAIL = '    verify_circuit(:proof, :circuit_hash);\n    [statement.chain, statement.pool, binding(@statement)]\n}\n'
MAIN_NEW = '''/// The full check a pool performs on the decoded statement, for standalone execution, through the
/// account's own `verify_payment_bound`: the claimed fields must give the proved binding. Returns
/// `[chain, pool, token_out, binding]`.
#[executable]
fn main(
    chain: felt252,
    pool: felt252,
    token_out: felt252,
    root: Span<u32>,
    nullifiers: Span<u32>,
    commitments: Span<u32>,
    deliveries: Span<felt252>,
    withdrawal_recipient: felt252,
    withdrawal_amount: u128,
    intent: felt252,
    identity: Span<u32>,
    valid_until: u64,
    proof_data: Span<felt252>,
) -> Array<felt252> {
    let [proved_chain, proved_pool, proved_binding] = verify_payment_bound(proof_data);
    assert(proved_chain == chain && proved_pool == pool, 'context');
    assert(nullifiers.len() == 2 * N_WORDS && commitments.len() == 2 * N_WORDS && deliveries.len() == 2, 'lengths');
    let claimed = Statement {
        chain,
        pool,
        token_out,
        root,
        nullifiers: [nullifiers.slice(0, N_WORDS), nullifiers.slice(N_WORDS, N_WORDS)],
        commitments: [commitments.slice(0, N_WORDS), commitments.slice(N_WORDS, N_WORDS)],
        deliveries: [*deliveries.at(0), *deliveries.at(1)],
        withdrawal_recipient,
        withdrawal_amount,
        intent,
        identity,
        valid_until,
    };
    assert(binding(@claimed) == proved_binding, 'binding');
    array![chain, pool, token_out, proved_binding]
}
'''
ACCOUNT_OLD = '''        assert!(get_caller_address().into() == 0, "OS_ONLY");
        let chain = get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id;
        let statement = verify_payment(proof_data);
        assert!(statement.chain == chain, "chain");
        let binding = binding(@statement);
        let class_hash = get_class_hash_at_syscall(get_contract_address()).unwrap_syscall();
        let payload = array![class_hash.into(), 'TMPZR0_PAYMENT_V6', statement.chain, statement.pool, binding];
'''
ACCOUNT_NEW = '''        assert(get_caller_address().into() == 0, 'OS_ONLY');
        let chain = get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id;
        let [statement_chain, pool, binding] = verify_payment_bound(proof_data);
        assert(statement_chain == chain, 'chain');
        let class_hash = get_class_hash_at_syscall(get_contract_address()).unwrap_syscall();
        let payload = array![class_hash.into(), 'TMPZR0_PAYMENT_V6', statement_chain, pool, binding];
'''


def bound(out):
    """Smaller failure exits: the account calls `verify_payment_bound`, which returns three felts
    and reads the proof's fields itself; `main` checks claims through the same function."""
    bridge = out / 'bridge/src/lib.cairo'
    text = bridge.read_text()
    head, tail = text.index(VERIFY_HEAD), text.index(VERIFY_TAIL)
    original = text[head:tail + len(VERIFY_TAIL)]
    assert original.count(PROOF_OLD) == 1
    copy = original.replace(VERIFY_HEAD, BOUND_HEAD).replace(PROOF_OLD, PROOF_NEW).replace(VERIFY_TAIL, BOUND_TAIL)
    text = text.replace(original, original + '\n' + copy)
    main_head = text.index('/// The full check a pool performs on the decoded statement')
    main_tail = text.index('#[cfg(test)]\nmod tests {')
    text = text[:main_head] + MAIN_NEW + '\n' + text[main_tail:]
    text = text.replace('use stwo_verifier_core::Hash;\n',
                        'use stwo_verifier_core::Hash;\nuse stwo_verifier_core::pcs::verifier::CommitmentSchemeProof;\n'
                        'use stwo_verifier_core::verifier::StarkProof;\n', 1)
    assert text.count('use stwo_verifier_core::fields::qm31::QM31Trait;\n') == 1
    text = text.replace('use stwo_verifier_core::fields::qm31::QM31Trait;\n',
                        'use stwo_verifier_core::fields::qm31::{QM31Serde, QM31Trait};\n')
    bridge.write_text(text)
    account = out / 'account/src/lib.cairo'
    replace_once(account, ACCOUNT_OLD, ACCOUNT_NEW)
    replace_once(account, 'use templar_membership_bridge::{binding, verify_payment};',
                 'use templar_membership_bridge::verify_payment_bound;')
    text = account.read_text().replace('assert!(info.tx_info.tip == 0, "PROVE_ONLY");', "assert(info.tx_info.tip == 0, 'PROVE_ONLY');")
    account.write_text(text.replace('assert!(*bound.max_price_per_unit == 0, "PROVE_ONLY");',
                                    "assert(*bound.max_price_per_unit == 0, 'PROVE_ONLY');"))
    return {'account_calls': 'verify_payment_bound', 'proof_fields_read_in_place': True}


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def replace_once(path, old, new):
    text = path.read_text()
    assert text.count(old) == 1, f'{path}: expected exactly one original impl'
    path.write_text(text.replace(old, new))


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    base, out = Path(args[0]).resolve(), Path(args[1]).resolve()
    assert (base / 'build-record.json').exists(), 'BASE_WORK must come from build_bridge_arith.py'
    assert not out.exists(), 'fresh output directory required'
    shutil.copytree(base, out, ignore=shutil.ignore_patterns('target'))
    core = out / 'vendor/verifier_core/src'
    replace_once(core / 'vcs/blake2s_hasher.cairo', HASH_OLD, HASH_NEW)
    replace_once(core / 'fields/qm31.cairo', QM31_OLD, QM31_NEW)
    trimmed = trim(out) if '--trim' in sys.argv or '--bound' in sys.argv else None
    if '--bound' in sys.argv:
        trimmed = {**trimmed, **bound(out)}
    for args in (['build', '-p', 'templar_membership_bridge'], ['test', '-p', 'templar_membership_bridge']):
        subprocess.run([SCARB, '--manifest-path', str(out / 'Scarb.toml'), *args], check=True)
    subprocess.run([SCARB, '--profile', 'contract', '--manifest-path', str(out / 'Scarb.toml'), 'build', '-p',
                    'templar_membership_account'], check=True)
    casm = json.loads(next((out / 'target/contract').glob('*.compiled_contract_class.json')).read_text())
    sierra = json.loads(next(p for p in (out / 'target/contract').glob('*.contract_class.json')
                             if 'compiled' not in p.name).read_text())
    record = {
        'base': str(base),
        'base_build_record_sha256': sha(base / 'build-record.json'),
        'patched': {f: sha(core / f) for f in ('vcs/blake2s_hasher.cairo', 'fields/qm31.cairo')},
        'trim': trimmed and {**trimmed, 'bridge/src/lib.cairo': sha(out / 'bridge/src/lib.cairo'),
                             'account/src/lib.cairo': sha(out / 'account/src/lib.cairo'),
                             'circuit_air/src/circuit_air.cairo': sha(out / 'vendor/circuit_air/src/circuit_air.cairo')},
        'build_packed_sha256': sha(__file__),
        'account_felts': {'sierra': len(sierra['sierra_program']), 'casm': len(casm['bytecode']), 'casm_limit': 80 * 1024},
    }
    assert record['account_felts']['casm'] <= 80 * 1024, 'account CASM exceeds the sequencer limit 81920'
    (out / 'packed-build-record.json').write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record))


if __name__ == '__main__':
    main()
