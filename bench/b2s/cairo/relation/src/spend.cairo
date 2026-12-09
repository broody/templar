//! The R0 V6 spend relation over Blake2s notes, run directly in Cairo.
//!
//! Calldata layout (162 felts): pool, delivery0, delivery1, withdrawal recipient, withdrawal
//! amount, intent, valid_until, token, dummy flag, identity flag, identity scope (2 felts), two
//! inputs (sk, rho, amount, position, 32 siblings), and two outputs (receiver, rho, amount).
//! Every 256-bit digest travels as two felts (low u128, then high u128).
//! Returns `[chain, pool, binding]`, where `binding` is the felt252 Poseidon hash of the public
//! statement that Pool V4 recomputes from its spend data.
use core::poseidon::poseidon_hash_span;
use super::blake::{self, Digest};

const DEPTH: u32 = 32;
const TWO: NonZero<u32> = 2;
/// Addresses and asset identifiers must lie below 2^251.
const ADDRESS_BOUND: u256 = 0x800000000000000000000000000000000000000000000000000000000000000;
/// `valid_until` must be nonzero and below 2^56.
const VALID_UNTIL_BOUND: u64 = 0x100000000000000;

pub fn next(ref data: Span<felt252>) -> felt252 {
    match data.pop_front() {
        Some(x) => *x,
        None => core::panic_with_felt252('short data'),
    }
}

fn next_u128(ref data: Span<felt252>) -> u128 {
    next(ref data).try_into().expect('u128 range')
}

fn next_flag(ref data: Span<felt252>) -> bool {
    let x = next(ref data);
    assert(x == 0 || x == 1, 'flag');
    x == 1
}

fn below_2_251(x: felt252) -> bool {
    let v: u256 = x.into();
    v < ADDRESS_BOUND
}

/// Reads one input note and returns `(ak, root, nullifier, amount)`.
/// Marked `#[inline(never)]` so the code appears once for both inputs.
#[inline(never)]
fn input(
    chain: felt252, pool: felt252, token: felt252, ref data: Span<felt252>,
) -> (Digest, Digest, Digest, u128) {
    let sk = blake::read(ref data);
    let rho = blake::read(ref data);
    let amount = next_u128(ref data);
    let position: u32 = next(ref data).try_into().expect('position');
    assert(!blake::is_zero(sk) && !blake::is_zero(rho), 'input encoding');
    let ak = blake::auth(sk);
    let nk = blake::nk(sk);
    let cm = blake::note(chain, pool, token, amount, blake::inner(blake::owner(ak, nk), rho));
    let mut cur = cm;
    let mut bits = position;
    let mut level: u32 = 0;
    while level != DEPTH {
        let sibling = blake::read(ref data);
        let (rest, bit) = DivRem::div_rem(bits, TWO);
        cur = if bit == 0 {
            blake::node(level, cur, sibling)
        } else {
            blake::node(level, sibling, cur)
        };
        bits = rest;
        level += 1;
    }
    (ak, cur, blake::nullifier(nk, cm, position), amount)
}

/// Reads one output note and returns `(commitment, amount)`.
#[inline(never)]
fn output(
    chain: felt252, pool: felt252, token: felt252, ref data: Span<felt252>,
) -> (Digest, u128) {
    let receiver = blake::read(ref data);
    let rho = blake::read(ref data);
    let amount = next_u128(ref data);
    assert(!blake::is_zero(receiver) && !blake::is_zero(rho), 'output encoding');
    (blake::note(chain, pool, token, amount, blake::inner(receiver, rho)), amount)
}

/// Checks every R0 V6 rule over `data` and returns `[chain, pool, binding]`.
pub fn spend(chain: felt252, mut data: Span<felt252>) -> [felt252; 3] {
    let pool = next(ref data);
    let delivery0 = next(ref data);
    let delivery1 = next(ref data);
    let recipient = next(ref data);
    let withdrawal = next_u128(ref data);
    let intent = next(ref data);
    let valid_until: u64 = next(ref data).try_into().expect('valid_until');
    let token = next(ref data);
    let dummy = next_flag(ref data);
    let id_active = next_flag(ref data);
    let scope = blake::read(ref data);
    assert(chain != 0 && pool != 0 && token != 0, 'zero context');
    assert(below_2_251(pool) && below_2_251(token) && below_2_251(recipient), 'address range');
    assert(valid_until != 0 && valid_until < VALID_UNTIL_BOUND, 'valid_until');
    assert(delivery0 != 0 && delivery1 != 0, 'delivery');
    assert((recipient != 0) == (withdrawal != 0), 'withdrawal');
    assert(!id_active || intent != 0, 'identity intent');
    let (ak0, root0, nf0, in0) = input(chain, pool, token, ref data);
    let (_, root1, nf1, in1) = input(chain, pool, token, ref data);
    assert(in0 != 0, 'zero input');
    // Input 1 is either a zero-value dummy with an unchecked path or a real note under `root0`.
    if dummy {
        assert(in1 == 0, 'dummy value');
    } else {
        assert(blake::eq(root0, root1), 'roots differ');
    }
    assert(!blake::eq(nf0, nf1), 'duplicate nullifier');
    let (cm0, out0) = output(chain, pool, token, ref data);
    let (cm1, out1) = output(chain, pool, token, ref data);
    assert(data.is_empty(), 'trailing data');
    // Every amount is below 2^128, so these felt sums cannot wrap.
    let lhs: felt252 = in0.into() + in1.into();
    let rhs: felt252 = out0.into() + out1.into() + withdrawal.into();
    assert(lhs == rhs, 'conservation');
    let identity = if id_active {
        blake::identity(ak0, scope)
    } else {
        blake::zero()
    };
    // The asset is published when value leaves the pool or an intent runs, and hidden otherwise.
    let token_out = if withdrawal != 0 || intent != 0 {
        token
    } else {
        0
    };
    let mut b: Array<felt252> = array![blake::BINDING_TAG, chain, pool, token_out];
    blake::append(root0, ref b);
    blake::append(nf0, ref b);
    blake::append(nf1, ref b);
    blake::append(cm0, ref b);
    b.append(delivery0);
    blake::append(cm1, ref b);
    b.append(delivery1);
    b.append(recipient);
    b.append(withdrawal.into());
    b.append(intent);
    blake::append(identity, ref b);
    b.append(valid_until.into());
    [chain, pool, poseidon_hash_span(b.span())]
}
