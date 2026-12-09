//! The R0 spend relation (R0 V6's rules, `client-port/src/payment6.rs` with the bridge's checks),
//! run directly in Cairo over a note-hash suite. Measurement prototype: unreviewed.
//!
//! Calldata: pool, delivery₀, delivery₁, withdrawal recipient, withdrawal amount, intent,
//! valid_until, token, dummy flag, identity flag, identity scope, two inputs (sk, rho, amount,
//! position, 32 siblings), two outputs (receiver, rho, amount). Digests use the suite's encoding.
//! Returns `[chain, pool, binding]`, `binding` being a felt252 Poseidon hash of the public statement
//! that the pool recomputes from its spend data.
use core::poseidon::poseidon_hash_span;

/// A note-hash suite: how digests are read and hashed.
pub trait Suite<D> {
    fn read(ref data: Span<felt252>) -> D;
    fn is_zero(d: D) -> bool;
    fn eq(a: D, b: D) -> bool;
    fn zero() -> D;
    fn auth(sk: D) -> D;
    fn nk(sk: D) -> D;
    fn owner(ak: D, nk: D) -> D;
    fn identity(ak: D, scope: D) -> D;
    fn inner(receiver: D, rho: D) -> D;
    fn note(chain: felt252, pool: felt252, token: felt252, amount: u128, inner: D) -> D;
    fn node(level: u32, left: D, right: D) -> D;
    fn nullifier(nk: D, cm: D, position: u32) -> D;
    fn append(d: D, ref out: Array<felt252>);
    fn binding_tag() -> felt252;
}

const DEPTH: u32 = 32;
const TWO: NonZero<u32> = 2;
/// Addresses and asset identifiers are below 2^251.
const ADDRESS_BOUND: u256 = 0x800000000000000000000000000000000000000000000000000000000000000;
/// `valid_until` is nonzero and below 2^56.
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

/// Reads one input and returns `(ak, root, nullifier, amount)`. Called for both inputs, so its
/// code appears once.
#[inline(never)]
fn input<D, impl S: Suite<D>, +Drop<D>, +Copy<D>>(
    chain: felt252, pool: felt252, token: felt252, ref data: Span<felt252>,
) -> (D, D, D, u128) {
    let sk = S::read(ref data);
    let rho = S::read(ref data);
    let amount = next_u128(ref data);
    let position: u32 = next(ref data).try_into().expect('position');
    assert(!S::is_zero(sk) && !S::is_zero(rho), 'input encoding');
    let ak = S::auth(sk);
    let nk = S::nk(sk);
    let cm = S::note(chain, pool, token, amount, S::inner(S::owner(ak, nk), rho));
    let mut cur = cm;
    let mut bits = position;
    let mut level: u32 = 0;
    while level != DEPTH {
        let sibling = S::read(ref data);
        let (rest, bit) = DivRem::div_rem(bits, TWO);
        cur = if bit == 0 {
            S::node(level, cur, sibling)
        } else {
            S::node(level, sibling, cur)
        };
        bits = rest;
        level += 1;
    }
    (ak, cur, S::nullifier(nk, cm, position), amount)
}

/// Reads one output and returns `(commitment, amount)`.
#[inline(never)]
fn output<D, impl S: Suite<D>, +Drop<D>, +Copy<D>>(
    chain: felt252, pool: felt252, token: felt252, ref data: Span<felt252>,
) -> (D, u128) {
    let receiver = S::read(ref data);
    let rho = S::read(ref data);
    let amount = next_u128(ref data);
    assert(!S::is_zero(receiver) && !S::is_zero(rho), 'output encoding');
    (S::note(chain, pool, token, amount, S::inner(receiver, rho)), amount)
}

pub fn spend<D, impl S: Suite<D>, +Drop<D>, +Copy<D>>(
    chain: felt252, mut data: Span<felt252>,
) -> [felt252; 3] {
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
    let scope = S::read(ref data);
    assert(chain != 0 && pool != 0 && token != 0, 'zero context');
    assert(below_2_251(pool) && below_2_251(token) && below_2_251(recipient), 'address range');
    assert(valid_until != 0 && valid_until < VALID_UNTIL_BOUND, 'valid_until');
    assert(delivery0 != 0 && delivery1 != 0, 'delivery');
    assert((recipient != 0) == (withdrawal != 0), 'withdrawal');
    assert(!id_active || intent != 0, 'identity intent');
    let (ak0, root0, nf0, in0) = input::<D, S>(chain, pool, token, ref data);
    let (_, root1, nf1, in1) = input::<D, S>(chain, pool, token, ref data);
    assert(in0 != 0, 'zero input');
    // Input 1 is a dummy (its path unchecked) or spends under the same root.
    if dummy {
        assert(in1 == 0, 'dummy value');
    } else {
        assert(S::eq(root0, root1), 'roots differ');
    }
    assert(!S::eq(nf0, nf1), 'duplicate nullifier');
    let (cm0, out0) = output::<D, S>(chain, pool, token, ref data);
    let (cm1, out1) = output::<D, S>(chain, pool, token, ref data);
    assert(data.is_empty(), 'trailing data');
    // Every amount is below 2^128, so these felt sums cannot wrap.
    let lhs: felt252 = in0.into() + in1.into();
    let rhs: felt252 = out0.into() + out1.into() + withdrawal.into();
    assert(lhs == rhs, 'conservation');
    let identity = if id_active {
        S::identity(ak0, scope)
    } else {
        S::zero()
    };
    // The asset is published exactly when value leaves the pool.
    let token_out = if withdrawal != 0 || intent != 0 {
        token
    } else {
        0
    };
    let mut b: Array<felt252> = array![S::binding_tag(), chain, pool, token_out];
    S::append(root0, ref b);
    S::append(nf0, ref b);
    S::append(nf1, ref b);
    S::append(cm0, ref b);
    b.append(delivery0);
    S::append(cm1, ref b);
    b.append(delivery1);
    b.append(recipient);
    b.append(withdrawal.into());
    b.append(intent);
    S::append(identity, ref b);
    b.append(valid_until.into());
    [chain, pool, poseidon_hash_span(b.span())]
}
