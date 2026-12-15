//! The pool reconstructs Context from its own records and the called entry point.
use core::poseidon::poseidon_hash_span;
use templar_b2s_relation::blake::{self, Digest};
use templar_b2s_relation::provisional::{Lot, Published, Value, commitment};
use templar_b2s_relation::spend::next;

pub const MESSAGE: felt252 = 'TMPZF2P_DIRECT_B2S';

#[derive(Copy, Drop, Serde)]
pub struct Context {
    pub pool: felt252,
    pub token: felt252,
    pub grant: felt252,
    pub key_id: felt252,
    // BoolSerde would normalize every nonzero input to true.
    pub recovery: u8,
    pub valid_until: u64,
}

#[derive(Copy, Drop, Serde)]
pub struct Transition {
    pub prior: felt252,
    pub next_budget: felt252,
    pub receipt: felt252,
}

// Each grant uses a fresh, independent 256-bit secret. Zero is reserved for recovery.
fn budget(s: u256, amount: u128) -> felt252 {
    poseidon_hash_span(array!['TMF2P_BUDGET', s.low.into(), s.high.into(), amount.into()].span())
}

fn transition(
    ctx: Context, s: u256, remaining: u128, debit: u128, nf: u256, change: u256,
) -> Transition {
    let (prior, next_budget) = if ctx.recovery == 1 {
        assert(remaining == 0, 'F2_RECOVERY');
        (0, 0)
    } else {
        assert(debit <= remaining, 'F2_BUDGET');
        (budget(s, remaining), budget(s, remaining - debit))
    };
    // Include the change commitment so two proposals spending the same input
    // for different amounts do not share a mask. Receipt arithmetic is in Fp.
    let mask = poseidon_hash_span(
        array![
            'TMF2P_RECEIPT', s.low.into(), s.high.into(), ctx.grant, ctx.recovery.into(),
            nf.low.into(), nf.high.into(), change.low.into(), change.high.into(),
        ]
            .span(),
    );
    Transition { prior, next_budget, receipt: mask + debit.into() }
}

pub fn binding(
    chain: felt252,
    ctx: Context,
    update: Transition,
    root: u256,
    nf: u256,
    payment: Published,
    change: Published,
) -> felt252 {
    assert(chain != 0 && ctx.pool != 0 && ctx.token != 0, 'F2_CONTEXT');
    assert(ctx.recovery <= 1, 'F2_MODE');
    assert(ctx.grant != 0 && ctx.key_id != 0 && ctx.valid_until != 0, 'F2_GRANT');
    assert(root != 0 && nf != 0, 'F2_SPEND');
    if ctx.recovery == 1 {
        assert(update.prior == 0 && update.next_budget == 0, 'F2_RECOVERY');
    } else {
        assert(update.prior != 0 && update.next_budget != 0, 'F2_BUDGET');
        assert(update.prior != update.next_budget, 'F2_UNCHANGED');
    }
    assert(payment.delivery != 0 && change.delivery != 0, 'F2_DELIVERY');
    assert(payment.commitment != 0 && change.commitment != 0, 'F2_OUTPUT');
    let mut words = array!['TMF2P_BIND_B2S', chain];
    ctx.serialize(ref words);
    update.serialize(ref words);
    root.serialize(ref words);
    nf.serialize(ref words);
    payment.serialize(ref words);
    change.serialize(ref words);
    poseidon_hash_span(words.span())
}

// There is no witness field for labels. Even a sealed lot must first be retired in F1.
fn note(chain: felt252, ctx: Context, receiver: Digest, rho: Digest, total: u128) -> Digest {
    assert(!blake::is_zero(receiver) && !blake::is_zero(rho), 'F2_NOTE');
    let empty = Lot { amount: 0, origin: 0, cutoff: 0 };
    let value = Value { total, first: empty, second: empty };
    commitment(chain, ctx.pool, ctx.token, blake::inner(receiver, rho), value)
}

fn path(cm: Digest, position: u32, ref data: Span<felt252>) -> u256 {
    let mut cur = cm;
    let mut bits = position;
    for level in 0..32_u32 {
        let sibling = blake::read(ref data);
        let (rest, bit) = DivRem::div_rem(bits, 2);
        cur =
            if bit == 0 {
                blake::node(level, cur, sibling)
            } else {
                blake::node(level, sibling, cur)
            };
        bits = rest;
    }
    blake::to_u256(cur)
}

pub fn spend(chain: felt252, mut data: Span<felt252>) -> (felt252, felt252) {
    let ctx: Context = Serde::deserialize(ref data).expect('F2_CONTEXT');
    let debit: u128 = next(ref data).try_into().expect('F2_DEBIT');
    let remaining: u128 = next(ref data).try_into().expect('F2_BUDGET');
    let secret = blake::read(ref data);
    assert(!blake::is_zero(secret), 'F2_SECRET');
    let auth = blake::auth(secret);
    let a = blake::to_u256(auth);
    let key_id = poseidon_hash_span(array!['TMF2P_KEY', a.low.into(), a.high.into()].span());
    assert(key_id == ctx.key_id, 'F2_KEY');
    // NODE levels 102 and 103 are outside both trees and F1's 100/101 value encoding.
    let nk = blake::nk(secret);
    let owner = blake::owner(blake::node(102, auth, blake::from_u256(ctx.grant.into())), nk);
    let rho = blake::read(ref data);
    let amount: u128 = next(ref data).try_into().expect('F2_AMOUNT');
    let position: u32 = next(ref data).try_into().expect('F2_POSITION');
    assert(debit > 0 && debit <= amount, 'F2_DEBIT');
    let cm = note(chain, ctx, owner, rho, amount);
    assert(!blake::is_zero(cm), 'F2_INPUT');
    let nf = blake::nullifier(nk, cm, position);
    let root = path(cm, position, ref data);
    let receiver = blake::read(ref data);
    assert(!blake::eq(receiver, owner), 'F2_SELF');
    let out = note(chain, ctx, receiver, blake::read(ref data), debit);
    let payment = Published { commitment: blake::to_u256(out), delivery: next(ref data) };
    // The controller can reconstruct the change opening even if the agent omits its plaintext.
    let rest = note(chain, ctx, owner, blake::node(103, secret, nf), amount - debit);
    let change = Published { commitment: blake::to_u256(rest), delivery: next(ref data) };
    assert(data.is_empty(), 'F2_TRAILING');
    let nf = blake::to_u256(nf);
    let update = transition(ctx, blake::to_u256(secret), remaining, debit, nf, change.commitment);
    (ctx.pool, binding(chain, ctx, update, root, nf, payment, change))
}
