//! F1. Two inputs under one owner, three outputs, two labeled lots per note.
//! See docs/provisional.md for the private witness and public statement.
use core::poseidon::poseidon_hash_span;
use super::blake::{self, Digest};
use super::spend::next;

pub const TAG: felt252 = 'TMF1_BIND_B2S';
pub const MESSAGE: felt252 = 'TMPZF1_DIRECT_B2S';
pub const PENDING: u8 = 0;
pub const FLAGGED: u8 = 1;
pub const SEALED: u8 = 2;
pub const CARRY: u8 = 3;
const TWO: NonZero<u32> = 2;

#[derive(Copy, Drop, Serde, Default)]
pub struct Lot {
    pub amount: u128,
    pub origin: u32,
    pub cutoff: u64,
}

#[derive(Copy, Drop, Serde)]
pub struct Value {
    pub total: u128,
    pub first: Lot,
    pub second: Lot,
}

fn encode(lot: Lot) -> Digest {
    if lot.amount == 0 {
        assert(lot.origin == 0 && lot.cutoff == 0, 'F1_PADDING');
    } else {
        assert(lot.cutoff != 0, 'F1_CUTOFF');
    }
    blake::from_u256(
        u256 { low: lot.amount, high: lot.origin.into() + 0x100000000 * lot.cutoff.into() },
    )
}

/// NODE salts 100 and 101 cannot occur in the two depth-32 trees.
pub fn commitment(
    chain: felt252, pool: felt252, token: felt252, inner: Digest, v: Value,
) -> Digest {
    assert(
        v.second.amount == 0 || (v.first.amount != 0 && v.first.origin < v.second.origin),
        'F1_ORDER',
    );
    assert(v.first.amount <= v.total && v.second.amount <= v.total - v.first.amount, 'F1_VALUE');
    let labels = blake::node(101, encode(v.first), encode(v.second));
    blake::note(chain, pool, token, v.total, blake::node(100, inner, labels))
}

#[derive(Copy, Drop, Serde)]
pub struct Context {
    pub pool: felt252,
    pub token: felt252,
    pub decisions: u256,
    pub through: u64,
    pub valid_until: u64,
    pub recipient: felt252,
    pub withdrawal: u128,
}

#[derive(Copy, Drop, Serde)]
pub struct Published {
    pub commitment: u256,
    pub delivery: felt252,
}

pub fn binding(
    chain: felt252, ctx: Context, root: u256, nf0: u256, nf1: u256, outputs: Span<Published>,
) -> felt252 {
    let mut b = array![TAG, chain];
    ctx.serialize(ref b);
    root.serialize(ref b);
    nf0.serialize(ref b);
    nf1.serialize(ref b);
    assert(outputs.len() == 3, 'F1_OUTPUTS');
    for output in outputs {
        assert(*output.delivery != 0 && *output.commitment != 0, 'F1_OUTPUT');
        (*output).serialize(ref b);
    }
    poseidon_hash_span(b.span())
}

#[inline(never)]
fn path(leaf: Digest, position: u32, ref data: Span<felt252>) -> Digest {
    let mut cur = leaf;
    let mut bits = position;
    for level in 0..32_u32 {
        let sibling = blake::read(ref data);
        let (rest, bit) = DivRem::div_rem(bits, TWO);
        cur =
            if bit == 0 {
                blake::node(level, cur, sibling)
            } else {
                blake::node(level, sibling, cur)
            };
        bits = rest;
    }
    cur
}

#[derive(Copy, Drop)]
struct Source {
    lot: Lot,
    state: u8,
}

/// CARRY may skip evidence only by preserving this lot under the same spending authority.
/// The public through time is an upper bound on settlement. Equality is already too late.
#[inline(never)]
fn classify(ctx: Context, lot: Lot, ref data: Span<felt252>) -> Source {
    let code: u8 = next(ref data).try_into().expect('F1_STATUS');
    assert(code <= CARRY, 'F1_STATUS');
    let root = path(blake::from_u256(code.into()), lot.origin, ref data);
    if code == CARRY {
        return Source { lot, state: CARRY };
    }
    assert(lot.amount != 0 && ctx.decisions != 0, 'F1_EVIDENCE');
    assert(blake::to_u256(root) == ctx.decisions, 'F1_STATUS_PATH');
    let state = if code == SEALED {
        SEALED
    } else if code == PENDING && ctx.through < lot.cutoff {
        PENDING
    } else {
        CARRY
    };
    Source { lot, state }
}

#[derive(Copy, Drop)]
struct Input {
    owner: Digest,
    root: Digest,
    nf: u256,
    total: u128,
}

#[inline(never)]
fn input(
    chain: felt252, ctx: Context, ref data: Span<felt252>, ref sources: Array<Source>,
) -> Input {
    let sk = blake::read(ref data);
    let rho = blake::read(ref data);
    assert(!blake::is_zero(sk) && !blake::is_zero(rho), 'F1_INPUT');
    let v: Value = Serde::deserialize(ref data).expect('F1_VALUE');
    let position: u32 = next(ref data).try_into().expect('F1_POSITION');
    let nk = blake::nk(sk);
    let owner = blake::owner(blake::auth(sk), nk);
    let cm = commitment(chain, ctx.pool, ctx.token, blake::inner(owner, rho), v);
    assert(!blake::is_zero(cm), 'F1_INPUT');
    let root = path(cm, position, ref data);
    let nf = blake::to_u256(blake::nullifier(nk, cm, position));
    sources.append(classify(ctx, v.first, ref data));
    sources.append(classify(ctx, v.second, ref data));
    Input { owner, root, nf, total: v.total }
}

#[derive(Copy, Drop)]
struct Destination {
    lot: Lot,
    change: bool,
}

#[inline(never)]
fn output(
    chain: felt252,
    ctx: Context,
    owner: Digest,
    ref data: Span<felt252>,
    ref destinations: Array<Destination>,
) -> (Published, u128) {
    let receiver = blake::read(ref data);
    let rho = blake::read(ref data);
    assert(!blake::is_zero(receiver) && !blake::is_zero(rho), 'F1_RECEIVER');
    let v: Value = Serde::deserialize(ref data).expect('F1_VALUE');
    let cm = commitment(chain, ctx.pool, ctx.token, blake::inner(receiver, rho), v);
    let change = blake::eq(owner, receiver);
    destinations.append(Destination { lot: v.first, change });
    destinations.append(Destination { lot: v.second, change });
    (Published { commitment: blake::to_u256(cm), delivery: next(ref data) }, v.total)
}

// Each sum contains at most six u128 terms. The felt sums are exact integers.
// Check both directions: a new label must not replace already-final balance.
fn conserve(sources: Span<Source>, dests: Span<Destination>) {
    for item in sources {
        let x = *item;
        if x.lot.amount != 0 {
            let mut before: felt252 = 0;
            let mut after: felt252 = 0;
            for other in sources {
                let y = *other;
                if y.lot.amount != 0 && y.lot.origin == x.lot.origin {
                    assert(y.lot.cutoff == x.lot.cutoff && y.state == x.state, 'F1_INCONSISTENT');
                    before += y.lot.amount.into();
                }
            }
            for dst in dests {
                let y = *dst;
                if y.lot.amount != 0 && y.lot.origin == x.lot.origin {
                    assert(y.lot.cutoff == x.lot.cutoff, 'F1_RELABEL');
                    assert(x.state != CARRY || y.change, 'F1_HELD');
                    after += y.lot.amount.into();
                }
            }
            if x.state == SEALED {
                assert(after == 0, 'F1_RETIRE');
            } else {
                assert(before == after, 'F1_LOT_SUM');
            }
        }
    }
    for dst in dests {
        let y = *dst;
        if y.lot.amount != 0 {
            let mut found = false;
            for src in sources {
                if *src.lot.amount != 0 && *src.lot.origin == y.lot.origin {
                    found = true;
                }
            }
            assert(found, 'F1_NEW_LOT');
        }
    }
}

pub fn spend(chain: felt252, mut data: Span<felt252>) -> [felt252; 3] {
    let ctx: Context = Serde::deserialize(ref data).expect('F1_CONTEXT');
    assert(chain != 0 && ctx.pool != 0 && ctx.token != 0, 'F1_CONTEXT');
    assert((ctx.recipient == 0) == (ctx.withdrawal == 0), 'F1_WITHDRAWAL');
    let dummy = next(ref data);
    assert(dummy == 0 || dummy == 1, 'F1_DUMMY');
    let mut sources = array![];
    let first = input(chain, ctx, ref data, ref sources);
    let second = input(chain, ctx, ref data, ref sources);
    assert(first.total > 0, 'F1_EMPTY');
    if dummy == 1 {
        assert(second.total == 0, 'F1_DUMMY');
    } else {
        assert(blake::eq(first.root, second.root), 'F1_ROOT');
        assert(blake::eq(first.owner, second.owner), 'F1_OWNER');
    }
    assert(first.nf != 0 && second.nf != 0 && first.nf != second.nf, 'F1_NF');
    let mut dests = array![];
    let mut published = array![];
    let mut paid: felt252 = ctx.withdrawal.into();
    for _ in 0..3_u32 {
        let (note, amount) = output(chain, ctx, first.owner, ref data, ref dests);
        paid += amount.into();
        published.append(note);
    }
    assert(data.is_empty(), 'F1_TRAILING');
    let supply: felt252 = first.total.into() + second.total.into();
    assert(paid == supply, 'F1_SUM');
    conserve(sources.span(), dests.span());
    let b = binding(chain, ctx, blake::to_u256(first.root), first.nf, second.nf, published.span());
    [chain, ctx.pool, b]
}
