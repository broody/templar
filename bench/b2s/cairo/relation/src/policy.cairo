//! P1 policy settlement relation over Blake2s notes.
use core::poseidon::poseidon_hash_span;
use super::blake::{self, Digest};
use super::policy_hash as ph;
use super::policy_hash::Output;
use super::spend::next;

const ADDRESS_BOUND: u256 = 0x800000000000000000000000000000000000000000000000000000000000000;
const TWO: NonZero<u32> = 2;

#[inline(never)]
fn policy_next(ref data: Span<felt252>) -> felt252 { next(ref data) }
#[inline(never)]
fn u128_next(ref data: Span<felt252>) -> u128 { policy_next(ref data).try_into().expect('u128 range') }
#[inline(never)]
fn u64_next(ref data: Span<felt252>) -> u64 { policy_next(ref data).try_into().expect('u64 range') }
#[inline(never)]
fn below(x: felt252) -> bool { let v: u256 = x.into(); v < ADDRESS_BOUND }

#[inline(never)]
fn read_digest(ref data: Span<felt252>) -> Digest { blake::read(ref data) }

#[inline(never)]
fn append_digest(d: Digest, ref out: Array<felt252>) { blake::append(d, ref out); }

#[inline(never)]
fn is_zero(d: Digest) -> bool { blake::is_zero(d) }

#[inline(never)]
fn read_output(ref data: Span<felt252>) -> Output {
    let active = policy_next(ref data);
    assert(active == 0 || active == 1, 'output flag');
    Output {
        active: active == 1,
        receiver: read_digest(ref data),
        rho: read_digest(ref data),
        amount: u128_next(ref data),
        delivery: next(ref data),
    }
}

#[inline(never)]
fn check_output(o: Output, split: bool) {
    if o.active {
        assert(!is_zero(o.receiver) && !is_zero(o.rho), 'output encoding');
        assert(o.delivery != 0, 'output delivery');
        if split { assert(o.amount == 0, 'split amount'); }
        else { assert(o.amount != 0, 'fixed amount'); };
    } else {
        assert(is_zero(o.receiver) && is_zero(o.rho), 'inactive output');
        assert(o.amount == 0 && o.delivery == 0, 'inactive output');
    };
}

#[inline(never)]
fn commitment(chain: felt252, pool: felt252, token: felt252, out: Output, amount: u128) -> Digest {
    ph::note(chain, pool, token, amount, blake::inner(out.receiver, out.rho))
}

#[inline(never)]
fn amounts(index: u8, kind: felt252, not_before: u64, x: u128, recipient: felt252,
           withdrawal: u128, amount: u128, out0: Output, out1: Output) -> (u128, u128) {
    assert(index < 4, 'index');
    assert(kind == 1 || kind == 2, 'kind');
    let split = kind == 2;
    check_output(out0, split);
    check_output(out1, split);
    assert((recipient != 0) == (withdrawal != 0), 'withdrawal');
    if index == 0 {
        assert(!split && not_before == 0 && out0.active && withdrawal == 0, 'refund');
    };
    if split {
        assert(out0.active && out1.active, 'split active');
        assert(withdrawal == 0, 'split withdrawal');
        assert(x != 0 && x <= amount, 'split x');
        (x, amount - x)
    } else {
        assert(x == 0, 'fixed x');
        assert(out0.active || out1.active || withdrawal != 0, 'empty output');
        let total: felt252 = out0.amount.into() + out1.amount.into() + withdrawal.into();
        assert(total == amount.into(), 'conservation');
        (out0.amount, out1.amount)
    }
}

/// Returns the context and binding. All public values come from the same parsed witness.
pub fn spend(chain: felt252, mut data: Span<felt252>) -> [felt252; 3] {
    let pool = policy_next(ref data);
    let token = policy_next(ref data);
    let controller = policy_next(ref data);
    let class = policy_next(ref data);
    let handle = policy_next(ref data);
    let deadline = u64_next(ref data);
    let index: u8 = policy_next(ref data).try_into().expect('index');
    let kind = policy_next(ref data);
    let not_before = u64_next(ref data);
    let x = u128_next(ref data);
    let data_hash = policy_next(ref data);
    let recipient = policy_next(ref data);
    let withdrawal = u128_next(ref data);
    let cap = read_digest(ref data);
    let rho = read_digest(ref data);
    let amount = u128_next(ref data);
    let position: u32 = policy_next(ref data).try_into().expect('position');
    let salt = read_digest(ref data);
    let slot0 = read_digest(ref data);
    let slot1 = read_digest(ref data);
    let slot2 = read_digest(ref data);
    let slot3 = read_digest(ref data);
    let rest = read_digest(ref data);
    let out0 = read_output(ref data);
    let out1 = read_output(ref data);
    assert(chain != 0 && pool != 0 && token != 0, 'zero context');
    assert(below(pool) && below(token) && below(controller) && below(recipient), 'address range');
    assert(!is_zero(cap) && !is_zero(rho) && amount != 0, 'input encoding');
    let split = kind == 2;
    let (a0, a1) = amounts(index, kind, not_before, x, recipient, withdrawal, amount, out0, out1);
    let k: u8 = kind.try_into().unwrap();
    let chosen = ph::outcome(k, not_before, out0, out1, recipient, withdrawal);
    let o0 = if index == 0 { chosen } else { slot0 };
    let others = if index == 0 { rest } else {
        ph::orest(if index == 1 { chosen } else { slot1 }, if index == 2 { chosen } else { slot2 }, if index == 3 { chosen } else { slot3 })
    };
    let policy = ph::policy(controller, class, handle, deadline, salt, o0, others);
    let pnk = ph::pnk(cap);
    let recv = ph::precv(pnk, policy);
    let cm = ph::note(chain, pool, token, amount, blake::inner(recv, rho));
    let nf = blake::nullifier(pnk, cm, position);
    assert(!is_zero(nf), 'zero nullifier');
    let pid = ph::policy_id(chain, pool, token, amount, policy);
    let mut root = cm;
    let mut bits = position;
    let mut level: u32 = 0;
    while level < 32 {
        let sibling = read_digest(ref data);
        let (remaining, bit) = DivRem::div_rem(bits, TWO);
        root = if bit == 0 { blake::node(level, root, sibling) } else { blake::node(level, sibling, root) };
        bits = remaining;
        level += 1;
    };
    assert(data.is_empty(), 'trailing data');
    let publish0 = out0.active;
    let publish1 = out1.active && (!split || a1 != 0);
    let cm0 = if publish0 { commitment(chain, pool, token, out0, a0) } else { blake::zero() };
    let cm1 = if publish1 { commitment(chain, pool, token, out1, a1) } else { blake::zero() };
    assert(publish0 == !is_zero(cm0) && publish1 == !is_zero(cm1), 'commitment');
    let mut b = array!['TMP1_BIND_B2S', chain, pool, token];
    append_digest(root, ref b); append_digest(nf, ref b);
    append_digest(cm0, ref b); append_digest(cm1, ref b);
    b.append(if publish0 { out0.delivery } else { 0 });
    b.append(if publish1 { out1.delivery } else { 0 });
    b.append(recipient); b.append(withdrawal.into()); b.append(controller); b.append(class); b.append(handle);
    append_digest(pid, ref b);
    b.append(deadline.into()); b.append(not_before.into()); b.append(index.into()); b.append(kind); b.append(x.into()); b.append(data_hash);
    [chain, pool, poseidon_hash_span(b.span())]
}
