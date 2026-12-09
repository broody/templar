//! The pool work of a deposit and a spend, written once over the statement's note-hash suite and a
//! small storage trait each pool implements. It mirrors the M31 measurement pools
//! (`bench/m31-pool/cairo/src/pool.cairo`, `tree_v3.cairo`):
//! - a depth-32 append-only frontier tree, with a batched two-leaf append for a spend's outputs;
//! - roots accepted while current or replaced at most `ROOT_WINDOW` blocks ago;
//! - a nullifier set, delivery digests, token transfers, events;
//! - the binding recomputed from the spend data, and a verifier call.
//!
//! A V6-shaped spend always publishes both output commitments, a dummy output being a zero-value
//! note, so every spend appends two leaves.
use core::poseidon::poseidon_hash_span;
use starknet::{ContractAddress, get_block_number, get_caller_address, get_contract_address, get_tx_info};
use templar_direct_relation::spend::Suite;

pub const TREE_DEPTH: u32 = 32;
pub const ROOT_WINDOW: u64 = 4096;

#[starknet::interface]
pub trait IERC20<T> {
    fn approve(ref self: T, spender: ContractAddress, amount: u256) -> bool;
    fn transfer(ref self: T, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(ref self: T, sender: ContractAddress, recipient: ContractAddress, amount: u256) -> bool;
    fn balance_of(self: @T, account: ContractAddress) -> u256;
}

#[starknet::interface]
pub trait IVerifier<T> {
    fn verify(self: @T, proof: Span<felt252>, public_inputs: Span<felt252>) -> bool;
}

#[derive(Drop, Serde, Copy)]
pub struct Output {
    pub commitment: Span<felt252>,
    pub ciphertext: Span<felt252>,
}

#[derive(Drop, Serde, Copy)]
pub struct Withdrawal {
    pub recipient: ContractAddress,
    pub amount: u128,
}

/// A spend's public data. Digests are in the suite's encoding (Blake2s two felts, Poseidon one).
#[derive(Drop, Serde, Copy)]
pub struct Spend {
    pub chain: felt252,
    pub pool: ContractAddress,
    pub token: ContractAddress,
    pub root: Span<felt252>,
    /// Both nullifiers, one after the other.
    pub nullifiers: Span<felt252>,
    pub outputs: Span<Output>,
    pub withdrawal: Withdrawal,
    pub intent: felt252,
    pub identity: Span<felt252>,
    pub valid_until: u64,
}

#[starknet::interface]
pub trait IPool<T> {
    fn deposit(ref self: T, token: ContractAddress, amount: u128, inner: Span<felt252>, ciphertext: Span<felt252>);
    fn apply_spend(ref self: T, spend: Spend, binding: felt252, proof: Span<felt252>);
    fn get_root(self: @T) -> Span<felt252>;
    fn get_count(self: @T) -> u64;
}

/// A pool's storage and events for digests of type `D`.
pub trait PoolState<TState, D> {
    fn frontier(self: @TState, level: u32) -> D;
    fn set_frontier(ref self: TState, level: u32, d: D);
    fn count(self: @TState) -> u64;
    /// Records `root` as current and the new leaf count; the replaced root starts its window.
    fn record_root(ref self: TState, root: D, count: u64);
    fn root_known(self: @TState, root: D) -> bool;
    /// Refuses a nullifier already spent, then marks it spent.
    fn spend_nullifier(ref self: TState, nf: D);
    fn note_published(ref self: TState, index: u64, commitment: D, digest: felt252, ciphertext: Span<felt252>);
    fn zero(level: u32) -> D;
    fn verifier(self: @TState) -> ContractAddress;
}

/// Canonical 304 bytes = nine 31-byte big-endian words + one 25-byte word (the pools'
/// `delivery_digest`, unchanged).
pub fn delivery_digest(ciphertext: Span<felt252>) -> felt252 {
    assert(ciphertext.len() == 10, 'PAYLOAD_LENGTH');
    let mut data = array!['CTRL_DELIVERY_V1', 304];
    for i in 0..10_usize {
        let word = *ciphertext.at(i);
        let integer: u256 = word.into();
        let limit: u256 = if i == 9 {
            0x100000000000000000000000000000000000000000000000000
        } else {
            0x100000000000000000000000000000000000000000000000000000000000000
        };
        assert(integer < limit, 'PAYLOAD_WORD');
        data.append(word);
    }
    poseidon_hash_span(data.span())
}

fn read_one<D, impl S: Suite<D>, +Drop<D>>(words: Span<felt252>) -> D {
    let mut w = words;
    let d = S::read(ref w);
    assert(w.is_empty(), 'DIGEST_LENGTH');
    d
}

/// The binding the statement emits, from the spend data: the same felts in the same order
/// (`templar_direct_relation::spend::spend`).
pub fn compute_binding<D, impl S: Suite<D>, +Drop<D>>(s: @Spend, d0: felt252, d1: felt252) -> felt252 {
    let w = *s.withdrawal;
    let token_out = if w.amount != 0 || *s.intent != 0 {
        (*s.token).into()
    } else {
        0
    };
    let mut b: Array<felt252> = array![S::binding_tag(), *s.chain, (*s.pool).into(), token_out];
    b.append_span(*s.root);
    b.append_span(*s.nullifiers);
    b.append_span(*s.outputs.at(0).commitment);
    b.append(d0);
    b.append_span(*s.outputs.at(1).commitment);
    b.append(d1);
    b.append(w.recipient.into());
    b.append(w.amount.into());
    b.append(*s.intent);
    b.append_span(*s.identity);
    b.append((*s.valid_until).into());
    poseidon_hash_span(b.span())
}

/// Appends `leaf`; returns its index.
pub fn insert_leaf<TState, D, impl P: PoolState<TState, D>, impl S: Suite<D>, +Drop<TState>, +Drop<D>, +Copy<D>>(
    ref self: TState, leaf: D,
) -> u64 {
    assert(!S::is_zero(leaf), 'ZERO_LEAF');
    let idx = P::count(@self);
    assert(idx < 0x100000000, 'TREE_FULL');
    let count = idx + 1;
    let mut cur = leaf;
    let mut index = idx;
    let mut span: u64 = 1;
    let mut level: u32 = 0;
    while level < TREE_DEPTH {
        cur = if index % 2 == 0 {
            if complete(index, span, count) {
                P::set_frontier(ref self, level, cur);
            }
            S::node(level, cur, P::zero(level))
        } else {
            S::node(level, P::frontier(@self, level), cur)
        };
        index = index / 2;
        span = span * 2;
        level += 1;
    }
    P::record_root(ref self, cur, count);
    idx
}

/// Whether the node at `index` on a level whose nodes cover `span` leaves is complete once the tree
/// holds `count` leaves. A left node's frontier slot is read only by appends into its right
/// sibling, which all come after the node is complete; the append that completes it writes it.
/// So only complete left nodes are stored. `tree_v3.cairo` stores every left node on the path,
/// which costs one slot write per level and changes no root.
fn complete(index: u64, span: u64, count: u64) -> bool {
    (index + 1) * span <= count
}

/// Appends `leaf0` and `leaf1` at `idx` and `idx + 1` in one pass: both paths while they differ,
/// the meeting node once, then the shared path (`tree_v3.cairo` `insert_two`). Returns `idx`.
pub fn insert_two<TState, D, impl P: PoolState<TState, D>, impl S: Suite<D>, +Drop<TState>, +Drop<D>, +Copy<D>>(
    ref self: TState, leaf0: D, leaf1: D,
) -> u64 {
    assert(!S::is_zero(leaf0) && !S::is_zero(leaf1), 'ZERO_LEAF');
    let idx = P::count(@self);
    assert(idx + 1 < 0x100000000, 'TREE_FULL');
    let count = idx + 2;
    let mut c0 = leaf0;
    let mut c1 = leaf1;
    let mut a = idx;
    let mut span: u64 = 1;
    let mut level: u32 = 0;
    let mut merged = false;
    let mut cur = leaf0;
    while level < TREE_DEPTH && !merged {
        if a % 2 == 0 {
            if complete(a, span, count) {
                P::set_frontier(ref self, level, c0);
            }
            cur = S::node(level, c0, c1);
            merged = true;
        } else {
            let left = P::frontier(@self, level);
            if complete(a + 1, span, count) {
                P::set_frontier(ref self, level, c1);
            }
            c0 = S::node(level, left, c0);
            c1 = S::node(level, c1, P::zero(level));
        }
        a = a / 2;
        span = span * 2;
        level += 1;
    }
    let mut index = a;
    while level < TREE_DEPTH {
        cur = if index % 2 == 0 {
            if complete(index, span, count) {
                P::set_frontier(ref self, level, cur);
            }
            S::node(level, cur, P::zero(level))
        } else {
            S::node(level, P::frontier(@self, level), cur)
        };
        index = index / 2;
        span = span * 2;
        level += 1;
    }
    P::record_root(ref self, cur, count);
    idx
}

/// A deposit: the commitment computed on chain from the depositor's `inner`, the tokens pulled in,
/// one leaf appended.
pub fn deposit<TState, D, impl P: PoolState<TState, D>, impl S: Suite<D>, +Drop<TState>, +Drop<D>, +Copy<D>>(
    ref self: TState, token: ContractAddress, amount: u128, inner: Span<felt252>, ciphertext: Span<felt252>,
) {
    let inner = read_one::<D, S>(inner);
    assert(token.into() != 0 && amount != 0 && !S::is_zero(inner), 'BAD_DEPOSIT');
    let digest = delivery_digest(ciphertext);
    let this = get_contract_address();
    let cm = S::note(get_tx_info().unbox().chain_id, this.into(), token.into(), amount, inner);
    assert(
        IERC20Dispatcher { contract_address: token }.transfer_from(get_caller_address(), this, amount.into()),
        'TRANSFER_FAILED',
    );
    let index = insert_leaf::<TState, D, P, S>(ref self, cm);
    P::note_published(ref self, index, cm, digest, ciphertext);
}

/// A spend: context, expiry, binding, verifier, known root, fresh nullifiers, both outputs
/// appended, and the withdrawal paid.
pub fn apply_spend<TState, D, impl P: PoolState<TState, D>, impl S: Suite<D>, +Drop<TState>, +Drop<D>, +Copy<D>>(
    ref self: TState, spend: Spend, binding: felt252, proof: Span<felt252>,
) {
    let this = get_contract_address();
    assert(spend.chain == get_tx_info().unbox().chain_id && spend.pool == this, 'CONTEXT');
    assert(spend.token.into() != 0, 'ZERO_TOKEN');
    assert(get_block_number() <= spend.valid_until, 'EXPIRED');
    assert(spend.outputs.len() == 2 && spend.intent == 0, 'SHAPE');
    let o0 = *spend.outputs.at(0);
    let o1 = *spend.outputs.at(1);
    let (d0, d1) = (delivery_digest(o0.ciphertext), delivery_digest(o1.ciphertext));
    assert(d0 != 0 && d1 != 0, 'ZERO_DELIVERY');
    assert(compute_binding::<D, S>(@spend, d0, d1) == binding, 'BAD_BINDING');
    let public = array![spend.chain, this.into(), binding];
    assert(IVerifierDispatcher { contract_address: P::verifier(@self) }.verify(proof, public.span()), 'PROOF_REJECTED');
    assert(P::root_known(@self, read_one::<D, S>(spend.root)), 'UNKNOWN_ROOT');
    let mut nfs = spend.nullifiers;
    let nf0 = S::read(ref nfs);
    let nf1 = S::read(ref nfs);
    assert(nfs.is_empty() && !S::is_zero(nf0) && !S::is_zero(nf1), 'NULLIFIERS');
    P::spend_nullifier(ref self, nf0);
    P::spend_nullifier(ref self, nf1);
    let cm0 = read_one::<D, S>(o0.commitment);
    let cm1 = read_one::<D, S>(o1.commitment);
    let index = insert_two::<TState, D, P, S>(ref self, cm0, cm1);
    P::note_published(ref self, index, cm0, d0, o0.ciphertext);
    P::note_published(ref self, index + 1, cm1, d1, o1.ciphertext);
    let w = spend.withdrawal;
    if w.amount != 0 {
        assert(w.recipient.into() != 0, 'BAD_WITHDRAWAL');
        assert(IERC20Dispatcher { contract_address: spend.token }.transfer(w.recipient, w.amount.into()), 'TRANSFER_FAILED');
    } else {
        assert(w.recipient.into() == 0, 'BAD_WITHDRAWAL');
    }
}
