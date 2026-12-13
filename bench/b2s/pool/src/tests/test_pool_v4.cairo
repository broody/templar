//! Pool V4 tests ported from `bench/m31-pool/cairo/src/tests/test_pool_v3.cairo` (without P1).
//! Covers bootstrap, timelock, two-step ownership, block-height roots, expiry rules, Blake2s
//! binding (`TMR0_BIND_B2S`), routing adapter integration, no fees or gating, F17 balance checks,
//! spend guards, and tree capacity limits. Open-note invoke/compute tests are added in Step 4.
use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_number_global, start_cheat_block_timestamp_global, start_cheat_caller_address,
    start_cheat_proof_facts, stop_cheat_caller_address, store, test_address,
};
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ClassHash, ContractAddress, SyscallResultTrait, get_block_number, get_tx_info};
use templar_b2s_relation::blake;
use crate::assets::{
    ERC20, IAssetReceiverSafeDispatcher, IAssetReceiverSafeDispatcherTrait, asset_id,
};
use crate::digest::{digest_to_span, node};
use crate::open_note::{COMPUTE, ExecutionIntent, INVOKE, OpenDestination, hash_intent_of};
use crate::pool_v4::PoolV4::{
    Cancelled, Event, OpenNoteFunded, OwnershipTransferStarted, OwnershipTransferred, Proposed,
    ShadowClassSet, VerifierChanged,
};
use crate::pool_v4::{
    IPoolV4Dispatcher, IPoolV4DispatcherTrait, IPoolV4SafeDispatcher, IPoolV4SafeDispatcherTrait,
    Parameters, R0,
};
use crate::routing_adapter::Route;
use crate::spend::{
    IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, compute_binding,
    delivery_digest,
};
use crate::test_adapters::{IFeeOnTopDispatcher, IFeeOnTopDispatcherTrait, Proceeds};
use crate::test_nft::{IMintDispatcher, IMintDispatcherTrait};
use crate::tree::{ITreeV4Dispatcher, ITreeV4DispatcherTrait, TREE_DEPTH, zero_digest};

const E: u64 = 1500;
const Q: u64 = 100;
const W: u64 = 4096;
const T: u64 = 86400;
const START: u64 = 1000;
const NOW: u64 = 1000000;
const RECIPIENT: felt252 = 0xb0b;
const STRANGER: felt252 = 0x5742;

fn deploy(name: ByteArray, data: Array<felt252>) -> ContractAddress {
    let (address, _) = declare(name).unwrap_syscall().contract_class().deploy(@data).unwrap_syscall();
    address
}

fn pool_args(
    owner: ContractAddress, store_nodes: bool, e: u64, q: u64, w: u64, t: u64,
) -> Array<felt252> {
    array![owner.into(), store_nodes.into(), e.into(), q.into(), w.into(), t.into()]
}

fn payload(seed: felt252) -> Span<felt252> {
    array![seed, 2, 3, 4, 5, 6, 7, 8, 9, 10].span()
}

/// Two-felt 256-bit digest for tests (low u128, high u128).
fn digest(seed: felt252) -> Span<felt252> {
    array![seed, seed + 1].span()
}

fn zero_digest_span() -> Span<felt252> {
    array![0, 0].span()
}

fn addr(v: felt252) -> ContractAddress {
    v.try_into().unwrap()
}

fn at_block(b: u64) {
    start_cheat_block_number_global(b);
}

/// The SDK's `valid_until = ceil((latest + E) / Q) * Q` (spec §8.2).
fn sdk_valid_until(latest: u64) -> u64 {
    (latest + E + Q - 1) / Q * Q
}

fn reason<T, +Drop<T>>(r: Result<T, Array<felt252>>) -> felt252 {
    match r {
        Ok(_) => panic!("expected a revert"),
        Err(data) => *data.at(0),
    }
}

#[starknet::interface]
trait IFaucet<T> {
    fn faucet(ref self: T, to: ContractAddress, amount: u256);
}

#[derive(Drop, Copy)]
struct Env {
    pool: IPoolV4Dispatcher,
    safe: IPoolV4SafeDispatcher,
    tree: ITreeV4Dispatcher,
    erc20: IERC20Dispatcher,
}

/// Deploys an uninitialized PoolV4 at block `START` and time `NOW`.
fn fresh(store_nodes: bool) -> Env {
    at_block(START);
    start_cheat_block_timestamp_global(NOW);
    let pool = deploy("PoolV4", pool_args(test_address(), store_nodes, E, Q, W, T));
    let erc20 = IERC20Dispatcher {
        contract_address: deploy("E2EToken", array![test_address().into(), 1000000, 0]),
    };
    erc20.approve(pool, 1000000);
    Env {
        pool: IPoolV4Dispatcher { contract_address: pool },
        safe: IPoolV4SafeDispatcher { contract_address: pool },
        tree: ITreeV4Dispatcher { contract_address: pool },
        erc20,
    }
}

/// Initializes PoolV4 with an accepting mock verifier and deposits 1,000 units of ERC20.
fn env_with(store_nodes: bool) -> Env {
    let e = fresh(store_nodes);
    let init_verifier = deploy("MockVerifier", array![1]);
    e.pool.initialize(init_verifier, init_verifier, array![].span());
    e.pool.deposit(e.erc20.contract_address, 1000, digest(7), payload(1));
    e
}

fn env() -> Env {
    env_with(true)
}

/// Allowlists a shadow class through the timelock.
fn allow_shadow(e: Env, class_hash: ClassHash) {
    let now = starknet::get_block_timestamp();
    e.pool.propose(class_hash.into(), 1);
    start_cheat_block_timestamp_global(now + T);
    e.pool.apply(class_hash.into());
}

fn spend(e: Env, nf_seed: felt252, asset: felt252, recipient: felt252, amount: u128) -> Spend {
    let mut nfs = array![];
    nfs.append_span(digest(nf_seed));
    nfs.append_span(digest(nf_seed + 100));
    let out = |j: felt252| Output {
        commitment: digest(nf_seed + 500 + 100 * j),
        ciphertext: payload(j + 2),
    };
    let mut sp = Spend {
        chain: get_tx_info().unbox().chain_id,
        pool: e.pool.contract_address,
        asset,
        root: e.tree.get_root(),
        nullifiers: nfs.span(),
        outputs: array![out(0), out(1)].span(),
        withdrawal: Withdrawal { recipient: addr(recipient), amount },
        intent: 0,
        identity: zero_digest_span(),
        valid_until: sdk_valid_until(get_block_number()),
        binding: 0,
    };
    sp.binding = compute_binding(@sp);
    sp
}

fn transfer(e: Env, nf_seed: felt252) -> Spend {
    spend(e, nf_seed, 0, 0, 0)
}

fn withdraw(e: Env, nf_seed: felt252, amount: u128) -> Spend {
    spend(e, nf_seed, e.erc20.contract_address.into(), RECIPIENT, amount)
}

fn rebind(mut sp: Spend) -> Spend {
    sp.binding = compute_binding(@sp);
    sp
}

fn with_valid_until(mut sp: Spend, valid_until: u64) -> Spend {
    sp.valid_until = valid_until;
    rebind(sp)
}

fn swap_calldata(
    in_token: ContractAddress, in_amount: u128, proceeds: Array<Proceeds>,
) -> Span<felt252> {
    let mut data = array![];
    in_token.serialize(ref data);
    in_amount.serialize(ref data);
    proceeds.span().serialize(ref data);
    data.span()
}

fn bind_intent(mut sp: Spend, intent: ExecutionIntent) -> (Spend, ExecutionIntent) {
    sp.intent = hash_intent_of(sp.chain, sp.pool.into(), sp.asset, sp.withdrawal, @intent);
    (rebind(sp), intent)
}

fn swap(
    e: Env,
    nf_seed: felt252,
    adapter: ContractAddress,
    budget: u128,
    out_token: ContractAddress,
    out_amount: u128,
) -> (Spend, ExecutionIntent) {
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 1000000,
        calldata: swap_calldata(
            e.erc20.contract_address,
            budget,
            array![Proceeds { note_id: 77, token: out_token, amount: out_amount }],
        ),
        destinations: array![
            OpenDestination {
                note_id: 77,
                token: out_token,
                minimum: 1,
                inner: digest(900),
                ciphertext: payload(9),
            },
        ]
            .span(),
    };
    bind_intent(spend(e, nf_seed, e.erc20.contract_address.into(), adapter.into(), budget), intent)
}

fn out_token_funding(adapter: ContractAddress, amount: u256) -> ContractAddress {
    let b = deploy("E2EToken", array![test_address().into(), 1000000, 0]);
    IFaucetDispatcher { contract_address: b }.faucet(adapter, amount);
    b
}

fn shadow_spend(
    e: Env, nf_seed: felt252, shadow: ContractAddress, identity: Span<felt252>,
) -> (Spend, ExecutionIntent) {
    let b = out_token_funding(shadow, 500);
    let mut calldata = array![];
    array![Proceeds { note_id: 88, token: b, amount: 250 }].span().serialize(ref calldata);
    let intent = ExecutionIntent {
        kind: COMPUTE,
        adapter: shadow,
        nonce: 0,
        expiry: 1000000,
        calldata: calldata.span(),
        destinations: array![
            OpenDestination {
                note_id: 88,
                token: b,
                minimum: 200,
                inner: digest(600),
                ciphertext: payload(12),
            },
        ]
            .span(),
    };
    let mut sp = spend(e, nf_seed, e.erc20.contract_address.into(), shadow.into(), 30);
    sp.identity = identity;
    bind_intent(sp, intent)
}

#[starknet::interface]
trait IERC721SafeTransfer<T> {
    fn safe_transfer_from(
        ref self: T, from: ContractAddress, to: ContractAddress, token_id: u256, data: Span<felt252>,
    );
}

fn hook_data(seed: felt252) -> Span<felt252> {
    let mut d = array![];
    d.append_span(digest(seed));
    d.append_span(payload(seed));
    d.span()
}

fn bump(words: Span<felt252>, i: u32) -> Span<felt252> {
    let mut out = array![];
    for k in 0..words.len() {
        out.append(if k == i {
            *words.at(k) + 1
        } else {
            *words.at(k)
        });
    }
    out.span()
}

// ---------------------------------------------------------------- bootstrap (§8.4)

#[test]
#[feature("safe_dispatcher")]
fn constructor_checks_its_parameters() {
    let class = declare("PoolV4").unwrap_syscall().contract_class();
    let me = test_address();
    let fails = |args: Array<felt252>| {
        match class.deploy(@args) {
            Ok(_) => panic!("expected a failed deployment"),
            Err(data) => *data.at(0),
        }
    };
    assert_eq!(fails(pool_args(addr(0), true, E, Q, W, T)), 'ZERO_OWNER');
    assert_eq!(fails(pool_args(me, true, E, 0, W, T)), 'EXPIRY_RULES');
    assert_eq!(fails(pool_args(me, true, 0x100000000, Q, 0x200000000, T)), 'EXPIRY_RULES');
    assert_eq!(fails(pool_args(me, true, E, Q, E + Q - 1, T)), 'ROOT_WINDOW');
    assert_eq!(fails(pool_args(me, true, 0, 1, 0x100000000, T)), 'ROOT_WINDOW');
    assert_eq!(fails(pool_args(me, true, E, Q, W, 0)), 'TIMELOCK');
    let mut spy = spy_events();
    let (pool, _) = class.deploy(@pool_args(me, false, E, Q, E + Q, T)).unwrap_syscall();
    spy.assert_emitted(
        @array![
            (
                pool,
                Event::OwnershipTransferred(
                    OwnershipTransferred { previous_owner: addr(0), new_owner: me },
                ),
            ),
        ],
    );
    let p = IPoolV4Dispatcher { contract_address: pool };
    let safe = IPoolV4SafeDispatcher { contract_address: pool };
    assert_eq!(
        p.get_parameters(),
        Parameters { expiry_window: E, quantum: Q, root_window: E + Q, timelock: T },
    );
    assert_eq!(p.get_owner(), me);
    assert_eq!(p.get_verifier(R0), addr(0));
    assert_eq!(p.get_verifier('P1'), addr(0));
    assert_eq!(reason(safe.get_verifier('R1')), 'VERIFIER_KIND');
}

#[test]
#[feature("safe_dispatcher")]
fn nothing_enters_before_initialize() {
    let e = fresh(true);
    assert_eq!(
        reason(e.safe.deposit(e.erc20.contract_address, 10, digest(7), payload(1))),
        'NOT_INITIALIZED',
    );
    assert_eq!(
        reason(e.safe.apply_spend(transfer(e, 1000), array![].span())),
        'NOT_INITIALIZED',
    );
    let (sp, intent) = swap(e, 2000, addr(0x5a), 10, e.erc20.contract_address, 1);
    assert_eq!(
        reason(e.safe.apply_spend_with_invoke(sp, intent, array![].span())),
        'NOT_INITIALIZED',
    );
    let hooks = IAssetReceiverSafeDispatcher { contract_address: e.pool.contract_address };
    let mut data = array![];
    data.append_span(digest(1));
    data.append_span(payload(1));
    assert_eq!(
        reason(hooks.on_erc721_received(test_address(), test_address(), 1, data.span())),
        'NOT_INITIALIZED',
    );
    assert_eq!(
        reason(hooks.on_erc1155_received(test_address(), test_address(), 1, 1, data.span())),
        'NOT_INITIALIZED',
    );
    assert_eq!(reason(e.safe.propose(R0, 0x1)), 'NOT_INITIALIZED');
}

#[test]
#[feature("safe_dispatcher")]
fn initialize_once_by_the_owner() {
    let e = fresh(true);
    let r0 = deploy("MockVerifier", array![1]);
    let shadow: ClassHash = 0x5ad0.try_into().unwrap();
    let none = array![].span();
    start_cheat_caller_address(e.pool.contract_address, addr(STRANGER));
    assert_eq!(reason(e.safe.initialize(r0, r0, none)), 'NOT_OWNER');
    stop_cheat_caller_address(e.pool.contract_address);
    assert_eq!(reason(e.safe.initialize(addr(0), addr(0), none)), 'ZERO_VERIFIER');
    assert_eq!(
        reason(e.safe.initialize(r0, r0, array![0.try_into().unwrap()].span())),
        'ZERO_CLASS',
    );
    let mut spy = spy_events();
    e.pool.initialize(r0, r0, array![shadow].span());
    let pool = e.pool.contract_address;
    spy.assert_emitted(
        @array![
            (pool, Event::VerifierChanged(VerifierChanged { kind: R0, verifier: r0 })),
            (pool, Event::ShadowClassSet(ShadowClassSet { class_hash: shadow, allowed: true })),
        ],
    );
    assert_eq!(e.pool.get_verifier(R0), r0);
    assert!(e.pool.is_shadow_class(shadow));
    assert_eq!(reason(e.safe.initialize(r0, r0, none)), 'INITIALIZED');
    e.pool.deposit(e.erc20.contract_address, 10, digest(7), payload(1));
    assert_eq!(e.tree.get_leaf_count(), 1);
}

#[test]
#[should_panic(expected: 'TREE_NOT_EMPTY')]
fn initialize_requires_an_empty_tree() {
    let e = fresh(true);
    store(e.pool.contract_address, selector!("tree_count"), array![1].span());
    let init_verifier = deploy("MockVerifier", array![1]);
    e.pool.initialize(init_verifier, init_verifier, array![].span());
}

// ---------------------------------------------------------------- timelock (§8.4)

#[test]
#[feature("safe_dispatcher")]
fn timelock_for_r0_verifier() {
    let e = env();
    let pool = e.pool.contract_address;
    let original = e.pool.get_verifier(R0);
    let a: felt252 = deploy("MockVerifier", array![1]).into();
    let b: felt252 = deploy("MockVerifier", array![1]).into();
    start_cheat_block_timestamp_global(NOW);
    let mut spy = spy_events();
    e.pool.propose(R0, a);
    spy.assert_emitted(
        @array![(pool, Event::Proposed(Proposed { key: R0, value: a, eta: NOW + T }))],
    );
    assert_eq!(e.pool.get_proposal(R0), (a, NOW + T));
    assert_eq!(e.pool.get_verifier(R0), original);

    start_cheat_block_timestamp_global(NOW + T - 1);
    assert_eq!(reason(e.safe.apply(R0)), 'TIMELOCK');

    e.pool.cancel(R0);
    spy.assert_emitted(@array![(pool, Event::Cancelled(Cancelled { key: R0, value: a }))]);
    assert_eq!(e.pool.get_proposal(R0), (0, 0));
    start_cheat_block_timestamp_global(NOW + T);
    assert_eq!(reason(e.safe.apply(R0)), 'NO_PROPOSAL');
    assert_eq!(reason(e.safe.cancel(R0)), 'NO_PROPOSAL');

    // Re-propose, then replace before eta.
    e.pool.propose(R0, a);
    assert_eq!(e.pool.get_proposal(R0), (a, NOW + 2 * T));
    start_cheat_block_timestamp_global(NOW + T + 10);
    let mut replaced = spy_events();
    e.pool.propose(R0, b);
    replaced.assert_emitted(
        @array![
            (pool, Event::Cancelled(Cancelled { key: R0, value: a })),
            (pool, Event::Proposed(Proposed { key: R0, value: b, eta: NOW + 2 * T + 10 })),
        ],
    );
    start_cheat_block_timestamp_global(NOW + 2 * T);
    assert_eq!(reason(e.safe.apply(R0)), 'TIMELOCK');

    start_cheat_block_timestamp_global(NOW + 2 * T + 10);
    e.pool.apply(R0);
    spy.assert_emitted(
        @array![
            (
                pool,
                Event::VerifierChanged(
                    VerifierChanged { kind: R0, verifier: b.try_into().unwrap() },
                ),
            ),
        ],
    );
    assert_eq!(e.pool.get_verifier(R0).into(), b);
    assert_eq!(e.pool.get_proposal(R0), (0, 0));

    // Owner-only and input guards.
    start_cheat_caller_address(pool, addr(STRANGER));
    assert_eq!(reason(e.safe.propose(R0, 0x1)), 'NOT_OWNER');
    assert_eq!(reason(e.safe.apply(R0)), 'NOT_OWNER');
    assert_eq!(reason(e.safe.cancel(R0)), 'NOT_OWNER');
    stop_cheat_caller_address(pool);
    assert_eq!(reason(e.safe.propose(R0, 0)), 'ZERO_VERIFIER');
    assert_eq!(
        reason(
            e.safe.propose(
                R0, 0x800000000000000000000000000000000000000000000000000000000000000,
            ),
        ),
        'VERIFIER_ADDRESS',
    );
    assert!(e.pool.get_verifier('P1').into() != 0);
    assert_eq!(reason(e.safe.get_verifier('R1')), 'VERIFIER_KIND');
}

#[test]
#[feature("safe_dispatcher")]
fn proposals_lapse_after_a_second_period() {
    let e = env();
    let v: felt252 = deploy("MockVerifier", array![1]).into();
    e.pool.propose(R0, v);
    start_cheat_block_timestamp_global(NOW + 2 * T + 1);
    assert_eq!(reason(e.safe.apply(R0)), 'PROPOSAL_LAPSED');
    assert_eq!(e.pool.get_proposal(R0), (v, NOW + T));
    e.pool.propose(R0, v);
    start_cheat_block_timestamp_global(NOW + 4 * T + 1);
    e.pool.apply(R0);
    assert_eq!(e.pool.get_verifier(R0).into(), v);
}

#[test]
#[feature("safe_dispatcher")]
fn shadow_classes_take_the_timelock() {
    let e = env();
    let pool = e.pool.contract_address;
    let class_hash: ClassHash = 0x5ad0.try_into().unwrap();
    let k: felt252 = class_hash.into();
    let mut spy = spy_events();
    e.pool.propose(k, 1);
    spy.assert_emitted(
        @array![(pool, Event::Proposed(Proposed { key: k, value: 1, eta: NOW + T }))],
    );
    assert!(!e.pool.is_shadow_class(class_hash));
    start_cheat_block_timestamp_global(NOW + T - 1);
    assert_eq!(reason(e.safe.apply(k)), 'TIMELOCK');
    start_cheat_block_timestamp_global(NOW + T);
    e.pool.apply(k);
    spy.assert_emitted(
        @array![(pool, Event::ShadowClassSet(ShadowClassSet { class_hash, allowed: true }))],
    );
    assert!(e.pool.is_shadow_class(class_hash));

    e.pool.propose(k, 0);
    assert_eq!(e.pool.get_proposal(k), (0, NOW + 2 * T));
    assert_eq!(reason(e.safe.apply(k)), 'TIMELOCK');
    assert!(e.pool.is_shadow_class(class_hash));
    start_cheat_block_timestamp_global(NOW + 2 * T);
    e.pool.apply(k);
    assert!(!e.pool.is_shadow_class(class_hash));

    assert_eq!(reason(e.safe.propose(k, 2)), 'SHADOW_VALUE');
    assert_eq!(reason(e.safe.propose(0, 1)), 'ZERO_CLASS');
    start_cheat_caller_address(pool, addr(STRANGER));
    assert_eq!(reason(e.safe.propose(k, 1)), 'NOT_OWNER');
}

#[test]
#[feature("safe_dispatcher")]
fn applied_verifier_decides() {
    let e = env();
    let reject: felt252 = deploy("MockVerifier", array![0]).into();
    e.pool.propose(R0, reject);
    e.pool.apply_spend(transfer(e, 1000), array![].span());
    start_cheat_block_timestamp_global(NOW + T);
    e.pool.apply(R0);
    assert_eq!(
        reason(e.safe.apply_spend(transfer(e, 2000), array![].span())),
        'PROOF_REJECTED',
    );
}

// ---------------------------------------------------------------- ownership (§8.4)

#[test]
#[feature("safe_dispatcher")]
fn ownership_moves_in_two_steps() {
    let e = env();
    let pool = e.pool.contract_address;
    let me = test_address();
    let next = addr(0x0e1);
    start_cheat_caller_address(pool, addr(STRANGER));
    assert_eq!(reason(e.safe.transfer_ownership(addr(STRANGER))), 'NOT_OWNER');
    stop_cheat_caller_address(pool);
    let mut spy = spy_events();
    e.pool.transfer_ownership(next);
    spy.assert_emitted(
        @array![
            (
                pool,
                Event::OwnershipTransferStarted(
                    OwnershipTransferStarted { previous_owner: me, new_owner: next },
                ),
            ),
        ],
    );
    assert_eq!(e.pool.get_owner(), me);
    assert_eq!(e.pool.get_pending_owner(), next);

    start_cheat_caller_address(pool, next);
    assert_eq!(reason(e.safe.propose(R0, 0x1)), 'NOT_OWNER');
    start_cheat_caller_address(pool, addr(STRANGER));
    assert_eq!(reason(e.safe.accept_ownership()), 'NOT_PENDING_OWNER');
    start_cheat_caller_address(pool, next);
    e.pool.accept_ownership();
    spy.assert_emitted(
        @array![
            (
                pool,
                Event::OwnershipTransferred(
                    OwnershipTransferred { previous_owner: me, new_owner: next },
                ),
            ),
        ],
    );
    assert_eq!(e.pool.get_owner(), next);
    assert_eq!(e.pool.get_pending_owner(), addr(0));
    e.pool.propose(R0, 0x1);

    e.pool.transfer_ownership(me);
    e.pool.transfer_ownership(addr(0));
    stop_cheat_caller_address(pool);
    assert_eq!(reason(e.safe.accept_ownership()), 'NOT_PENDING_OWNER');
    assert_eq!(reason(e.safe.propose(R0, 0x1)), 'NOT_OWNER');
    start_cheat_caller_address(pool, addr(0));
    assert_eq!(reason(e.safe.accept_ownership()), 'NOT_PENDING_OWNER');
}

// ---------------------------------------------------------------- roots (§8.3, F02)

#[test]
fn current_root_accepted_after_a_long_idle() {
    let e = env();
    let root = e.tree.get_root();
    at_block(START + 3 * W + 7);
    let sp = transfer(e, 1000);
    assert!(sp.root == root);
    e.pool.apply_spend(sp, array![].span());
}

#[test]
#[feature("safe_dispatcher")]
fn replaced_root_window_boundary() {
    let e = env();
    let root = e.tree.get_root();
    assert_eq!(e.tree.get_root_superseded_at(root), 0);
    let replaced = START + 5;
    at_block(replaced);
    e.pool.deposit(e.erc20.contract_address, 10, digest(8), payload(1));
    assert_eq!(e.tree.get_root_superseded_at(root), replaced + 1);
    assert!(e.tree.root_is_known(root));

    at_block(replaced + W);
    assert!(e.tree.root_is_known(root));
    let mut sp = transfer(e, 1000);
    sp.root = root;
    e.pool.apply_spend(rebind(sp), array![].span());

    at_block(replaced + W + 1);
    assert!(!e.tree.root_is_known(root));
    let mut sp = transfer(e, 2000);
    sp.root = root;
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), array![].span())), 'UNKNOWN_ROOT');

    let mut sp = transfer(e, 3000);
    sp.root = digest(123);
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), array![].span())), 'UNKNOWN_ROOT');
}

#[test]
fn junk_appends_do_not_age_a_root() {
    let e = env_with(false);
    let root = e.tree.get_root();
    for i in 0..129_u32 {
        let seed: felt252 = (10000 + 1000 * i).into();
        e.pool.apply_spend(transfer(e, seed), array![].span());
    }
    assert_eq!(e.tree.get_leaf_count(), 1 + 258);
    let mut sp = withdraw(e, 5, 100);
    sp.root = root;
    e.pool.apply_spend(rebind(sp), array![].span());
    assert_eq!(e.erc20.balance_of(addr(RECIPIENT)), 100);
}

/// R0 spends settle through a real RoutingAdapter pinning `'TMPZR0_DIRECT_B2S'`.
#[test]
#[feature("safe_dispatcher")]
fn r0_spends_through_a_routing_adapter() {
    let e = fresh(true);
    let statement = deploy("MockVerifier", array![1]);
    let class: felt252 = get_class_hash_at_syscall(statement).unwrap_syscall().into();
    let route = Route {
        statement,
        statement_class: class,
        account_tag: 'TMPZR0_DIRECT_B2S',
        os_program: 0x05,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 50,
    };
    let mut args = array![e.pool.contract_address.into(), R0];
    array![route].span().serialize(ref args);
    let adapter = deploy("RoutingAdapter", args);
    e.pool.initialize(adapter, adapter, array![].span());
    e.pool.deposit(e.erc20.contract_address, 1000, digest(7), payload(1));

    let sp = withdraw(e, 3000, 100);
    let chain = get_tx_info().unbox().chain_id;
    let facts = |tag: felt252, binding: felt252, base: u64| -> Span<felt252> {
        let message = array![
            statement.into(), 0, 5, class, tag, chain, e.pool.contract_address.into(), binding,
        ];
        array![
            'PROOF2', 'VIRTUAL_SNOS', 0x05, 'VIRTUAL_SNOS0', base.into(), 0xb10c, 0, 1,
            poseidon_hash_span(message.span()),
        ]
            .span()
    };
    let (base, binding) = (START - 10, sp.binding);
    start_cheat_proof_facts(adapter, facts('TMPZR0_PAYMENT_V6', binding, base));
    assert_eq!(reason(e.safe.apply_spend(sp, array![].span())), 'NO_ROUTE');
    start_cheat_proof_facts(adapter, facts('TMPZR0_DIRECT_B2S', binding + 1, base));
    assert_eq!(reason(e.safe.apply_spend(sp, array![].span())), 'NO_ROUTE');
    start_cheat_proof_facts(adapter, facts('TMPZR0_DIRECT_B2S', binding, START - 51));
    assert_eq!(reason(e.safe.apply_spend(sp, array![].span())), 'PROOF_AGE');
    start_cheat_proof_facts(adapter, facts('TMPZR0_DIRECT_B2S', binding, START - 50));
    e.pool.apply_spend(sp, array![].span());
    assert_eq!(e.erc20.balance_of(addr(RECIPIENT)), 100);
}

// ---------------------------------------------------------------- expiry (§8.2, F07)

#[test]
#[feature("safe_dispatcher")]
fn expiry_boundaries() {
    let e = env();
    at_block(1000);
    e.pool.apply_spend(with_valid_until(transfer(e, 1000), 1000), array![].span());

    at_block(1001);
    assert_eq!(
        reason(e.safe.apply_spend(with_valid_until(transfer(e, 2000), 1000), array![].span())),
        'SPEND_EXPIRED',
    );
    assert_eq!(
        reason(e.safe.apply_spend(with_valid_until(transfer(e, 2000), 1050), array![].span())),
        'VALID_UNTIL_GRID',
    );
    e.pool.apply_spend(with_valid_until(transfer(e, 2000), 2600), array![].span());
    assert_eq!(
        reason(e.safe.apply_spend(with_valid_until(transfer(e, 3000), 2700), array![].span())),
        'VALID_UNTIL_AHEAD',
    );

    at_block(1000);
    e.pool.apply_spend(with_valid_until(transfer(e, 3000), 2600), array![].span());
    assert_eq!(
        reason(e.safe.apply_spend(with_valid_until(transfer(e, 4000), 2700), array![].span())),
        'VALID_UNTIL_AHEAD',
    );

    at_block(0);
    assert_eq!(
        reason(e.safe.apply_spend(with_valid_until(transfer(e, 4000), 0), array![].span())),
        'SPEND_EXPIRED',
    );
}

#[test]
fn sdk_valid_until_lands_through_its_window() {
    let e = env();
    let mut seed: felt252 = 10000;
    for latest in array![1000_u64, 1001, 1099, 1100, 123456] {
        at_block(latest);
        let vu = sdk_valid_until(latest);
        assert!(vu % Q == 0 && vu >= latest + E && vu <= latest + E + Q);
        e.pool.apply_spend(transfer(e, seed), array![].span());
        let late = transfer(e, seed + 1000);
        at_block(vu);
        e.pool.apply_spend(late, array![].span());
        seed += 10000;
    }
}

#[test]
#[should_panic(expected: 'SPEND_EXPIRED')]
fn invoke_spends_expire_too() {
    let e = env();
    let adapter = deploy("MockSwapAdapter", array![]);
    let b = out_token_funding(adapter, 500);
    let (sp, intent) = swap(e, 1000, adapter, 40, b, 480);
    at_block(sp.valid_until + 1);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

// ---------------------------------------------------------------- binding (TMR0_BIND_B2S)

#[test]
fn every_field_is_bound() {
    let e = env();
    let adapter: felt252 = 0xada;
    let base = || {
        let mut sp = spend(e, 1000, e.erc20.contract_address.into(), adapter, 40);
        sp.intent = 0x1234;
        sp.identity = digest(40);
        sp
    };
    let b = compute_binding(@base());
    let mut n: u32 = 0;
    for field in 0..19_u32 {
        let mut v = base();
        let o0 = *v.outputs.at(0);
        let o1 = *v.outputs.at(1);
        let (c0, t0, c1, t1) = (o0.commitment, o0.ciphertext, o1.commitment, o1.ciphertext);
        let set = |c0, t0, c1, t1| array![
            Output { commitment: c0, ciphertext: t0 },
            Output { commitment: c1, ciphertext: t1 },
        ]
            .span();
        match field {
            0 => v.chain += 1,
            1 => v.pool = addr(v.pool.into() + 1),
            2 => v.asset += 1,
            3 => v.root = bump(v.root, 0),
            4 => v.root = bump(v.root, 1),
            5 => v.nullifiers = bump(v.nullifiers, 0),
            6 => v.nullifiers = bump(v.nullifiers, 3),
            7 => v.outputs = set(bump(c0, 0), t0, c1, t1),
            8 => v.outputs = set(c0, t0, bump(c1, 1), t1),
            9 => v.outputs = set(c0, bump(t0, 9), c1, t1),
            10 => v.outputs = set(c0, t0, c1, bump(t1, 0)),
            11 => v.outputs = set(c1, t1, c0, t0),
            12 => v.withdrawal = Withdrawal { recipient: addr(adapter + 1), amount: 40 },
            13 => v.withdrawal = Withdrawal { recipient: addr(adapter), amount: 41 },
            14 => v.intent += 1,
            15 => v.identity = bump(v.identity, 0),
            16 => v.identity = bump(v.identity, 1),
            17 => v.valid_until += Q,
            _ => v.valid_until -= Q,
        }
        assert!(compute_binding(@v) != b, "field {} is not bound", field);
        n += 1;
    }
    assert_eq!(n, 19);
}

#[test]
#[should_panic(expected: 'BAD_BINDING')]
fn valid_until_is_bound_at_the_pool() {
    let e = env();
    let mut sp = transfer(e, 1000);
    sp.valid_until = sp.valid_until - Q;
    e.pool.apply_spend(sp, array![].span());
}

/// Checks that `spend::compute_binding` produces the exact binding returned by
/// `templar_b2s_relation::spend::spend` on a real single-input transfer witness.
#[test]
fn pool_binding_matches_relation_directly() {
    let chain: felt252 = 'SN_SEPOLIA';
    let pool_addr: ContractAddress = addr(0x123456);
    let token: felt252 = 0xabcdef;
    let ct0 = payload(10);
    let ct1 = payload(20);
    let d0 = delivery_digest(ct0);
    let d1 = delivery_digest(ct1);
    let sk0 = blake::from_u256(u256 { low: 11, high: 22 });
    let rho0 = blake::from_u256(u256 { low: 33, high: 44 });
    let sk1 = blake::from_u256(u256 { low: 55, high: 66 });
    let rho1 = blake::from_u256(u256 { low: 77, high: 88 });
    let recv0 = blake::from_u256(u256 { low: 101, high: 102 });
    let orho0 = blake::from_u256(u256 { low: 103, high: 104 });
    let recv1 = blake::from_u256(u256 { low: 201, high: 202 });
    let orho1 = blake::from_u256(u256 { low: 203, high: 204 });
    let scope = blake::from_u256(u256 { low: 301, high: 302 });

    let ak0 = blake::auth(sk0);
    let nk0 = blake::nk(sk0);
    let in_cm0 = blake::note(chain, pool_addr.into(), token, 500, blake::inner(blake::owner(ak0, nk0), rho0));
    let mut root = in_cm0;
    for level in 0..TREE_DEPTH {
        root = node(level, root, zero_digest(level));
    }
    let nf0 = blake::nullifier(nk0, in_cm0, 0);
    let ak1 = blake::auth(sk1);
    let nk1 = blake::nk(sk1);
    let in_cm1 = blake::note(chain, pool_addr.into(), token, 0, blake::inner(blake::owner(ak1, nk1), rho1));
    let nf1 = blake::nullifier(nk1, in_cm1, 1);
    let out_cm0 = blake::note(chain, pool_addr.into(), token, 300, blake::inner(recv0, orho0));
    let out_cm1 = blake::note(chain, pool_addr.into(), token, 200, blake::inner(recv1, orho1));

    let mut data: Array<felt252> = array![
        pool_addr.into(), d0, d1, 0, 0, 0, 2600, token, 1, 0,
    ];
    blake::append(scope, ref data);
    // Input 0 at position 0 with empty-subtree siblings.
    blake::append(sk0, ref data);
    blake::append(rho0, ref data);
    data.append(500);
    data.append(0);
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    // Dummy input 1 at position 1 with empty-subtree siblings.
    blake::append(sk1, ref data);
    blake::append(rho1, ref data);
    data.append(0);
    data.append(1);
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    // Outputs.
    blake::append(recv0, ref data);
    blake::append(orho0, ref data);
    data.append(300);
    blake::append(recv1, ref data);
    blake::append(orho1, ref data);
    data.append(200);

    let [rel_chain, rel_pool, rel_binding] = templar_b2s_relation::spend::spend(chain, data.span());
    assert_eq!(rel_chain, chain);
    assert_eq!(rel_pool, pool_addr.into());

    let mut nfs = array![];
    nfs.append_span(digest_to_span(nf0));
    nfs.append_span(digest_to_span(nf1));
    let sp = Spend {
        chain,
        pool: pool_addr,
        asset: 0,
        root: digest_to_span(root),
        nullifiers: nfs.span(),
        outputs: array![
            Output { commitment: digest_to_span(out_cm0), ciphertext: ct0 },
            Output { commitment: digest_to_span(out_cm1), ciphertext: ct1 },
        ]
            .span(),
        withdrawal: Withdrawal { recipient: addr(0), amount: 0 },
        intent: 0,
        identity: zero_digest_span(),
        valid_until: 2600,
        binding: rel_binding,
    };
    assert_eq!(compute_binding(@sp), rel_binding);
}

// ---------------------------------------------------------------- no fees, no gating (§8.6)

#[test]
fn any_account_deposits_and_any_account_submits() {
    let e = env();
    let pool = e.pool.contract_address;
    let fresh_account = addr(0xf2e54);
    let submitter = addr(0x7417d);
    IFaucetDispatcher { contract_address: e.erc20.contract_address }.faucet(fresh_account, 500);
    start_cheat_caller_address(e.erc20.contract_address, fresh_account);
    e.erc20.approve(pool, 500);
    stop_cheat_caller_address(e.erc20.contract_address);
    start_cheat_caller_address(pool, fresh_account);
    e.pool.deposit(e.erc20.contract_address, 500, digest(70), payload(3));
    stop_cheat_caller_address(pool);
    assert_eq!(e.erc20.balance_of(fresh_account), 0);
    assert_eq!(e.pool.get_held(e.erc20.contract_address.into()), 1500);

    start_cheat_caller_address(pool, submitter);
    e.pool.apply_spend(withdraw(e, 1000, 1500), array![].span());
    stop_cheat_caller_address(pool);
    assert_eq!(e.erc20.balance_of(addr(RECIPIENT)), 1500);
    assert_eq!(e.erc20.balance_of(submitter), 0);
    assert_eq!(e.pool.get_held(e.erc20.contract_address.into()), 0);
}

// ---------------------------------------------------------------- tree inside PoolV4

#[test]
fn empty_nodes_are_blake_zeros() {
    let e = env();
    assert!(e.tree.get_node(5, 1000) == digest_to_span(zero_digest(5)));
    assert!(e.tree.get_node(TREE_DEPTH, 0) == e.tree.get_root());
}

#[test]
fn pool_v4_tree_roots_agree_between_modes() {
    // Two separate deployed pools with the same spends: one stores nodes, one uses frontier.
    at_block(START);
    start_cheat_block_timestamp_global(NOW);
    let verifier = deploy("MockVerifier", array![1]);

    let nodes_addr = deploy("PoolV4", pool_args(test_address(), true, E, Q, W, T));
    let frontier_addr = deploy("PoolV4", pool_args(test_address(), false, E, Q, W, T));
    let p_nodes = IPoolV4Dispatcher { contract_address: nodes_addr };
    let p_frontier = IPoolV4Dispatcher { contract_address: frontier_addr };
    let t_nodes = ITreeV4Dispatcher { contract_address: nodes_addr };
    let t_frontier = ITreeV4Dispatcher { contract_address: frontier_addr };
    p_nodes.initialize(verifier, verifier, array![].span());
    p_frontier.initialize(verifier, verifier, array![].span());

    // Identical leaf commitments (via spends, which embed commitments directly regardless of pool address).
    let mut seed: felt252 = 100;
    let mut i: u32 = 0;
    while i < 6 {
        let mut nfs = array![];
        nfs.append_span(digest(seed));
        nfs.append_span(digest(seed + 1));
        let nfs_span = nfs.span();
        let outs = array![
            Output { commitment: digest(seed + 10), ciphertext: payload(2) },
            Output { commitment: digest(seed + 20), ciphertext: payload(3) },
        ]
            .span();
        let make_spend = |pool_addr: ContractAddress, root: Span<felt252>| {
            let mut sp = Spend {
                chain: get_tx_info().unbox().chain_id,
                pool: pool_addr,
                asset: 0,
                root,
                nullifiers: nfs_span,
                outputs: outs,
                withdrawal: Withdrawal { recipient: addr(0), amount: 0 },
                intent: 0,
                identity: zero_digest_span(),
                valid_until: sdk_valid_until(get_block_number()),
                binding: 0,
            };
            sp.binding = compute_binding(@sp);
            sp
        };
        p_nodes.apply_spend(make_spend(nodes_addr, t_nodes.get_root()), array![].span());
        p_frontier.apply_spend(make_spend(frontier_addr, t_frontier.get_root()), array![].span());
        assert!(t_nodes.get_root() == t_frontier.get_root());
        assert_eq!(t_nodes.get_leaf_count(), t_frontier.get_leaf_count());
        seed += 100;
        i += 1;
    }
    assert_eq!(t_nodes.get_leaf_count(), 12);
    assert!(t_nodes.get_node(TREE_DEPTH, 0) == t_frontier.get_root());
}

// ---------------------------------------------------------------- F17

#[test]
#[should_panic(expected: 'DEPOSIT_AMOUNT')]
fn fee_on_top_deposit_rejected() {
    let e = env();
    let token = deploy("FeeOnTopToken", array![]);
    let fee = IFeeOnTopDispatcher { contract_address: token };
    fee.faucet(test_address(), 1000);
    fee.set_fees(true, false);
    IERC20Dispatcher { contract_address: token }.approve(e.pool.contract_address, 1000);
    e.pool.deposit(token, 100, digest(9), payload(9));
}

#[test]
#[should_panic(expected: 'DEPOSIT_AMOUNT')]
fn fee_on_transfer_deposit_rejected() {
    let e = env();
    let token = deploy("FeeToken", array![]);
    IFaucetDispatcher { contract_address: token }.faucet(test_address(), 1000);
    IERC20Dispatcher { contract_address: token }.approve(e.pool.contract_address, 1000);
    e.pool.deposit(token, 100, digest(9), payload(9));
}

#[test]
#[should_panic(expected: 'PAYOUT_AMOUNT')]
fn fee_on_top_payout_rejected() {
    let e = env();
    let token = deploy("FeeOnTopToken", array![]);
    let fee = IFeeOnTopDispatcher { contract_address: token };
    fee.faucet(test_address(), 1000);
    IERC20Dispatcher { contract_address: token }.approve(e.pool.contract_address, 1000);
    e.pool.deposit(token, 100, digest(9), payload(9));
    fee.faucet(e.pool.contract_address, 1);
    fee.set_fees(false, true);
    e.pool.apply_spend(spend(e, 1000, token.into(), RECIPIENT, 50), array![].span());
}

/// Open-note proceeds pulled from the adapter follow F17 as well.
#[test]
#[should_panic(expected: 'OPEN_NOTE_FUNDING')]
fn fee_on_top_open_note_funding_rejected() {
    let e = env();
    let adapter = deploy("MockSwapAdapter", array![]);
    let token = deploy("FeeOnTopToken", array![]);
    let fee = IFeeOnTopDispatcher { contract_address: token };
    fee.faucet(adapter, 1000);
    fee.set_fees(true, false);
    let (sp, intent) = swap(e, 1000, adapter, 40, token, 480);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

/// An INVOKE cannot target an allowlisted shadow class, which would act for an identity the
/// spend never proved (F18).
#[test]
#[should_panic(expected: 'INVOKE_TARGET')]
fn invoke_cannot_target_a_shadow_class() {
    let e = env();
    let adapter = deploy("MockSwapAdapter", array![]);
    allow_shadow(e, get_class_hash_at_syscall(adapter).unwrap_syscall());
    let b = out_token_funding(adapter, 500);
    let (sp, intent) = swap(e, 1000, adapter, 40, b, 480);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

/// The INVOKE path end to end on Pool V4: budget paid, proceeds into an open note, `held` for both.
#[test]
fn invoke_funds_an_open_note() {
    let e = env();
    let adapter = deploy("MockSwapAdapter", array![]);
    let b = out_token_funding(adapter, 500);
    let (sp, intent) = swap(e, 1000, adapter, 40, b, 480);
    let before = e.tree.get_leaf_count();
    let mut spy = spy_events();
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
    assert_eq!(e.tree.get_leaf_count(), before + 3);
    assert_eq!(e.pool.get_held(e.erc20.contract_address.into()), 960);
    assert_eq!(e.pool.get_held(b.into()), 480);
    assert_eq!(IERC20Dispatcher { contract_address: b }.balance_of(e.pool.contract_address), 480);
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::OpenNoteFunded(
                    OpenNoteFunded { position: 0, note_id: 77, index: before + 2, token: b, amount: 480 },
                ),
            ),
        ],
    );
}

/// A COMPUTE execution on an allowlisted shadow class, with the 256-bit identity handle.
#[test]
fn compute_funds_an_open_note() {
    let e = env();
    let shadow = deploy("MockShadowAnonymizer", array![]);
    allow_shadow(e, get_class_hash_at_syscall(shadow).unwrap_syscall());
    let (sp, intent) = shadow_spend(e, 1000, shadow, digest(40));
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
    assert_eq!(e.pool.get_held(e.erc20.contract_address.into()), 970);
}

// ---------------------------------------------------------------- spend guards (F28)

#[test]
#[feature("safe_dispatcher")]
fn spend_guards() {
    let e = env();
    let no = array![].span();
    let asset: felt252 = e.erc20.contract_address.into();

    let mut sp = transfer(e, 1000);
    sp.chain = 'SN_MAIN';
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'WRONG_CHAIN');

    let mut sp = transfer(e, 1000);
    sp.pool = addr(0x9001);
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'WRONG_POOL');

    let mut sp = transfer(e, 1000);
    let mut nfs = array![];
    nfs.append_span(zero_digest_span());
    nfs.append_span(digest(1100));
    sp.nullifiers = nfs.span();
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'ZERO_NULLIFIER');

    let mut sp = transfer(e, 1000);
    let mut nfs = array![];
    nfs.append_span(digest(1000));
    nfs.append_span(digest(1000));
    sp.nullifiers = nfs.span();
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'NULLIFIER_USED');

    let mut sp = withdraw(e, 1000, 10);
    sp.intent = 0x1;
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'INTENT_NEEDS_INVOKE');

    let mut sp = transfer(e, 1000);
    sp.identity = digest(40);
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'INTENT_NEEDS_INVOKE');

    let mut sp = withdraw(e, 1000, 10);
    sp.asset = 0x800000000000000000000000000000000000000000000000000000000000000;
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'ASSET_RANGE');

    assert_eq!(reason(e.safe.apply_spend(spend(e, 1000, asset, 0, 0), no)), 'EXIT_RULE');
    assert_eq!(reason(e.safe.apply_spend(spend(e, 1000, 0, RECIPIENT, 10), no)), 'EXIT_RULE');
    assert_eq!(reason(e.safe.apply_spend(spend(e, 1000, 0, RECIPIENT, 0), no)), 'BAD_WITHDRAWAL');

    let mut sp = withdraw(e, 1000, 10);
    sp.binding += 1;
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'BAD_BINDING');

    assert_eq!(reason(e.safe.apply_spend(withdraw(e, 1000, 1001), no)), 'HELD_UNDERFLOW');

    // Out-of-u128 commitment half rejected by `read_digest` in `outputs`.
    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output {
            commitment: array![0x100000000000000000000000000000000, 1].span(),
            ciphertext: payload(2),
        },
        Output { commitment: digest(2100), ciphertext: payload(3) },
    ]
        .span();
    assert_eq!(reason(e.safe.apply_spend(rebind(sp), no)), 'DIGEST_WORD');

    // Rollback preserves nullifier freshness.
    assert!(!e.pool.get_nullifier_spent(digest(1000)));
    e.pool.apply_spend(transfer(e, 1000), no);
    assert!(e.pool.get_nullifier_spent(digest(1000)));
    assert_eq!(reason(e.safe.apply_spend(transfer(e, 1000), no)), 'NULLIFIER_USED');
    // Delivery digests recorded at indices 0, 1, 2.
    assert_eq!(e.pool.get_delivery_digest(0), delivery_digest(payload(1)));
    assert_eq!(e.pool.get_delivery_digest(1), delivery_digest(payload(2)));
    assert_eq!(e.pool.get_delivery_digest(2), delivery_digest(payload(3)));
    assert_eq!(reason(e.safe.get_delivery_digest(3)), 'UNKNOWN_INDEX');
}

#[test]
#[feature("safe_dispatcher")]
fn execution_guards() {
    let e = env();
    let no = array![].span();
    let adapter = deploy("MockSwapAdapter", array![]);
    let b = out_token_funding(adapter, 500);

    // The spend's intent must match the submitted intent.
    let (sp, mut intent) = swap(e, 1000, adapter, 40, b, 480);
    intent.expiry += 1;
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'EXECUTION_INTENT');
    let (mut sp, intent) = swap(e, 1000, adapter, 40, b, 480);
    sp.intent = 0;
    assert_eq!(reason(e.safe.apply_spend_with_invoke(rebind(sp), intent, no)), 'EXECUTION_INTENT');

    // The intent's own expiry.
    let (sp, mut intent) = swap(e, 1000, adapter, 40, b, 480);
    intent.expiry = START - 1;
    let (sp, intent) = bind_intent(sp, intent);
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'EXECUTION_EXPIRED');

    // Adapter is never the pool itself and never zero.
    let (sp, mut intent) = swap(e, 1000, adapter, 40, b, 480);
    intent.adapter = e.pool.contract_address;
    let (sp, intent) = bind_intent(sp, intent);
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'EXECUTION_ADAPTER');
    let (sp, mut intent) = swap(e, 1000, adapter, 40, b, 480);
    intent.adapter = addr(0);
    let (sp, intent) = bind_intent(sp, intent);
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'EXECUTION_ADAPTER');

    // INVOKE carries no identity; COMPUTE requires one and an allowlisted class.
    let (mut sp, intent) = swap(e, 1000, adapter, 40, b, 480);
    sp.identity = digest(40);
    let (sp, intent) = bind_intent(sp, intent);
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'IDENTITY_UNEXPECTED');
    let shadow = deploy("MockShadowAnonymizer", array![]);
    let (sp, intent) = shadow_spend(e, 1000, shadow, zero_digest_span());
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'IDENTITY_REQUIRED');
    let (sp, intent) = shadow_spend(e, 1000, shadow, digest(40));
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'COMPUTE_TARGET');

    // Executions move ERC20 only.
    let nft = deploy("TestERC721", array![]);
    IMintDispatcher { contract_address: nft }.mint(test_address(), 1, 1);
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 1, hook_data(40));
    let nft_asset = asset_id(721, nft, 1);
    let (mut sp, intent) = swap(e, 1000, adapter, 1, b, 480);
    sp.asset = nft_asset;
    let (sp, intent) = bind_intent(sp, intent);
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, no)), 'EXECUTION_ASSET');
}

#[test]
#[feature("safe_dispatcher")]
fn tree_full() {
    let e = env_with(false);
    store(e.pool.contract_address, selector!("tree_count"), array![0xffffffff].span());
    assert_eq!(reason(e.safe.apply_spend(transfer(e, 1000), array![].span())), 'TREE_FULL');
    e.pool.deposit(e.erc20.contract_address, 10, digest(8), payload(1));
    assert_eq!(e.tree.get_leaf_count(), 0x100000000);
    assert_eq!(
        reason(e.safe.deposit(e.erc20.contract_address, 10, digest(9), payload(1))),
        'TREE_FULL',
    );
    assert_eq!(reason(e.safe.apply_spend(withdraw(e, 2000, 10), array![].span())), 'TREE_FULL');
}

// ---------------------------------------------------------------- V2 spend and ERC20 rules

#[test]
fn erc20_deposit_transfer_and_withdraw() {
    let e = env();
    let a: felt252 = e.erc20.contract_address.into();
    assert_eq!(e.pool.get_held(a), 1000);
    assert_eq!(e.pool.get_contract_standard(e.erc20.contract_address), ERC20);
    let before = e.tree.get_leaf_count();
    // An in-pool transfer publishes no asset and always appends two outputs.
    e.pool.apply_spend(transfer(e, 1000), array![].span());
    assert_eq!(e.tree.get_leaf_count(), before + 2);
    assert!(e.pool.get_nullifier_spent(digest(1000)) && e.pool.get_nullifier_spent(digest(1100)));
    // A withdrawal publishes the asset and pays it.
    e.pool.apply_spend(withdraw(e, 2000, 400), array![].span());
    assert_eq!(e.erc20.balance_of(addr(RECIPIENT)), 400);
    assert_eq!(e.pool.get_held(a), 600);
    assert_eq!(e.tree.get_leaf_count(), before + 4);
}

#[test]
#[should_panic(expected: 'ZERO_COMMITMENT')]
fn both_outputs_required() {
    let e = env();
    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output { commitment: digest(1), ciphertext: payload(2) },
        Output { commitment: zero_digest_span(), ciphertext: payload(3) },
    ]
        .span();
    e.pool.apply_spend(sp, array![].span());
}

#[test]
#[should_panic(expected: 'PAYLOAD_LENGTH')]
fn both_ciphertexts_required() {
    let e = env();
    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output { commitment: digest(1), ciphertext: payload(2) },
        Output { commitment: digest(2), ciphertext: array![].span() },
    ]
        .span();
    e.pool.apply_spend(sp, array![].span());
}

#[test]
#[should_panic(expected: 'PAYLOAD_LENGTH')]
fn short_ciphertext_rejected() {
    let e = env();
    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output { commitment: digest(1), ciphertext: array![1, 2, 3].span() },
        Output { commitment: digest(2), ciphertext: payload(3) },
    ]
        .span();
    e.pool.apply_spend(sp, array![].span());
}

#[test]
#[should_panic(expected: 'NULLIFIER_USED')]
fn dummy_nullifiers_are_spent_too() {
    let e = env();
    e.pool.apply_spend(transfer(e, 1000), array![].span());
    // A second spend reusing only the first spend's second (dummy) nullifier.
    let mut sp = transfer(e, 5000);
    let mut nfs = array![];
    nfs.append_span(digest(5000));
    nfs.append_span(digest(1100));
    sp.nullifiers = nfs.span();
    e.pool.apply_spend(rebind(sp), array![].span());
}

#[test]
#[should_panic(expected: 'BAD_RECIPIENT')]
fn withdrawal_to_the_pool_rejected() {
    let e = env();
    let pool: felt252 = e.pool.contract_address.into();
    e.pool
        .apply_spend(
            spend(e, 1000, e.erc20.contract_address.into(), pool, 10), array![].span(),
        );
}

#[test]
#[feature("safe_dispatcher")]
fn spend_encoding_guards() {
    let e = env();
    let no = array![].span();

    // First output zero commitment is rejected too.
    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output { commitment: zero_digest_span(), ciphertext: payload(2) },
        Output { commitment: digest(2), ciphertext: payload(3) },
    ]
        .span();
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'ZERO_COMMITMENT');

    // Out-of-range ciphertext word: every word of the 310-byte payload is below 2^248, word 9
    // included (B1 changed word 9's bound from 2^200).
    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output {
            commitment: digest(1),
            ciphertext: array![
                1, 2, 3, 4, 5, 6, 7, 8, 9,
                0x100000000000000000000000000000000000000000000000000000000000000,
            ]
                .span(),
        },
        Output { commitment: digest(2), ciphertext: payload(3) },
    ]
        .span();
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'PAYLOAD_WORD');

    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output {
            commitment: digest(1),
            ciphertext: array![
                0x100000000000000000000000000000000000000000000000000000000000000,
                2, 3, 4, 5, 6, 7, 8, 9, 10,
            ]
                .span(),
        },
        Output { commitment: digest(2), ciphertext: payload(3) },
    ]
        .span();
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'PAYLOAD_WORD');

    // Structural length checks on root, nullifiers, outputs, identity, and commitments.
    let mut sp = transfer(e, 1000);
    sp.root = array![1].span();
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'ROOT_LENGTH');

    let mut sp = transfer(e, 1000);
    sp.nullifiers = digest(1000);
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'INPUT_COUNT');

    let mut sp = transfer(e, 1000);
    sp.outputs = array![Output { commitment: digest(1), ciphertext: payload(2) }].span();
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'OUTPUT_COUNT');

    let mut sp = transfer(e, 1000);
    sp.identity = array![0].span();
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'IDENTITY_LENGTH');

    let mut sp = transfer(e, 1000);
    sp.outputs = array![
        Output { commitment: array![1].span(), ciphertext: payload(2) },
        Output { commitment: digest(2), ciphertext: payload(3) },
    ]
        .span();
    assert_eq!(reason(e.safe.apply_spend(sp, no)), 'COMMITMENT_LENGTH');
}

mod spigot;
mod spigot_vectors;
mod provisional;
mod f1_native;
