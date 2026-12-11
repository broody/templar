//! Functional open-note execution tests (`apply_spend_with_invoke`) ported from Pool V3's
//! `test_open_note.cairo` onto Pool V4 and Blake2s digests.
use core::testing::get_available_gas;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_number_global, start_cheat_block_timestamp_global, test_address,
};
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ClassHash, ContractAddress, SyscallResultTrait, get_block_number, get_tx_info};
use crate::open_note::{
    COMPUTE, ExecutionIntent, INVOKE, OpenDestination, hash_intent, identity_commitment,
    partial_commitment,
};
use crate::pool_v4::PoolV4::{Event, OpenNoteFunded};
use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait};
use crate::spend::{
    IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, compute_binding,
};
use crate::test_adapters::{
    IMockShadowAnonymizerDispatcher, IMockShadowAnonymizerDispatcherTrait, Proceeds,
};
use crate::tree::{ITreeV4Dispatcher, ITreeV4DispatcherTrait};

const E: u64 = 1500;
const Q: u64 = 100;
const W: u64 = 4096;
const T: u64 = 86400;
const START: u64 = 1000;
const NOW: u64 = 1000000;

fn deploy(name: ByteArray, data: Array<felt252>) -> ContractAddress {
    let (address, _) = declare(name).unwrap_syscall().contract_class().deploy(@data).unwrap_syscall();
    address
}

#[starknet::interface]
trait IFaucet<T> {
    fn faucet(ref self: T, to: ContractAddress, amount: u256);
}

fn payload(seed: felt252) -> Span<felt252> {
    array![seed, 2, 3, 4, 5, 6, 7, 8, 9, 10].span()
}

fn digest(seed: felt252) -> Span<felt252> {
    array![seed, seed + 1].span()
}

fn zero_digest() -> Span<felt252> {
    array![0, 0].span()
}

fn sdk_valid_until(latest: u64) -> u64 {
    (latest + E + Q - 1) / Q * Q
}

#[derive(Drop, Copy)]
struct Env {
    pool: IPoolV4Dispatcher,
    tree: ITreeV4Dispatcher,
    a: IERC20Dispatcher,
    b: IERC20Dispatcher,
    c: IERC20Dispatcher,
}

fn new_token() -> IERC20Dispatcher {
    IERC20Dispatcher {
        contract_address: deploy("E2EToken", array![test_address().into(), 1000000, 0]),
    }
}

fn mint(token: IERC20Dispatcher, to: ContractAddress, amount: u256) {
    IFaucetDispatcher { contract_address: token.contract_address }.faucet(to, amount);
}

/// Deploys Pool V4 in frontier mode, initializes it, and deposits 100 units of token A.
fn env() -> Env {
    start_cheat_block_number_global(START);
    start_cheat_block_timestamp_global(NOW);
    let verifier = deploy("MockVerifier", array![1]);
    let pool = deploy(
        "PoolV4",
        array![test_address().into(), 0, E.into(), Q.into(), W.into(), T.into()],
    );
    let p = IPoolV4Dispatcher { contract_address: pool };
    p.initialize(verifier, verifier, array![].span());
    let (a, b, c) = (new_token(), new_token(), new_token());
    a.approve(pool, 1000000);
    p.deposit(a.contract_address, 100, digest(7), payload(1));
    Env { pool: p, tree: ITreeV4Dispatcher { contract_address: pool }, a, b, c }
}

fn allow_shadow(e: Env, class_hash: ClassHash) {
    let now = starknet::get_block_timestamp();
    e.pool.propose(class_hash.into(), 1);
    start_cheat_block_timestamp_global(now + T);
    e.pool.apply(class_hash.into());
}

/// Builds a Pool V4 spend of token A with two private outputs, a budget to `recipient`, and
/// `identity` (zero for `INVOKE`). Intent and binding are filled by `finish`.
fn spend(
    e: @Env, nf_seed: felt252, budget: u128, recipient: ContractAddress, identity: Span<felt252>,
) -> Spend {
    let mut nfs = array![];
    nfs.append_span(digest(nf_seed));
    nfs.append_span(digest(nf_seed + 100));
    let out = |j: felt252| Output {
        commitment: digest(nf_seed + 500 + 100 * j),
        ciphertext: payload(j + 2),
    };
    Spend {
        chain: get_tx_info().unbox().chain_id,
        pool: (*e.pool).contract_address,
        asset: (*e.a).contract_address.into(),
        root: (*e.tree).get_root(),
        nullifiers: nfs.span(),
        outputs: array![out(0), out(1)].span(),
        withdrawal: Withdrawal { recipient, amount: budget },
        intent: 0,
        identity,
        valid_until: sdk_valid_until(get_block_number()),
        binding: 0,
    }
}

fn finish(ref sp: Spend, intent: @ExecutionIntent) {
    sp.intent = hash_intent(@sp, intent);
    sp.binding = compute_binding(@sp);
}

fn serialize_swap(
    in_token: ContractAddress, in_amount: u128, proceeds: Array<Proceeds>,
) -> Span<felt252> {
    let mut data = array![];
    in_token.serialize(ref data);
    in_amount.serialize(ref data);
    proceeds.span().serialize(ref data);
    data.span()
}

/// Swap: budget 40 of A to the adapter, 480 of B back into one open note, plus two spend outputs.
#[test]
fn invoke_swap_into_one_open_note() {
    let e = env();
    let adapter = deploy("MockSwapAdapter", array![]);
    mint(e.b, adapter, 500);
    let mut sp = spend(@e, 1000, 40, adapter, zero_digest());
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 1000000,
        calldata: serialize_swap(
            e.a.contract_address,
            40,
            array![Proceeds { note_id: 77, token: e.b.contract_address, amount: 480 }],
        ),
        destinations: array![
            OpenDestination {
                note_id: 77,
                token: e.b.contract_address,
                minimum: 450,
                inner: digest(900),
                ciphertext: payload(9),
            },
        ]
            .span(),
    };
    finish(ref sp, @intent);
    let before = e.tree.get_leaf_count();
    let mut spy = spy_events();
    let g = get_available_gas();
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
    println!("GAS apply_spend_with_invoke one_open_note={}", g - get_available_gas());
    assert_eq!(e.tree.get_leaf_count(), before + 3);
    assert_eq!(e.b.balance_of(e.pool.contract_address), 480);
    assert_eq!(e.a.balance_of(adapter), 40);
    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 60);
    assert_eq!(e.pool.get_held(e.b.contract_address.into()), 480);
    assert!(e.pool.get_delivery_digest(before + 2) != 0);
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::OpenNoteFunded(
                    OpenNoteFunded {
                        position: 0, note_id: 77, index: before + 2, token: e.b.contract_address,
                        amount: 480,
                    },
                ),
            ),
        ],
    );
}

/// Two open notes (tokens B and C) with two spend outputs: hits the four-note cap (`MAX_NOTES`).
#[test]
fn invoke_two_open_notes_with_two_outputs() {
    let e = env();
    let adapter = deploy("MockSwapAdapter", array![]);
    mint(e.b, adapter, 300);
    mint(e.c, adapter, 300);
    let mut sp = spend(@e, 2000, 30, adapter, zero_digest());
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 1000000,
        calldata: serialize_swap(
            e.a.contract_address,
            30,
            array![
                Proceeds { note_id: 1, token: e.b.contract_address, amount: 120 },
                Proceeds { note_id: 2, token: e.c.contract_address, amount: 250 },
            ],
        ),
        destinations: array![
            OpenDestination {
                note_id: 1,
                token: e.b.contract_address,
                minimum: 100,
                inner: digest(910),
                ciphertext: payload(11),
            },
            OpenDestination {
                note_id: 2,
                token: e.c.contract_address,
                minimum: 200,
                inner: digest(920),
                ciphertext: payload(12),
            },
        ]
            .span(),
    };
    finish(ref sp, @intent);
    let before = e.tree.get_leaf_count();
    let mut spy = spy_events();
    let g = get_available_gas();
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
    println!("GAS apply_spend_with_invoke two_open_notes={}", g - get_available_gas());
    assert_eq!(e.tree.get_leaf_count(), before + 4);
    assert_eq!(e.b.balance_of(e.pool.contract_address), 120);
    assert_eq!(e.c.balance_of(e.pool.contract_address), 250);
    assert_eq!(e.pool.get_held(e.b.contract_address.into()), 120);
    assert_eq!(e.pool.get_held(e.c.contract_address.into()), 250);
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::OpenNoteFunded(
                    OpenNoteFunded {
                        position: 0, note_id: 1, index: before + 2, token: e.b.contract_address,
                        amount: 120,
                    },
                ),
            ),
            (
                e.pool.contract_address,
                Event::OpenNoteFunded(
                    OpenNoteFunded {
                        position: 1, note_id: 2, index: before + 3, token: e.c.contract_address,
                        amount: 250,
                    },
                ),
            ),
        ],
    );
}

/// Zero-budget shadow-account collect execution: the anonymizer receives
/// `Poseidon(partial_commitment(identity), 0)` and collected tokens fund an open note.
#[test]
fn shadow_compute_passes_identity_commitment() {
    let e = env();
    let shadow = deploy("MockShadowAnonymizer", array![]);
    allow_shadow(e, get_class_hash_at_syscall(shadow).unwrap_syscall());
    mint(e.c, shadow, 100);
    let identity = digest(3000);
    let mut sp = spend(@e, 3000, 0, 0.try_into().unwrap(), identity);
    let mut calldata = array![];
    array![Proceeds { note_id: 91, token: e.c.contract_address, amount: 60 }]
        .span()
        .serialize(ref calldata);
    let intent = ExecutionIntent {
        kind: COMPUTE,
        adapter: shadow,
        nonce: 0,
        expiry: 1000000,
        calldata: calldata.span(),
        destinations: array![
            OpenDestination {
                note_id: 91,
                token: e.c.contract_address,
                minimum: 60,
                inner: digest(930),
                ciphertext: payload(13),
            },
        ]
            .span(),
    };
    finish(ref sp, @intent);
    let before = e.tree.get_leaf_count();
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
    let expected = identity_commitment(partial_commitment(identity), 0);
    assert_eq!(
        IMockShadowAnonymizerDispatcher { contract_address: shadow }.last_identity_commitment(),
        expected,
    );
    assert_eq!(e.c.balance_of(e.pool.contract_address), 60);
    assert_eq!(e.pool.get_held(e.c.contract_address.into()), 60);
    assert_eq!(e.tree.get_leaf_count(), before + 3);
}

#[test]
#[should_panic(expected: 'DIGEST_LENGTH')]
fn partial_commitment_rejects_short_identity() {
    let _ = partial_commitment(array![1].span());
}

#[test]
#[should_panic(expected: 'DIGEST_WORD')]
fn partial_commitment_rejects_noncanonical_identity() {
    let _ = partial_commitment(array![0x100000000000000000000000000000000, 1].span());
}
