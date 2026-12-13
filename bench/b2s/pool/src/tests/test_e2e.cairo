//! End-to-end relation-to-pool tests covering all eight canonical R0 shapes (`transfer`, `single`,
//! `one-out`, `partial`, `full`, `invoke`, `shadow`, `nft`), end-to-end refusal cases, and
//! warm-pool L2 gas benchmarks for `bench.sh`.
//!
//! Every shape test deposits real notes into Pool V4, reads real Merkle paths from Pool V4's tree,
//! runs `templar_b2s_relation::spend::spend` directly as a library to compute the binding, injects
//! `'TMPZR0_DIRECT_B2S'` proof facts into a live `RoutingAdapter`, lands the spend through Pool V4,
//! and verifies balances, held amounts, nullifiers, the new root, and emitted events.
use core::poseidon::poseidon_hash_span;
use core::testing::get_available_gas;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_number_global, start_cheat_block_timestamp_global,
    start_cheat_chain_id_global, start_cheat_proof_facts, test_address,
};
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ClassHash, ContractAddress, SyscallResultTrait, get_tx_info};
use templar_b2s_relation::blake;
use crate::assets::{ERC721, IERC721Dispatcher, IERC721DispatcherTrait, asset_id};
use crate::digest::{Digest, commitment, digest_to_span, node, read_digest, to_u256};
use crate::open_note::{
    COMPUTE, ExecutionIntent, INVOKE, OpenDestination, hash_intent_of, identity_commitment,
    partial_commitment,
};
use crate::pool_v4::PoolV4::{Event, NotePublished, NullifierSpent, OpenNoteFunded, Withdrawn};
use crate::pool_v4::{
    IPoolV4Dispatcher, IPoolV4DispatcherTrait, IPoolV4SafeDispatcher, IPoolV4SafeDispatcherTrait,
    R0,
};
use crate::routing_adapter::Route;
use crate::spend::{
    IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, compute_binding,
    delivery_digest,
};
use crate::test_adapters::{
    IMockShadowAnonymizerDispatcher, IMockShadowAnonymizerDispatcherTrait, Proceeds,
};
use crate::test_nft::{IMintDispatcher, IMintDispatcherTrait};
use crate::tree::{ITreeV4Dispatcher, ITreeV4DispatcherTrait, TREE_DEPTH, zero_digest};

const E: u64 = 1500;
const Q: u64 = 100;
const W: u64 = 4096;
const T: u64 = 86400;
const CHAIN: felt252 = 'SN_SEPOLIA';
const OS_PROGRAM: felt252 = 0x53f6c9fcfd31d27279ff7d7e422b44623550a732b59fe193354a7316a96daa1;
const BASE_BLOCK: u64 = 1000;
const LAND_BLOCK: u64 = 1020;
const VALID_UNTIL: u64 = 2600;
const RECIPIENT: felt252 = 0xb0b;

#[starknet::interface]
trait IERC721SafeTransfer<T> {
    fn safe_transfer_from(
        ref self: T, from: ContractAddress, to: ContractAddress, token_id: u256, data: Span<felt252>,
    );
}

fn addr(v: felt252) -> ContractAddress {
    v.try_into().unwrap()
}

fn deploy(name: ByteArray, data: Array<felt252>) -> ContractAddress {
    let (address, _) = declare(name).unwrap_syscall().contract_class().deploy(@data).unwrap_syscall();
    address
}

fn payload(seed: felt252) -> Span<felt252> {
    array![seed, 2, 3, 4, 5, 6, 7, 8, 9, 10].span()
}

fn d_of(low: u128, high: u128) -> Digest {
    blake::from_u256(u256 { low, high })
}

fn reason<T, +Drop<T>>(r: Result<T, Array<felt252>>) -> felt252 {
    match r {
        Ok(_) => panic!("expected a revert"),
        Err(data) => *data.at(0),
    }
}

fn merkle_path(tree: ITreeV4Dispatcher, position: u64) -> Array<Digest> {
    let mut path = array![];
    let mut idx = position;
    for level in 0..TREE_DEPTH {
        let sib = if idx % 2 == 0 {
            idx + 1
        } else {
            idx - 1
        };
        path.append(read_digest(tree.get_node(level, sib)));
        idx /= 2;
    }
    path
}

fn naive_root(leaves: Span<Digest>) -> Digest {
    let mut layer: Array<Digest> = array![];
    layer.append_span(leaves);
    let mut level: u32 = 0;
    while level < TREE_DEPTH {
        let mut next: Array<Digest> = array![];
        let mut i: u32 = 0;
        while i < layer.len() {
            let left = *layer.at(i);
            let right = if i + 1 < layer.len() {
                *layer.at(i + 1)
            } else {
                zero_digest(level)
            };
            next.append(node(level, left, right));
            i += 2;
        }
        layer = next;
        level += 1;
    }
    let root = *layer.at(0);
    root
}

fn routing_facts(
    statement: ContractAddress,
    class: felt252,
    pool: ContractAddress,
    binding: felt252,
    base: u64,
) -> Span<felt252> {
    let message = array![
        statement.into(), 0, 5, class, 'TMPZR0_DIRECT_B2S', CHAIN, pool.into(), binding,
    ];
    array![
        'PROOF2', 'VIRTUAL_SNOS', OS_PROGRAM, 'VIRTUAL_SNOS0', base.into(), 0xb10c, 0, 1,
        poseidon_hash_span(message.span()),
    ]
        .span()
}

#[derive(Drop, Copy)]
struct E2EEnv {
    pool: IPoolV4Dispatcher,
    safe: IPoolV4SafeDispatcher,
    tree: ITreeV4Dispatcher,
    router: ContractAddress,
    statement: ContractAddress,
    class: felt252,
    a: IERC20Dispatcher,
    b: IERC20Dispatcher,
}

fn setup_e2e(shadow_classes: Span<ClassHash>) -> E2EEnv {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(LAND_BLOCK);
    start_cheat_block_timestamp_global(1000000);
    let me = test_address();
    let pool_addr = deploy("PoolV4", array![me.into(), 1, E.into(), Q.into(), W.into(), T.into()]);
    let statement = deploy("MockVerifier", array![1]);
    let class: felt252 = get_class_hash_at_syscall(statement).unwrap_syscall().into();
    let route = Route {
        statement,
        statement_class: class,
        account_tag: 'TMPZR0_DIRECT_B2S',
        os_program: OS_PROGRAM,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 1024,
    };
    let mut args = array![pool_addr.into(), R0];
    array![route].span().serialize(ref args);
    let router = deploy("RoutingAdapter", args);
    let pool = IPoolV4Dispatcher { contract_address: pool_addr };
    pool.initialize(router, router, shadow_classes);
    let a = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };
    let b = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };
    a.approve(pool_addr, 1000000);
    E2EEnv {
        pool,
        safe: IPoolV4SafeDispatcher { contract_address: pool_addr },
        tree: ITreeV4Dispatcher { contract_address: pool_addr },
        router,
        statement,
        class,
        a,
        b,
    }
}

#[derive(Drop, Copy)]
struct NoteKey {
    sk: Digest,
    rho: Digest,
    amount: u128,
    pos: u32,
}

fn owner_of(sk: Digest) -> (Digest, Digest, Digest) {
    let ak = blake::auth(sk);
    let nk = blake::nk(sk);
    (ak, nk, blake::owner(ak, nk))
}

/// Fixture (sk, rho) so a later spend can consume the first output.
fn first_output_keys(seed: u128) -> (Digest, Digest) {
    (d_of(seed * 10 + 1, seed * 10 + 2), d_of(seed * 10 + 3, seed * 10 + 4))
}

fn deposit_erc20_note(e: E2EEnv, sk: Digest, rho: Digest, amount: u128, ct_seed: felt252) -> (NoteKey, Digest) {
    let (_, _, owner) = owner_of(sk);
    let inner = blake::inner(owner, rho);
    let pos: u32 = e.tree.get_leaf_count().try_into().unwrap();
    e.pool.deposit(e.a.contract_address, amount, digest_to_span(inner), payload(ct_seed));
    let cm = commitment(CHAIN, e.pool.contract_address.into(), e.a.contract_address.into(), amount, inner);
    (NoteKey { sk, rho, amount, pos }, cm)
}

#[derive(Drop, Copy)]
struct ProvedSpend {
    spend: Spend,
    binding: felt252,
    nf0: Digest,
    nf1: Digest,
    out_cm0: Digest,
    out_cm1: Digest,
    d0: felt252,
    d1: felt252,
    ct0: Span<felt252>,
    ct1: Span<felt252>,
    identity: Digest,
}

/// Builds a witness from Pool V4's live tree, runs `templar_b2s_relation::spend::spend`, and
/// constructs the matching Pool V4 `Spend`.
fn prove_spend(
    e: E2EEnv,
    token: felt252,
    in0: NoteKey,
    in1: NoteKey,
    dummy: bool,
    out0: u128,
    out1: u128,
    recipient: ContractAddress,
    withdrawal: u128,
    intent_hash: felt252,
    id_active: bool,
    scope: Digest,
    valid_until: u64,
    seed: u128,
) -> ProvedSpend {
    let pool_addr = e.pool.contract_address;
    let ct0 = payload(seed.into());
    let ct1 = payload((seed + 1).into());
    let d0 = delivery_digest(ct0);
    let d1 = delivery_digest(ct1);

    let (ak0, nk0, owner0) = owner_of(in0.sk);
    let (_, nk1, owner1) = owner_of(in1.sk);
    let cm_in0 = commitment(CHAIN, pool_addr.into(), token, in0.amount, blake::inner(owner0, in0.rho));
    let cm_in1 = commitment(CHAIN, pool_addr.into(), token, in1.amount, blake::inner(owner1, in1.rho));
    let nf0 = blake::nullifier(nk0, cm_in0, in0.pos);
    let nf1 = blake::nullifier(nk1, cm_in1, in1.pos);

    let (out_sk, orho0) = first_output_keys(seed);
    let (_, _, recv0) = owner_of(out_sk);
    let (recv1, orho1) = (d_of(seed * 10 + 5, seed * 10 + 6), d_of(seed * 10 + 7, seed * 10 + 8));
    let out_cm0 = commitment(CHAIN, pool_addr.into(), token, out0, blake::inner(recv0, orho0));
    let out_cm1 = commitment(CHAIN, pool_addr.into(), token, out1, blake::inner(recv1, orho1));

    let path0 = merkle_path(e.tree, in0.pos.into());
    let path1 = if dummy {
        let mut p = array![];
        for level in 0..TREE_DEPTH {
            p.append(zero_digest(level));
        }
        p
    } else {
        merkle_path(e.tree, in1.pos.into())
    };

    let mut data: Array<felt252> = array![
        pool_addr.into(),
        d0,
        d1,
        recipient.into(),
        withdrawal.into(),
        intent_hash,
        valid_until.into(),
        token,
        if dummy { 1 } else { 0 },
        if id_active { 1 } else { 0 },
    ];
    blake::append(scope, ref data);
    // Input 0.
    blake::append(in0.sk, ref data);
    blake::append(in0.rho, ref data);
    data.append(in0.amount.into());
    data.append(in0.pos.into());
    for level in 0..TREE_DEPTH {
        blake::append(*path0.at(level), ref data);
    }
    // Input 1.
    blake::append(in1.sk, ref data);
    blake::append(in1.rho, ref data);
    data.append(in1.amount.into());
    data.append(in1.pos.into());
    for level in 0..TREE_DEPTH {
        blake::append(*path1.at(level), ref data);
    }
    // Outputs.
    blake::append(recv0, ref data);
    blake::append(orho0, ref data);
    data.append(out0.into());
    blake::append(recv1, ref data);
    blake::append(orho1, ref data);
    data.append(out1.into());

    let [rel_chain, rel_pool, rel_binding] = templar_b2s_relation::spend::spend(CHAIN, data.span());
    assert_eq!(rel_chain, CHAIN);
    assert_eq!(rel_pool, pool_addr.into());

    let identity = if id_active {
        blake::identity(ak0, scope)
    } else {
        blake::zero()
    };
    let pub_asset = if withdrawal != 0 || intent_hash != 0 {
        token
    } else {
        0
    };
    let mut nfs = array![];
    nfs.append_span(digest_to_span(nf0));
    nfs.append_span(digest_to_span(nf1));
    let spend = Spend {
        chain: CHAIN,
        pool: pool_addr,
        asset: pub_asset,
        root: e.tree.get_root(),
        nullifiers: nfs.span(),
        outputs: array![
            Output { commitment: digest_to_span(out_cm0), ciphertext: ct0 },
            Output { commitment: digest_to_span(out_cm1), ciphertext: ct1 },
        ]
            .span(),
        withdrawal: Withdrawal { recipient, amount: withdrawal },
        intent: intent_hash,
        identity: digest_to_span(identity),
        valid_until,
        binding: rel_binding,
    };
    ProvedSpend { spend, binding: rel_binding, nf0, nf1, out_cm0, out_cm1, d0, d1, ct0, ct1, identity }
}

// ---------------------------------------------------------------- all 8 R0 shapes end-to-end

/// Shape 1 (`transfer`): 2 real inputs -> 2 nonzero outputs, hidden asset.
#[test]
fn e2e_shape_transfer() {
    let e = setup_e2e(array![].span());
    let (n0, cm0) = deposit_erc20_note(e, d_of(11, 12), d_of(13, 14), 600, 1);
    let (n1, cm1) = deposit_erc20_note(e, d_of(21, 22), d_of(23, 24), 400, 2);
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, n1, false, 700, 300, addr(0), 0, 0, false, blake::zero(),
        VALID_UNTIL, 10,
    );
    assert_eq!(ps.spend.asset, 0);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    e.pool.apply_spend(ps.spend, array![].span());

    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 1000);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 4);
    assert!(e.tree.get_root() == digest_to_span(naive_root(array![cm0, cm1, ps.out_cm0, ps.out_cm1].span())));
    spy.assert_emitted(
        @array![
            (e.pool.contract_address, Event::NullifierSpent(NullifierSpent { position: 0, nullifier: to_u256(ps.nf0) })),
            (e.pool.contract_address, Event::NullifierSpent(NullifierSpent { position: 1, nullifier: to_u256(ps.nf1) })),
            (
                e.pool.contract_address,
                Event::NotePublished(
                    NotePublished { index: 2, commitment: to_u256(ps.out_cm0), digest: ps.d0, ciphertext: ps.ct0 },
                ),
            ),
            (
                e.pool.contract_address,
                Event::NotePublished(
                    NotePublished { index: 3, commitment: to_u256(ps.out_cm1), digest: ps.d1, ciphertext: ps.ct1 },
                ),
            ),
        ],
    );
}

/// Shape 2 (`single`): 1 real input + 1 dummy input -> 2 nonzero outputs, hidden asset.
#[test]
fn e2e_shape_single() {
    let e = setup_e2e(array![].span());
    let (n0, cm0) = deposit_erc20_note(e, d_of(31, 32), d_of(33, 34), 500, 1);
    let dummy = NoteKey { sk: d_of(41, 42), rho: d_of(43, 44), amount: 0, pos: 1 };
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, dummy, true, 300, 200, addr(0), 0, 0, false, blake::zero(),
        VALID_UNTIL, 20,
    );
    assert_eq!(ps.spend.asset, 0);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    e.pool.apply_spend(ps.spend, array![].span());

    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 500);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 3);
    assert!(e.tree.get_root() == digest_to_span(naive_root(array![cm0, ps.out_cm0, ps.out_cm1].span())));
    spy.assert_emitted(
        @array![
            (e.pool.contract_address, Event::NullifierSpent(NullifierSpent { position: 0, nullifier: to_u256(ps.nf0) })),
            (e.pool.contract_address, Event::NullifierSpent(NullifierSpent { position: 1, nullifier: to_u256(ps.nf1) })),
        ],
    );
}

/// Shape 3 (`one-out`): 2 real inputs -> 1 nonzero output + 1 zero-value dummy output.
#[test]
fn e2e_shape_one_out() {
    let e = setup_e2e(array![].span());
    let (n0, cm0) = deposit_erc20_note(e, d_of(51, 52), d_of(53, 54), 350, 1);
    let (n1, cm1) = deposit_erc20_note(e, d_of(61, 62), d_of(63, 64), 250, 2);
    let pos = e.tree.get_leaf_count().try_into().unwrap();
    let seed = 30_u128;
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, n1, false, 600, 0, addr(0), 0, 0, false, blake::zero(),
        VALID_UNTIL, seed,
    );
    assert_eq!(ps.spend.asset, 0);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    e.pool.apply_spend(ps.spend, array![].span());

    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 600);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 4);
    assert!(e.tree.get_root() == digest_to_span(naive_root(array![cm0, cm1, ps.out_cm0, ps.out_cm1].span())));

    // The recipient withdraws all 600 with just the merged opening and a new path.
    let (sk, rho) = first_output_keys(seed);
    let merged = NoteKey { sk, rho, amount: 600, pos };
    let dummy = NoteKey { sk: d_of(71, 72), rho: d_of(73, 74), amount: 0, pos: 0 };
    let exit = prove_spend(
        e, e.a.contract_address.into(), merged, dummy, true, 0, 0, addr(RECIPIENT), 600, 0, false,
        blake::zero(), VALID_UNTIL, 32,
    );
    let nf = blake::nullifier(blake::nk(sk), ps.out_cm0, pos);
    assert!(blake::eq(exit.nf0, nf));
    assert!(!e.pool.get_nullifier_spent(digest_to_span(nf)));
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, exit.binding, BASE_BLOCK),
    );
    e.pool.apply_spend(exit.spend, array![].span());
    assert!(e.pool.get_nullifier_spent(digest_to_span(nf)));
    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 0);
    assert_eq!(e.a.balance_of(addr(RECIPIENT)), 600);
    let leaves = array![cm0, cm1, ps.out_cm0, ps.out_cm1, exit.out_cm0, exit.out_cm1];
    assert!(e.tree.get_root() == digest_to_span(naive_root(leaves.span())));
}

/// Shape 4 (`partial`): 2 real inputs -> partial withdrawal + 2 nonzero change outputs.
#[test]
fn e2e_shape_partial() {
    let e = setup_e2e(array![].span());
    let (n0, cm0) = deposit_erc20_note(e, d_of(71, 72), d_of(73, 74), 600, 1);
    let (n1, cm1) = deposit_erc20_note(e, d_of(81, 82), d_of(83, 84), 400, 2);
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, n1, false, 500, 250, addr(RECIPIENT), 250, 0, false,
        blake::zero(), VALID_UNTIL, 40,
    );
    assert_eq!(ps.spend.asset, e.a.contract_address.into());
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    e.pool.apply_spend(ps.spend, array![].span());

    assert_eq!(e.a.balance_of(addr(RECIPIENT)), 250);
    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 750);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 4);
    assert!(e.tree.get_root() == digest_to_span(naive_root(array![cm0, cm1, ps.out_cm0, ps.out_cm1].span())));
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::Withdrawn(
                    Withdrawn {
                        asset: e.a.contract_address.into(), recipient: addr(RECIPIENT), amount: 250,
                    },
                ),
            ),
        ],
    );
}

/// Shape 5 (`full`): 1 real input + 1 dummy input -> full withdrawal + 2 zero-value outputs.
#[test]
fn e2e_shape_full() {
    let e = setup_e2e(array![].span());
    let (n0, cm0) = deposit_erc20_note(e, d_of(91, 92), d_of(93, 94), 500, 1);
    let dummy = NoteKey { sk: d_of(101, 102), rho: d_of(103, 104), amount: 0, pos: 1 };
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, dummy, true, 0, 0, addr(RECIPIENT), 500, 0, false,
        blake::zero(), VALID_UNTIL, 50,
    );
    assert_eq!(ps.spend.asset, e.a.contract_address.into());
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    e.pool.apply_spend(ps.spend, array![].span());

    assert_eq!(e.a.balance_of(addr(RECIPIENT)), 500);
    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 0);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 3);
    assert!(e.tree.get_root() == digest_to_span(naive_root(array![cm0, ps.out_cm0, ps.out_cm1].span())));
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::Withdrawn(
                    Withdrawn {
                        asset: e.a.contract_address.into(), recipient: addr(RECIPIENT), amount: 500,
                    },
                ),
            ),
        ],
    );
}

/// Shape 6 (`invoke`): 2 real inputs -> `INVOKE` swap through `MockSwapAdapter` into an open note.
#[test]
fn e2e_shape_invoke() {
    let e = setup_e2e(array![].span());
    let adapter = deploy("MockSwapAdapter", array![]);
    let (n0, cm0) = deposit_erc20_note(e, d_of(111, 112), d_of(113, 114), 600, 1);
    let (n1, cm1) = deposit_erc20_note(e, d_of(121, 122), d_of(123, 124), 400, 2);
    e.b.transfer(adapter, 290);

    let open_inner = d_of(901, 902);
    let mut cd = array![];
    e.a.contract_address.serialize(ref cd);
    300_u128.serialize(ref cd);
    array![Proceeds { note_id: 77, token: e.b.contract_address, amount: 290 }]
        .span()
        .serialize(ref cd);
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 2000,
        calldata: cd.span(),
        destinations: array![
            OpenDestination {
                note_id: 77,
                token: e.b.contract_address,
                minimum: 280,
                inner: digest_to_span(open_inner),
                ciphertext: payload(9),
            },
        ]
            .span(),
    };
    let intent_hash = hash_intent_of(
        CHAIN,
        e.pool.contract_address.into(),
        e.a.contract_address.into(),
        Withdrawal { recipient: adapter, amount: 300 },
        @intent,
    );
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, n1, false, 700, 0, adapter, 300, intent_hash, false,
        blake::zero(), VALID_UNTIL, 60,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    e.pool.apply_spend_with_invoke(ps.spend, intent, array![].span());

    let open_cm = commitment(
        CHAIN, e.pool.contract_address.into(), e.b.contract_address.into(), 290, open_inner,
    );
    assert_eq!(e.a.balance_of(adapter), 300);
    assert_eq!(e.b.balance_of(e.pool.contract_address), 290);
    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 700);
    assert_eq!(e.pool.get_held(e.b.contract_address.into()), 290);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 5);
    assert!(
        e.tree.get_root()
            == digest_to_span(naive_root(array![cm0, cm1, ps.out_cm0, ps.out_cm1, open_cm].span())),
    );
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::OpenNoteFunded(
                    OpenNoteFunded { position: 0, note_id: 77, index: 4, token: e.b.contract_address, amount: 290 },
                ),
            ),
        ],
    );
}

/// Shape 7 (`shadow`): 1 real input + 1 dummy input -> `COMPUTE` shadow execution with proven
/// identity handle through `MockShadowAnonymizer`.
#[test]
fn e2e_shape_shadow() {
    let shadow = deploy("MockShadowAnonymizer", array![]);
    let shadow_class = get_class_hash_at_syscall(shadow).unwrap_syscall();
    let e = setup_e2e(array![shadow_class].span());
    let (n0, cm0) = deposit_erc20_note(e, d_of(131, 132), d_of(133, 134), 500, 1);
    let dummy = NoteKey { sk: d_of(141, 142), rho: d_of(143, 144), amount: 0, pos: 1 };
    e.b.transfer(shadow, 200);

    let open_inner = d_of(911, 912);
    let mut cd = array![];
    array![Proceeds { note_id: 88, token: e.b.contract_address, amount: 200 }]
        .span()
        .serialize(ref cd);
    let intent = ExecutionIntent {
        kind: COMPUTE,
        adapter: shadow,
        nonce: 0,
        expiry: 2000,
        calldata: cd.span(),
        destinations: array![
            OpenDestination {
                note_id: 88,
                token: e.b.contract_address,
                minimum: 180,
                inner: digest_to_span(open_inner),
                ciphertext: payload(12),
            },
        ]
            .span(),
    };
    let intent_hash = hash_intent_of(
        CHAIN,
        e.pool.contract_address.into(),
        e.a.contract_address.into(),
        Withdrawal { recipient: shadow, amount: 100 },
        @intent,
    );
    let scope = d_of(701, 702);
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, dummy, true, 400, 0, shadow, 100, intent_hash, true,
        scope, VALID_UNTIL, 70,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    e.pool.apply_spend_with_invoke(ps.spend, intent, array![].span());

    let expected_ic = identity_commitment(partial_commitment(digest_to_span(ps.identity)), 0);
    assert_eq!(
        IMockShadowAnonymizerDispatcher { contract_address: shadow }.last_identity_commitment(),
        expected_ic,
    );
    let open_cm = commitment(
        CHAIN, e.pool.contract_address.into(), e.b.contract_address.into(), 200, open_inner,
    );
    assert_eq!(e.a.balance_of(shadow), 100);
    assert_eq!(e.b.balance_of(e.pool.contract_address), 200);
    assert_eq!(e.pool.get_held(e.a.contract_address.into()), 400);
    assert_eq!(e.pool.get_held(e.b.contract_address.into()), 200);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 4);
    assert!(
        e.tree.get_root()
            == digest_to_span(naive_root(array![cm0, ps.out_cm0, ps.out_cm1, open_cm].span())),
    );
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::OpenNoteFunded(
                    OpenNoteFunded { position: 0, note_id: 88, index: 3, token: e.b.contract_address, amount: 200 },
                ),
            ),
        ],
    );
}

/// Shape 8 (`nft`): ERC721 deposit + dummy input -> full NFT withdrawal.
#[test]
fn e2e_shape_nft() {
    let e = setup_e2e(array![].span());
    let nft = deploy("TestERC721", array![]);
    IMintDispatcher { contract_address: nft }.mint(test_address(), 77, 1);

    let (sk0, rho0) = (d_of(151, 152), d_of(153, 154));
    let (_, _, owner0) = owner_of(sk0);
    let inner0 = blake::inner(owner0, rho0);
    let mut hd = array![];
    hd.append_span(digest_to_span(inner0));
    hd.append_span(payload(1));
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 77, hd.span());

    let nft_asset = asset_id(ERC721, nft, 77);
    let cm0 = commitment(CHAIN, e.pool.contract_address.into(), nft_asset, 1, inner0);
    let n0 = NoteKey { sk: sk0, rho: rho0, amount: 1, pos: 0 };
    let dummy = NoteKey { sk: d_of(161, 162), rho: d_of(163, 164), amount: 0, pos: 1 };
    let ps = prove_spend(
        e, nft_asset, n0, dummy, true, 0, 0, addr(RECIPIENT), 1, 0, false, blake::zero(),
        VALID_UNTIL, 80,
    );
    assert_eq!(ps.spend.asset, nft_asset);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    e.pool.apply_spend(ps.spend, array![].span());

    assert_eq!(IERC721Dispatcher { contract_address: nft }.owner_of(77), addr(RECIPIENT));
    assert_eq!(e.pool.get_held(nft_asset), 0);
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf0)));
    assert!(e.pool.get_nullifier_spent(digest_to_span(ps.nf1)));
    assert_eq!(e.tree.get_leaf_count(), 3);
    assert!(e.tree.get_root() == digest_to_span(naive_root(array![cm0, ps.out_cm0, ps.out_cm1].span())));
    spy.assert_emitted(
        @array![
            (
                e.pool.contract_address,
                Event::Withdrawn(Withdrawn { asset: nft_asset, recipient: addr(RECIPIENT), amount: 1 }),
            ),
        ],
    );
}

// ---------------------------------------------------------------- end-to-end refusals

/// Tampering with any public field of a relation-proven spend fails binding or route matching.
#[test]
#[feature("safe_dispatcher")]
fn e2e_refuses_changed_public_field() {
    let e = setup_e2e(array![].span());
    let (n0, _) = deposit_erc20_note(e, d_of(201, 202), d_of(203, 204), 500, 1);
    let dummy = NoteKey { sk: d_of(211, 212), rho: d_of(213, 214), amount: 0, pos: 1 };
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, dummy, true, 200, 100, addr(RECIPIENT), 200, 0, false,
        blake::zero(), VALID_UNTIL, 90,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );

    // Unrebound tampering -> BAD_BINDING.
    let mut bad_recip = ps.spend;
    bad_recip.withdrawal.recipient = addr(0xbad);
    assert_eq!(reason(e.safe.apply_spend(bad_recip, array![].span())), 'BAD_BINDING');

    let mut bad_vu = ps.spend;
    bad_vu.valid_until = VALID_UNTIL - Q;
    assert_eq!(reason(e.safe.apply_spend(bad_vu, array![].span())), 'BAD_BINDING');

    // Rebound tampering with the old proof facts -> NO_ROUTE.
    bad_recip.binding = compute_binding(@bad_recip);
    assert_eq!(reason(e.safe.apply_spend(bad_recip, array![].span())), 'NO_ROUTE');
}

/// Replaying a relation-proven spend fails with `NULLIFIER_USED`.
#[test]
#[feature("safe_dispatcher")]
fn e2e_refuses_replayed_nullifier() {
    let e = setup_e2e(array![].span());
    let (n0, _) = deposit_erc20_note(e, d_of(221, 222), d_of(223, 224), 500, 1);
    let dummy = NoteKey { sk: d_of(231, 232), rho: d_of(233, 234), amount: 0, pos: 1 };
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, dummy, true, 300, 200, addr(0), 0, 0, false, blake::zero(),
        VALID_UNTIL, 95,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, BASE_BLOCK),
    );
    e.pool.apply_spend(ps.spend, array![].span());
    assert_eq!(reason(e.safe.apply_spend(ps.spend, array![].span())), 'NULLIFIER_USED');
}

/// A relation-proven spend against a root superseded more than `W` blocks ago fails `UNKNOWN_ROOT`.
#[test]
#[feature("safe_dispatcher")]
fn e2e_refuses_stale_root() {
    let e = setup_e2e(array![].span());
    let (n0, _) = deposit_erc20_note(e, d_of(241, 242), d_of(243, 244), 500, 1);
    let dummy = NoteKey { sk: d_of(251, 252), rho: d_of(253, 254), amount: 0, pos: 1 };
    let future_block = LAND_BLOCK + 1 + W + 1;
    let future_vu = (future_block + E + Q - 1) / Q * Q;
    // Prove against the current 1-leaf root, with `valid_until` valid at `future_block`.
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, dummy, true, 300, 200, addr(0), 0, 0, false, blake::zero(),
        future_vu, 100,
    );
    // Supersede the root at block LAND_BLOCK + 1, then advance past W.
    start_cheat_block_number_global(LAND_BLOCK + 1);
    let _ = deposit_erc20_note(e, d_of(261, 262), d_of(263, 264), 10, 2);
    start_cheat_block_number_global(future_block);
    start_cheat_proof_facts(
        e.router,
        routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, future_block - 10),
    );
    assert_eq!(reason(e.safe.apply_spend(ps.spend, array![].span())), 'UNKNOWN_ROOT');
}

/// A relation-proven spend landing after `valid_until` fails with `SPEND_EXPIRED`.
#[test]
#[feature("safe_dispatcher")]
fn e2e_refuses_expired_spend() {
    let e = setup_e2e(array![].span());
    let (n0, _) = deposit_erc20_note(e, d_of(271, 272), d_of(273, 274), 500, 1);
    let dummy = NoteKey { sk: d_of(281, 282), rho: d_of(283, 284), amount: 0, pos: 1 };
    let ps = prove_spend(
        e, e.a.contract_address.into(), n0, dummy, true, 300, 200, addr(0), 0, 0, false, blake::zero(),
        VALID_UNTIL, 105,
    );
    start_cheat_block_number_global(VALID_UNTIL + 1);
    start_cheat_proof_facts(
        e.router,
        routing_facts(e.statement, e.class, e.pool.contract_address, ps.binding, VALID_UNTIL - 10),
    );
    assert_eq!(reason(e.safe.apply_spend(ps.spend, array![].span())), 'SPEND_EXPIRED');
}

// ---------------------------------------------------------------- warm-pool L2 gas benchmarks

fn bench_pool(label: ByteArray, store_nodes: bool) {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(LAND_BLOCK);
    start_cheat_block_timestamp_global(1000000);
    let me = test_address();
    let verifier = deploy("MockVerifier", array![1]);
    let pool_addr = deploy(
        "PoolV4", array![me.into(), store_nodes.into(), E.into(), Q.into(), W.into(), T.into()],
    );
    let pool = IPoolV4Dispatcher { contract_address: pool_addr };
    let tree = ITreeV4Dispatcher { contract_address: pool_addr };
    pool.initialize(verifier, verifier, array![].span());
    let a = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000000, 0]) };
    let b = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000000, 0]) };
    let nft = deploy("TestERC721", array![]);
    let adapter = deploy("MockSwapAdapter", array![]);
    a.approve(pool_addr, 1000000000);
    b.transfer(adapter, 100000);
    IMintDispatcher { contract_address: nft }.mint(me, 1, 1);
    IMintDispatcher { contract_address: nft }.mint(me, 2, 1);

    // Warm the pool: 4 ERC20 deposits, 1 NFT deposit, and 1 transfer (matching direct-statement).
    let mut i: u32 = 0;
    while i < 4 {
        let s: felt252 = (i * 100 + 1000).into();
        pool.deposit(a.contract_address, 100, array![s, s + 1].span(), payload(1));
        i += 1;
    }
    let mut hd = array![];
    hd.append_span(array![2000, 2001].span());
    hd.append_span(payload(1));
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(me, pool_addr, 1, hd.span());

    let mk_spend = |seed: felt252, asset: felt252, recip: ContractAddress, amount: u128| {
        let mut nfs = array![];
        nfs.append_span(array![seed, seed + 1].span());
        nfs.append_span(array![seed + 10, seed + 11].span());
        let mut sp = Spend {
            chain: get_tx_info().unbox().chain_id,
            pool: pool_addr,
            asset,
            root: tree.get_root(),
            nullifiers: nfs.span(),
            outputs: array![
                Output { commitment: array![seed + 20, seed + 21].span(), ciphertext: payload(2) },
                Output { commitment: array![seed + 30, seed + 31].span(), ciphertext: payload(3) },
            ]
                .span(),
            withdrawal: Withdrawal { recipient: recip, amount },
            intent: 0,
            identity: array![0, 0].span(),
            valid_until: VALID_UNTIL,
            binding: 0,
        };
        sp.binding = compute_binding(@sp);
        sp
    };
    pool.apply_spend(mk_spend(5000, 0, addr(0), 0), array![].span());

    // 1) ERC20 deposit.
    let g = get_available_gas();
    pool.deposit(a.contract_address, 100, array![7000, 7001].span(), payload(1));
    println!("GAS {} deposit {}", label, g - get_available_gas());

    // 2) ERC721 NFT deposit (warm standard, new token_id).
    let mut hd2 = array![];
    hd2.append_span(array![7100, 7101].span());
    hd2.append_span(payload(1));
    let g = get_available_gas();
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(me, pool_addr, 2, hd2.span());
    println!("GAS {} nft_deposit {}", label, g - get_available_gas());

    // 3) Transfer.
    let sp_t = mk_spend(8000, 0, addr(0), 0);
    let g = get_available_gas();
    pool.apply_spend(sp_t, array![].span());
    println!("GAS {} transfer {}", label, g - get_available_gas());

    // 4) ERC20 withdrawal.
    let sp_w = mk_spend(9000, a.contract_address.into(), addr(RECIPIENT), 50);
    let g = get_available_gas();
    pool.apply_spend(sp_w, array![].span());
    println!("GAS {} withdrawal {}", label, g - get_available_gas());

    // 5) Open-note INVOKE swap.
    let mut cd = array![];
    a.contract_address.serialize(ref cd);
    40_u128.serialize(ref cd);
    array![Proceeds { note_id: 77, token: b.contract_address, amount: 480 }].span().serialize(ref cd);
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 2000,
        calldata: cd.span(),
        destinations: array![
            OpenDestination {
                note_id: 77,
                token: b.contract_address,
                minimum: 450,
                inner: array![9500, 9501].span(),
                ciphertext: payload(9),
            },
        ]
            .span(),
    };
    let mut sp_i = mk_spend(10000, a.contract_address.into(), adapter, 40);
    sp_i.intent = hash_intent_of(CHAIN, pool_addr.into(), a.contract_address.into(), sp_i.withdrawal, @intent);
    sp_i.binding = compute_binding(@sp_i);
    let g = get_available_gas();
    pool.apply_spend_with_invoke(sp_i, intent, array![].span());
    println!("GAS {} invoke {}", label, g - get_available_gas());

    // 6) Registration of a 114-felt entry (B1).
    let mut pk = array![];
    for i in 0..112_u32 {
        pk.append((i + 1).into());
    }
    let g = get_available_gas();
    pool.register(array![1, 2].span(), pk.span());
    println!("GAS {} register {}", label, g - get_available_gas());

    // 7) A 184-felt contact record (B1).
    let mut rec = array![];
    for i in 0..184_u32 {
        rec.append((i + 1).into());
    }
    let g = get_available_gas();
    pool.publish_contact(rec.span());
    println!("GAS {} publish_contact {}", label, g - get_available_gas());
}

#[test]
fn gas_b2s_pool_v4_frontier() {
    bench_pool("pool_v4_frontier", false);
}

#[test]
fn gas_b2s_pool_v4_nodes() {
    bench_pool("pool_v4_nodes", true);
}

#[test]
fn gas_b2s_path32() {
    let mut cur = zero_digest(5);
    let g = get_available_gas();
    for level in 0..TREE_DEPTH {
        cur = node(level, cur, zero_digest(level));
    }
    println!("GAS pool_v4 path32 {}", g - get_available_gas());
}
