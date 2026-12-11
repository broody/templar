//! End-to-end open-note and shadow-account tests ported from `test_open_note_e2e.cairo` onto
//! Pool V4, `RoutingAdapter` (`'TMPZR0_DIRECT_B2S'`), and `templar_b2s_relation::spend::spend`.
use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_number_global, start_cheat_block_timestamp_global, start_cheat_chain_id_global,
    start_cheat_proof_facts, test_address,
};
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ClassHash, ContractAddress, SyscallResultTrait};
use templar_b2s_relation::blake;
use crate::digest::{Digest, commitment, digest_to_span, node};
use crate::open_note::{
    COMPUTE, ExecutionIntent, INVOKE, OpenDestination, hash_intent_of, identity_commitment,
    partial_commitment,
};
use crate::pool_v4::PoolV4::{Event, OpenNoteFunded};
use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait, R0};
use crate::routing_adapter::Route;
use crate::spend::{
    IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, delivery_digest,
};
use crate::test_adapters::{
    IMockShadowAnonymizerDispatcher, IMockShadowAnonymizerDispatcherTrait, Proceeds,
};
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

/// Deploys Pool V4 wired to a live `RoutingAdapter` pinning `'TMPZR0_DIRECT_B2S'`.
fn setup_routed_pool(
    shadow_classes: Span<ClassHash>,
) -> (IPoolV4Dispatcher, ITreeV4Dispatcher, ContractAddress, ContractAddress, felt252) {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(LAND_BLOCK);
    start_cheat_block_timestamp_global(1000000);
    let pool_addr = deploy(
        "PoolV4",
        array![test_address().into(), 1, E.into(), Q.into(), W.into(), T.into()],
    );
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
    (pool, ITreeV4Dispatcher { contract_address: pool_addr }, router, statement, class)
}

/// `partial_commitment` hashes the two felts of a 256-bit Blake2s identity handle with
/// `'TEMPLAR_IDENTITY_V1'`, and `identity_commitment` matches `poseidon_hash_span([partial, nonce])`
/// and the upstream wallet known-answer vector.
#[test]
fn identity_commitment_matches_wallet() {
    let partial: felt252 = 0x35c055d51f4d536bae8d5b8f75c1d3a82b7dd9a4e4de15e2c97296a8660207f;
    let nonce: felt252 = 5;
    let expected: felt252 = 0x389b8474f1dde8ab20dde55f09560c13f4a5647db61d74e7132609d1a20d1e5;
    assert_eq!(identity_commitment(partial, nonce), expected);
    assert_eq!(identity_commitment(partial, nonce), poseidon_hash_span(array![partial, nonce].span()));

    let ak = blake::auth(d_of(11, 22));
    let scope = d_of(33, 44);
    let id_span = digest_to_span(blake::identity(ak, scope));
    assert_eq!(
        partial_commitment(id_span),
        poseidon_hash_span(array!['TEMPLAR_IDENTITY_V1', *id_span.at(0), *id_span.at(1)].span()),
    );
}

/// Two real ERC20 deposits -> real Merkle paths -> `templar_b2s_relation::spend::spend` ->
/// `RoutingAdapter` (`'TMPZR0_DIRECT_B2S'`) -> `PoolV4::apply_spend_with_invoke` (`INVOKE` swap).
#[test]
fn open_note_real_relation_end_to_end() {
    let (pool, tree, router, statement, class) = setup_routed_pool(array![].span());
    let me = test_address();
    let a = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };
    let b = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };
    let adapter = deploy("MockSwapAdapter", array![]);

    // Two real input notes owned by sk0 and sk1, deposited into Pool V4 at leaves 0 and 1.
    let (sk0, rho0) = (d_of(101, 102), d_of(103, 104));
    let (sk1, rho1) = (d_of(201, 202), d_of(203, 204));
    let (ak0, nk0) = (blake::auth(sk0), blake::nk(sk0));
    let (ak1, nk1) = (blake::auth(sk1), blake::nk(sk1));
    let inner0 = blake::inner(blake::owner(ak0, nk0), rho0);
    let inner1 = blake::inner(blake::owner(ak1, nk1), rho1);

    a.approve(pool.contract_address, 1000);
    pool.deposit(a.contract_address, 600, digest_to_span(inner0), payload(1));
    pool.deposit(a.contract_address, 400, digest_to_span(inner1), payload(2));
    b.transfer(adapter, 290);

    let cm_in0 = commitment(CHAIN, pool.contract_address.into(), a.contract_address.into(), 600, inner0);
    let cm_in1 = commitment(CHAIN, pool.contract_address.into(), a.contract_address.into(), 400, inner1);
    assert!(tree.get_node(0, 0) == digest_to_span(cm_in0));
    assert!(tree.get_node(0, 1) == digest_to_span(cm_in1));

    // Build swap intent: 300 of A budget to adapter, 290 of B proceeds into open note 77.
    let open_inner = d_of(901, 902);
    let open_ct = payload(9);
    let mut cd = array![];
    a.contract_address.serialize(ref cd);
    300_u128.serialize(ref cd);
    array![Proceeds { note_id: 77, token: b.contract_address, amount: 290 }]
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
                token: b.contract_address,
                minimum: 280,
                inner: digest_to_span(open_inner),
                ciphertext: open_ct,
            },
        ]
            .span(),
    };
    let w = Withdrawal { recipient: adapter, amount: 300 };
    let intent_hash = hash_intent_of(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), w, @intent,
    );

    // Spend outputs: 700 change + 0 dummy output (600 + 400 = 700 + 0 + 300).
    let (recv0, orho0) = (d_of(301, 302), d_of(303, 304));
    let (recv1, orho1) = (d_of(401, 402), d_of(403, 404));
    let (ct0, ct1) = (payload(10), payload(11));
    let (d0, d1) = (delivery_digest(ct0), delivery_digest(ct1));
    let cm_out0 = commitment(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), 700, blake::inner(recv0, orho0),
    );
    let cm_out1 = commitment(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), 0, blake::inner(recv1, orho1),
    );

    // Witness for `templar_b2s_relation::spend::spend` using real Merkle siblings (cm_in1 for leaf 0, cm_in0 for leaf 1).
    let mut data: Array<felt252> = array![
        pool.contract_address.into(),
        d0,
        d1,
        adapter.into(),
        300,
        intent_hash,
        VALID_UNTIL.into(),
        a.contract_address.into(),
        0,
        0,
    ];
    blake::append(blake::zero(), ref data);
    // Input 0 at position 0.
    blake::append(sk0, ref data);
    blake::append(rho0, ref data);
    data.append(600);
    data.append(0);
    blake::append(cm_in1, ref data);
    for level in 1..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    // Input 1 at position 1.
    blake::append(sk1, ref data);
    blake::append(rho1, ref data);
    data.append(400);
    data.append(1);
    blake::append(cm_in0, ref data);
    for level in 1..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    // Outputs.
    blake::append(recv0, ref data);
    blake::append(orho0, ref data);
    data.append(700);
    blake::append(recv1, ref data);
    blake::append(orho1, ref data);
    data.append(0);

    let [rel_chain, rel_pool, rel_binding] = templar_b2s_relation::spend::spend(CHAIN, data.span());
    assert_eq!(rel_chain, CHAIN);
    assert_eq!(rel_pool, pool.contract_address.into());

    let nf0 = blake::nullifier(nk0, cm_in0, 0);
    let nf1 = blake::nullifier(nk1, cm_in1, 1);
    let mut nfs = array![];
    nfs.append_span(digest_to_span(nf0));
    nfs.append_span(digest_to_span(nf1));
    let sp = Spend {
        chain: CHAIN,
        pool: pool.contract_address,
        asset: a.contract_address.into(),
        root: tree.get_root(),
        nullifiers: nfs.span(),
        outputs: array![
            Output { commitment: digest_to_span(cm_out0), ciphertext: ct0 },
            Output { commitment: digest_to_span(cm_out1), ciphertext: ct1 },
        ]
            .span(),
        withdrawal: w,
        intent: intent_hash,
        identity: array![0, 0].span(),
        valid_until: VALID_UNTIL,
        binding: rel_binding,
    };

    start_cheat_proof_facts(
        router, routing_facts(statement, class, pool.contract_address, rel_binding, BASE_BLOCK),
    );
    let mut spy = spy_events();
    pool.apply_spend_with_invoke(sp, intent, array![].span());

    assert_eq!(b.balance_of(pool.contract_address), 290);
    assert_eq!(a.balance_of(adapter), 300);
    assert_eq!(pool.get_held(a.contract_address.into()), 700);
    assert_eq!(pool.get_held(b.contract_address.into()), 290);
    assert_eq!(tree.get_leaf_count(), 5);
    assert!(pool.get_nullifier_spent(digest_to_span(nf0)));
    assert!(pool.get_nullifier_spent(digest_to_span(nf1)));
    let expected_open_cm = commitment(
        CHAIN, pool.contract_address.into(), b.contract_address.into(), 290, open_inner,
    );
    assert!(tree.get_node(0, 4) == digest_to_span(expected_open_cm));
    spy.assert_emitted(
        @array![
            (
                pool.contract_address,
                Event::OpenNoteFunded(
                    OpenNoteFunded { position: 0, note_id: 77, index: 4, token: b.contract_address, amount: 290 },
                ),
            ),
        ],
    );
}

/// Shadow-account `COMPUTE` execution (zero-budget collect) from Pool V4's real tree through
/// `templar_b2s_relation::spend::spend` and `RoutingAdapter` into `MockShadowAnonymizer`.
#[test]
fn shadow_compute_real_relation_end_to_end() {
    let shadow = deploy("MockShadowAnonymizer", array![]);
    let shadow_class = get_class_hash_at_syscall(shadow).unwrap_syscall();
    let (pool, tree, router, statement, class) = setup_routed_pool(array![shadow_class].span());
    let me = test_address();
    let a = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };
    let b = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };

    let (sk0, rho0) = (d_of(501, 502), d_of(503, 504));
    let (sk1, rho1) = (d_of(601, 602), d_of(603, 604));
    let (ak0, nk0) = (blake::auth(sk0), blake::nk(sk0));
    let (ak1, nk1) = (blake::auth(sk1), blake::nk(sk1));
    let inner0 = blake::inner(blake::owner(ak0, nk0), rho0);

    a.approve(pool.contract_address, 500);
    pool.deposit(a.contract_address, 500, digest_to_span(inner0), payload(1));
    b.transfer(shadow, 180);

    let cm_in0 = commitment(CHAIN, pool.contract_address.into(), a.contract_address.into(), 500, inner0);
    let cm_in1 = commitment(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), 0, blake::inner(blake::owner(ak1, nk1), rho1),
    );
    let scope = d_of(701, 702);
    let identity = blake::identity(ak0, scope);

    // Zero-budget collect intent: 180 of B collected into open note 91.
    let open_inner = d_of(911, 912);
    let mut cd = array![];
    array![Proceeds { note_id: 91, token: b.contract_address, amount: 180 }]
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
                note_id: 91,
                token: b.contract_address,
                minimum: 150,
                inner: digest_to_span(open_inner),
                ciphertext: payload(13),
            },
        ]
            .span(),
    };
    let w = Withdrawal { recipient: 0.try_into().unwrap(), amount: 0 };
    let intent_hash = hash_intent_of(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), w, @intent,
    );

    let (recv0, orho0) = (d_of(801, 802), d_of(803, 804));
    let (recv1, orho1) = (d_of(811, 812), d_of(813, 814));
    let (ct0, ct1) = (payload(20), payload(21));
    let (d0, d1) = (delivery_digest(ct0), delivery_digest(ct1));
    let cm_out0 = commitment(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), 500, blake::inner(recv0, orho0),
    );
    let cm_out1 = commitment(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), 0, blake::inner(recv1, orho1),
    );

    let mut data: Array<felt252> = array![
        pool.contract_address.into(),
        d0,
        d1,
        0,
        0,
        intent_hash,
        VALID_UNTIL.into(),
        a.contract_address.into(),
        1,
        1,
    ];
    blake::append(scope, ref data);
    // Input 0 at position 0 (only leaf in tree).
    blake::append(sk0, ref data);
    blake::append(rho0, ref data);
    data.append(500);
    data.append(0);
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    // Dummy input 1.
    blake::append(sk1, ref data);
    blake::append(rho1, ref data);
    data.append(0);
    data.append(1);
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    // Outputs (500 + 0 = 500 + 0 + 0).
    blake::append(recv0, ref data);
    blake::append(orho0, ref data);
    data.append(500);
    blake::append(recv1, ref data);
    blake::append(orho1, ref data);
    data.append(0);

    let [rel_chain, rel_pool, rel_binding] = templar_b2s_relation::spend::spend(CHAIN, data.span());
    assert_eq!(rel_chain, CHAIN);
    assert_eq!(rel_pool, pool.contract_address.into());

    let nf0 = blake::nullifier(nk0, cm_in0, 0);
    let nf1 = blake::nullifier(nk1, cm_in1, 1);
    let mut nfs = array![];
    nfs.append_span(digest_to_span(nf0));
    nfs.append_span(digest_to_span(nf1));
    let id_span = digest_to_span(identity);
    let sp = Spend {
        chain: CHAIN,
        pool: pool.contract_address,
        asset: a.contract_address.into(),
        root: tree.get_root(),
        nullifiers: nfs.span(),
        outputs: array![
            Output { commitment: digest_to_span(cm_out0), ciphertext: ct0 },
            Output { commitment: digest_to_span(cm_out1), ciphertext: ct1 },
        ]
            .span(),
        withdrawal: w,
        intent: intent_hash,
        identity: id_span,
        valid_until: VALID_UNTIL,
        binding: rel_binding,
    };

    start_cheat_proof_facts(
        router, routing_facts(statement, class, pool.contract_address, rel_binding, BASE_BLOCK),
    );
    pool.apply_spend_with_invoke(sp, intent, array![].span());

    let expected_ic = identity_commitment(partial_commitment(id_span), 0);
    assert_eq!(
        IMockShadowAnonymizerDispatcher { contract_address: shadow }.last_identity_commitment(),
        expected_ic,
    );
    assert_eq!(b.balance_of(pool.contract_address), 180);
    assert_eq!(pool.get_held(a.contract_address.into()), 500);
    assert_eq!(pool.get_held(b.contract_address.into()), 180);
    assert_eq!(tree.get_leaf_count(), 4);
    let expected_open_cm = commitment(
        CHAIN, pool.contract_address.into(), b.contract_address.into(), 180, open_inner,
    );
    assert!(tree.get_node(0, 3) == digest_to_span(expected_open_cm));
    // Verify the tree's root matches the naive 4-leaf root as well.
    let n0 = node(0, cm_in0, cm_out0);
    let n1 = node(0, cm_out1, expected_open_cm);
    let mut cur = node(1, n0, n1);
    for level in 2..TREE_DEPTH {
        cur = node(level, cur, zero_digest(level));
    }
    assert!(tree.get_root() == digest_to_span(cur));
}

/// Naive bottom-up root over a small leaf list for cross-checking Pool V4's tree.
fn naive_root(leaves: Span<Digest>) -> Digest {
    let mut layer: Array<Digest> = array![];
    for leaf in leaves {
        layer.append(*leaf);
    }
    let mut level: u32 = 0;
    while level < TREE_DEPTH {
        let mut next: Array<Digest> = array![];
        let mut i: usize = 0;
        let n = layer.len();
        while i < n {
            let left = *layer.at(i);
            let right = if i + 1 < n {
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

/// Funds an open note through an `INVOKE` swap, reads its live Merkle path from Pool V4's tree,
/// proves a withdrawal of that funded note through `templar_b2s_relation::spend::spend`, and lands
/// the spend through Pool V4.
#[test]
fn spend_funded_open_note_end_to_end() {
    let (pool, tree, router, statement, class) = setup_routed_pool(array![].span());
    let me = test_address();
    let recipient: ContractAddress = 0x7777.try_into().unwrap();
    let a = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };
    let b = IERC20Dispatcher { contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]) };
    let adapter = deploy("MockSwapAdapter", array![]);

    // 1. Deposit two input notes of token A at leaves 0 and 1.
    let (sk0, rho0) = (d_of(1101, 1102), d_of(1103, 1104));
    let (sk1, rho1) = (d_of(1201, 1202), d_of(1203, 1204));
    let (ak0, nk0) = (blake::auth(sk0), blake::nk(sk0));
    let (ak1, nk1) = (blake::auth(sk1), blake::nk(sk1));
    let inner0 = blake::inner(blake::owner(ak0, nk0), rho0);
    let inner1 = blake::inner(blake::owner(ak1, nk1), rho1);

    a.approve(pool.contract_address, 1000);
    pool.deposit(a.contract_address, 600, digest_to_span(inner0), payload(1));
    pool.deposit(a.contract_address, 400, digest_to_span(inner1), payload(2));
    b.transfer(adapter, 290);

    let cm_in0 = commitment(CHAIN, pool.contract_address.into(), a.contract_address.into(), 600, inner0);
    let cm_in1 = commitment(CHAIN, pool.contract_address.into(), a.contract_address.into(), 400, inner1);

    // 2. Fund an open note of 290 token B whose inner derives from a real owner keypair (`open_sk`).
    let (open_sk, open_rho) = (d_of(1301, 1302), d_of(1303, 1304));
    let (open_ak, open_nk) = (blake::auth(open_sk), blake::nk(open_sk));
    let open_inner = blake::inner(blake::owner(open_ak, open_nk), open_rho);
    let open_ct = payload(9);

    let mut cd = array![];
    a.contract_address.serialize(ref cd);
    300_u128.serialize(ref cd);
    array![Proceeds { note_id: 77, token: b.contract_address, amount: 290 }]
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
                token: b.contract_address,
                minimum: 280,
                inner: digest_to_span(open_inner),
                ciphertext: open_ct,
            },
        ]
            .span(),
    };
    let w1 = Withdrawal { recipient: adapter, amount: 300 };
    let intent_hash = hash_intent_of(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), w1, @intent,
    );

    let (recv0, orho0) = (d_of(1401, 1402), d_of(1403, 1404));
    let (recv1, orho1) = (d_of(1501, 1502), d_of(1503, 1504));
    let (ct0, ct1) = (payload(10), payload(11));
    let (d0, d1) = (delivery_digest(ct0), delivery_digest(ct1));
    let cm_out0 = commitment(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), 700, blake::inner(recv0, orho0),
    );
    let cm_out1 = commitment(
        CHAIN, pool.contract_address.into(), a.contract_address.into(), 0, blake::inner(recv1, orho1),
    );

    let mut data1: Array<felt252> = array![
        pool.contract_address.into(),
        d0,
        d1,
        adapter.into(),
        300,
        intent_hash,
        VALID_UNTIL.into(),
        a.contract_address.into(),
        0,
        0,
    ];
    blake::append(blake::zero(), ref data1);
    // Input 0 at leaf 0.
    blake::append(sk0, ref data1);
    blake::append(rho0, ref data1);
    data1.append(600);
    data1.append(0);
    let mut idx: u64 = 0;
    for level in 0..TREE_DEPTH {
        let sib = if idx % 2 == 0 {
            idx + 1
        } else {
            idx - 1
        };
        let node_span = tree.get_node(level, sib);
        data1.append(*node_span.at(0));
        data1.append(*node_span.at(1));
        idx /= 2;
    }
    // Input 1 at leaf 1.
    blake::append(sk1, ref data1);
    blake::append(rho1, ref data1);
    data1.append(400);
    data1.append(1);
    let mut idx: u64 = 1;
    for level in 0..TREE_DEPTH {
        let sib = if idx % 2 == 0 {
            idx + 1
        } else {
            idx - 1
        };
        let node_span = tree.get_node(level, sib);
        data1.append(*node_span.at(0));
        data1.append(*node_span.at(1));
        idx /= 2;
    }
    // Outputs for spend 1.
    blake::append(recv0, ref data1);
    blake::append(orho0, ref data1);
    data1.append(700);
    blake::append(recv1, ref data1);
    blake::append(orho1, ref data1);
    data1.append(0);

    let [rel_chain1, rel_pool1, rel_binding1] = templar_b2s_relation::spend::spend(
        CHAIN, data1.span(),
    );
    assert_eq!(rel_chain1, CHAIN);
    assert_eq!(rel_pool1, pool.contract_address.into());

    let nf0 = blake::nullifier(nk0, cm_in0, 0);
    let nf1 = blake::nullifier(nk1, cm_in1, 1);
    let mut nfs1 = array![];
    nfs1.append_span(digest_to_span(nf0));
    nfs1.append_span(digest_to_span(nf1));
    let sp1 = Spend {
        chain: CHAIN,
        pool: pool.contract_address,
        asset: a.contract_address.into(),
        root: tree.get_root(),
        nullifiers: nfs1.span(),
        outputs: array![
            Output { commitment: digest_to_span(cm_out0), ciphertext: ct0 },
            Output { commitment: digest_to_span(cm_out1), ciphertext: ct1 },
        ]
            .span(),
        withdrawal: w1,
        intent: intent_hash,
        identity: array![0, 0].span(),
        valid_until: VALID_UNTIL,
        binding: rel_binding1,
    };

    start_cheat_proof_facts(
        router, routing_facts(statement, class, pool.contract_address, rel_binding1, BASE_BLOCK),
    );
    pool.apply_spend_with_invoke(sp1, intent, array![].span());

    let cm_open = commitment(
        CHAIN, pool.contract_address.into(), b.contract_address.into(), 290, open_inner,
    );
    assert_eq!(tree.get_leaf_count(), 5);
    assert!(tree.get_node(0, 4) == digest_to_span(cm_open));
    assert_eq!(pool.get_held(b.contract_address.into()), 290);

    // 3. Build a witness for the funded open note at leaf 4 from the live tree and spend it:
    // withdraw 200 of token B to `recipient`, keep 90 as shielded change, and add one dummy output.
    let (dummy_sk, dummy_rho) = (d_of(1601, 1602), d_of(1603, 1604));
    let (dummy_ak, dummy_nk) = (blake::auth(dummy_sk), blake::nk(dummy_sk));
    let cm_dummy = commitment(
        CHAIN,
        pool.contract_address.into(),
        b.contract_address.into(),
        0,
        blake::inner(blake::owner(dummy_ak, dummy_nk), dummy_rho),
    );

    let (b_recv0, b_orho0) = (d_of(1701, 1702), d_of(1703, 1704));
    let (b_recv1, b_orho1) = (d_of(1801, 1802), d_of(1803, 1804));
    let (b_ct0, b_ct1) = (payload(30), payload(31));
    let (b_d0, b_d1) = (delivery_digest(b_ct0), delivery_digest(b_ct1));
    let cm_b_out0 = commitment(
        CHAIN, pool.contract_address.into(), b.contract_address.into(), 90, blake::inner(b_recv0, b_orho0),
    );
    let cm_b_out1 = commitment(
        CHAIN, pool.contract_address.into(), b.contract_address.into(), 0, blake::inner(b_recv1, b_orho1),
    );

    let mut data2: Array<felt252> = array![
        pool.contract_address.into(),
        b_d0,
        b_d1,
        recipient.into(),
        200,
        0,
        VALID_UNTIL.into(),
        b.contract_address.into(),
        1, // input 1 is dummy
        0, // no identity handle
    ];
    blake::append(blake::zero(), ref data2);
    // Input 0: the funded open note at leaf 4, reading every sibling from the live Pool V4 tree.
    blake::append(open_sk, ref data2);
    blake::append(open_rho, ref data2);
    data2.append(290);
    data2.append(4);
    let mut idx: u64 = 4;
    for level in 0..TREE_DEPTH {
        let sib = if idx % 2 == 0 {
            idx + 1
        } else {
            idx - 1
        };
        let node_span = tree.get_node(level, sib);
        data2.append(*node_span.at(0));
        data2.append(*node_span.at(1));
        idx /= 2;
    }
    // Input 1: dummy input (position 9, zero path).
    blake::append(dummy_sk, ref data2);
    blake::append(dummy_rho, ref data2);
    data2.append(0);
    data2.append(9);
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data2);
    }
    // Outputs for spend 2 (290 + 0 = 90 + 0 + 200).
    blake::append(b_recv0, ref data2);
    blake::append(b_orho0, ref data2);
    data2.append(90);
    blake::append(b_recv1, ref data2);
    blake::append(b_orho1, ref data2);
    data2.append(0);

    let [rel_chain2, rel_pool2, rel_binding2] = templar_b2s_relation::spend::spend(
        CHAIN, data2.span(),
    );
    assert_eq!(rel_chain2, CHAIN);
    assert_eq!(rel_pool2, pool.contract_address.into());

    let open_nf = blake::nullifier(open_nk, cm_open, 4);
    let dummy_nf = blake::nullifier(dummy_nk, cm_dummy, 9);
    let mut nfs2 = array![];
    nfs2.append_span(digest_to_span(open_nf));
    nfs2.append_span(digest_to_span(dummy_nf));
    let sp2 = Spend {
        chain: CHAIN,
        pool: pool.contract_address,
        asset: b.contract_address.into(),
        root: tree.get_root(),
        nullifiers: nfs2.span(),
        outputs: array![
            Output { commitment: digest_to_span(cm_b_out0), ciphertext: b_ct0 },
            Output { commitment: digest_to_span(cm_b_out1), ciphertext: b_ct1 },
        ]
            .span(),
        withdrawal: Withdrawal { recipient, amount: 200 },
        intent: 0,
        identity: array![0, 0].span(),
        valid_until: VALID_UNTIL,
        binding: rel_binding2,
    };

    start_cheat_proof_facts(
        router, routing_facts(statement, class, pool.contract_address, rel_binding2, BASE_BLOCK),
    );
    pool.apply_spend(sp2, array![].span());

    // 4. Verify recipient balance, pool held balance, nullifiers, leaf count, and new root.
    assert_eq!(b.balance_of(recipient), 200);
    assert_eq!(b.balance_of(pool.contract_address), 90);
    assert_eq!(pool.get_held(b.contract_address.into()), 90);
    assert!(pool.get_nullifier_spent(digest_to_span(open_nf)));
    assert!(pool.get_nullifier_spent(digest_to_span(dummy_nf)));
    assert_eq!(tree.get_leaf_count(), 7);
    let expected_root = naive_root(
        array![cm_in0, cm_in1, cm_out0, cm_out1, cm_open, cm_b_out0, cm_b_out1].span(),
    );
    assert!(tree.get_root() == digest_to_span(expected_root));
}
