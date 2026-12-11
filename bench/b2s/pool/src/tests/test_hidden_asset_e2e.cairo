//! Hidden-asset end-to-end and standard-enforcement tests ported from `test_hidden_asset_e2e.cairo`
//! and `test_pool_v2.cairo` onto Pool V4, `RoutingAdapter` (`'TMPZR0_DIRECT_B2S'`), and
//! `templar_b2s_relation::spend::spend`.
use core::poseidon::poseidon_hash_span;
use core::testing::get_available_gas;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_number_global, start_cheat_block_timestamp_global, start_cheat_caller_address,
    start_cheat_chain_id_global, start_cheat_proof_facts, stop_cheat_caller_address, test_address,
};
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ContractAddress, SyscallResultTrait, get_block_number, get_tx_info};
use templar_b2s_relation::blake;
use crate::assets::{
    AssetInfo, ERC1155, ERC20, ERC721, IAssetReceiverDispatcher, IAssetReceiverDispatcherTrait,
    IERC1155Dispatcher, IERC1155DispatcherTrait, IERC1155_RECEIVER_ID, IERC721Dispatcher,
    IERC721DispatcherTrait, IERC721_RECEIVER_ID, ISRC5_ID, ISRC6_ID, asset_id,
};
use crate::digest::{Digest, commitment, digest_to_span, node, read_digest};
use crate::open_note::{ExecutionIntent, INVOKE, OpenDestination, hash_intent_of};
use crate::pool_v4::PoolV4::{AssetRegistered, Event};
use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait, R0};
use crate::routing_adapter::Route;
use crate::spend::{
    IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, compute_binding,
    delivery_digest,
};
use crate::test_adapters::Proceeds;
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
trait IERC721Approve<T> {
    fn approve(ref self: T, to: ContractAddress, token_id: u256);
}

#[starknet::interface]
trait IERC721SafeTransfer<T> {
    fn safe_transfer_from(
        ref self: T, from: ContractAddress, to: ContractAddress, token_id: u256, data: Span<felt252>,
    );
}

#[starknet::interface]
trait IERC1155Batch<T> {
    fn safe_batch_transfer_from(
        ref self: T,
        from: ContractAddress,
        to: ContractAddress,
        token_ids: Span<u256>,
        values: Span<u256>,
        data: Span<felt252>,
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

fn digest(seed: felt252) -> Span<felt252> {
    array![seed, seed + 1].span()
}

fn zero_digest_span() -> Span<felt252> {
    array![0, 0].span()
}

fn d_of(low: u128, high: u128) -> Digest {
    blake::from_u256(u256 { low, high })
}

fn hook_data_from(inner: Span<felt252>, seed: felt252) -> Span<felt252> {
    let mut d = array![];
    d.append_span(inner);
    d.append_span(payload(seed));
    d.span()
}

fn hook_data(seed: felt252) -> Span<felt252> {
    hook_data_from(digest(seed), seed)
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
) -> Span<felt252> {
    let message = array![
        statement.into(), 0, 5, class, 'TMPZR0_DIRECT_B2S', CHAIN, pool.into(), binding,
    ];
    array![
        'PROOF2', 'VIRTUAL_SNOS', OS_PROGRAM, 'VIRTUAL_SNOS0', BASE_BLOCK.into(), 0xb10c, 0, 1,
        poseidon_hash_span(message.span()),
    ]
        .span()
}

/// Runs `templar_b2s_relation::spend::spend` for a single-real-input + dummy-input spend over a
/// live Pool V4 nodes-mode tree and returns `(spend, binding, out_cm0, out_cm1)`.
fn prove_single_input_spend(
    pool: ContractAddress,
    tree: ITreeV4Dispatcher,
    token: felt252,
    sk0: Digest,
    rho0: Digest,
    in0: u128,
    pos0: u32,
    sk1: Digest,
    rho1: Digest,
    recv0: Digest,
    orho0: Digest,
    out0: u128,
    recv1: Digest,
    orho1: Digest,
    out1: u128,
    recipient: ContractAddress,
    withdrawal: u128,
    ct_seed: felt252,
) -> (Spend, felt252, Digest, Digest) {
    let ct0 = payload(ct_seed);
    let ct1 = payload(ct_seed + 1);
    let d0 = delivery_digest(ct0);
    let d1 = delivery_digest(ct1);
    let ak0 = blake::auth(sk0);
    let nk0 = blake::nk(sk0);
    let cm_in0 = commitment(CHAIN, pool.into(), token, in0, blake::inner(blake::owner(ak0, nk0), rho0));
    let ak1 = blake::auth(sk1);
    let nk1 = blake::nk(sk1);
    let cm_in1 = commitment(CHAIN, pool.into(), token, 0, blake::inner(blake::owner(ak1, nk1), rho1));
    let nf0 = blake::nullifier(nk0, cm_in0, pos0);
    let nf1 = blake::nullifier(nk1, cm_in1, pos0 + 1);
    let out_cm0 = commitment(CHAIN, pool.into(), token, out0, blake::inner(recv0, orho0));
    let out_cm1 = commitment(CHAIN, pool.into(), token, out1, blake::inner(recv1, orho1));
    let path0 = merkle_path(tree, pos0.into());

    let mut data: Array<felt252> = array![
        pool.into(),
        d0,
        d1,
        recipient.into(),
        withdrawal.into(),
        0,
        VALID_UNTIL.into(),
        token,
        1,
        0,
    ];
    blake::append(blake::zero(), ref data);
    // Input 0 (real).
    blake::append(sk0, ref data);
    blake::append(rho0, ref data);
    data.append(in0.into());
    data.append(pos0.into());
    for level in 0..TREE_DEPTH {
        blake::append(*path0.at(level), ref data);
    }
    // Input 1 (dummy).
    blake::append(sk1, ref data);
    blake::append(rho1, ref data);
    data.append(0);
    data.append((pos0 + 1).into());
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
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
    assert_eq!(rel_pool, pool.into());

    let mut nfs = array![];
    nfs.append_span(digest_to_span(nf0));
    nfs.append_span(digest_to_span(nf1));
    let pub_asset = if withdrawal != 0 {
        token
    } else {
        0
    };
    let sp = Spend {
        chain: CHAIN,
        pool,
        asset: pub_asset,
        root: tree.get_root(),
        nullifiers: nfs.span(),
        outputs: array![
            Output { commitment: digest_to_span(out_cm0), ciphertext: ct0 },
            Output { commitment: digest_to_span(out_cm1), ciphertext: ct1 },
        ]
            .span(),
        withdrawal: Withdrawal { recipient, amount: withdrawal },
        intent: 0,
        identity: zero_digest_span(),
        valid_until: VALID_UNTIL,
        binding: rel_binding,
    };
    (sp, rel_binding, out_cm0, out_cm1)
}

#[derive(Drop, Copy)]
struct RoutedEnv {
    pool: IPoolV4Dispatcher,
    tree: ITreeV4Dispatcher,
    router: ContractAddress,
    statement: ContractAddress,
    class: felt252,
    erc20: IERC20Dispatcher,
    nft: ContractAddress,
    multi: ContractAddress,
    account: ContractAddress,
    nft_asset: felt252,
    multi_asset: felt252,
    cm_erc20: Digest,
    cm_nft: Digest,
    cm_multi: Digest,
}

/// Deploys Pool V4 + `RoutingAdapter` (`'TMPZR0_DIRECT_B2S'`) and deposits one ERC20, one ERC721,
/// and one ERC1155 note with real Blake2s inner commitments.
fn routed_setup() -> RoutedEnv {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(LAND_BLOCK);
    start_cheat_block_timestamp_global(1000000);
    let me = test_address();
    let pool_addr = deploy(
        "PoolV4", array![me.into(), 1, E.into(), Q.into(), W.into(), T.into()],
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
    pool.initialize(router, router, array![].span());

    let erc20 = IERC20Dispatcher {
        contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]),
    };
    let nft = deploy("TestERC721", array![]);
    let multi = deploy("TestERC1155", array![]);
    let account = deploy("AccountLikeRecipient", array![]);

    // Leaf 0: ERC20 deposit (1000).
    let (sk_e, rho_e) = (d_of(11, 12), d_of(13, 14));
    let inner_e = blake::inner(blake::owner(blake::auth(sk_e), blake::nk(sk_e)), rho_e);
    erc20.approve(pool_addr, 1000);
    pool.deposit(erc20.contract_address, 1000, digest_to_span(inner_e), payload(1));
    let cm_erc20 = commitment(CHAIN, pool_addr.into(), erc20.contract_address.into(), 1000, inner_e);

    // Leaf 1: ERC721 push deposit (id 42).
    let (sk_n, rho_n) = (d_of(21, 22), d_of(23, 24));
    let inner_n = blake::inner(blake::owner(blake::auth(sk_n), blake::nk(sk_n)), rho_n);
    IMintDispatcher { contract_address: nft }.mint(me, 42, 1);
    let mut spy = spy_events();
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(me, pool_addr, 42, hook_data_from(digest_to_span(inner_n), 2));
    let nft_asset = asset_id(ERC721, nft, 42);
    let cm_nft = commitment(CHAIN, pool_addr.into(), nft_asset, 1, inner_n);

    // Leaf 2: ERC1155 push deposit (id 7, amount 300).
    let (sk_m, rho_m) = (d_of(31, 32), d_of(33, 34));
    let inner_m = blake::inner(blake::owner(blake::auth(sk_m), blake::nk(sk_m)), rho_m);
    IMintDispatcher { contract_address: multi }.mint(me, 7, 300);
    IERC1155Dispatcher { contract_address: multi }
        .safe_transfer_from(me, pool_addr, 7, 300, hook_data_from(digest_to_span(inner_m), 3));
    let multi_asset = asset_id(ERC1155, multi, 7);
    let cm_multi = commitment(CHAIN, pool_addr.into(), multi_asset, 300, inner_m);

    spy.assert_emitted(
        @array![
            (
                pool_addr,
                Event::AssetRegistered(
                    AssetRegistered { position: 0, asset: nft_asset, standard: ERC721, contract: nft, id: 42 },
                ),
            ),
            (
                pool_addr,
                Event::AssetRegistered(
                    AssetRegistered { position: 1, asset: multi_asset, standard: ERC1155, contract: multi, id: 7 },
                ),
            ),
        ],
    );
    assert_eq!(pool.get_asset(nft_asset), AssetInfo { standard: ERC721, contract: nft, id: 42 });
    assert_eq!(
        pool.get_asset(multi_asset), AssetInfo { standard: ERC1155, contract: multi, id: 7 },
    );

    RoutedEnv {
        pool,
        tree: ITreeV4Dispatcher { contract_address: pool_addr },
        router,
        statement,
        class,
        erc20,
        nft,
        multi,
        account,
        nft_asset,
        multi_asset,
        cm_erc20,
        cm_nft,
        cm_multi,
    }
}

/// Real hidden-asset flow on Pool V4: ERC20 hidden transfer, ERC721 hidden transfer, ERC1155 safe
/// withdrawal to an SRC6 account, and ERC721 withdrawal of the transferred note, all proven by
/// `templar_b2s_relation::spend::spend` and settled through `RoutingAdapter`.
#[test]
fn hidden_asset_real_transfers_and_withdrawals() {
    let e = routed_setup();
    let mut leaves = array![e.cm_erc20, e.cm_nft, e.cm_multi];

    // S1: ERC20 in-pool transfer (asset hidden = 0).
    let (s1, b1, s1_c0, s1_c1) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.erc20.contract_address.into(),
        d_of(11, 12),
        d_of(13, 14),
        1000,
        0,
        d_of(111, 112),
        d_of(113, 114),
        d_of(121, 122),
        d_of(123, 124),
        600,
        d_of(131, 132),
        d_of(133, 134),
        400,
        addr(0),
        0,
        10,
    );
    assert_eq!(s1.asset, 0);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b1),
    );
    let g = get_available_gas();
    e.pool.apply_spend(s1, array![].span());
    println!("GAS hidden_asset erc20_transfer={}", g - get_available_gas());
    leaves.append(s1_c0);
    leaves.append(s1_c1);

    // S2: ERC721 in-pool transfer (asset hidden = 0) to Bob's key (sk_bob, rho_bob) at leaf 5.
    let (sk_bob, rho_bob) = (d_of(221, 222), d_of(223, 224));
    let bob_owner = blake::owner(blake::auth(sk_bob), blake::nk(sk_bob));
    let (s2, b2, s2_c0, s2_c1) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.nft_asset,
        d_of(21, 22),
        d_of(23, 24),
        1,
        1,
        d_of(211, 212),
        d_of(213, 214),
        bob_owner,
        rho_bob,
        1,
        d_of(231, 232),
        d_of(233, 234),
        0,
        addr(0),
        0,
        20,
    );
    assert_eq!(s2.asset, 0);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b2),
    );
    let g = get_available_gas();
    e.pool.apply_spend(s2, array![].span());
    println!("GAS hidden_asset nft_transfer={}", g - get_available_gas());
    leaves.append(s2_c0);
    leaves.append(s2_c1);

    // S3: ERC1155 full withdrawal (300 units) by safe transfer to AccountLikeRecipient.
    let (s3, b3, s3_c0, s3_c1) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.multi_asset,
        d_of(31, 32),
        d_of(33, 34),
        300,
        2,
        d_of(311, 312),
        d_of(313, 314),
        d_of(321, 322),
        d_of(323, 324),
        0,
        d_of(331, 332),
        d_of(333, 334),
        0,
        e.account,
        300,
        30,
    );
    assert_eq!(s3.asset, e.multi_asset);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b3),
    );
    e.pool.apply_spend(s3, array![].span());
    leaves.append(s3_c0);
    leaves.append(s3_c1);
    assert_eq!(IERC1155Dispatcher { contract_address: e.multi }.balance_of(e.account, 7), 300);
    assert_eq!(e.pool.get_held(e.multi_asset), 0);

    // S4: Bob withdraws the transferred ERC721 from leaf 5 (asset published = nft_asset).
    let (s4, b4, s4_c0, s4_c1) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.nft_asset,
        sk_bob,
        rho_bob,
        1,
        5,
        d_of(411, 412),
        d_of(413, 414),
        d_of(421, 422),
        d_of(423, 424),
        0,
        d_of(431, 432),
        d_of(433, 434),
        0,
        addr(RECIPIENT),
        1,
        40,
    );
    assert_eq!(s4.asset, e.nft_asset);
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b4),
    );
    let g = get_available_gas();
    e.pool.apply_spend(s4, array![].span());
    println!("GAS hidden_asset nft_withdrawal={}", g - get_available_gas());
    leaves.append(s4_c0);
    leaves.append(s4_c1);

    assert_eq!(IERC721Dispatcher { contract_address: e.nft }.owner_of(42), addr(RECIPIENT));
    assert_eq!(e.pool.get_held(e.nft_asset), 0);
    assert_eq!(e.pool.get_held(e.erc20.contract_address.into()), 1000);
    assert_eq!(e.tree.get_leaf_count(), 11);
    assert!(e.tree.get_root() == digest_to_span(naive_root(leaves.span())));
}

#[test]
#[should_panic(expected: 'NULLIFIER_USED')]
fn hidden_asset_real_replay_rejected() {
    let e = routed_setup();
    let (s1, b1, _, _) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.erc20.contract_address.into(),
        d_of(11, 12),
        d_of(13, 14),
        1000,
        0,
        d_of(111, 112),
        d_of(113, 114),
        d_of(121, 122),
        d_of(123, 124),
        600,
        d_of(131, 132),
        d_of(133, 134),
        400,
        addr(0),
        0,
        10,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b1),
    );
    e.pool.apply_spend(s1, array![].span());
    e.pool.apply_spend(s1, array![].span());
}

/// Another spend's proof facts do not authorize this statement through `RoutingAdapter`.
#[test]
#[should_panic(expected: 'NO_ROUTE')]
fn hidden_asset_real_other_facts_rejected() {
    let e = routed_setup();
    let (s1, _, _, _) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.erc20.contract_address.into(),
        d_of(11, 12),
        d_of(13, 14),
        1000,
        0,
        d_of(111, 112),
        d_of(113, 114),
        d_of(121, 122),
        d_of(123, 124),
        600,
        d_of(131, 132),
        d_of(133, 134),
        400,
        addr(0),
        0,
        10,
    );
    let (_, b2, _, _) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.nft_asset,
        d_of(21, 22),
        d_of(23, 24),
        1,
        1,
        d_of(211, 212),
        d_of(213, 214),
        d_of(221, 222),
        d_of(223, 224),
        1,
        d_of(231, 232),
        d_of(233, 234),
        0,
        addr(0),
        0,
        20,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b2),
    );
    e.pool.apply_spend(s1, array![].span());
}

#[test]
#[should_panic(expected: 'EXIT_RULE')]
fn hidden_asset_real_revealed_transfer_rejected() {
    let e = routed_setup();
    let (mut s1, b1, _, _) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.erc20.contract_address.into(),
        d_of(11, 12),
        d_of(13, 14),
        1000,
        0,
        d_of(111, 112),
        d_of(113, 114),
        d_of(121, 122),
        d_of(123, 124),
        600,
        d_of(131, 132),
        d_of(133, 134),
        400,
        addr(0),
        0,
        10,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b1),
    );
    s1.asset = e.erc20.contract_address.into();
    e.pool.apply_spend(s1, array![].span());
}

#[test]
#[should_panic(expected: 'BAD_BINDING')]
fn hidden_asset_real_redirected_withdrawal_rejected() {
    let e = routed_setup();
    let (mut s4, b4, _, _) = prove_single_input_spend(
        e.pool.contract_address,
        e.tree,
        e.nft_asset,
        d_of(21, 22),
        d_of(23, 24),
        1,
        1,
        d_of(411, 412),
        d_of(413, 414),
        d_of(421, 422),
        d_of(423, 424),
        0,
        d_of(431, 432),
        d_of(433, 434),
        0,
        addr(RECIPIENT),
        1,
        40,
    );
    start_cheat_proof_facts(
        e.router, routing_facts(e.statement, e.class, e.pool.contract_address, b4),
    );
    s4.withdrawal.recipient = addr(0xbad);
    e.pool.apply_spend(s4, array![].span());
}

// ---------------------------------------------------------------- ERC721, ERC1155, and SRC5 guards

#[derive(Drop, Copy)]
struct MockEnv {
    pool: IPoolV4Dispatcher,
    tree: ITreeV4Dispatcher,
    erc20: IERC20Dispatcher,
    nft: ContractAddress,
    multi: ContractAddress,
}

fn mock_env() -> MockEnv {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(LAND_BLOCK);
    start_cheat_block_timestamp_global(1000000);
    let me = test_address();
    let verifier = deploy("MockVerifier", array![1]);
    let pool_addr = deploy("PoolV4", array![me.into(), 0, E.into(), Q.into(), W.into(), T.into()]);
    let pool = IPoolV4Dispatcher { contract_address: pool_addr };
    pool.initialize(verifier, verifier, array![].span());
    let erc20 = IERC20Dispatcher {
        contract_address: deploy("E2EToken", array![me.into(), 1000000, 0]),
    };
    erc20.approve(pool_addr, 1000000);
    pool.deposit(erc20.contract_address, 1000, digest(7), payload(1));
    let nft = deploy("TestERC721", array![]);
    let multi = deploy("TestERC1155", array![]);
    IMintDispatcher { contract_address: nft }.mint(me, 1, 1);
    IMintDispatcher { contract_address: nft }.mint(me, 2, 1);
    IMintDispatcher { contract_address: nft }.mint(me, 3, 1);
    IMintDispatcher { contract_address: multi }.mint(me, 7, 1000);
    MockEnv { pool, tree: ITreeV4Dispatcher { contract_address: pool_addr }, erc20, nft, multi }
}

fn deposit_nft_mock(e: MockEnv, id: u256, seed: felt252) -> felt252 {
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, id, hook_data(seed));
    asset_id(ERC721, e.nft, id)
}

fn deposit_multi_mock(e: MockEnv, value: u256, seed: felt252) -> felt252 {
    IERC1155Dispatcher { contract_address: e.multi }
        .safe_transfer_from(test_address(), e.pool.contract_address, 7, value, hook_data(seed));
    asset_id(ERC1155, e.multi, 7)
}

fn transfer_mock(e: MockEnv, nf_seed: felt252) -> Spend {
    withdraw_mock(e, nf_seed, 0, addr(0), 0)
}

fn swap_mock(
    e: MockEnv,
    nf_seed: felt252,
    adapter: ContractAddress,
    budget: u128,
    out_token: ContractAddress,
    out_amount: u128,
) -> (Spend, ExecutionIntent) {
    let mut cd = array![];
    e.erc20.contract_address.serialize(ref cd);
    budget.serialize(ref cd);
    array![Proceeds { note_id: 77, token: out_token, amount: out_amount }].span().serialize(ref cd);
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 1000000,
        calldata: cd.span(),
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
    let mut sp = withdraw_mock(e, nf_seed, e.erc20.contract_address.into(), adapter, budget);
    sp.intent = hash_intent_of(sp.chain, sp.pool.into(), sp.asset, sp.withdrawal, @intent);
    sp.binding = compute_binding(@sp);
    (sp, intent)
}

fn withdraw_mock(
    e: MockEnv, nf_seed: felt252, asset: felt252, recipient: ContractAddress, amount: u128,
) -> Spend {
    let mut nfs = array![];
    nfs.append_span(digest(nf_seed));
    nfs.append_span(digest(nf_seed + 100));
    let mut sp = Spend {
        chain: get_tx_info().unbox().chain_id,
        pool: e.pool.contract_address,
        asset,
        root: e.tree.get_root(),
        nullifiers: nfs.span(),
        outputs: array![
            Output { commitment: digest(nf_seed + 500), ciphertext: payload(2) },
            Output { commitment: digest(nf_seed + 600), ciphertext: payload(3) },
        ]
            .span(),
        withdrawal: Withdrawal { recipient, amount },
        intent: 0,
        identity: zero_digest_span(),
        valid_until: (get_block_number() + E + Q - 1) / Q * Q,
        binding: 0,
    };
    sp.binding = compute_binding(@sp);
    sp
}

#[test]
fn erc721_withdraw_and_redeposit() {
    let e = mock_env();
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 2, hook_data(40));
    let a = asset_id(ERC721, e.nft, 2);
    assert_eq!(e.pool.get_held(a), 1);
    e.pool.apply_spend(withdraw_mock(e, 1000, a, addr(RECIPIENT), 1), array![].span());
    assert_eq!(IERC721Dispatcher { contract_address: e.nft }.owner_of(2), addr(RECIPIENT));
    assert_eq!(e.pool.get_held(a), 0);
    start_cheat_caller_address(e.nft, addr(RECIPIENT));
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(addr(RECIPIENT), e.pool.contract_address, 2, hook_data(41));
    stop_cheat_caller_address(e.nft);
    assert_eq!(e.pool.get_held(a), 1);
}

#[test]
#[should_panic(expected: 'HOOK_DATA')]
fn erc721_malformed_hook_data_rejected() {
    let e = mock_env();
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 2, digest(1));
}

#[test]
#[should_panic(expected: 'BAD_DEPOSIT')]
fn erc721_zero_inner_rejected() {
    let e = mock_env();
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(
            test_address(), e.pool.contract_address, 2, hook_data_from(zero_digest_span(), 1),
        );
}

#[test]
#[should_panic(expected: 'ENTRYPOINT_NOT_FOUND')]
fn erc1155_payout_to_plain_recipient_reverts() {
    let e = mock_env();
    IERC1155Dispatcher { contract_address: e.multi }
        .safe_transfer_from(test_address(), e.pool.contract_address, 7, 300, hook_data(50));
    let a = asset_id(ERC1155, e.multi, 7);
    let plain = deploy("PlainRecipient", array![]);
    e.pool.apply_spend(withdraw_mock(e, 1000, a, plain, 1), array![].span());
}

#[test]
#[should_panic(expected: 'REENTRANCY')]
fn erc1155_recipient_hook_cannot_reenter() {
    let e = mock_env();
    IERC1155Dispatcher { contract_address: e.multi }
        .safe_transfer_from(test_address(), e.pool.contract_address, 7, 300, hook_data(50));
    let a = asset_id(ERC1155, e.multi, 7);
    let evil = deploy(
        "ReentrantRecipient",
        array![e.pool.contract_address.into(), e.erc20.contract_address.into()],
    );
    e.pool.apply_spend(withdraw_mock(e, 1000, a, evil, 1), array![].span());
}

#[test]
#[should_panic(expected: 'AMOUNT_RANGE')]
fn erc1155_value_above_u128_rejected() {
    let e = mock_env();
    let big: u256 = 0x100000000000000000000000000000000;
    IMintDispatcher { contract_address: e.multi }.mint(test_address(), 7, big);
    IERC1155Dispatcher { contract_address: e.multi }
        .safe_transfer_from(test_address(), e.pool.contract_address, 7, big, hook_data(1));
}

#[test]
#[should_panic(expected: 'BATCH_DEPOSIT')]
fn erc1155_batch_rejected() {
    let e = mock_env();
    IMintDispatcher { contract_address: e.multi }.mint(test_address(), 8, 10);
    IERC1155BatchDispatcher { contract_address: e.multi }
        .safe_batch_transfer_from(
            test_address(),
            e.pool.contract_address,
            array![7, 8].span(),
            array![1, 1].span(),
            hook_data(1),
        );
}

#[test]
fn erc1155_hookless_mint_does_not_block_deposits() {
    let e = mock_env();
    IMintDispatcher { contract_address: e.multi }.mint(e.pool.contract_address, 7, 5);
    IERC1155Dispatcher { contract_address: e.multi }
        .safe_transfer_from(test_address(), e.pool.contract_address, 7, 10, hook_data(50));
    let a = asset_id(ERC1155, e.multi, 7);
    assert_eq!(e.pool.get_held(a), 10);
    assert_eq!(IERC1155Dispatcher { contract_address: e.multi }.balance_of(e.pool.contract_address, 7), 15);
}

#[test]
#[should_panic(expected: 'NOT_RECEIVED')]
fn erc1155_hook_without_transfer_rejected() {
    let e = mock_env();
    IERC1155Dispatcher { contract_address: e.multi }
        .safe_transfer_from(test_address(), e.pool.contract_address, 7, 10, hook_data(50));
    start_cheat_caller_address(e.pool.contract_address, e.multi);
    IAssetReceiverDispatcher { contract_address: e.pool.contract_address }
        .on_erc1155_received(test_address(), test_address(), 7, 1, hook_data(51));
}

#[test]
fn pool_answers_src5() {
    let e = mock_env();
    let r = IAssetReceiverDispatcher { contract_address: e.pool.contract_address };
    assert!(
        r.supports_interface(ISRC5_ID)
            && r.supports_interface(IERC1155_RECEIVER_ID)
            && r.supports_interface(IERC721_RECEIVER_ID),
    );
    assert!(!r.supports_interface(ISRC6_ID));
}

#[test]
#[should_panic(expected: 'STANDARD_MISMATCH')]
fn nft_contract_as_erc20_rejected() {
    let e = mock_env();
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 1, hook_data(40));
    e.pool.deposit(e.nft, 1, digest(9), payload(9));
}

#[test]
#[should_panic(expected: 'STANDARD_MISMATCH')]
fn erc20_contract_as_nft_rejected() {
    let e = mock_env();
    start_cheat_caller_address(e.pool.contract_address, e.erc20.contract_address);
    IAssetReceiverDispatcher { contract_address: e.pool.contract_address }
        .on_erc721_received(test_address(), test_address(), 1, hook_data(1));
}

#[test]
#[should_panic(expected: 'STANDARD_MISMATCH')]
fn one_contract_two_nft_standards_rejected() {
    let e = mock_env();
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 1, hook_data(40));
    start_cheat_caller_address(e.pool.contract_address, e.nft);
    IAssetReceiverDispatcher { contract_address: e.pool.contract_address }
        .on_erc1155_received(test_address(), test_address(), 1, 1, hook_data(1));
}

#[test]
#[should_panic(expected: 'ASSET_REGISTERED')]
fn registered_identifier_as_erc20_rejected() {
    let e = mock_env();
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 1, hook_data(40));
    let a = asset_id(ERC721, e.nft, 1);
    e.pool.deposit(addr(a), 1, digest(9), payload(9));
}

#[test]
#[should_panic(expected: 'ENTRYPOINT_NOT_FOUND')]
fn hook_from_non_token_rejected() {
    let e = mock_env();
    let plain = deploy("PlainRecipient", array![]);
    start_cheat_caller_address(e.pool.contract_address, plain);
    IAssetReceiverDispatcher { contract_address: e.pool.contract_address }
        .on_erc721_received(test_address(), test_address(), 1, hook_data(1));
}

#[test]
fn erc721_push_deposit_registers_and_holds() {
    let e = mock_env();
    let before = e.tree.get_leaf_count();
    let a = deposit_nft_mock(e, 2, 40);
    assert_eq!(e.tree.get_leaf_count(), before + 1);
    assert_eq!(IERC721Dispatcher { contract_address: e.nft }.owner_of(2), e.pool.contract_address);
    assert_eq!(e.pool.get_held(a), 1);
    let info = e.pool.get_asset(a);
    assert!(info.standard == ERC721 && info.contract == e.nft && info.id == 2);
    assert_eq!(e.pool.get_contract_standard(e.nft), ERC721);
    assert_eq!(e.pool.get_delivery_digest(before), delivery_digest(payload(40)));
}

#[test]
#[should_panic(expected: 'HELD_UNDERFLOW')]
fn erc721_amount_two_rejected() {
    let e = mock_env();
    let a = deposit_nft_mock(e, 2, 40);
    e.pool.apply_spend(withdraw_mock(e, 1000, a, addr(RECIPIENT), 2), array![].span());
}

/// An NFT sent with a plain transfer is held without a note and cannot be deposited later.
#[test]
#[should_panic(expected: 'ERC721: unauthorized caller')]
fn erc721_unsolicited_plain_transfer_is_lost() {
    let e = mock_env();
    IERC721Dispatcher { contract_address: e.nft }
        .transfer_from(test_address(), e.pool.contract_address, 3);
    assert_eq!(e.pool.get_held(asset_id(ERC721, e.nft, 3)), 0);
    // The pool now owns it; nobody can push it with a note.
    IERC721SafeTransferDispatcher { contract_address: e.nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 3, hook_data(1));
}

#[test]
fn erc1155_push_deposit_and_payout() {
    let e = mock_env();
    let a = deposit_multi_mock(e, 300, 50);
    assert_eq!(e.pool.get_held(a), 300);
    assert_eq!(
        IERC1155Dispatcher { contract_address: e.multi }.balance_of(e.pool.contract_address, 7),
        300,
    );
    let account = deploy("AccountLikeRecipient", array![]);
    e.pool.apply_spend(withdraw_mock(e, 1000, a, account, 120), array![].span());
    assert_eq!(IERC1155Dispatcher { contract_address: e.multi }.balance_of(account, 7), 120);
    assert_eq!(e.pool.get_held(a), 180);
}

/// `held` equals deposits minus payouts and matches the pool's actual holdings across every path.
#[test]
fn held_tracks_every_path() {
    let e = mock_env();
    let a20: felt252 = e.erc20.contract_address.into();
    let account = deploy("AccountLikeRecipient", array![]);
    // ERC20: 1000 deposited; a transfer (value-neutral); 400 withdrawn; a 40 budget into open note.
    e.pool.apply_spend(transfer_mock(e, 1000), array![].span());
    e.pool.apply_spend(withdraw_mock(e, 2000, a20, addr(RECIPIENT), 400), array![].span());
    let adapter = deploy("MockSwapAdapter", array![]);
    let b = IERC20Dispatcher {
        contract_address: deploy("E2EToken", array![test_address().into(), 1000000, 0]),
    };
    b.transfer(adapter, 500);
    let before_invoke = e.tree.get_leaf_count();
    let (sp, intent) = swap_mock(e, 3000, adapter, 40, b.contract_address, 480);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
    assert_eq!(e.pool.get_contract_standard(b.contract_address), ERC20);
    assert_eq!(e.pool.get_delivery_digest(before_invoke + 2), delivery_digest(payload(9)));
    // ERC721: in and out, then another id in. ERC1155: 300 in, 120 out.
    let a721 = deposit_nft_mock(e, 1, 40);
    e.pool.apply_spend(withdraw_mock(e, 4000, a721, addr(RECIPIENT), 1), array![].span());
    let a721b = deposit_nft_mock(e, 3, 41);
    let a1155 = deposit_multi_mock(e, 300, 50);
    e.pool.apply_spend(withdraw_mock(e, 5000, a1155, account, 120), array![].span());

    assert_eq!(e.pool.get_held(a20), 560);
    assert_eq!(e.pool.get_held(a20), e.erc20.balance_of(e.pool.contract_address));
    assert_eq!(e.pool.get_held(b.contract_address.into()), 480);
    assert_eq!(e.pool.get_held(b.contract_address.into()), b.balance_of(e.pool.contract_address));
    assert_eq!(e.pool.get_held(a721), 0);
    assert_eq!(e.pool.get_held(a721b), 1);
    assert_eq!(IERC721Dispatcher { contract_address: e.nft }.owner_of(3), e.pool.contract_address);
    assert_eq!(e.pool.get_held(a1155), 180);
    assert_eq!(
        e.pool.get_held(a1155),
        IERC1155Dispatcher { contract_address: e.multi }.balance_of(e.pool.contract_address, 7),
    );
}

/// Calling the ERC721 hook without a transfer fails the ownership check.
#[test]
#[should_panic(expected: 'NOT_RECEIVED')]
fn erc721_hook_without_transfer_rejected() {
    let e = mock_env();
    start_cheat_caller_address(e.pool.contract_address, e.nft);
    IAssetReceiverDispatcher { contract_address: e.pool.contract_address }
        .on_erc721_received(test_address(), test_address(), 3, hook_data(1));
}

/// Calling the ERC721 hook again for a held id cannot mint a second note.
#[test]
#[should_panic(expected: 'ALREADY_HELD')]
fn erc721_second_note_for_a_held_id_rejected() {
    let e = mock_env();
    deposit_nft_mock(e, 2, 40);
    start_cheat_caller_address(e.pool.contract_address, e.nft);
    IAssetReceiverDispatcher { contract_address: e.pool.contract_address }
        .on_erc721_received(test_address(), test_address(), 2, hook_data(1));
}

/// A contract already living at an asset identifier's address blocks its registration.
#[test]
#[should_panic(expected: 'ASSET_COLLISION')]
fn asset_identifier_with_code_rejected() {
    let e = mock_env();
    let a = asset_id(ERC721, e.nft, 3);
    declare("PlainRecipient")
        .unwrap_syscall()
        .contract_class()
        .deploy_at(@array![], addr(a))
        .unwrap_syscall();
    deposit_nft_mock(e, 3, 40);
}

/// An open-note destination cannot be a registered NFT asset identifier.
#[test]
#[should_panic(expected: 'ASSET_REGISTERED')]
fn destination_nft_identifier_rejected() {
    let e = mock_env();
    let a = deposit_nft_mock(e, 1, 40);
    let adapter = deploy("MockSwapAdapter", array![]);
    let (sp, intent) = swap_mock(e, 1000, adapter, 40, addr(a), 1);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

/// An unrecorded ERC721 contract offered through the ERC20 path reverts when unapproved.
#[test]
#[should_panic(expected: 'ERC721: unauthorized caller')]
fn unrecorded_nft_contract_as_erc20_reverts() {
    let e = mock_env();
    e.pool.deposit(e.nft, 1, digest(9), payload(9));
}

/// An approved but unrecorded ERC721 contract offered through the ERC20 path reverts because
/// ERC721 `transfer_from` returns no `bool`.
#[test]
#[should_panic(expected: 'Returned data too short')]
fn approved_nft_contract_as_erc20_reverts() {
    let e = mock_env();
    IERC721ApproveDispatcher { contract_address: e.nft }.approve(e.pool.contract_address, 1);
    e.pool.deposit(e.nft, 1, digest(9), payload(9));
}
