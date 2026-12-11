//! Adversarial open-note settlement tests ported from `test_open_note_adversarial.cairo` onto
//! Pool V4 and Blake2s digests. Covers reentrancy, under-approval, pool pull, minimum/zero amounts,
//! expiry, extra return data, fee-on-transfer, intent guards, third-party budget recipient, odd-index
//! batched tree append, destination validation, zero public nonce, shadow-class allowlist and
//! timelocked revocation, intent tampering, deposit mismatches, replay, and calldata/count limits.
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_number_global,
    start_cheat_block_timestamp_global, start_cheat_caller_address, test_address,
};
use starknet::storage::StoragePointerReadAccess;
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ClassHash, ContractAddress, SyscallResultTrait, get_block_number, get_tx_info};
use crate::digest::{commitment, read_digest, to_span};
use crate::open_note::{COMPUTE, ExecutionIntent, INVOKE, OpenDestination, hash_intent};
use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait};
use crate::spend::{
    IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, compute_binding,
};
use crate::test_adapters::TreeHarness;
use crate::test_nft::{IMintDispatcher, IMintDispatcherTrait};
use crate::tree::tree_v4_component::TreeV4InternalTrait;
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

#[starknet::interface]
trait IERC721SafeTransfer<T> {
    fn safe_transfer_from(
        ref self: T, from: ContractAddress, to: ContractAddress, token_id: u256, data: Span<felt252>,
    );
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

fn class_of(address: ContractAddress) -> ClassHash {
    get_class_hash_at_syscall(address).unwrap_syscall()
}

#[derive(Drop, Copy)]
struct Env {
    pool: IPoolV4Dispatcher,
    tree: ITreeV4Dispatcher,
    a: IERC20Dispatcher,
    b: IERC20Dispatcher,
}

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
    let a = IERC20Dispatcher {
        contract_address: deploy("E2EToken", array![test_address().into(), 1000000, 0]),
    };
    let b = IERC20Dispatcher {
        contract_address: deploy("E2EToken", array![test_address().into(), 1000000, 0]),
    };
    a.approve(pool, 1000000);
    p.deposit(a.contract_address, 100, digest(7), payload(1));
    Env { pool: p, tree: ITreeV4Dispatcher { contract_address: pool }, a, b }
}

fn mint(token: ContractAddress, to: ContractAddress, amount: u256) {
    IFaucetDispatcher { contract_address: token }.faucet(to, amount);
}

fn set_shadow(e: Env, class_hash: ClassHash, allowed: bool) {
    let now = starknet::get_block_timestamp();
    let v: felt252 = if allowed {
        1
    } else {
        0
    };
    e.pool.propose(class_hash.into(), v);
    start_cheat_block_timestamp_global(now + T);
    e.pool.apply(class_hash.into());
}

fn spend(e: @Env, nf_seed: felt252, budget: u128, recipient: ContractAddress) -> Spend {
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
        identity: zero_digest(),
        valid_until: sdk_valid_until(get_block_number()),
        binding: 0,
    }
}

fn finish(ref sp: Spend, intent: @ExecutionIntent) {
    sp.intent = hash_intent(@sp, intent);
    sp.binding = compute_binding(@sp);
}

fn evil_intent(
    e: @Env,
    adapter: ContractAddress,
    token: ContractAddress,
    amount: u128,
    note_id: felt252,
    mode: u8,
    minimum: u128,
    inner: Span<felt252>,
) -> ExecutionIntent {
    let mut cd = array![];
    (*e.pool).contract_address.serialize(ref cd);
    token.serialize(ref cd);
    amount.serialize(ref cd);
    note_id.serialize(ref cd);
    mode.serialize(ref cd);
    ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 1000000,
        calldata: cd.span(),
        destinations: array![
            OpenDestination { note_id, token, minimum, inner, ciphertext: payload(9) },
        ]
            .span(),
    }
}

fn run(mode: u8, amount: u128, minimum: u128) {
    let e = env();
    let adapter = deploy("EvilAdapter", array![]);
    mint(e.b.contract_address, adapter, 500);
    let mut sp = spend(@e, 1000, 40, adapter);
    let intent = evil_intent(
        @e, adapter, e.b.contract_address, amount, 77, mode, minimum, digest(900),
    );
    finish(ref sp, @intent);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

#[test]
#[should_panic(expected: 'REENTRANCY')]
fn r_reentrant_deposit_blocked() {
    run(1, 100, 1);
}

#[test]
#[should_panic(expected: 'REENTRANCY')]
fn r_reentrant_register_blocked() {
    run(8, 100, 1);
}

#[test]
#[should_panic(expected: 'REENTRANCY')]
fn r_reentrant_publish_contact_blocked() {
    run(9, 100, 1);
}

#[test]
#[should_panic(expected: 'INSUFFICIENT_ALLOWANCE')]
fn r_under_approval_rejected() {
    run(3, 100, 1);
}

#[test]
#[should_panic(expected: 'INSUFFICIENT_ALLOWANCE')]
fn r_pull_from_pool_rejected() {
    run(5, 100, 1);
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_AMOUNT')]
fn r_below_minimum_rejected() {
    run(0, 100, 101);
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_AMOUNT')]
fn r_zero_amount_rejected() {
    run(0, 0, 1);
}

#[test]
fn r_control_ok() {
    run(0, 100, 1);
}

#[test]
#[should_panic(expected: 'EXECUTION_EXPIRED')]
fn r_expired() {
    let e = env();
    let adapter = deploy("EvilAdapter", array![]);
    mint(e.b.contract_address, adapter, 500);
    let mut sp = spend(@e, 1000, 40, adapter);
    let mut intent = evil_intent(
        @e, adapter, e.b.contract_address, 100, 77, 0, 1, digest(900),
    );
    intent.expiry = START - 1;
    finish(ref sp, @intent);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

#[test]
#[should_panic(expected: 'INVOKE_RETURN')]
fn r_extra_return_data_rejected() {
    let e = env();
    let adapter = deploy("ExtraAdapter", array![]);
    mint(e.b.contract_address, adapter, 500);
    let mut sp = spend(@e, 1000, 40, adapter);
    let mut cd = array![];
    e.b.contract_address.serialize(ref cd);
    100_u128.serialize(ref cd);
    77.serialize(ref cd);
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 1000000,
        calldata: cd.span(),
        destinations: array![
            OpenDestination {
                note_id: 77,
                token: e.b.contract_address,
                minimum: 1,
                inner: digest(900),
                ciphertext: payload(9),
            },
        ]
            .span(),
    };
    finish(ref sp, @intent);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_FUNDING')]
fn r_fee_on_transfer_rejected() {
    let e = env();
    let fee = deploy("FeeToken", array![]);
    let adapter = deploy("EvilAdapter", array![]);
    mint(fee, adapter, 500);
    let mut sp = spend(@e, 1000, 40, adapter);
    let intent = evil_intent(@e, adapter, fee, 100, 77, 0, 1, digest(900));
    finish(ref sp, @intent);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

#[test]
#[should_panic(expected: 'INTENT_NEEDS_INVOKE')]
fn r_apply_spend_rejects_intent() {
    let e = env();
    let adapter = deploy("EvilAdapter", array![]);
    let mut sp = spend(@e, 1000, 40, adapter);
    let intent = evil_intent(@e, adapter, e.b.contract_address, 100, 77, 0, 1, digest(900));
    finish(ref sp, @intent);
    e.pool.apply_spend(sp, array![].span());
}

/// Budget recipient is not constrained to the adapter: a third party may receive it.
#[test]
fn r_budget_to_third_party() {
    let e = env();
    let adapter = deploy("EvilAdapter", array![]);
    mint(e.b.contract_address, adapter, 500);
    let third: ContractAddress = 0x1234.try_into().unwrap();
    let mut sp = spend(@e, 1000, 40, third);
    let intent = evil_intent(@e, adapter, e.b.contract_address, 100, 77, 0, 1, digest(900));
    finish(ref sp, @intent);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
    assert_eq!(e.a.balance_of(third), 40);
}

/// Three notes (two outputs plus one funded open note) appended from odd index 1: the resulting
/// root equals four sequential `insert_leaf` calls of the same Blake2s commitments, and the
/// pre-spend root stays valid.
#[test]
fn r_append_from_odd_index_matches_sequential() {
    let e = env();
    let adapter = deploy("EvilAdapter", array![]);
    mint(e.b.contract_address, adapter, 500);
    let root0 = e.tree.get_root();
    let mut sp = spend(@e, 1000, 40, adapter);
    let intent = evil_intent(@e, adapter, e.b.contract_address, 100, 77, 0, 1, digest(900));
    finish(ref sp, @intent);
    let chain = get_tx_info().unbox().chain_id;
    let pool = e.pool.contract_address;
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());

    let mut st = TreeHarness::contract_state_for_testing();
    st.tree.initializer(false, W);
    st
        .tree
        .insert_leaf(
            commitment(chain, pool.into(), e.a.contract_address.into(), 100, read_digest(digest(7))),
        );
    st.tree.insert_leaf(read_digest(digest(1500)));
    st.tree.insert_leaf(read_digest(digest(1600)));
    st
        .tree
        .insert_leaf(
            commitment(
                chain, pool.into(), e.b.contract_address.into(), 100, read_digest(digest(900)),
            ),
        );
    assert!(to_span(st.tree.tree_root.read()) == e.tree.get_root());
    assert_eq!(e.tree.get_leaf_count(), 4);
    assert!(e.tree.root_is_known(root0));
}

fn run_with(e: @Env, mut sp: Spend, intent: ExecutionIntent) {
    finish(ref sp, @intent);
    (*e.pool).apply_spend_with_invoke(sp, intent, array![].span());
}

fn destination(
    note_id: felt252, token: ContractAddress, minimum: u128, inner: Span<felt252>,
) -> OpenDestination {
    OpenDestination { note_id, token, minimum, inner, ciphertext: payload(9) }
}

fn with_destination(e: @Env, adapter: ContractAddress, d: OpenDestination) -> ExecutionIntent {
    let mut intent = evil_intent(
        e, adapter, *e.b.contract_address, 100, d.note_id, 0, 1, digest(900),
    );
    intent.destinations = array![d].span();
    intent
}

fn setup_evil() -> (Env, ContractAddress) {
    let e = env();
    let adapter = deploy("EvilAdapter", array![]);
    mint(e.b.contract_address, adapter, 500);
    (e, adapter)
}

// ---------------------------------------------------------------- destination validation

#[test]
#[should_panic(expected: 'OPEN_NOTE_INNER')]
fn a_zero_inner_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    run_with(
        @e,
        sp,
        with_destination(@e, adapter, destination(77, e.b.contract_address, 1, zero_digest())),
    );
}

#[test]
#[should_panic(expected: 'DIGEST_WORD')]
fn a_noncanonical_inner_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let bad = array![0x100000000000000000000000000000000, 1].span();
    run_with(@e, sp, with_destination(@e, adapter, destination(77, e.b.contract_address, 1, bad)));
}

#[test]
#[should_panic(expected: 'DIGEST_LENGTH')]
fn a_wrong_length_inner_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let bad = array![1].span();
    run_with(@e, sp, with_destination(@e, adapter, destination(77, e.b.contract_address, 1, bad)));
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_ID')]
fn a_zero_note_id_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    run_with(
        @e, sp, with_destination(@e, adapter, destination(0, e.b.contract_address, 1, digest(900))),
    );
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_MINIMUM')]
fn a_zero_minimum_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    run_with(
        @e,
        sp,
        with_destination(@e, adapter, destination(77, e.b.contract_address, 0, digest(900))),
    );
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_TOKEN')]
fn a_zero_token_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    run_with(
        @e,
        sp,
        with_destination(@e, adapter, destination(77, 0.try_into().unwrap(), 1, digest(900))),
    );
}

#[test]
#[should_panic(expected: 'DUPLICATE_NOTE_ID')]
fn a_duplicate_note_id_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let mut intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    intent
        .destinations =
            array![
                destination(77, e.b.contract_address, 1, digest(900)),
                destination(77, e.b.contract_address, 1, digest(910)),
            ]
                .span();
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_COUNT')]
fn a_zero_destinations_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let mut intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    intent.destinations = array![].span();
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_COUNT')]
fn a_too_many_destinations_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let mut intent = with_destination(
        @e, adapter, destination(1, e.b.contract_address, 1, digest(900)),
    );
    intent
        .destinations =
            array![
                destination(1, e.b.contract_address, 1, digest(900)),
                destination(2, e.b.contract_address, 1, digest(910)),
                destination(3, e.b.contract_address, 1, digest(920)),
            ]
                .span();
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'CALLDATA_LIMIT')]
fn a_calldata_limit_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let mut intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    let mut cd = array![];
    for i in 0..65_u32 {
        cd.append(i.into());
    }
    intent.calldata = cd.span();
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'EXECUTION_KIND')]
fn a_bad_execution_kind_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let mut intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    intent.kind = 2;
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'STANDARD_MISMATCH')]
fn a_nft_destination_rejected() {
    let (e, adapter) = setup_evil();
    let nft = deploy("TestERC721", array![]);
    IMintDispatcher { contract_address: nft }.mint(test_address(), 1, 1);
    let mut hd = array![];
    hd.append_span(digest(40));
    hd.append_span(payload(40));
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(test_address(), e.pool.contract_address, 1, hd.span());
    let sp = spend(@e, 1000, 40, adapter);
    run_with(@e, sp, with_destination(@e, adapter, destination(77, nft, 1, digest(900))));
}

// ---------------------------------------------------------------- nonce, budget, identity

#[test]
#[should_panic(expected: 'EXECUTION_NONCE')]
fn a_nonzero_nonce_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let mut intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    intent.nonce = 5;
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'BAD_RECIPIENT')]
fn a_budget_to_pool_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, e.pool.contract_address);
    run_with(
        @e,
        sp,
        with_destination(@e, adapter, destination(77, e.b.contract_address, 1, digest(900))),
    );
}

#[test]
#[should_panic(expected: 'BAD_WITHDRAWAL')]
fn a_zero_budget_with_recipient_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 0, adapter);
    run_with(
        @e,
        sp,
        with_destination(@e, adapter, destination(77, e.b.contract_address, 1, digest(900))),
    );
}

#[test]
#[should_panic(expected: 'IDENTITY_REQUIRED')]
fn a_compute_without_identity_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let mut intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    intent.kind = COMPUTE;
    run_with(@e, sp, intent);
}

fn compute_to(e: @Env, adapter: ContractAddress) {
    let mut sp = spend(e, 1000, 40, adapter);
    sp.identity = digest(3000);
    let mut intent = with_destination(
        e, adapter, destination(77, *e.b.contract_address, 1, digest(900)),
    );
    intent.kind = COMPUTE;
    run_with(e, sp, intent);
}

#[test]
#[should_panic(expected: 'COMPUTE_TARGET')]
fn a_compute_to_unlisted_class_rejected() {
    let (e, adapter) = setup_evil();
    compute_to(@e, adapter);
}

#[test]
#[should_panic(expected: 'COMPUTE_TARGET')]
fn a_compute_to_revoked_class_rejected() {
    let (e, adapter) = setup_evil();
    set_shadow(e, class_of(adapter), true);
    set_shadow(e, class_of(adapter), false);
    compute_to(@e, adapter);
}

/// Control: once its class is allowlisted, the same call passes the target check and fails only
/// on the adapter's missing `privacy_invoke_with_computation` entrypoint.
#[test]
#[should_panic(expected: 'ENTRYPOINT_NOT_FOUND')]
fn a_compute_to_allowed_class_passes_check() {
    let (e, adapter) = setup_evil();
    set_shadow(e, class_of(adapter), true);
    assert!(e.pool.is_shadow_class(class_of(adapter)));
    compute_to(@e, adapter);
}

#[test]
#[should_panic(expected: 'NOT_OWNER')]
fn a_propose_shadow_class_owner_only() {
    let (e, adapter) = setup_evil();
    start_cheat_caller_address(e.pool.contract_address, adapter);
    e.pool.propose(class_of(adapter).into(), 1);
}

#[test]
#[should_panic(expected: 'IDENTITY_UNEXPECTED')]
fn a_invoke_with_identity_rejected() {
    let (e, adapter) = setup_evil();
    let mut sp = spend(@e, 1000, 40, adapter);
    sp.identity = digest(3000);
    run_with(
        @e,
        sp,
        with_destination(@e, adapter, destination(77, e.b.contract_address, 1, digest(900))),
    );
}

// ---------------------------------------------------------------- binding, matching, replay

#[test]
#[should_panic(expected: 'EXECUTION_INTENT')]
fn a_changed_calldata_rejected() {
    let (e, adapter) = setup_evil();
    let mut sp = spend(@e, 1000, 40, adapter);
    let intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    finish(ref sp, @intent);
    let mut changed = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    let mut cd = array![];
    cd.append_span(intent.calldata);
    cd.append(0);
    changed.calldata = cd.span();
    e.pool.apply_spend_with_invoke(sp, changed, array![].span());
}

#[test]
#[should_panic(expected: 'EXECUTION_INTENT')]
fn a_redirected_destination_rejected() {
    let (e, adapter) = setup_evil();
    let mut sp = spend(@e, 1000, 40, adapter);
    let intent = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(900)),
    );
    finish(ref sp, @intent);
    let redirected = with_destination(
        @e, adapter, destination(77, e.b.contract_address, 1, digest(4000)),
    );
    e.pool.apply_spend_with_invoke(sp, redirected, array![].span());
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_COUNT')]
fn a_missing_deposit_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let intent = evil_intent(@e, adapter, e.b.contract_address, 100, 77, 6, 1, digest(900));
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'OPEN_NOTE_ID')]
fn a_foreign_deposit_rejected() {
    let (e, adapter) = setup_evil();
    let sp = spend(@e, 1000, 40, adapter);
    let intent = evil_intent(@e, adapter, e.b.contract_address, 100, 77, 7, 1, digest(900));
    run_with(@e, sp, intent);
}

#[test]
#[should_panic(expected: 'NULLIFIER_USED')]
fn a_replay_rejected() {
    let (e, adapter) = setup_evil();
    let first = spend(@e, 1000, 40, adapter);
    run_with(
        @e,
        first,
        with_destination(@e, adapter, destination(77, e.b.contract_address, 1, digest(900))),
    );
    let again = spend(@e, 1000, 40, adapter);
    run_with(
        @e,
        again,
        with_destination(@e, adapter, destination(77, e.b.contract_address, 1, digest(900))),
    );
}
