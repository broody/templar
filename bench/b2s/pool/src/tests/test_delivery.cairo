//! B1 tests for post-quantum delivery (`docs/pool-v4-spec.md` §12): registration, contact
//! records, the 310-byte payload, the five accumulators and their checkpoints, and the storage
//! slots wallets prove.
//!
//! Expected values come from the Python reference through `delivery_vectors.cairo`, never from the
//! pool's own helpers. Where a test recomputes a fold from emitted events, it uses the formulas of
//! the formats spec §7.1 directly.
use core::pedersen::pedersen;
use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, EventSpyTrait, declare, load,
    map_entry_address, spy_events, start_cheat_block_number_global,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id_global,
    stop_cheat_caller_address, store, test_address,
};
use starknet::{ContractAddress, SyscallResultTrait, get_block_number, get_tx_info};
use crate::assets::{IERC1155Dispatcher, IERC1155DispatcherTrait};
use crate::open_note::{ExecutionIntent, INVOKE, OpenDestination, hash_intent_of};
use crate::pool_v4::PoolV4::{ContactPublished, Event, RecipientRegistered};
use crate::pool_v4::{
    ACC_ASSET_TAG, ACC_CONTACT_TAG, ACC_NF_TAG, ACC_NOTE_TAG, ACC_OPEN_TAG, Accumulators, Counts,
    IPoolV4Dispatcher, IPoolV4DispatcherTrait, IPoolV4SafeDispatcher, IPoolV4SafeDispatcherTrait,
};
use crate::spend::{
    IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, compute_binding,
    delivery_digest,
};
use crate::test_adapters::Proceeds;
use crate::test_nft::{IMintDispatcher, IMintDispatcherTrait};
use crate::tree::{ITreeV4Dispatcher, ITreeV4DispatcherTrait};
use super::delivery_vectors as v;

const E: u64 = 1500;
const Q: u64 = 100;
const W: u64 = 4096;
const T: u64 = 86400;
const START: u64 = 1000;
const NOW: u64 = 1000000;
const TWO_128: felt252 = 0x100000000000000000000000000000000;
const TWO_200: felt252 = 0x100000000000000000000000000000000000000000000000000;
const TWO_248: felt252 = 0x100000000000000000000000000000000000000000000000000000000000000;
const TWO_64: felt252 = 0x10000000000000000;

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

fn deploy_at(name: ByteArray, data: Array<felt252>, at: felt252) -> ContractAddress {
    let (address, _) = declare(name)
        .unwrap_syscall()
        .contract_class()
        .deploy_at(@data, addr(at))
        .unwrap_syscall();
    address
}

fn reason<T, +Drop<T>>(r: Result<T, Array<felt252>>) -> felt252 {
    match r {
        Ok(_) => panic!("expected a revert"),
        Err(data) => *data.at(0),
    }
}

#[derive(Drop, Copy)]
struct Env {
    pool: IPoolV4Dispatcher,
    safe: IPoolV4SafeDispatcher,
    tree: ITreeV4Dispatcher,
    a: IERC20Dispatcher,
}

/// Deploys an uninitialized pool at the vectors' address, on the vectors' chain, with token A.
fn fresh() -> Env {
    start_cheat_block_number_global(START);
    start_cheat_block_timestamp_global(NOW);
    start_cheat_chain_id_global(v::CHAIN);
    let me: felt252 = test_address().into();
    let pool = deploy_at(
        "PoolV4", array![me, 1, E.into(), Q.into(), W.into(), T.into()], v::POOL,
    );
    let a = IERC20Dispatcher {
        contract_address: deploy_at("E2EToken", array![me, 1000000, 0], v::TOKEN_A),
    };
    a.approve(pool, 1000000);
    Env {
        pool: IPoolV4Dispatcher { contract_address: pool },
        safe: IPoolV4SafeDispatcher { contract_address: pool },
        tree: ITreeV4Dispatcher { contract_address: pool },
        a,
    }
}

fn env() -> Env {
    let e = fresh();
    let init_verifier = deploy("MockVerifier", array![1]);
    e.pool.initialize(init_verifier, init_verifier, array![].span());
    e
}

fn register_as(e: Env, who: felt252, receiver: Span<felt252>, pk_kem: Span<felt252>) {
    start_cheat_caller_address(e.pool.contract_address, addr(who));
    e.pool.register(receiver, pk_kem);
    stop_cheat_caller_address(e.pool.contract_address);
}

#[feature("safe_dispatcher")]
fn try_register_as(e: Env, who: felt252, receiver: Span<felt252>, pk_kem: Span<felt252>) -> felt252 {
    start_cheat_caller_address(e.pool.contract_address, addr(who));
    let r = reason(e.safe.register(receiver, pk_kem));
    stop_cheat_caller_address(e.pool.contract_address);
    r
}

fn with_word(words: Span<felt252>, i: u32, value: felt252) -> Span<felt252> {
    let mut out = array![];
    for j in 0..words.len() {
        out.append(if j == i {
            value
        } else {
            *words.at(j)
        });
    }
    out.span()
}

fn filled(n: u32, value: felt252) -> Span<felt252> {
    let mut out = array![];
    for _ in 0..n {
        out.append(value);
    }
    out.span()
}

fn as_u256(d: Span<felt252>) -> u256 {
    u256 { low: (*d.at(0)).try_into().unwrap(), high: (*d.at(1)).try_into().unwrap() }
}

fn sdk_valid_until(latest: u64) -> u64 {
    (latest + E + Q - 1) / Q * Q
}

/// A spend whose two nullifiers and two output commitments are `dg` digests.
fn mk_spend(
    e: Env,
    nfs: (u8, u8),
    outs: ((u8, felt252), (u8, felt252)),
    asset: felt252,
    withdrawal: Withdrawal,
) -> Spend {
    let (n0, n1) = nfs;
    let ((c0, w0), (c1, w1)) = outs;
    let mut nullifiers = array![];
    nullifiers.append_span(v::dg(n0));
    nullifiers.append_span(v::dg(n1));
    let mut sp = Spend {
        chain: get_tx_info().unbox().chain_id,
        pool: e.pool.contract_address,
        asset,
        root: e.tree.get_root(),
        nullifiers: nullifiers.span(),
        outputs: array![
            Output { commitment: v::dg(c0), ciphertext: v::words(w0) },
            Output { commitment: v::dg(c1), ciphertext: v::words(w1) },
        ]
            .span(),
        withdrawal,
        intent: 0,
        identity: array![0, 0].span(),
        valid_until: sdk_valid_until(get_block_number()),
        binding: 0,
    };
    sp.binding = compute_binding(@sp);
    sp
}

fn no_withdrawal() -> Withdrawal {
    Withdrawal { recipient: addr(0), amount: 0 }
}

/// An INVOKE swap through the mock adapter: budget 10 of token A, proceeds in token B.
fn invoke(
    e: Env,
    nfs: (u8, u8),
    outs: ((u8, felt252), (u8, felt252)),
    adapter: ContractAddress,
    dests: Span<(felt252, u128, u8, felt252)>,
) {
    let token_b = addr(v::TOKEN_B);
    let mut proceeds = array![];
    let mut destinations = array![];
    for d in dests {
        let (note_id, amount, inner, w) = *d;
        proceeds.append(Proceeds { note_id, token: token_b, amount });
        destinations
            .append(
                OpenDestination {
                    note_id, token: token_b, minimum: 1, inner: v::dg(inner), ciphertext: v::words(w),
                },
            );
    }
    let mut cd = array![];
    e.a.contract_address.serialize(ref cd);
    10_u128.serialize(ref cd);
    proceeds.span().serialize(ref cd);
    let intent = ExecutionIntent {
        kind: INVOKE,
        adapter,
        nonce: 0,
        expiry: 1000000,
        calldata: cd.span(),
        destinations: destinations.span(),
    };
    let mut sp = mk_spend(
        e, nfs, outs, e.a.contract_address.into(), Withdrawal { recipient: adapter, amount: 10 },
    );
    sp.intent = hash_intent_of(sp.chain, sp.pool.into(), sp.asset, sp.withdrawal, @intent);
    sp.binding = compute_binding(@sp);
    e.pool.apply_spend_with_invoke(sp, intent, array![].span());
}

fn swap_adapter(at: felt252, funding: u256) -> ContractAddress {
    let me: felt252 = test_address().into();
    let b = IERC20Dispatcher {
        contract_address: deploy_at("E2EToken", array![me, 1000000, 0], v::TOKEN_B),
    };
    let adapter = deploy_at("MockSwapAdapter", array![], at);
    b.transfer(adapter, funding);
    adapter
}

fn hook(inner: u8, w: felt252) -> Span<felt252> {
    let mut d = array![];
    d.append_span(v::dg(inner));
    d.append_span(v::words(w));
    d.span()
}

// ---------------------------------------------------------------------------------------------
// The 310-byte payload
// ---------------------------------------------------------------------------------------------

#[test]
fn delivery_digest_matches_the_reference() {
    for (k, d) in v::note_digests() {
        assert_eq!(delivery_digest(v::words(k)), d);
    }
    // Word 9 at 2^200 was refused under the 304-byte rule. Every word may now reach 2^248 - 1.
    let e = env();
    e.pool.deposit(e.a.contract_address, 5, v::dg(0x11), with_word(v::words(1), 9, TWO_200));
    e.pool.deposit(e.a.contract_address, 5, v::dg(0x12), with_word(v::words(1), 9, TWO_248 - 1));
}

#[test]
fn vectors_json_values_match() {
    // The five notes, registry entry and contact record of `bench/wallet-formats/vectors.json`,
    // with the pool at that file's pool address. Real records have random 31-byte words.
    for (w, d) in v::vj_notes() {
        assert_eq!(delivery_digest(w), d);
    }
    start_cheat_block_number_global(START);
    start_cheat_chain_id_global(v::CHAIN);
    let me: felt252 = test_address().into();
    let pool = deploy_at(
        "PoolV4", array![me, 1, E.into(), Q.into(), W.into(), T.into()], v::VJ_POOL,
    );
    let p = IPoolV4Dispatcher { contract_address: pool };
    let init_verifier = deploy("MockVerifier", array![1]);
    p.initialize(init_verifier, init_verifier, array![].span());
    start_cheat_caller_address(pool, addr(v::VJ_RECIPIENT));
    p.register(v::vj_receiver(), v::vj_pk_kem());
    stop_cheat_caller_address(pool);
    assert_eq!(p.get_registry_commitment(addr(v::VJ_RECIPIENT)), v::VJ_COMMITMENT);
    p.publish_contact(v::vj_record());
    assert_eq!(p.get_accumulators().contact, v::VJ_CONTACT_ACC);
}

#[test]
#[should_panic(expected: 'PAYLOAD_WORD')]
fn delivery_digest_refuses_word_9_at_2_248() {
    delivery_digest(with_word(v::words(1), 9, TWO_248));
}

// ---------------------------------------------------------------------------------------------
// Registration (§7.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn registration_stores_the_reference_commitment() {
    let e = env();
    let pool = e.pool.contract_address;
    let mut spy = spy_events();
    register_as(e, v::ALICE, v::alice_receiver(), v::alice_pk_kem());
    assert_eq!(e.pool.get_registry_commitment(addr(v::ALICE)), v::ALICE_COMMIT);
    assert_eq!(e.pool.get_registration_contact_count(addr(v::ALICE)), 0);
    spy
        .assert_emitted(
            @array![
                (
                    pool,
                    Event::RecipientRegistered(
                        RecipientRegistered {
                            address: addr(v::ALICE),
                            contact_count: 0,
                            commitment: v::ALICE_COMMIT,
                            receiver: as_u256(v::alice_receiver()),
                            pk_kem: v::alice_pk_kem(),
                        },
                    ),
                ),
            ],
        );

    // A second address, after one contact record, and an exact copy of Alice's entry.
    e.pool.publish_contact(v::spam_record(0));
    register_as(e, v::BOB, v::bob_receiver(), v::bob_pk_kem());
    register_as(e, v::COPIER, v::alice_receiver(), v::alice_pk_kem());
    assert_eq!(e.pool.get_registry_commitment(addr(v::BOB)), v::BOB_COMMIT);
    assert_eq!(e.pool.get_registry_commitment(addr(v::COPIER)), v::COPIER_COMMIT);
    assert_eq!(e.pool.get_registry_commitment(addr(v::ALICE)), v::ALICE_COMMIT);
    assert_eq!(e.pool.get_registration_contact_count(addr(v::BOB)), 1);
    assert_eq!(e.pool.get_registration_contact_count(addr(v::COPIER)), 1);
    assert_eq!(e.pool.get_registry_commitment(addr(0x4242)), 0);
}

#[test]
fn registration_refusals() {
    let e = env();
    let recv = v::alice_receiver();
    let pk = v::alice_pk_kem();
    register_as(e, v::ALICE, recv, pk);
    // Write-once, with the same entry or another one.
    assert_eq!(try_register_as(e, v::ALICE, recv, pk), 'ALREADY_REGISTERED');
    assert_eq!(try_register_as(e, v::ALICE, v::bob_receiver(), v::bob_pk_kem()), 'ALREADY_REGISTERED');
    let x = 0x4242;
    assert_eq!(try_register_as(e, x, array![0, 0].span(), pk), 'ZERO_RECEIVER');
    assert_eq!(try_register_as(e, x, array![TWO_128, 0].span(), pk), 'DIGEST_WORD');
    assert_eq!(try_register_as(e, x, array![1].span(), pk), 'DIGEST_LENGTH');
    assert_eq!(try_register_as(e, x, recv, pk.slice(0, 111)), 'PK_KEM_LENGTH');
    let mut long = array![];
    long.append_span(pk);
    long.append(1);
    assert_eq!(try_register_as(e, x, recv, long.span()), 'PK_KEM_LENGTH');
    assert_eq!(try_register_as(e, x, recv, with_word(pk, 0, TWO_248)), 'PK_KEM_WORD');
    assert_eq!(try_register_as(e, x, recv, with_word(pk, 110, TWO_248)), 'PK_KEM_WORD');
    assert_eq!(try_register_as(e, x, recv, with_word(pk, 111, TWO_128)), 'PK_KEM_WORD');
    assert_eq!(try_register_as(e, x, recv, filled(112, 0)), 'ZERO_PK_KEM');
    assert_eq!(try_register_as(e, 0, recv, pk), 'ZERO_CALLER');
    // The largest in-range last word is accepted.
    register_as(e, x, recv, with_word(pk, 111, TWO_128 - 1));
}

#[test]
fn registration_before_initialize_refused() {
    let e = fresh();
    assert_eq!(
        try_register_as(e, v::ALICE, v::alice_receiver(), v::alice_pk_kem()), 'NOT_INITIALIZED',
    );
}

// ---------------------------------------------------------------------------------------------
// Contact records (§7.2)
// ---------------------------------------------------------------------------------------------

#[test]
#[feature("safe_dispatcher")]
fn contact_records_are_published_in_order() {
    let e = env();
    let pool = e.pool.contract_address;
    let mut spy = spy_events();
    e.pool.publish_contact(v::spam_record(0));
    e.pool.publish_contact(v::spam_record(1));
    assert_eq!(e.pool.get_counts().contacts, 2);
    spy
        .assert_emitted(
            @array![
                (
                    pool,
                    Event::ContactPublished(
                        ContactPublished { contact_index: 0, record: v::spam_record(0) },
                    ),
                ),
                (
                    pool,
                    Event::ContactPublished(
                        ContactPublished { contact_index: 1, record: v::spam_record(1) },
                    ),
                ),
            ],
        );
    let rec = v::spam_record(2);
    assert_eq!(reason(e.safe.publish_contact(rec.slice(0, 183))), 'RECORD_LENGTH');
    let mut long = array![];
    long.append_span(rec);
    long.append(1);
    assert_eq!(reason(e.safe.publish_contact(long.span())), 'RECORD_LENGTH');
    assert_eq!(reason(e.safe.publish_contact(with_word(rec, 0, TWO_248))), 'RECORD_WORD');
    assert_eq!(reason(e.safe.publish_contact(with_word(rec, 182, TWO_248))), 'RECORD_WORD');
    assert_eq!(reason(e.safe.publish_contact(with_word(rec, 183, TWO_64))), 'RECORD_WORD');
    e.pool.publish_contact(with_word(rec, 183, TWO_64 - 1));
    assert_eq!(e.pool.get_counts().contacts, 3);
}

#[test]
#[feature("safe_dispatcher")]
fn contact_before_initialize_refused() {
    let e = fresh();
    assert_eq!(reason(e.safe.publish_contact(v::spam_record(0))), 'NOT_INITIALIZED');
}

#[test]
fn event_sizes_stay_under_the_limit() {
    let e = env();
    let mut spy = spy_events();
    register_as(e, v::ALICE, v::alice_receiver(), v::alice_pk_kem());
    e.pool.publish_contact(v::spam_record(0));
    let events = spy.get_events().events;
    let (_, registered) = events.at(0);
    let (_, published) = events.at(1);
    // Starknet's limit is 300 data felts per event. snforge enforces it: an event with 301 data
    // felts stops the run with "Exceeded the maximum data length, data length: 301, max data
    // length: 300", a VM error that `should_panic` can't catch. So these events would fail here if
    // they grew past the limit. `event_data_at_the_limit_is_accepted` shows 300 passes.
    assert_eq!(registered.keys.len(), 2);
    assert_eq!(registered.data.len(), 117);
    assert_eq!(published.keys.len(), 1);
    assert_eq!(published.data.len(), 186);
}

#[starknet::interface]
trait IEventSizeProbe<T> {
    fn emit_data(ref self: T, n: u32);
}

#[test]
fn event_data_at_the_limit_is_accepted() {
    let probe = IEventSizeProbeDispatcher { contract_address: deploy("EventSizeProbe", array![]) };
    probe.emit_data(299); // a span of 299 felts serializes as 300 data felts
}

// ---------------------------------------------------------------------------------------------
// Accumulators: a differential test against the Python reference (§12)
// ---------------------------------------------------------------------------------------------

/// Replays `pool_vectors.build()`'s history against the contract.
fn replay_history(e: Env) {
    let me = test_address();
    let pool = e.pool.contract_address;
    let adapter = swap_adapter(v::ADAPTER, 1000);
    let nft = deploy_at("TestERC721", array![], v::NFT721);
    let multi = deploy_at("TestERC1155", array![], v::NFT1155);

    e.pool.publish_contact(v::spam_record(0));
    register_as(e, v::ALICE, v::alice_receiver(), v::alice_pk_kem());
    e.pool.publish_contact(v::spam_record(500));
    register_as(e, v::COPIER, v::alice_receiver(), v::alice_pk_kem());
    register_as(e, v::BOB, v::bob_receiver(), v::bob_pk_kem());
    e.pool.publish_contact(v::spam_record(1));

    e.pool.deposit(e.a.contract_address, 1000, v::dg(0x11), v::words(1));
    IMintDispatcher { contract_address: nft }.mint(me, 42, 1);
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(me, pool, 42, hook(0x12, 2));
    IMintDispatcher { contract_address: multi }.mint(me, 7, 8);
    IERC1155Dispatcher { contract_address: multi }
        .safe_transfer_from(me, pool, 7, 5, hook(0x13, 3));
    IERC1155Dispatcher { contract_address: multi }
        .safe_transfer_from(me, pool, 7, 3, hook(0x14, 4));

    e.pool.apply_spend(mk_spend(e, (0x21, 0x22), ((0x31, 5), (0x32, 6)), 0, no_withdrawal()), array![].span());
    invoke(e, (0x23, 0x24), ((0x33, 7), (0x34, 8)), adapter, array![(77, 250, 0x15, 9)].span());
    invoke(
        e,
        (0x25, 0x26),
        ((0x35, 10), (0x36, 11)),
        adapter,
        array![(78, 100, 0x16, 12), (79, 120, 0x17, 13)].span(),
    );
}

#[test]
fn accumulators_match_the_reference() {
    let e = env();
    let mut spy = spy_events();
    replay_history(e);

    assert_eq!(
        e.pool.get_accumulators(),
        Accumulators {
            contact: v::CONTACT_ACC,
            note: v::NOTE_ACC,
            nullifier: v::NULLIFIER_ACC,
            open_funded: v::OPEN_FUNDED_ACC,
            asset: v::ASSET_ACC,
        },
    );
    assert_eq!(
        e.pool.get_counts(),
        Counts {
            contacts: v::CONTACT_COUNT,
            notes: v::TREE_COUNT,
            nullifiers: v::NULLIFIER_COUNT,
            open_fundings: v::OPEN_FUNDED_COUNT,
            assets: v::ASSET_COUNT,
        },
    );
    assert!(e.tree.get_root() == array![v::ROOT_LO, v::ROOT_HI].span());
    assert_eq!(e.pool.get_registration_contact_count(addr(v::ALICE)), v::ALICE_REG_COUNT);
    assert_eq!(e.pool.get_registration_contact_count(addr(v::COPIER)), v::COPIER_REG_COUNT);
    assert_eq!(e.pool.get_registration_contact_count(addr(v::BOB)), v::BOB_REG_COUNT);

    // Each accumulator also equals the fold of the events the pool emitted, by the formats
    // spec's formulas, and every position runs 0, 1, 2, ... in its stream.
    let (mut contact, mut note, mut nullifier, mut open, mut asset) = (0, 0, 0, 0, 0);
    let (mut n_nf, mut n_open, mut n_asset): (felt252, felt252, felt252) = (0, 0, 0);
    let events = spy.get_events().events;
    for (from, ev) in events.span() {
        if *from != e.pool.contract_address {
            continue;
        }
        let key = *ev.keys.at(0);
        let d = ev.data.span();
        if key == selector!("ContactPublished") {
            let mut item = array!['TMPL_CNT_V1', 5681];
            item.append_span(d.slice(2, 184));
            let digest = poseidon_hash_span(item.span());
            contact = poseidon_hash_span(array![ACC_CONTACT_TAG, contact, *d.at(0), digest].span());
        } else if key == selector!("NotePublished") {
            // data: index, commitment (low, high), digest, ciphertext (length, 10 words)
            let mut words = array!['CTRL_DELIVERY_V1', 310];
            words.append_span(d.slice(5, 10));
            assert_eq!(poseidon_hash_span(words.span()), *d.at(3));
            note = poseidon_hash_span(
                array![ACC_NOTE_TAG, note, *d.at(0), *d.at(1), *d.at(2), *d.at(3)].span(),
            );
        } else if key == selector!("NullifierSpent") {
            assert_eq!(*d.at(0), n_nf);
            n_nf += 1;
            nullifier = poseidon_hash_span(array![ACC_NF_TAG, nullifier, *d.at(1), *d.at(2)].span());
        } else if key == selector!("OpenNoteFunded") {
            assert_eq!(*d.at(0), n_open);
            n_open += 1;
            open = poseidon_hash_span(
                array![ACC_OPEN_TAG, open, *d.at(1), *d.at(2), *d.at(3), *d.at(4)].span(),
            );
        } else if key == selector!("AssetRegistered") {
            assert_eq!(*d.at(0), n_asset);
            n_asset += 1;
            asset = poseidon_hash_span(
                array![ACC_ASSET_TAG, asset, *d.at(1), *d.at(2), *d.at(3), *d.at(4), *d.at(5)]
                    .span(),
            );
        }
    }
    assert_eq!(
        Accumulators { contact, note, nullifier, open_funded: open, asset },
        e.pool.get_accumulators(),
    );
}

#[test]
#[feature("safe_dispatcher")]
fn a_reverted_spend_leaves_the_accumulators_alone() {
    let e = env();
    e.pool.deposit(e.a.contract_address, 1000, v::dg(0x11), v::words(1));
    // The failing spend's outputs land on leaves 1023 and 1024, across a checkpoint boundary.
    store(e.pool.contract_address, selector!("tree_count"), array![1023].span());
    let before = e.pool.get_accumulators();
    let counts = e.pool.get_counts();
    // The withdrawal fails in `pay_out`, after both nullifiers and both notes were folded.
    let sp = mk_spend(
        e,
        (0x21, 0x22),
        ((0x31, 5), (0x32, 6)),
        e.a.contract_address.into(),
        Withdrawal { recipient: addr(0xb0b), amount: 5000 },
    );
    assert_eq!(reason(e.safe.apply_spend(sp, array![].span())), 'HELD_UNDERFLOW');
    assert_eq!(e.pool.get_accumulators(), before);
    assert_eq!(e.pool.get_counts(), counts);
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 1), (0, 0));
    assert_eq!(e.pool.get_checkpoint(ACC_NF_TAG, 1), (0, 0));
    // Events can't be checked here. snforge's spy records events as they are emitted, including
    // the failed call's two NullifierSpent and two NotePublished events, even though their storage
    // reverted. If a provider ever served such events, a wallet's fold would not match the proven
    // accumulators, so the sync would be flagged incomplete rather than silently wrong.
}

// ---------------------------------------------------------------------------------------------
// Checkpoints (§7.5)
// ---------------------------------------------------------------------------------------------

#[test]
fn contact_checkpoint_at_the_production_interval() {
    // Starknet allows at most 1,000 events per transaction, and a test is one transaction. So the
    // stream starts at record 1,000 with the reference's accumulator after records 0 to 999, and
    // the contract publishes records 1,000 to 1,024 across the real boundary at 1,024.
    let e = env();
    store(e.pool.contract_address, selector!("contact_count"), array![1000].span());
    store(e.pool.contract_address, selector!("contact_accumulator"), array![v::BIG_ACC_1000].span());
    let mut i: felt252 = 1000;
    while i != 1023 {
        e.pool.publish_contact(v::spam_record(i));
        i += 1;
    }
    assert_eq!(e.pool.get_checkpoint(ACC_CONTACT_TAG, 1), (0, 0));
    start_cheat_block_number_global(START + 7);
    e.pool.publish_contact(v::spam_record(1023));
    assert_eq!(e.pool.get_checkpoint(ACC_CONTACT_TAG, 1), (v::BIG_CKPT1, START + 7));
    assert_eq!(e.pool.get_accumulators().contact, v::BIG_CKPT1);
    start_cheat_block_number_global(START + 8);
    e.pool.publish_contact(v::spam_record(1024));
    assert_eq!(e.pool.get_accumulators().contact, v::BIG_ACC_1025);
    // Written once: the next record doesn't touch it, and checkpoint 2 doesn't exist yet.
    assert_eq!(e.pool.get_checkpoint(ACC_CONTACT_TAG, 1), (v::BIG_CKPT1, START + 7));
    assert_eq!(e.pool.get_checkpoint(ACC_CONTACT_TAG, 2), (0, 0));
    // Checkpoint 0 is never written.
    assert_eq!(e.pool.get_checkpoint(ACC_CONTACT_TAG, 0), (0, 0));
    // The stream jumps to 2,047 and crosses the second boundary.
    store(e.pool.contract_address, selector!("contact_count"), array![2047].span());
    start_cheat_block_number_global(START + 9);
    e.pool.publish_contact(v::spam_record(2047));
    assert_eq!(e.pool.get_checkpoint(ACC_CONTACT_TAG, 2), (v::CK_CONTACT_K2, START + 9));
    assert_eq!(e.pool.get_accumulators().contact, v::CK_CONTACT_K2);
    assert_eq!(e.pool.get_checkpoint(ACC_CONTACT_TAG, 1), (v::BIG_CKPT1, START + 7));
}

/// Presets the note stream at `count` leaves with accumulator `PRESET`. The tree is in nodes mode,
/// where unwritten nodes read as empty subtrees. Roots are not asserted after this.
fn preset_notes(e: Env, count: felt252) {
    store(e.pool.contract_address, selector!("tree_count"), array![count].span());
    store(e.pool.contract_address, selector!("note_accumulator"), array![v::PRESET].span());
}

#[test]
fn note_checkpoints_at_k1_and_k2() {
    let e = env();
    preset_notes(e, 1023);
    // A two-note spend at leaves 1023 and 1024: the boundary falls inside `insert_two`.
    start_cheat_block_number_global(START + 3);
    e
        .pool
        .apply_spend(
            mk_spend(e, (0x21, 0x22), ((0x41, 20), (0x46, 29)), 0, no_withdrawal()),
            array![].span(),
        );
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 1), (v::CK_NOTE_K1, START + 3));
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 2), (0, 0));
    // The stream jumps to 2,047 and a second spend crosses the next boundary.
    store(e.pool.contract_address, selector!("tree_count"), array![2047].span());
    start_cheat_block_number_global(START + 4);
    e
        .pool
        .apply_spend(
            mk_spend(e, (0x2b, 0x2c), ((0x48, 31), (0x49, 32)), 0, no_withdrawal()),
            array![].span(),
        );
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 2), (v::CK_NOTE_K2, START + 4));
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 1), (v::CK_NOTE_K1, START + 3));
    assert_eq!(e.pool.get_accumulators().note, v::CK_NOTE_LIVE);
}

#[test]
fn note_checkpoint_inside_a_three_note_append() {
    let e = env();
    let adapter = swap_adapter(v::ADAPTER, 1000);
    e.pool.deposit(e.a.contract_address, 1000, v::dg(0x11), v::words(1));
    preset_notes(e, 1022);
    start_cheat_block_number_global(START + 12);
    invoke(e, (0x23, 0x24), ((0x42, 21), (0x43, 22)), adapter, array![(77, 50, 0x15, 28)].span());
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 1), (v::THREE_1023, START + 12));
    assert_eq!(e.pool.get_counts().notes, 1025);
}

#[test]
fn note_checkpoint_inside_a_four_note_append() {
    let e = env();
    let adapter = swap_adapter(v::ADAPTER, 1000);
    e.pool.deposit(e.a.contract_address, 1000, v::dg(0x11), v::words(1));
    preset_notes(e, 1021);
    start_cheat_block_number_global(START + 13);
    invoke(
        e,
        (0x23, 0x24),
        ((0x44, 24), (0x45, 25)),
        adapter,
        array![(78, 60, 0x16, 26), (79, 70, 0x17, 27)].span(),
    );
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 1), (v::FOUR_1023, START + 13));
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 2), (0, 0));
}

#[test]
fn note_checkpoint_on_a_single_deposit() {
    let e = env();
    preset_notes(e, 1023);
    start_cheat_block_number_global(START + 14);
    e.pool.deposit(e.a.contract_address, 9, v::dg(0x18), v::words(23));
    assert_eq!(e.pool.get_checkpoint(ACC_NOTE_TAG, 1), (v::DEPOSIT_1023, START + 14));
    assert_eq!(e.pool.get_accumulators().note, v::DEPOSIT_1023);
}

#[test]
fn nullifier_checkpoints_at_k1_and_k2() {
    let e = env();
    store(e.pool.contract_address, selector!("nullifier_count"), array![1023].span());
    store(e.pool.contract_address, selector!("nullifier_accumulator"), array![v::PRESET].span());
    start_cheat_block_number_global(START + 5);
    e
        .pool
        .apply_spend(
            mk_spend(e, (0x27, 0x28), ((0x31, 5), (0x32, 6)), 0, no_withdrawal()),
            array![].span(),
        );
    assert_eq!(e.pool.get_checkpoint(ACC_NF_TAG, 1), (v::CK_NF_K1, START + 5));
    store(e.pool.contract_address, selector!("nullifier_count"), array![2047].span());
    start_cheat_block_number_global(START + 6);
    e
        .pool
        .apply_spend(
            mk_spend(e, (0x29, 0x2a), ((0x33, 7), (0x34, 8)), 0, no_withdrawal()),
            array![].span(),
        );
    assert_eq!(e.pool.get_checkpoint(ACC_NF_TAG, 2), (v::CK_NF_K2, START + 6));
    assert_eq!(e.pool.get_checkpoint(ACC_NF_TAG, 1), (v::CK_NF_K1, START + 5));
    assert_eq!(e.pool.get_accumulators().nullifier, v::CK_NF_LIVE);
    assert_eq!(e.pool.get_counts().nullifiers, 2049);
}

#[test]
fn open_funded_checkpoints_at_k1_and_k2() {
    let e = env();
    let adapter = swap_adapter(v::ADAPTER, 1000);
    e.pool.deposit(e.a.contract_address, 1000, v::dg(0x11), v::words(1)); // leaf 0
    store(e.pool.contract_address, selector!("open_funded_count"), array![1023].span());
    store(e.pool.contract_address, selector!("open_funded_accumulator"), array![v::PRESET].span());
    // Outputs on leaves 1 and 2, funded notes on leaves 3 and 4.
    start_cheat_block_number_global(START + 7);
    invoke(
        e,
        (0x23, 0x24),
        ((0x31, 5), (0x32, 6)),
        adapter,
        array![(78, 60, 0x16, 26), (79, 70, 0x17, 27)].span(),
    );
    assert_eq!(e.pool.get_checkpoint(ACC_OPEN_TAG, 1), (v::CK_OPEN_K1, START + 7));
    store(e.pool.contract_address, selector!("open_funded_count"), array![2047].span());
    // Outputs on leaves 5 and 6, funded notes on leaves 7 and 8.
    start_cheat_block_number_global(START + 8);
    invoke(
        e,
        (0x25, 0x26),
        ((0x33, 7), (0x34, 8)),
        adapter,
        array![(80, 80, 0x18, 33), (81, 90, 0x19, 34)].span(),
    );
    assert_eq!(e.pool.get_checkpoint(ACC_OPEN_TAG, 2), (v::CK_OPEN_K2, START + 8));
    assert_eq!(e.pool.get_checkpoint(ACC_OPEN_TAG, 1), (v::CK_OPEN_K1, START + 7));
    assert_eq!(e.pool.get_accumulators().open_funded, v::CK_OPEN_LIVE);
}

#[test]
fn asset_checkpoints_at_k1_and_k2() {
    let e = env();
    let me = test_address();
    let pool = e.pool.contract_address;
    let nft = deploy_at("TestERC721", array![], v::NFT721);
    IMintDispatcher { contract_address: nft }.mint(me, 42, 1);
    IMintDispatcher { contract_address: nft }.mint(me, 43, 1);
    store(pool, selector!("asset_count"), array![1023].span());
    store(pool, selector!("asset_accumulator"), array![v::PRESET].span());
    start_cheat_block_number_global(START + 9);
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(me, pool, 42, hook(0x11, 1));
    assert_eq!(e.pool.get_checkpoint(ACC_ASSET_TAG, 1), (v::CK_ASSET_K1, START + 9));
    assert_eq!(e.pool.get_accumulators().asset, v::CK_ASSET_K1);
    store(pool, selector!("asset_count"), array![2047].span());
    start_cheat_block_number_global(START + 10);
    IERC721SafeTransferDispatcher { contract_address: nft }
        .safe_transfer_from(me, pool, 43, hook(0x12, 2));
    assert_eq!(e.pool.get_checkpoint(ACC_ASSET_TAG, 2), (v::CK_ASSET_K2, START + 10));
    assert_eq!(e.pool.get_checkpoint(ACC_ASSET_TAG, 1), (v::CK_ASSET_K1, START + 9));
    assert_eq!(e.pool.get_accumulators().asset, v::CK_ASSET_K2);
}

// ---------------------------------------------------------------------------------------------
// Storage addresses wallets prove (§3.3)
// ---------------------------------------------------------------------------------------------

fn load1(e: Env, address: felt252) -> felt252 {
    *load(e.pool.contract_address, address, 1).at(0)
}

#[test]
fn storage_slots_hold_what_the_views_return() {
    let e = env();
    replay_history(e);
    let acc = e.pool.get_accumulators();
    let counts = e.pool.get_counts();

    // Plain variables sit at sn_keccak(name). These names are part of the wallet interface.
    assert_eq!(load1(e, selector!("contact_count")), counts.contacts.into());
    assert_eq!(load1(e, selector!("tree_count")), counts.notes.into());
    assert_eq!(load1(e, selector!("nullifier_count")), counts.nullifiers.into());
    assert_eq!(load1(e, selector!("open_funded_count")), counts.open_fundings.into());
    assert_eq!(load1(e, selector!("asset_count")), counts.assets.into());
    assert_eq!(load1(e, selector!("contact_accumulator")), acc.contact);
    assert_eq!(load1(e, selector!("note_accumulator")), acc.note);
    assert_eq!(load1(e, selector!("nullifier_accumulator")), acc.nullifier);
    assert_eq!(load1(e, selector!("open_funded_accumulator")), acc.open_funded);
    assert_eq!(load1(e, selector!("asset_accumulator")), acc.asset);
    // A u256 takes two consecutive slots, low half first.
    let root = load(e.pool.contract_address, selector!("tree_root"), 2);
    assert!(root.span() == e.tree.get_root());

    // Map entries sit at pedersen(sn_keccak(name), key), one step per key felt.
    let base = selector!("registry_commitments");
    let slot = map_entry_address(base, array![v::ALICE].span());
    assert_eq!(slot, pedersen(base, v::ALICE));
    assert_eq!(load1(e, slot), v::ALICE_COMMIT);
    let base = selector!("registration_contact_counts");
    let slot = map_entry_address(base, array![v::BOB].span());
    assert_eq!(slot, pedersen(base, v::BOB));
    assert_eq!(load1(e, slot), v::BOB_REG_COUNT.into());

    // A tuple key contributes both felts in order. Write a contact checkpoint to read it back.
    store(e.pool.contract_address, selector!("contact_count"), array![1023].span());
    start_cheat_block_number_global(START + 11);
    e.pool.publish_contact(v::spam_record(9));
    let (value, block) = e.pool.get_checkpoint(ACC_CONTACT_TAG, 1);
    let base = selector!("checkpoint_values");
    let slot = map_entry_address(base, array![ACC_CONTACT_TAG, 1].span());
    assert_eq!(slot, pedersen(pedersen(base, ACC_CONTACT_TAG), 1));
    assert_eq!(load1(e, slot), value);
    let base = selector!("checkpoint_blocks");
    let slot = map_entry_address(base, array![ACC_CONTACT_TAG, 1].span());
    assert_eq!(load1(e, slot), block.into());
    assert_eq!(block, START + 11);

    // The values for the published vectors file.
    println!("SLOT contact_count {}", selector!("contact_count"));
    println!("SLOT tree_count {}", selector!("tree_count"));
    println!("SLOT tree_root {}", selector!("tree_root"));
    println!("SLOT nullifier_count {}", selector!("nullifier_count"));
    println!("SLOT open_funded_count {}", selector!("open_funded_count"));
    println!("SLOT asset_count {}", selector!("asset_count"));
    println!("SLOT contact_accumulator {}", selector!("contact_accumulator"));
    println!("SLOT note_accumulator {}", selector!("note_accumulator"));
    println!("SLOT nullifier_accumulator {}", selector!("nullifier_accumulator"));
    println!("SLOT open_funded_accumulator {}", selector!("open_funded_accumulator"));
    println!("SLOT asset_accumulator {}", selector!("asset_accumulator"));
    println!("SLOT registry_commitments {}", selector!("registry_commitments"));
    println!("SLOT registration_contact_counts {}", selector!("registration_contact_counts"));
    println!("SLOT checkpoint_values {}", selector!("checkpoint_values"));
    println!("SLOT checkpoint_blocks {}", selector!("checkpoint_blocks"));
    println!("SLOT registry_commitments[ALICE] {}", map_entry_address(selector!("registry_commitments"), array![v::ALICE].span()));
    println!("SLOT checkpoint_values[(ACC_CONTACT_TAG, 1)] {}", map_entry_address(selector!("checkpoint_values"), array![ACC_CONTACT_TAG, 1].span()));
    println!("EVENT RecipientRegistered {}", selector!("RecipientRegistered"));
    println!("EVENT ContactPublished {}", selector!("ContactPublished"));
    println!("EVENT NotePublished {}", selector!("NotePublished"));
    println!("EVENT NullifierSpent {}", selector!("NullifierSpent"));
    println!("EVENT OpenNoteFunded {}", selector!("OpenNoteFunded"));
    println!("EVENT AssetRegistered {}", selector!("AssetRegistered"));
}
