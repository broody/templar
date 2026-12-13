//! Execute the real F1 account, then inject the emitted message as a simulated OS fact.
use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, MessageToL1SpyTrait, declare, spy_messages_to_l1,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_proof_facts,
    stop_cheat_caller_address, test_address,
};
use starknet::syscalls::call_contract_syscall;
use starknet::{ContractAddress, SyscallResultTrait, get_tx_info};
use templar_b2s_relation::blake;
use templar_b2s_relation::provisional::{self as f1, Context, Lot, Value};
use crate::digest::{read_u256, to_span};
use crate::pool_v4::{F1, IPoolV4DispatcherTrait, IPoolV4SafeDispatcherTrait, R0};
use crate::provisional::{
    IProvisionalDispatcher, IProvisionalDispatcherTrait, IProvisionalSafeDispatcher,
    IProvisionalSafeDispatcherTrait, ProvisionalSpend,
};
use crate::routing_adapter::{
    IRoutingAdapterSafeDispatcher, IRoutingAdapterSafeDispatcherTrait, Route,
};
use crate::spend::{IERC20DispatcherTrait, Output, Withdrawal, delivery_digest};
use crate::spigot::{ISpigotDispatcherTrait, ISpigotSafeDispatcherTrait, PAUSED, Request};
use crate::tree::ITreeV4DispatcherTrait;
use super::spigot::{authorize, config, gate, mode, safe};
use super::{Env, W, addr, at_block, deploy, fresh, payload, reason, transfer};

const START: u64 = 10000;
const CUT: u64 = START + 3600;
const ALICE: u128 = 31;
const BOB: u128 = 32;
const CAROL: u128 = 33;
const OS: felt252 = 'TEST_OS';

#[derive(Copy, Drop)]
struct Fixture {
    e: Env,
    live: IProvisionalDispatcher,
    safe: IProvisionalSafeDispatcher,
    router: ContractAddress,
    statement: ContractAddress,
}

fn setup() -> Fixture {
    let e = fresh(true);
    start_cheat_block_timestamp_global(START);
    let pool = e.pool.contract_address;
    let class = declare("F1Statement").unwrap_syscall().contract_class();
    let (statement, _) = class.deploy(@array![]).unwrap_syscall();
    start_cheat_caller_address(statement, addr(0));
    let route = Route {
        statement,
        statement_class: (*class.class_hash).into(),
        account_tag: f1::MESSAGE,
        os_program: OS,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 100,
    };
    let mut args = array![pool.into(), F1];
    array![route].span().serialize(ref args);
    let router = deploy("RoutingAdapter", args);
    let live = IProvisionalDispatcher { contract_address: pool };
    live.initialize_provisional(router, config(e));
    Fixture {
        e, live, safe: IProvisionalSafeDispatcher { contract_address: pool }, router, statement,
    }
}

#[derive(Copy, Drop)]
struct Cash {
    secret: u128,
    rho: u128,
    pos: u32,
    value: Value,
}

fn coin(secret: u128, pos: u32, total: u128, a: u128, b: u128) -> Cash {
    let first = Lot { origin: 0, amount: a, cutoff: CUT };
    let second = Lot { origin: 1, amount: b, cutoff: CUT };
    let zero = Default::default();
    let value = if a != 0 && b != 0 {
        Value { total, first, second }
    } else if a != 0 {
        Value { total, first, second: zero }
    } else if b != 0 {
        Value { total, first: second, second: zero }
    } else {
        Value { total, first: zero, second: zero }
    };
    Cash { secret, rho: 400 + pos.into(), pos, value }
}

fn pad(pos: u32) -> Cash {
    coin(70, pos, 0, 0, 0)
}

fn owner(c: Cash) -> blake::Digest {
    let sk = blake::from_u256(c.secret.into());
    blake::owner(blake::auth(sk), blake::nk(sk))
}

fn inner(c: Cash) -> blake::Digest {
    blake::inner(owner(c), blake::from_u256(c.rho.into()))
}

fn cm(x: Fixture, c: Cash) -> blake::Digest {
    f1::commitment(
        get_tx_info().unbox().chain_id,
        x.e.pool.contract_address.into(),
        x.e.erc20.contract_address.into(),
        inner(c),
        c.value,
    )
}

fn deposit(x: Fixture, c: Cash) -> u64 {
    let words = payload(c.rho.into());
    let request = Request {
        funder: test_address(),
        amount: c.value.total,
        inner: blake::to_u256(inner(c)),
        delivery: delivery_digest(words),
    };
    let id = authorize(x.e, request);
    x.e.pool.deposit(x.e.erc20.contract_address, request.amount, to_span(request.inner), words);
    assert_eq!(read_u256(x.e.tree.get_node(0, c.pos.into())), blake::to_u256(cm(x, c)));
    id
}

fn witness(x: Fixture, c: Cash, carry: bool, ref data: Array<felt252>) -> u256 {
    let sk: u256 = c.secret.into();
    let rho: u256 = c.rho.into();
    sk.serialize(ref data);
    rho.serialize(ref data);
    c.value.serialize(ref data);
    data.append(c.pos.into());
    let mut index = c.pos;
    for level in 0..32_u32 {
        data.append_span(x.e.tree.get_node(level, (index ^ 1).into()));
        index /= 2;
    }
    for lot in array![c.value.first, c.value.second] {
        let mut id = lot.origin;
        let skip = carry || lot.amount == 0;
        let status = if skip {
            3
        } else {
            x.live.get_decision_node(0, id)
        };
        data.append(status.low.into());
        for level in 0..32_u32 {
            let sibling = if skip {
                0
            } else {
                x.live.get_decision_node(level, id ^ 1)
            };
            sibling.serialize(ref data);
            id /= 2;
        }
    }
    blake::to_u256(blake::nullifier(blake::nk(blake::from_u256(sk)), cm(x, c), c.pos))
}

fn build(
    x: Fixture,
    left: Cash,
    right: Cash,
    outs: [Cash; 3],
    withdrawal: u128,
    through: u64,
    carry: bool,
) -> (ProvisionalSpend, Array<felt252>) {
    let decisions = if carry {
        0
    } else {
        x.live.get_decision_node(32, 0)
    };
    let ctx = Context {
        pool: x.e.pool.contract_address.into(),
        token: x.e.erc20.contract_address.into(),
        decisions,
        through,
        valid_until: 2500,
        recipient: if withdrawal == 0 {
            0
        } else {
            67
        },
        withdrawal,
    };
    let mut data = array![];
    ctx.serialize(ref data);
    data.append(if right.value.total == 0 {
        1
    } else {
        0
    });
    let nf0 = witness(x, left, carry, ref data);
    let nf1 = witness(x, right, carry, ref data);
    let mut outputs = array![];
    for c in outs.span() {
        let c = *c;
        blake::append(owner(c), ref data);
        let rho: u256 = c.rho.into();
        rho.serialize(ref data);
        c.value.serialize(ref data);
        let ciphertext = payload(c.rho.into());
        data.append(delivery_digest(ciphertext));
        outputs.append(Output { commitment: to_span(blake::to_u256(cm(x, c))), ciphertext });
    }
    let public = ProvisionalSpend {
        root: read_u256(x.e.tree.get_root()),
        decisions,
        through,
        valid_until: ctx.valid_until,
        nf0,
        nf1,
        outputs: outputs.span(),
        withdrawal: Withdrawal { recipient: addr(ctx.recipient), amount: withdrawal },
    };
    (public, data)
}

fn execute(x: Fixture, data: Array<felt252>) -> Result<Span<felt252>, Array<felt252>> {
    let mut cd = array![];
    data.span().serialize(ref cd);
    call_contract_syscall(x.statement, selector!("__execute__"), cd.span())
}

fn prove(x: Fixture, pair: (ProvisionalSpend, Array<felt252>)) -> ProvisionalSpend {
    prove_at(x, pair, 999)
}

fn prove_at(
    x: Fixture, pair: (ProvisionalSpend, Array<felt252>), base: felt252,
) -> ProvisionalSpend {
    let (public, data) = pair;
    let mut spy = spy_messages_to_l1();
    execute(x, data).unwrap_syscall();
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);
    let (from, msg) = messages.at(0);
    assert!(*from == x.statement);
    assert_eq!(*msg.payload.at(1), f1::MESSAGE);
    let mut fields = array![(*from).into(), (*msg.to_address).into(), 5];
    fields.append_span(msg.payload.span());
    start_cheat_proof_facts(
        x.router,
        array![
            'PROOF2', 'VIRTUAL_SNOS', OS, 'VIRTUAL_SNOS0', base, 5, 0, 1,
            poseidon_hash_span(fields.span()),
        ]
            .span(),
    );
    public
}

fn reject(x: Fixture, pair: (ProvisionalSpend, Array<felt252>), why: felt252) {
    let (_, data) = pair;
    assert_eq!(reason(execute(x, data)), why);
}

fn reviewer(x: Fixture) {
    start_cheat_caller_address(x.e.pool.contract_address, config(x.e).reviewer);
}

#[test]
#[feature("safe_dispatcher")]
fn f1_two_hops_then_flag_and_partial_exit() {
    let x = setup();
    let a = coin(ALICE, 0, 350, 350, 0);
    let b = coin(ALICE, 1, 250, 0, 250);
    let id_a = deposit(x, a);
    let id_b = deposit(x, b);
    let bob = coin(BOB, 2, 400, 350, 50);
    let change = coin(ALICE, 3, 200, 0, 200);
    let blank = array![].span();
    let send = prove(x, build(x, a, b, [bob, change, pad(4)], 0, CUT - 1, false));
    x.live.apply_provisional(send, blank);
    assert_eq!(x.e.tree.get_leaf_count(), 5);
    let carol = coin(CAROL, 5, 100, 75, 25);
    let residual = coin(BOB, 6, 300, 275, 25);
    let forward = prove(x, build(x, bob, pad(99), [carol, residual, pad(7)], 0, CUT - 1, false));
    x.live.apply_provisional(forward, blank);

    let earlier = prove(
        x,
        build(
            x,
            residual,
            pad(98),
            [coin(ALICE, 8, 300, 275, 25), pad(9), pad(10)],
            0,
            CUT - 1,
            false,
        ),
    );
    reviewer(x);
    x.live.flag_review(id_b);
    stop_cheat_caller_address(x.e.pool.contract_address);
    assert_eq!(reason(x.safe.apply_provisional(earlier, blank)), 'F1_STALE');
    start_cheat_block_timestamp_global(CUT);
    reviewer(x);
    assert_eq!(reason(safe(x.e).resolve_review(id_a)), 'GATE_CUTOFF');
    start_cheat_block_timestamp_global(CUT + 1);
    assert_eq!(reason(x.safe.flag_review(id_a)), 'F1_TOO_LATE');
    assert_eq!(reason(safe(x.e).resolve_review(id_b)), 'F1_DECIDED');
    gate(x.e).resolve_review(id_a);
    stop_cheat_caller_address(x.e.pool.contract_address);
    assert_eq!(gate(x.e).get_usage().unresolved, 250);
    let held = coin(BOB, 8, 25, 0, 25);
    reject(
        x,
        build(
            x,
            residual,
            pad(97),
            [coin(CAROL, 8, 25, 0, 25), pad(9), pad(10)],
            275,
            CUT + 50,
            false,
        ),
        'F1_HELD',
    );
    reject(
        x,
        build(x, residual, pad(97), [pad(8), pad(9), pad(10)], 300, CUT + 50, false),
        'F1_LOT_SUM',
    );
    let exit = prove(x, build(x, residual, pad(97), [held, pad(9), pad(10)], 275, CUT + 50, false));
    x.live.apply_provisional(exit, blank);
    assert_eq!(x.e.erc20.balance_of(addr(67)), 275);
    assert_eq!(x.e.pool.get_held(x.e.erc20.contract_address.into()), 325);
    assert_eq!(x.e.tree.get_leaf_count(), 11);
    assert_eq!(read_u256(x.e.tree.get_node(0, 8)), blake::to_u256(cm(x, held)));
    assert!(x.safe.apply_provisional(exit, blank).is_err());
}

#[test]
#[feature("safe_dispatcher")]
fn f1_pause_stops_only_new_funding() {
    let x = setup();
    let a = coin(ALICE, 0, 40, 40, 0);
    let b = coin(ALICE, 1, 10, 0, 10);
    let id_a = deposit(x, a);
    let id_b = deposit(x, b);
    let token = x.e.erc20.contract_address;
    mode(x.e, PAUSED);
    assert_eq!(
        reason(
            x.e.safe.deposit(token, 40, to_span(blake::to_u256(inner(a))), payload(a.rho.into())),
        ),
        'GATE_PAUSED',
    );
    assert_eq!(x.e.tree.get_leaf_count(), 2);
    let bob = coin(BOB, 2, 50, 40, 10);
    let send = prove(x, build(x, a, b, [bob, pad(3), pad(4)], 0, CUT - 1, false));
    x.live.apply_provisional(send, array![].span());
    reviewer(x);
    x.live.flag_review(id_b);
    start_cheat_block_timestamp_global(CUT + 1);
    gate(x.e).resolve_review(id_a);
    stop_cheat_caller_address(x.e.pool.contract_address);
    assert_eq!(gate(x.e).get_review(id_a).amount, 0);
    assert_eq!(gate(x.e).get_review(id_b).amount, 10);
    assert_eq!(x.live.get_decision_node(0, 0), 2);
    assert_eq!(x.live.get_decision_node(0, 1), 1);
    let keep = coin(BOB, 5, 10, 0, 10);
    let exit = prove(x, build(x, bob, pad(99), [keep, pad(6), pad(7)], 40, CUT + 50, false));
    x.live.apply_provisional(exit, array![].span());
    assert_eq!(x.e.erc20.balance_of(addr(67)), 40);
    assert_eq!(gate(x.e).get_usage().unresolved, 10);
    assert_eq!(gate(x.e).get_usage().mode, PAUSED);
}

#[test]
#[feature("safe_dispatcher")]
fn f1_exclusive_bootstrap_and_frozen_route() {
    let x = setup();
    let v = x.router;
    let none = array![].span();
    assert_eq!(reason(x.e.safe.initialize(v, v, array![].span())), 'INITIALIZED');
    assert_eq!(reason(x.e.safe.initialize_gated(v, v, config(x.e))), 'INITIALIZED');
    assert_eq!(reason(x.safe.initialize_provisional(v, config(x.e))), 'INITIALIZED');
    assert_eq!(x.e.pool.get_verifier(F1), v);
    assert_eq!(x.e.pool.get_verifier(R0), addr(0));
    assert_eq!(reason(x.e.safe.apply_spend(transfer(x.e, 12), none)), 'F1_ONLY');
    let adapter = IRoutingAdapterSafeDispatcher { contract_address: v };
    assert_eq!(reason(adapter.propose_route(x.statement, Option::None)), 'F1_FROZEN');
    assert_eq!(reason(x.safe.flag_review(1)), 'GATE_REVIEWER');
}

#[test]
#[feature("safe_dispatcher")]
fn f1_cutoff_unsealed_and_same_owner_carry() {
    let x = setup();
    let a = coin(ALICE, 0, 40, 40, 0);
    let id = deposit(x, a);
    let pay = coin(BOB, 1, 40, 40, 0);
    let keep = coin(ALICE, 1, 40, 40, 0);
    let old = prove(x, build(x, a, pad(94), [pay, pad(2), pad(3)], 0, CUT - 1, false));
    start_cheat_block_timestamp_global(CUT);
    assert_eq!(reason(x.safe.apply_provisional(old, array![].span())), 'F1_EXPIRED');
    reject(x, build(x, a, pad(94), [pay, pad(2), pad(3)], 0, CUT, false), 'F1_HELD');
    reject(x, build(x, a, pad(94), [pay, pad(2), pad(3)], 0, CUT, true), 'F1_HELD');
    reject(x, build(x, a, pad(94), [pad(1), pad(2), pad(3)], 40, CUT, false), 'F1_LOT_SUM');
    reviewer(x);
    x.live.flag_review(id);
    assert_eq!(reason(x.safe.flag_review(id)), 'F1_DECIDED');
    stop_cheat_caller_address(x.e.pool.contract_address);
    start_cheat_block_timestamp_global(CUT + 300);
    let carry = prove(x, build(x, a, pad(94), [keep, pad(2), pad(3)], 0, CUT + 400, true));
    x.live.apply_provisional(carry, array![].span());
    assert_eq!(x.live.get_decision_node(0, 0), 1);
    assert_eq!(gate(x.e).get_usage().unresolved, 40);
}

#[test]
#[feature("safe_dispatcher")]
fn f1_preserves_original_cutoff_and_verifies_evidence() {
    let x = setup();
    let a = coin(ALICE, 0, 50, 50, 0);
    deposit(x, a);
    let mut pay = coin(BOB, 1, 50, 50, 0);
    pay.value.first.cutoff += 1;
    reject(x, build(x, a, pad(94), [pay, pad(2), pad(3)], 0, CUT - 1, false), 'F1_RELABEL');
    let wrong = coin(BOB, 1, 50, 0, 50);
    reject(x, build(x, a, pad(94), [wrong, pad(2), pad(3)], 0, CUT - 1, false), 'F1_LOT_SUM');
    let clean = coin(BOB, 1, 50, 0, 0);
    reject(x, build(x, a, pad(94), [clean, pad(2), pad(3)], 0, CUT - 1, false), 'F1_LOT_SUM');
    let (_, data) = build(x, a, pad(94), [clean, pad(2), pad(3)], 0, CUT - 1, false);
    // First status code follows Context, dummy, opening, Value, position and note path.
    let offset = 8 + 1 + 4 + 7 + 1 + 64;
    let mut invalid = array![];
    invalid.append_span(data.span().slice(0, offset));
    invalid.append(2);
    invalid.append_span(data.span().slice(offset + 1, data.len() - offset - 1));
    assert_eq!(reason(execute(x, invalid)), 'F1_STATUS_PATH');
}

#[test]
#[feature("safe_dispatcher")]
fn f1_sealed_retires_and_final_only_spends_survive_new_decisions() {
    let x = setup();
    let a = coin(ALICE, 0, 50, 50, 0);
    let b = coin(ALICE, 1, 70, 0, 70);
    let id_a = deposit(x, a);
    let id_b = deposit(x, b);
    reviewer(x);
    start_cheat_block_timestamp_global(CUT + 1);
    gate(x.e).resolve_review(id_a);
    assert_eq!(reason(x.safe.flag_review(id_a)), 'GATE_REVIEW');
    stop_cheat_caller_address(x.e.pool.contract_address);
    let still = coin(ALICE, 2, 50, 50, 0);
    let invented = coin(ALICE, 2, 50, 0, 50);
    reject(x, build(x, a, pad(99), [still, pad(3), pad(4)], 0, CUT + 30, false), 'F1_RETIRE');
    reject(x, build(x, a, pad(99), [invented, pad(3), pad(4)], 0, CUT + 30, false), 'F1_NEW_LOT');
    let clean = coin(BOB, 2, 50, 0, 0);
    let send = prove(x, build(x, a, pad(99), [clean, pad(3), pad(4)], 0, CUT + 30, false));
    x.live.apply_provisional(send, array![].span());
    // Dummy nullifiers are consumed too. A different real input needs its own dummy.
    let reused = prove(x, build(x, clean, pad(99), [pad(5), pad(6), pad(7)], 50, CUT + 30, true));
    assert_eq!(reason(x.safe.apply_provisional(reused, array![].span())), 'NULLIFIER_USED');
    let paid = prove(x, build(x, clean, pad(98), [pad(5), pad(6), pad(7)], 50, CUT + 30, true));
    reviewer(x);
    gate(x.e).resolve_review(id_b);
    stop_cheat_caller_address(x.e.pool.contract_address);
    let mut altered = paid;
    altered.withdrawal.recipient = addr(90);
    assert!(x.safe.apply_provisional(altered, array![].span()).is_err());
    let mut altered_time = paid;
    altered_time.through += 1;
    assert!(x.safe.apply_provisional(altered_time, array![].span()).is_err());
    x.live.apply_provisional(paid, array![].span());
    assert_eq!(x.e.erc20.balance_of(addr(67)), 50);
    assert_eq!(gate(x.e).get_usage().unresolved, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn f1_three_outputs_repeated_origin_and_owner_constraints() {
    let x = setup();
    let a = coin(ALICE, 0, 60, 60, 0);
    deposit(x, a);
    let p = coin(BOB, 1, 10, 10, 0);
    let q = coin(BOB, 2, 20, 20, 0);
    let r = coin(CAROL, 3, 30, 30, 0);
    let split = prove(x, build(x, a, pad(98), [p, q, r], 0, CUT - 1, false));
    x.live.apply_provisional(split, array![].span());
    let third = coin(ALICE, 4, 30, 30, 0);
    reject(
        x, build(x, p, r, [coin(BOB, 4, 40, 40, 0), pad(5), pad(6)], 0, CUT - 1, false), 'F1_OWNER',
    );
    reject(
        x,
        build(x, p, q, [coin(BOB, 4, 30, 20, 0), pad(5), pad(6)], 0, CUT - 1, false),
        'F1_LOT_SUM',
    );
    let (_, data) = build(x, p, q, [third, pad(5), pad(6)], 0, CUT - 1, false);
    // Mark one of the two occurrences as voluntary carry while transferring the other.
    let offset = 8 + 1 + 4 + 7 + 1 + 64;
    let mut mixed = array![];
    mixed.append_span(data.span().slice(0, offset));
    mixed.append(3);
    mixed.append_span(data.span().slice(offset + 1, data.len() - offset - 1));
    assert_eq!(reason(execute(x, mixed)), 'F1_INCONSISTENT');
    let merged = prove(x, build(x, p, q, [third, pad(5), pad(6)], 0, CUT - 1, false));
    x.live.apply_provisional(merged, array![].span());
    assert_eq!(read_u256(x.e.tree.get_node(0, 4)), blake::to_u256(cm(x, third)));
}

#[test]
#[feature("safe_dispatcher")]
fn f1_zero_root_cannot_certify_positive_evidence() {
    let x = setup();
    let a = coin(ALICE, 0, 50, 50, 0);
    deposit(x, a);
    let pay = coin(BOB, 1, 50, 50, 0);
    let (_, data) = build(x, a, pad(99), [pay, pad(2), pad(3)], 0, CUT - 1, false);
    let mut bad = array![*data.at(0), *data.at(1), 0, 0];
    bad.append_span(data.span().slice(4, data.len() - 4));
    assert_eq!(reason(execute(x, bad)), 'F1_EVIDENCE');
}

#[test]
#[feature("safe_dispatcher")]
fn f1_second_nullifier_revert_is_atomic() {
    let x = setup();
    let a = coin(ALICE, 0, 40, 40, 0);
    let b = coin(ALICE, 1, 30, 0, 30);
    deposit(x, a);
    deposit(x, b);
    let none = array![].span();
    let dummy = pad(97);
    let first = prove(
        x, build(x, a, dummy, [coin(BOB, 2, 40, 40, 0), pad(3), pad(4)], 0, CUT - 1, false),
    );
    x.live.apply_provisional(first, none);
    let outs = [coin(CAROL, 5, 30, 0, 30), pad(6), pad(7)];
    let second = prove(x, build(x, b, dummy, outs, 0, CUT - 1, false));
    assert_eq!(second.nf1, first.nf1);
    assert!(x.e.pool.get_nullifier_spent(to_span(first.nf1)));
    let before = x.e.pool.get_accumulators().nullifier;
    let count = x.e.pool.get_counts().nullifiers;
    assert_eq!(count, 2);
    assert_eq!(reason(x.safe.apply_provisional(second, none)), 'NULLIFIER_USED');
    assert!(!x.e.pool.get_nullifier_spent(to_span(second.nf0)));
    assert_eq!(x.e.pool.get_counts().nullifiers, count);
    assert_eq!(x.e.pool.get_accumulators().nullifier, before);
    assert_eq!(read_u256(x.e.tree.get_root()), second.root);
    assert_eq!(x.e.tree.get_leaf_count(), 5);
    let retry = prove(x, build(x, b, pad(98), outs, 0, CUT - 1, false));
    assert_eq!(retry.nf0, second.nf0);
    x.live.apply_provisional(retry, none);
    assert_eq!(x.e.pool.get_counts().nullifiers, 4);
    assert_eq!(reason(x.safe.apply_provisional(retry, none)), 'NULLIFIER_USED');
}

#[test]
#[feature("safe_dispatcher")]
fn f1_historical_note_root_last_valid_block() {
    let x = setup();
    let a = coin(ALICE, 0, 40, 40, 0);
    deposit(x, a);
    let outs = [coin(BOB, 2, 40, 40, 0), pad(3), pad(4)];
    let (mut spend, data) = build(x, a, pad(97), outs, 0, CUT - 1, false);
    let replaced = 1000;
    deposit(x, coin(ALICE, 1, 30, 0, 30));
    assert_eq!(x.e.tree.get_root_superseded_at(to_span(spend.root)), replaced + 1);
    // Build the statement with the old path and a fresh block expiry.
    at_block(replaced + W);
    spend.valid_until = 5200;
    let mut updated = array![];
    updated.append_span(data.span().slice(0, 5));
    updated.append(spend.valid_until.into());
    updated.append_span(data.span().slice(6, data.len() - 6));
    let old = prove_at(x, (spend, updated), (replaced + W - 1).into());
    assert!(x.e.tree.root_is_known(to_span(old.root)));
    x.live.apply_provisional(old, array![].span());
    at_block(replaced + W + 1);
    assert!(!x.e.tree.root_is_known(to_span(old.root)));
    assert_eq!(reason(x.safe.apply_provisional(old, array![].span())), 'UNKNOWN_ROOT');
}

#[test]
#[feature("safe_dispatcher")]
fn f1_settlement_time_and_height_are_independent() {
    let x = setup();
    let a = coin(ALICE, 0, 40, 40, 0);
    deposit(x, a);
    let outs = [coin(BOB, 1, 40, 40, 0), pad(2), pad(3)];
    let pair = build(x, a, pad(97), outs, 0, CUT - 1, false);
    let none = array![].span();
    let (spend, data) = pair;
    let mut bad = spend;
    bad.valid_until = 2501;
    assert_eq!(reason(x.safe.apply_provisional(bad, none)), 'VALID_UNTIL_GRID');
    bad.valid_until = 2700;
    assert_eq!(reason(x.safe.apply_provisional(bad, none)), 'VALID_UNTIL_AHEAD');
    start_cheat_block_timestamp_global(START - 1);
    assert_eq!(reason(x.safe.apply_provisional(spend, none)), 'GATE_CLOCK');
    start_cheat_block_timestamp_global(CUT - 1);
    at_block(spend.valid_until);
    let pay = prove_at(x, (spend, data), (spend.valid_until - 1).into());
    x.live.apply_provisional(pay, none);
    at_block(spend.valid_until + 1);
    assert_eq!(reason(x.safe.apply_provisional(pay, none)), 'SPEND_EXPIRED');
}

#[test]
#[feature("safe_dispatcher")]
fn f1_decision_change_invalidates_transfer_but_preserves_prepared_carry() {
    let x = setup();
    let a = coin(ALICE, 0, 40, 40, 0);
    let id = deposit(x, a);
    let pay = [coin(BOB, 1, 40, 40, 0), pad(2), pad(3)];
    let keep = [coin(ALICE, 1, 40, 40, 0), pad(2), pad(3)];
    let spend = prove(x, build(x, a, pad(97), pay, 0, CUT - 1, false));
    let prepared = build(x, a, pad(97), keep, 0, CUT - 1, true);
    reviewer(x);
    x.live.flag_review(id);
    stop_cheat_caller_address(x.e.pool.contract_address);
    let none = array![].span();
    assert_eq!(reason(x.safe.apply_provisional(spend, none)), 'F1_STALE');
    assert!(!x.e.pool.get_nullifier_spent(to_span(spend.nf0)));
    let carry = prove(x, prepared);
    assert_eq!(carry.decisions, 0);
    assert_eq!(carry.nf0, spend.nf0);
    x.live.apply_provisional(carry, none);
    assert_eq!(gate(x.e).get_usage().unresolved, 40);
    assert_eq!(x.e.pool.get_held(x.e.erc20.contract_address.into()), 40);
}

#[test]
#[feature("safe_dispatcher")]
fn f1_payout_revert_restores_notes_and_both_nullifiers() {
    let x = setup();
    let a = coin(ALICE, 0, 40, 40, 0);
    let id = deposit(x, a);
    start_cheat_block_timestamp_global(CUT + 1);
    reviewer(x);
    gate(x.e).resolve_review(id);
    stop_cheat_caller_address(x.e.pool.contract_address);

    // The statement binds this recipient. The pool rejects itself as payee
    // only after consuming both nullifiers and appending the three notes.
    let outs = [pad(1), pad(2), pad(3)];
    let (mut spend, data) = build(x, a, pad(97), outs, 40, CUT + 1, false);
    spend.withdrawal.recipient = x.e.pool.contract_address;
    let mut updated = array![];
    updated.append_span(data.span().slice(0, 6));
    updated.append(x.e.pool.contract_address.into());
    updated.append_span(data.span().slice(7, data.len() - 7));
    let bad = prove(x, (spend, updated));
    let before = x.e.pool.get_accumulators();
    let counts = x.e.pool.get_counts();
    let none = array![].span();
    assert_eq!(reason(x.safe.apply_provisional(bad, none)), 'BAD_RECIPIENT');
    assert_eq!(x.e.pool.get_accumulators(), before);
    assert_eq!(x.e.pool.get_counts(), counts);
    assert_eq!(read_u256(x.e.tree.get_root()), bad.root);
    assert_eq!(x.e.tree.get_root_superseded_at(to_span(bad.root)), 0);
    assert!(!x.e.pool.get_nullifier_spent(to_span(bad.nf0)));
    assert!(!x.e.pool.get_nullifier_spent(to_span(bad.nf1)));
    assert_eq!(x.e.pool.get_held(x.e.erc20.contract_address.into()), 40);

    let retry = prove(x, build(x, a, pad(97), outs, 40, CUT + 1, false));
    x.live.apply_provisional(retry, none);
    assert_eq!(x.e.erc20.balance_of(addr(67)), 40);
    assert_eq!(x.e.pool.get_held(x.e.erc20.contract_address.into()), 0);
}
