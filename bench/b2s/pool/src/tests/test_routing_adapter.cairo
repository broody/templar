//! Routing adapter tests ported from `bench/m31-pool/cairo/src/tests/test_routing_adapter.cairo`
//! (without P1). Tests constructor checks, `'TMPZR0_DIRECT_B2S'` routing and `NO_ROUTE` rejections,
//! per-route proof ages, the full timelock and precondition table, retired keys, class re-checks in
//! `verify` and `apply_route`, Serde order, and live Blake2s binding agreement with the relation.
use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, EventSpyAssertionsTrait, declare, spy_events,
    start_cheat_block_number, start_cheat_block_number_global, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id, start_cheat_proof_facts,
    stop_cheat_caller_address, test_address,
};
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ContractAddress, SyscallResultTrait};
use templar_b2s_relation::blake;
use crate::digest::{digest_to_span, node};
use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait, R0};
use crate::routing_adapter::RoutingAdapter::{Event, RouteCancelled, RouteProposed, RouteSet};
use crate::routing_adapter::{
    IRoutingAdapterDispatcher, IRoutingAdapterDispatcherTrait, IRoutingAdapterSafeDispatcher,
    IRoutingAdapterSafeDispatcherTrait, Route, RouteProposal,
};
use crate::spend::{
    IVerifierSafeDispatcher, IVerifierSafeDispatcherTrait, Output, Spend, Withdrawal,
    compute_binding, delivery_digest,
};
use crate::test_adapters::{IReplaceableDispatcher, IReplaceableDispatcherTrait};
use crate::tree::{TREE_DEPTH, zero_digest};

const E: u64 = 1500;
const Q: u64 = 100;
const W: u64 = 4096;
const T: u64 = 7200;
const START: u64 = 1000;
const NOW: u64 = 1000000;
const OS: felt252 = 0x53f6c9fcfd31d27279ff7d7e422b44623550a732b59fe193354a7316a96daa1;
const TAG_B2S: felt252 = 'TMPZR0_DIRECT_B2S';

fn addr(v: felt252) -> ContractAddress {
    v.try_into().unwrap()
}

fn deploy(name: ByteArray, data: Array<felt252>) -> ContractAddress {
    let (address, _) = declare(name).unwrap_syscall().contract_class().deploy(@data).unwrap_syscall();
    address
}

fn class_of(a: ContractAddress) -> felt252 {
    get_class_hash_at_syscall(a).unwrap_syscall().into()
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
}

fn pool() -> Env {
    start_cheat_block_number_global(START);
    start_cheat_block_timestamp_global(NOW);
    let pool = deploy(
        "PoolV4", array![test_address().into(), 1, E.into(), Q.into(), W.into(), T.into()],
    );
    Env { pool: IPoolV4Dispatcher { contract_address: pool } }
}

fn statement() -> ContractAddress {
    deploy("MockVerifier", array![1])
}

fn route_at(statement: ContractAddress, age: u64) -> Route {
    Route {
        statement,
        statement_class: class_of(statement),
        account_tag: TAG_B2S,
        os_program: OS,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: age,
    }
}

fn route() -> Route {
    route_at(statement(), 1024)
}

fn adapter_args(pool: ContractAddress, kind: felt252, routes: Span<Route>) -> Array<felt252> {
    let mut a = array![pool.into(), kind];
    routes.serialize(ref a);
    a
}

fn try_adapter(
    pool: ContractAddress, kind: felt252, routes: Span<Route>,
) -> Result<ContractAddress, Array<felt252>> {
    match declare("RoutingAdapter")
        .unwrap_syscall()
        .contract_class()
        .deploy(@adapter_args(pool, kind, routes)) {
        Ok((a, _)) => Ok(a),
        Err(e) => Err(e),
    }
}

fn adapter(e: Env, kind: felt252, routes: Span<Route>) -> IRoutingAdapterDispatcher {
    IRoutingAdapterDispatcher {
        contract_address: try_adapter(e.pool.contract_address, kind, routes).unwrap(),
    }
}

fn safe(a: IRoutingAdapterDispatcher) -> IRoutingAdapterSafeDispatcher {
    IRoutingAdapterSafeDispatcher { contract_address: a.contract_address }
}

fn active(routes: Span<Route>) -> (Env, IRoutingAdapterDispatcher) {
    let e = pool();
    let a = adapter(e, R0, routes);
    e.pool.initialize(a.contract_address, a.contract_address, array![].span());
    (e, a)
}

fn at(t: u64) {
    start_cheat_block_timestamp_global(t);
}

// ---------------------------------------------------------------- constructor

#[test]
fn constructor_sets_routes_and_emits() {
    let e = pool();
    let (r1, r2) = (route(), route());
    let mut spy = spy_events();
    let a = adapter(e, R0, array![r1, r2].span());
    assert!(a.get_pool() == e.pool.contract_address && a.get_kind() == R0);
    assert!(a.get_routes() == array![r1, r2]);
    assert!(
        a.get_route(r1.statement) == Option::Some(r1)
            && a.get_route(r2.statement) == Option::Some(r2),
    );
    assert!(a.get_route(addr(0x999)) == Option::None);
    assert!(a.get_route_proposals() == array![]);
    spy.assert_emitted(
        @array![
            (
                a.contract_address,
                Event::RouteSet(RouteSet { statement: r1.statement, route: Option::Some(r1) }),
            ),
            (
                a.contract_address,
                Event::RouteSet(RouteSet { statement: r2.statement, route: Option::Some(r2) }),
            ),
        ],
    );
    // Four routes (MAX_ROUTES).
    let full = adapter(e, R0, array![route(), route(), route(), route()].span());
    assert!(full.get_kind() == R0 && full.get_routes().len() == 4);
}

#[test]
fn constructor_rejects_bad_configuration() {
    let e = pool();
    let p = e.pool.contract_address;
    let r = route();
    assert!(reason(try_adapter(addr(0), R0, array![r].span())) == 'ZERO_ADDRESS');
    // P1 is a verifier kind. Unknown kinds are rejected.
    assert!(try_adapter(p, 'P1', array![r].span()).is_ok());
    assert!(reason(try_adapter(p, 'R1', array![r].span())) == 'ADAPTER_KIND');
    assert!(reason(try_adapter(p, R0, array![].span())) == 'ROUTE_COUNT');
    assert!(
        reason(try_adapter(p, R0, array![route(), route(), route(), route(), route()].span()))
            == 'ROUTE_COUNT',
    );
    assert!(reason(try_adapter(p, R0, array![r, r].span())) == 'DUPLICATE_ROUTE');
    for k in 0..8_u32 {
        let mut b = r;
        match k {
            0 => b.statement = addr(0),
            1 => b.statement_class = 0,
            2 => b.account_tag = 0,
            3 => b.os_program = 0,
            4 => b.proof_version = 0,
            5 => b.proof_variant = 0,
            6 => b.output_version = 0,
            _ => b.max_proof_age = 0,
        }
        assert!(reason(try_adapter(p, R0, array![b].span())) == 'BAD_ROUTE', "field {}", k);
    }
    assert!(try_adapter(p, R0, array![route_at(statement(), E + Q)].span()).is_ok());
    assert!(
        reason(try_adapter(p, R0, array![route_at(statement(), E + Q + 1)].span()))
            == 'PROOF_AGE_BOUND',
    );
    let mut b = r;
    b.statement = p;
    b.statement_class = class_of(p);
    assert!(reason(try_adapter(p, R0, array![b].span())) == 'ROUTE_ADDRESS');
    let mut b = r;
    b.statement_class = r.statement_class + 1;
    assert!(reason(try_adapter(p, R0, array![b].span())) == 'ROUTE_CLASS');
    let mut b = r;
    b.statement = addr(0xdead);
    assert!(reason(try_adapter(p, R0, array![b].span())) == 'ROUTE_CLASS');
}

// ---------------------------------------------------------------- verify

fn facts_for(
    r: Route, tag: felt252, chain: felt252, pool: ContractAddress, binding: felt252, base: u64,
) -> Array<felt252> {
    let message = array![
        r.statement.into(), 0, 5, r.statement_class, tag, chain, pool.into(), binding,
    ];
    array![
        r.proof_version, r.proof_variant, r.os_program, r.output_version, base.into(), 0xb10c, 0,
        1, poseidon_hash_span(message.span()),
    ]
}

#[feature("safe_dispatcher")]
fn verify_with(
    e: Env, a: IRoutingAdapterDispatcher, facts: Span<felt252>, current: u64, binding: felt252,
) -> Result<bool, Array<felt252>> {
    let v = IVerifierSafeDispatcher { contract_address: a.contract_address };
    start_cheat_caller_address(a.contract_address, e.pool.contract_address);
    start_cheat_chain_id(a.contract_address, 'SN_SEPOLIA');
    start_cheat_block_number(a.contract_address, current);
    start_cheat_proof_facts(a.contract_address, facts);
    let r = v.verify(
        array![].span(), array!['SN_SEPOLIA', e.pool.contract_address.into(), binding].span(),
    );
    stop_cheat_caller_address(a.contract_address);
    r
}

#[test]
#[feature("safe_dispatcher")]
fn verify_routes_and_rejects() {
    let e = pool();
    let r = route_at(statement(), 20);
    let a = adapter(e, R0, array![r].span());
    let good = facts_for(r, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    assert!(verify_with(e, a, good.span(), 200, 0xb1d) == Ok(true));
    assert!(verify_with(e, a, good.span(), 210, 0xb1d) == Ok(true));
    assert!(reason(verify_with(e, a, good.span(), 211, 0xb1d)) == 'PROOF_AGE');
    assert!(reason(verify_with(e, a, good.span(), 190, 0xb1d)) == 'PROOF_AGE');

    let mut over = array![];
    for (i, x) in good.span().into_iter().enumerate() {
        over.append(if i == 4 {
            0x10000000000000000
        } else {
            *x
        });
    }
    assert!(reason(verify_with(e, a, over.span(), 200, 0xb1d)) == 'BASE_BLOCK');

    for i in array![0_usize, 1, 2, 3, 8] {
        let mut m = array![];
        for (k, x) in good.span().into_iter().enumerate() {
            m.append(if k == i {
                *x + 1
            } else {
                *x
            });
        }
        assert!(reason(verify_with(e, a, m.span(), 200, 0xb1d)) == 'NO_ROUTE', "fact {}", i);
    }
    assert!(reason(verify_with(e, a, good.span(), 200, 0xb1e)) == 'NO_ROUTE');
    // Old M31 tags must not match.
    let v6 = facts_for(r, 'TMPZR0_PAYMENT_V6', 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    assert!(reason(verify_with(e, a, v6.span(), 200, 0xb1d)) == 'NO_ROUTE');
    let v5 = facts_for(r, 'TMPZR0_PAYMENT_V5', 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    assert!(reason(verify_with(e, a, v5.span(), 200, 0xb1d)) == 'NO_ROUTE');

    let mut two = array![];
    for (k, x) in good.span().into_iter().enumerate() {
        two.append(if k == 7 {
            2
        } else {
            *x
        });
    }
    assert!(reason(verify_with(e, a, two.span(), 200, 0xb1d)) == 'MESSAGE_COUNT');
    assert!(reason(verify_with(e, a, good.span().slice(0, 8), 200, 0xb1d)) == 'PROOF_FACTS_LENGTH');

    let v = IVerifierSafeDispatcher { contract_address: a.contract_address };
    start_cheat_proof_facts(a.contract_address, good.span());
    start_cheat_block_number(a.contract_address, 200);
    start_cheat_chain_id(a.contract_address, 'SN_SEPOLIA');
    let p: felt252 = e.pool.contract_address.into();
    start_cheat_caller_address(a.contract_address, addr(0x999));
    assert!(reason(v.verify(array![].span(), array!['SN_SEPOLIA', p, 0xb1d].span())) == 'ONLY_POOL');
    start_cheat_caller_address(a.contract_address, e.pool.contract_address);
    assert!(
        reason(v.verify(array![1].span(), array!['SN_SEPOLIA', p, 0xb1d].span()))
            == 'PROOF_IN_TX_ONLY',
    );
    assert!(reason(v.verify(array![].span(), array!['SN_SEPOLIA', p].span())) == 'PUBLIC_LENGTH');
    assert!(
        reason(v.verify(array![].span(), array!['SN_MAIN', p, 0xb1d].span())) == 'WRONG_CHAIN',
    );
    assert!(
        reason(v.verify(array![].span(), array!['SN_SEPOLIA', p + 1, 0xb1d].span()))
            == 'WRONG_POOL',
    );
}

#[test]
#[feature("safe_dispatcher")]
fn each_route_has_its_own_age() {
    let e = pool();
    let (short, long) = (route_at(statement(), 10), route_at(statement(), 100));
    let mut other_os = long;
    other_os.os_program = OS + 1;
    let a = adapter(e, R0, array![short, other_os].span());
    let s = facts_for(short, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 150);
    let l = facts_for(other_os, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 150);
    assert!(reason(verify_with(e, a, s.span(), 200, 0xb1d)) == 'PROOF_AGE');
    assert!(verify_with(e, a, l.span(), 200, 0xb1d) == Ok(true));
    let crossed = facts_for(
        Route { os_program: OS + 1, ..short }, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 150,
    );
    assert!(reason(verify_with(e, a, crossed.span(), 200, 0xb1d)) == 'NO_ROUTE');
}

// ---------------------------------------------------------------- route changes

#[test]
#[feature("safe_dispatcher")]
fn activation_gate_and_owner() {
    let e = pool();
    let r = route();
    let a = adapter(e, R0, array![r].span());
    let s = safe(a);
    let new = route();
    assert!(reason(s.propose_route(new.statement, Option::Some(new))) == 'NOT_ACTIVE');
    let init_verifier = deploy("MockVerifier", array![1]);
    e.pool.initialize(init_verifier, init_verifier, array![].span());
    assert!(reason(s.propose_route(new.statement, Option::Some(new))) == 'NOT_ACTIVE');
    e.pool.propose(R0, a.contract_address.into());
    at(NOW + T);
    e.pool.apply(R0);
    a.propose_route(new.statement, Option::Some(new));
    start_cheat_caller_address(a.contract_address, addr(0x5742));
    assert!(reason(s.propose_route(new.statement, Option::None)) == 'NOT_OWNER');
    assert!(reason(s.apply_route(new.statement)) == 'NOT_OWNER');
    assert!(reason(s.cancel_route(new.statement)) == 'NOT_OWNER');
    stop_cheat_caller_address(a.contract_address);
}

#[test]
#[feature("safe_dispatcher")]
fn pool_ownership_governs_routes() {
    let (e, a) = active(array![route()].span());
    let s = safe(a);
    let new_owner = addr(0x0a11ce);
    e.pool.transfer_ownership(new_owner);
    start_cheat_caller_address(e.pool.contract_address, new_owner);
    e.pool.accept_ownership();
    stop_cheat_caller_address(e.pool.contract_address);
    let n = route();
    assert!(reason(s.propose_route(n.statement, Option::Some(n))) == 'NOT_OWNER');
    start_cheat_caller_address(a.contract_address, new_owner);
    a.propose_route(n.statement, Option::Some(n));
    assert!(a.get_route_proposals().len() == 1);
}

#[test]
#[feature("safe_dispatcher")]
fn propose_checks() {
    let r = route();
    let (e, a) = active(array![r].span());
    let s = safe(a);
    let n = route();
    assert!(reason(s.propose_route(addr(0x777), Option::Some(n))) == 'ROUTE_KEY');
    assert!(reason(s.propose_route(r.statement, Option::Some(r))) == 'ROUTE_EXISTS');
    assert!(reason(s.propose_route(n.statement, Option::None)) == 'NOT_A_ROUTE');
    let mut b = n;
    b.account_tag = 0;
    assert!(reason(s.propose_route(n.statement, Option::Some(b))) == 'BAD_ROUTE');
    let mut b = n;
    b.max_proof_age = E + Q + 1;
    assert!(reason(s.propose_route(n.statement, Option::Some(b))) == 'PROOF_AGE_BOUND');
    let mut b = n;
    b.statement_class += 1;
    assert!(reason(s.propose_route(n.statement, Option::Some(b))) == 'ROUTE_CLASS');
    let p = e.pool.contract_address;
    let pool_route = Route { statement: p, statement_class: class_of(p), ..n };
    assert!(reason(s.propose_route(p, Option::Some(pool_route))) == 'ROUTE_ADDRESS');
    let me = a.contract_address;
    let self_route = Route { statement: me, statement_class: class_of(me), ..n };
    assert!(reason(s.propose_route(me, Option::Some(self_route))) == 'ROUTE_ADDRESS');

    let mut spy = spy_events();
    a.propose_route(n.statement, Option::Some(n));
    spy.assert_emitted(
        @array![
            (
                me,
                Event::RouteProposed(
                    RouteProposed { statement: n.statement, route: Option::Some(n), eta: NOW + T },
                ),
            ),
        ],
    );
    assert!(
        a.get_route_proposals()
            == array![RouteProposal { statement: n.statement, route: Option::Some(n), eta: NOW + T }],
    );
    a.propose_route(r.statement, Option::None);
    let props = a.get_route_proposals();
    assert!(
        props.len() == 2
            && *props.at(1)
                == RouteProposal { statement: r.statement, route: Option::None, eta: NOW + T },
    );
}

#[test]
#[feature("safe_dispatcher")]
fn max_routes_at_propose_and_at_apply() {
    let (_e, a) = active(array![route(), route(), route()].span());
    let s = safe(a);
    let (x, y) = (route(), route());
    a.propose_route(x.statement, Option::Some(x));
    a.propose_route(y.statement, Option::Some(y));
    at(NOW + T);
    a.apply_route(x.statement);
    assert!(a.get_routes().len() == 4);
    assert!(reason(s.apply_route(y.statement)) == 'ROUTE_COUNT');
    a.cancel_route(y.statement);
    let z = route();
    assert!(reason(s.propose_route(z.statement, Option::Some(z))) == 'ROUTE_COUNT');
}

#[test]
#[feature("safe_dispatcher")]
fn max_pending_counts_lapsed_proposals() {
    let r = route();
    let (_e, a) = active(array![r].span());
    let s = safe(a);
    let (x, y, z) = (route(), route(), route());
    a.propose_route(x.statement, Option::Some(x));
    a.propose_route(r.statement, Option::None);
    assert!(reason(s.propose_route(y.statement, Option::Some(y))) == 'PENDING_FULL');
    at(NOW + 2 * T + 1);
    assert!(reason(s.apply_route(x.statement)) == 'PROPOSAL_LAPSED');
    assert!(reason(s.propose_route(y.statement, Option::Some(y))) == 'PENDING_FULL');
    assert!(a.get_route_proposals().len() == 2);

    let mut x2 = x;
    x2.max_proof_age = 500;
    let mut spy = spy_events();
    a.propose_route(x.statement, Option::Some(x2));
    spy.assert_emitted(
        @array![
            (
                a.contract_address,
                Event::RouteCancelled(
                    RouteCancelled { statement: x.statement, route: Option::Some(x) },
                ),
            ),
            (
                a.contract_address,
                Event::RouteProposed(
                    RouteProposed {
                        statement: x.statement, route: Option::Some(x2), eta: NOW + 3 * T + 1,
                    },
                ),
            ),
        ],
    );
    assert!(a.get_route_proposals().len() == 2);
    a.cancel_route(r.statement);
    a.propose_route(z.statement, Option::Some(z));
    assert!(a.get_route_proposals().len() == 2);
}

#[test]
#[feature("safe_dispatcher")]
fn apply_window_and_effects() {
    let r = route();
    let (_e, a) = active(array![r].span());
    let s = safe(a);
    let n = route();
    assert!(reason(s.apply_route(n.statement)) == 'NO_PROPOSAL');
    a.propose_route(n.statement, Option::Some(n));
    at(NOW + T - 1);
    assert!(reason(s.apply_route(n.statement)) == 'TIMELOCK');
    at(NOW + T);
    let mut spy = spy_events();
    a.apply_route(n.statement);
    spy.assert_emitted(
        @array![
            (
                a.contract_address,
                Event::RouteSet(RouteSet { statement: n.statement, route: Option::Some(n) }),
            ),
        ],
    );
    assert!(a.get_route(n.statement) == Option::Some(n) && a.get_routes().len() == 2);
    assert!(a.get_route_proposals() == array![]);
    assert!(reason(s.apply_route(n.statement)) == 'NO_PROPOSAL');

    at(NOW + T);
    a.propose_route(r.statement, Option::None);
    at(NOW + 3 * T);
    let mut spy = spy_events();
    a.apply_route(r.statement);
    spy.assert_emitted(
        @array![
            (
                a.contract_address,
                Event::RouteSet(RouteSet { statement: r.statement, route: Option::None }),
            ),
        ],
    );
    assert!(a.get_route(r.statement) == Option::None && a.get_routes() == array![n]);
    assert!(a.get_route_proposals() == array![]);
    assert!(reason(s.apply_route(r.statement)) == 'NO_PROPOSAL');
}

#[test]
#[feature("safe_dispatcher")]
fn same_key_replacement_takes_the_new_value() {
    let r = route();
    let (_e, a) = active(array![r].span());
    let s = safe(a);
    let x = route();
    a.propose_route(x.statement, Option::Some(x));
    let mut x2 = x;
    x2.max_proof_age = 500;
    at(NOW + 10);
    a.propose_route(x.statement, Option::Some(x2));
    assert!(
        a.get_route_proposals()
            == array![
                RouteProposal { statement: x.statement, route: Option::Some(x2), eta: NOW + 10 + T },
            ],
    );
    at(NOW + T);
    assert!(reason(s.apply_route(x.statement)) == 'TIMELOCK');
    at(NOW + 10 + T);
    a.apply_route(x.statement);
    assert!(a.get_route(x.statement) == Option::Some(x2));

    a.propose_route(r.statement, Option::None);
    at(NOW + 20 + T);
    let mut spy = spy_events();
    a.propose_route(r.statement, Option::None);
    spy.assert_emitted(
        @array![
            (
                a.contract_address,
                Event::RouteCancelled(
                    RouteCancelled { statement: r.statement, route: Option::None },
                ),
            ),
            (
                a.contract_address,
                Event::RouteProposed(
                    RouteProposed {
                        statement: r.statement, route: Option::None, eta: NOW + 20 + 2 * T,
                    },
                ),
            ),
        ],
    );
    assert!(
        a.get_route_proposals()
            == array![
                RouteProposal { statement: r.statement, route: Option::None, eta: NOW + 20 + 2 * T },
            ],
    );
    at(NOW + 10 + 2 * T);
    assert!(reason(s.apply_route(r.statement)) == 'TIMELOCK');
    at(NOW + 20 + 2 * T);
    a.apply_route(r.statement);
    assert!(a.get_routes() == array![x2]);
}

#[test]
#[feature("safe_dispatcher")]
fn removed_keys_are_retired() {
    let (r, keep) = (route(), route());
    let (_e, a) = active(array![r, keep].span());
    let s = safe(a);
    a.propose_route(r.statement, Option::None);
    at(NOW + T);
    a.apply_route(r.statement);
    assert!(reason(s.propose_route(r.statement, Option::Some(r))) == 'ROUTE_RETIRED');
    let mut r2 = r;
    r2.max_proof_age = 7;
    assert!(reason(s.propose_route(r.statement, Option::Some(r2))) == 'ROUTE_RETIRED');
    assert!(reason(s.propose_route(r.statement, Option::None)) == 'NOT_A_ROUTE');

    let n = route();
    a.propose_route(n.statement, Option::Some(n));
    a.cancel_route(n.statement);
    a.propose_route(n.statement, Option::Some(n));
    at(NOW + 2 * T);
    a.apply_route(n.statement);
    assert!(a.get_route(n.statement) == Option::Some(n));
}

#[test]
#[feature("safe_dispatcher")]
fn verify_rechecks_the_class() {
    let e = pool();
    let r = route_at(deploy("ReplaceableStatement", array![]), 20);
    let a = adapter(e, R0, array![r].span());
    let good = facts_for(r, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    assert!(verify_with(e, a, good.span(), 200, 0xb1d) == Ok(true));
    let pinned = get_class_hash_at_syscall(r.statement).unwrap_syscall();
    let other = *declare("ReplaceableStatementB").unwrap_syscall().contract_class().class_hash;
    let stmt = IReplaceableDispatcher { contract_address: r.statement };
    stmt.replace(other);
    assert!(reason(verify_with(e, a, good.span(), 200, 0xb1d)) == 'ROUTE_CLASS');
    stmt.replace(pinned);
    assert!(verify_with(e, a, good.span(), 200, 0xb1d) == Ok(true));
}

#[test]
#[feature("safe_dispatcher")]
fn apply_rechecks_the_class() {
    let (_e, a) = active(array![route()].span());
    let n = route_at(deploy("ReplaceableStatement", array![]), 1024);
    a.propose_route(n.statement, Option::Some(n));
    let other = *declare("E2EToken").unwrap_syscall().contract_class().class_hash;
    IReplaceableDispatcher { contract_address: n.statement }.replace(other);
    assert!(class_of(n.statement) == other.into());
    at(NOW + T);
    assert!(reason(safe(a).apply_route(n.statement)) == 'ROUTE_CLASS');
}

#[test]
#[feature("safe_dispatcher")]
fn last_route_cannot_be_removed() {
    let r = route();
    let (_e, a) = active(array![r].span());
    a.propose_route(r.statement, Option::None);
    at(NOW + T);
    assert!(reason(safe(a).apply_route(r.statement)) == 'LAST_ROUTE');
    a.cancel_route(r.statement);
    let fixed = route();
    a.propose_route(fixed.statement, Option::Some(fixed));
    a.propose_route(r.statement, Option::None);
    at(NOW + 2 * T);
    a.apply_route(fixed.statement);
    a.apply_route(r.statement);
    assert!(a.get_routes() == array![fixed]);
}

#[test]
#[feature("safe_dispatcher")]
fn cancel_while_inactive() {
    let (e, a) = active(array![route()].span());
    let s = safe(a);
    let (x, y) = (route(), route());
    a.propose_route(x.statement, Option::Some(x));
    a.propose_route(y.statement, Option::Some(y));
    e.pool.propose(R0, deploy("MockVerifier", array![1]).into());
    at(NOW + T);
    e.pool.apply(R0);
    assert!(reason(s.apply_route(x.statement)) == 'NOT_ACTIVE');
    assert!(reason(s.propose_route(x.statement, Option::None)) == 'NOT_ACTIVE');
    let mut spy = spy_events();
    a.cancel_route(x.statement);
    spy.assert_emitted(
        @array![
            (
                a.contract_address,
                Event::RouteCancelled(
                    RouteCancelled { statement: x.statement, route: Option::Some(x) },
                ),
            ),
        ],
    );
    assert!(
        a.get_route_proposals()
            == array![RouteProposal { statement: y.statement, route: Option::Some(y), eta: NOW + T }],
    );
    assert!(reason(s.cancel_route(x.statement)) == 'NO_PROPOSAL');
}

#[test]
#[feature("safe_dispatcher")]
fn verify_follows_route_changes() {
    let old = route_at(statement(), 20);
    let (e, a) = active(array![old].span());
    let new = route_at(statement(), 20);
    let fnew = facts_for(new, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    let fold = facts_for(old, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    a.propose_route(new.statement, Option::Some(new));
    assert!(reason(verify_with(e, a, fnew.span(), 200, 0xb1d)) == 'NO_ROUTE');
    at(NOW + T);
    assert!(reason(verify_with(e, a, fnew.span(), 200, 0xb1d)) == 'NO_ROUTE');
    a.apply_route(new.statement);
    a.propose_route(old.statement, Option::None);
    assert!(verify_with(e, a, fnew.span(), 200, 0xb1d) == Ok(true));
    assert!(verify_with(e, a, fold.span(), 200, 0xb1d) == Ok(true));
    at(NOW + 2 * T);
    a.apply_route(old.statement);
    assert!(reason(verify_with(e, a, fold.span(), 200, 0xb1d)) == 'NO_ROUTE');
    assert!(verify_with(e, a, fnew.span(), 200, 0xb1d) == Ok(true));
}

#[test]
fn route_serde_order() {
    let r = Route {
        statement: addr(0x5a7e),
        statement_class: 0xc1a5,
        account_tag: TAG_B2S,
        os_program: OS,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 1024,
    };
    let mut out = array![];
    r.serialize(ref out);
    assert!(
        out == array![0x5a7e, 0xc1a5, TAG_B2S, OS, 'PROOF2', 'VIRTUAL_SNOS', 'VIRTUAL_SNOS0', 1024],
    );
    let mut some = array![];
    Option::Some(r).serialize(ref some);
    assert!(*some.at(0) == 0 && some.len() == 9);
    let mut none = array![];
    Option::<Route>::None.serialize(ref none);
    assert!(none == array![1]);
}

#[test]
#[feature("safe_dispatcher")]
fn class_change_bricks_only_its_route() {
    let e = pool();
    let a_route = route_at(deploy("ReplaceableStatement", array![]), 20);
    let b_route = route_at(statement(), 20);
    assert!(a_route.statement_class != b_route.statement_class);
    let a = adapter(e, R0, array![a_route, b_route].span());
    let fa = facts_for(a_route, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    let fb = facts_for(b_route, TAG_B2S, 'SN_SEPOLIA', e.pool.contract_address, 0xb1d, 190);
    assert!(verify_with(e, a, fa.span(), 200, 0xb1d) == Ok(true));
    assert!(verify_with(e, a, fb.span(), 200, 0xb1d) == Ok(true));
    let other = *declare("ReplaceableStatementB").unwrap_syscall().contract_class().class_hash;
    IReplaceableDispatcher { contract_address: a_route.statement }.replace(other);
    assert!(reason(verify_with(e, a, fa.span(), 200, 0xb1d)) == 'ROUTE_CLASS');
    assert!(verify_with(e, a, fb.span(), 200, 0xb1d) == Ok(true));
}

/// Serde layout of `Route`, `Option<Route>`, `Array<Route>`, and `Array<RouteProposal>` for
/// `'TMPZR0_DIRECT_B2S'` (matching the wire encoding expected by clients and indexers).
#[test]
fn routing_vectors_match_serde() {
    let a = Route {
        statement: addr(0x5a7e),
        statement_class: 0xc1a5,
        account_tag: TAG_B2S,
        os_program: OS,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 1024,
    };
    let b = Route {
        statement: addr(0x52828eb2a0d2095a0fa70d514b08a6ae4a2cb1ec38f72d2d843f1bf2a12d70a),
        statement_class: 0x32e05ae1fc0e76252f356e169d2a896b0befea4adca4a8d653c0f107836a882,
        account_tag: TAG_B2S,
        os_program: OS + 1,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 1600,
    };
    let tag_hex: felt252 = 0x544d505a52305f4449524543545f423253;
    assert_eq!(TAG_B2S, tag_hex);

    let mut out = array![];
    a.serialize(ref out);
    assert!(
        out == array![
            0x5a7e, 0xc1a5, tag_hex, OS, 0x50524f4f4632, 0x5649525455414c5f534e4f53,
            0x5649525455414c5f534e4f5330, 0x400,
        ],
    );

    let mut out = array![];
    Option::Some(a).serialize(ref out);
    assert!(
        out == array![
            0x0, 0x5a7e, 0xc1a5, tag_hex, OS, 0x50524f4f4632, 0x5649525455414c5f534e4f53,
            0x5649525455414c5f534e4f5330, 0x400,
        ],
    );

    let mut out = array![];
    Option::<Route>::None.serialize(ref out);
    assert!(out == array![1]);

    let mut out = array![];
    array![a, b].serialize(ref out);
    assert!(
        out == array![
            0x2, 0x5a7e, 0xc1a5, tag_hex, OS, 0x50524f4f4632, 0x5649525455414c5f534e4f53,
            0x5649525455414c5f534e4f5330, 0x400,
            0x52828eb2a0d2095a0fa70d514b08a6ae4a2cb1ec38f72d2d843f1bf2a12d70a,
            0x32e05ae1fc0e76252f356e169d2a896b0befea4adca4a8d653c0f107836a882, tag_hex, OS + 1,
            0x50524f4f4632, 0x5649525455414c5f534e4f53, 0x5649525455414c5f534e4f5330, 0x640,
        ],
    );

    let proposals = array![
        RouteProposal { statement: b.statement, route: Option::Some(b), eta: 1007200 },
        RouteProposal { statement: a.statement, route: Option::None, eta: 1003600 },
    ];
    let mut out = array![];
    proposals.serialize(ref out);
    assert!(
        out == array![
            0x2, 0x52828eb2a0d2095a0fa70d514b08a6ae4a2cb1ec38f72d2d843f1bf2a12d70a, 0x0,
            0x52828eb2a0d2095a0fa70d514b08a6ae4a2cb1ec38f72d2d843f1bf2a12d70a,
            0x32e05ae1fc0e76252f356e169d2a896b0befea4adca4a8d653c0f107836a882, tag_hex, OS + 1,
            0x50524f4f4632, 0x5649525455414c5f534e4f53, 0x5649525455414c5f534e4f5330, 0x640,
            0xf5e60, 0x5a7e, 0x1, 0xf5050,
        ],
    );
}

/// Checks live agreement between `templar_b2s_relation::spend::spend`, `spend::compute_binding`,
/// and `RoutingAdapter::verify` on a shadow-exit spend with every public field active.
#[test]
#[feature("safe_dispatcher")]
fn b2s_binding_and_routing_match_relation() {
    let e = pool();
    let r = route_at(statement(), 20);
    let a = adapter(e, R0, array![r].span());
    let chain: felt252 = 'SN_SEPOLIA';
    let pool_addr = e.pool.contract_address;
    let token: felt252 = 0xabcdef;
    let recipient: felt252 = 0xada;
    let intent: felt252 = 0x123456;
    let ct0 = array![10, 2, 3, 4, 5, 6, 7, 8, 9, 10].span();
    let ct1 = array![20, 2, 3, 4, 5, 6, 7, 8, 9, 10].span();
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
    let in_cm0 = blake::note(
        chain, pool_addr.into(), token, 500, blake::inner(blake::owner(ak0, nk0), rho0),
    );
    let mut root = in_cm0;
    for level in 0..TREE_DEPTH {
        root = node(level, root, zero_digest(level));
    }
    let nf0 = blake::nullifier(nk0, in_cm0, 0);
    let ak1 = blake::auth(sk1);
    let nk1 = blake::nk(sk1);
    let in_cm1 = blake::note(
        chain, pool_addr.into(), token, 0, blake::inner(blake::owner(ak1, nk1), rho1),
    );
    let nf1 = blake::nullifier(nk1, in_cm1, 1);
    let out_cm0 = blake::note(chain, pool_addr.into(), token, 250, blake::inner(recv0, orho0));
    let out_cm1 = blake::note(chain, pool_addr.into(), token, 150, blake::inner(recv1, orho1));
    let identity = blake::identity(ak0, scope);

    let mut data: Array<felt252> = array![
        pool_addr.into(), d0, d1, recipient, 100, intent, 2600, token, 1, 1,
    ];
    blake::append(scope, ref data);
    blake::append(sk0, ref data);
    blake::append(rho0, ref data);
    data.append(500);
    data.append(0);
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    blake::append(sk1, ref data);
    blake::append(rho1, ref data);
    data.append(0);
    data.append(1);
    for level in 0..TREE_DEPTH {
        blake::append(zero_digest(level), ref data);
    }
    blake::append(recv0, ref data);
    blake::append(orho0, ref data);
    data.append(250);
    blake::append(recv1, ref data);
    blake::append(orho1, ref data);
    data.append(150);

    let [rel_chain, rel_pool, rel_binding] = templar_b2s_relation::spend::spend(chain, data.span());
    assert_eq!(rel_chain, chain);
    assert_eq!(rel_pool, pool_addr.into());

    let mut nfs = array![];
    nfs.append_span(digest_to_span(nf0));
    nfs.append_span(digest_to_span(nf1));
    let sp = Spend {
        chain,
        pool: pool_addr,
        asset: token,
        root: digest_to_span(root),
        nullifiers: nfs.span(),
        outputs: array![
            Output { commitment: digest_to_span(out_cm0), ciphertext: ct0 },
            Output { commitment: digest_to_span(out_cm1), ciphertext: ct1 },
        ]
            .span(),
        withdrawal: Withdrawal { recipient: addr(recipient), amount: 100 },
        intent,
        identity: digest_to_span(identity),
        valid_until: 2600,
        binding: rel_binding,
    };
    assert_eq!(compute_binding(@sp), rel_binding);

    let facts = facts_for(r, TAG_B2S, chain, pool_addr, rel_binding, 190);
    assert!(verify_with(e, a, facts.span(), 200, rel_binding) == Ok(true));
}
