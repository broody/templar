//! Native proofs are checked off-chain. snforge supplies transaction facts and account callers.
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    EventSpyAssertionsTrait, spy_events,
    start_cheat_block_timestamp_global, start_cheat_caller_address, start_cheat_chain_id_global,
    start_cheat_proof_facts, stop_cheat_caller_address, test_address,
};
use starknet::ContractAddress;
use templar_b2s_relation::provisional as f1;
use templar_f2::relation as f2;
use crate::agents::{
    AgentSpend, F2, IAgentsDispatcher, IAgentsDispatcherTrait, IAgentsSafeDispatcher,
    IAgentsSafeDispatcherTrait,
};
use crate::digest::{read_u256, to_span};
use crate::pool_v4::PoolV4::{AgentSettled, Event};
use crate::pool_v4::{F1, IPoolV4Dispatcher, IPoolV4DispatcherTrait, IPoolV4SafeDispatcher};
use crate::provisional::{IProvisionalDispatcher, IProvisionalDispatcherTrait, ProvisionalSpend};
use crate::routing_adapter::{
    IRoutingAdapterSafeDispatcher, IRoutingAdapterSafeDispatcherTrait, Route,
};
use crate::spend::{IERC20Dispatcher, IERC20DispatcherTrait};
use crate::spigot::ISpigotDispatcherTrait;
use crate::tree::{ITreeV4Dispatcher, ITreeV4DispatcherTrait};
use super::f1_native::{deploy_at, deposit_native};
use super::spigot::{config, gate};
use super::{E, Env, Q, START, T, W, addr, at_block, deploy, pool_args, reason};

const TIME: u64 = 1789977600;
const EXPIRES: u64 = TIME + 4200;
const CONTROLLER: felt252 = 0xa01;
const AGENT: felt252 = 0xa02;

#[derive(Copy, Drop)]
struct Payment {
    facts: Span<felt252>,
    spend: AgentSpend,
}

#[derive(Copy, Drop)]
struct Fixture {
    e: Env,
    api: IAgentsDispatcher,
    safe: IAgentsSafeDispatcher,
    router: ContractAddress,
    key: felt252,
    id: felt252,
    pay: Payment,
    exit: ProvisionalSpend,
    exit_facts: Span<felt252>,
    initial: felt252,
    stale: Payment,
    last: Payment,
    recover: Payment,
    conflict: Payment,
}

fn facts(ref data: Span<felt252>) -> Span<felt252> {
    let mut out = array!['PROOF2', 'VIRTUAL_SNOS'];
    out.append_span(data.slice(0, 7));
    data = data.slice(7, data.len() - 7);
    out.span()
}

fn payment(ref data: Span<felt252>) -> Payment {
    let facts = facts(ref data);
    Payment { facts, spend: Serde::deserialize(ref data).unwrap() }
}

fn adapter(
    pool: ContractAddress, kind: felt252, os: felt252, ref data: Span<felt252>,
) -> ContractAddress {
    let statement: ContractAddress = Serde::deserialize(ref data).unwrap();
    let statement_class: felt252 = Serde::deserialize(ref data).unwrap();
    if kind == F1 {
        deploy_at("F1Statement", statement, array![]);
    } else {
        deploy_at("F2Statement", statement, array![]);
    }
    let route = Route {
        statement,
        statement_class,
        account_tag: if kind == F1 {
            f1::MESSAGE
        } else {
            f2::MESSAGE
        },
        os_program: os,
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 1024,
    };
    let mut args = array![pool.into(), kind];
    array![route].span().serialize(ref args);
    deploy("RoutingAdapter", args)
}

#[feature("safe_dispatcher")]
fn setup() -> Fixture {
    start_cheat_chain_id_global('SN_SEPOLIA');
    at_block(START);
    start_cheat_block_timestamp_global(TIME);
    let pool = addr(0x456);
    let token = addr(0x789);
    deploy_at("PoolV4", pool, pool_args(test_address(), true, E, Q, W, T));
    deploy_at("E2EToken", token, array![test_address().into(), 1000000, 0]);
    let e = Env {
        pool: IPoolV4Dispatcher { contract_address: pool },
        safe: IPoolV4SafeDispatcher { contract_address: pool },
        tree: ITreeV4Dispatcher { contract_address: pool },
        erc20: IERC20Dispatcher { contract_address: token },
    };
    e.erc20.approve(pool, 1000000);
    let mut data = read_txt(@FileTrait::new("src/tests/test_pool_v4/f2_public.txt")).span();
    let os = *data.at(19);
    let f1_router = adapter(pool, F1, os, ref data);
    let router = adapter(pool, F2, os, ref data);
    let live = IProvisionalDispatcher { contract_address: pool };
    live.initialize_provisional(f1_router, config(e));
    let api = IAgentsDispatcher { contract_address: pool };
    let safe = IAgentsSafeDispatcher { contract_address: pool };
    api.initialize_agents(router);
    let mut contact = read_txt(@FileTrait::new("src/tests/test_pool_v4/f2_contact.txt")).span();
    let recipient: ContractAddress = Serde::deserialize(ref contact).unwrap();
    let expected: felt252 = Serde::deserialize(ref contact).unwrap();
    let receiver = Serde::deserialize(ref contact).unwrap();
    let pk = Serde::deserialize(ref contact).unwrap();
    let record = Serde::deserialize(ref contact).unwrap();
    assert!(contact.is_empty());
    start_cheat_caller_address(pool, recipient);
    e.pool.register(receiver, pk);
    stop_cheat_caller_address(pool);
    assert_eq!(e.pool.get_registry_commitment(recipient), expected);
    e.pool.publish_contact(record);
    assert_eq!(e.pool.get_counts().contacts, 1);
    assert_eq!(reason(safe.initialize_agents(router)), 'F2_FROZEN');
    let routes = IRoutingAdapterSafeDispatcher { contract_address: router };
    assert_eq!(reason(routes.propose_route(addr(9), Option::None)), 'F2_FROZEN');
    let key: felt252 = Serde::deserialize(ref data).unwrap();
    let id: felt252 = Serde::deserialize(ref data).unwrap();
    let initial: felt252 = Serde::deserialize(ref data).unwrap();
    start_cheat_caller_address(pool, addr(CONTROLLER));
    assert_eq!(api.create_agent_grant(key, addr(AGENT), initial, EXPIRES), id);
    stop_cheat_caller_address(pool);
    let serial = deposit_native(e, 350, ref data);
    start_cheat_block_timestamp_global(TIME + 3601);
    start_cheat_caller_address(pool, config(e).reviewer);
    gate(e).resolve_review(serial);
    stop_cheat_caller_address(pool);
    start_cheat_proof_facts(f1_router, facts(ref data));
    let fund: ProvisionalSpend = Serde::deserialize(ref data).unwrap();
    assert_eq!(fund.root, read_u256(e.tree.get_root()));
    live.apply_provisional(fund, array![].span());
    let pay = payment(ref data);
    let stale = payment(ref data);
    let exit_facts = facts(ref data);
    let exit = Serde::deserialize(ref data).unwrap();
    let last = payment(ref data);
    let recover = payment(ref data);
    let conflict = payment(ref data);
    assert!(data.is_empty());
    assert_eq!(pay.spend.root, read_u256(e.tree.get_root()));
    start_cheat_caller_address(pool, addr(AGENT));
    start_cheat_proof_facts(router, pay.facts);
    Fixture { e, api, safe, router, key, id, pay, exit, exit_facts, initial, stale, last, recover, conflict }
}

#[test]
#[feature("safe_dispatcher")]
fn budget_across_notes_and_f1_recipient_exit() {
    let x = setup();
    let pool = x.api.contract_address;
    let mut spy = spy_events();
    x.api.agent_pay(x.pay.spend);
    let p = x.pay.spend;
    spy.assert_emitted(@array![(pool, Event::AgentSettled(AgentSettled {
        id: x.id, recovery: false, nf: p.nf, change: read_u256(p.change.commitment),
        change_position: 5, next_budget: p.next_budget, receipt: p.receipt,
    }))]);
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.pay.spend.next_budget);
    assert!(x.e.pool.get_nullifier_spent(to_span(x.pay.spend.nf)));
    assert_eq!(read_u256(x.e.tree.get_root()), x.exit.root);
    start_cheat_proof_facts(x.router, x.stale.facts);
    assert_ne!(x.stale.spend.nf, x.pay.spend.nf);
    assert_eq!(reason(x.safe.agent_pay(x.stale.spend)), 'NO_ROUTE');
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.pay.spend.next_budget);
    assert_eq!(x.stale.spend.nf, x.last.spend.nf);
    assert!(!x.e.pool.get_nullifier_spent(to_span(x.stale.spend.nf)));
    start_cheat_proof_facts(x.e.pool.get_verifier(F1), x.exit_facts);
    let live = IProvisionalDispatcher { contract_address: pool };
    live.apply_provisional(x.exit, array![].span());
    assert_eq!(x.e.erc20.balance_of(addr(67)), 60);
    assert_eq!(x.e.pool.get_held(0x789), 290);
    start_cheat_proof_facts(x.router, x.last.facts);
    x.api.agent_pay(x.last.spend);
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.last.spend.next_budget);
    start_cheat_caller_address(pool, addr(CONTROLLER));
    start_cheat_proof_facts(x.router, x.conflict.facts);
    assert_eq!(x.conflict.spend.nf, x.last.spend.nf);
    assert_eq!(reason(x.safe.recover_grant(x.conflict.spend)), 'NULLIFIER_USED');
    start_cheat_proof_facts(x.router, x.recover.facts);
    x.api.recover_grant(x.recover.spend);
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.last.spend.next_budget);
    assert_eq!(x.e.tree.get_leaf_count(), 13);
}

#[test]
#[feature("safe_dispatcher")]
fn revoke_after_proving_and_recover_change() {
    let x = setup();
    let pool = x.api.contract_address;
    x.api.agent_pay(x.pay.spend);
    start_cheat_proof_facts(x.router, x.last.facts);
    assert_eq!(reason(x.safe.revoke_agent_grant(x.id)), 'F2_CONTROLLER');
    start_cheat_caller_address(pool, addr(CONTROLLER));
    x.api.revoke_agent_grant(x.id);
    assert_eq!(reason(x.safe.create_agent_grant(x.key, addr(AGENT), x.initial, EXPIRES)), 'F2_EXISTS');
    start_cheat_caller_address(pool, addr(AGENT));
    assert_eq!(reason(x.safe.agent_pay(x.last.spend)), 'F2_REVOKED');
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.pay.spend.next_budget);
    assert_eq!(x.e.tree.get_leaf_count(), 6);
    assert!(!x.e.pool.get_nullifier_spent(to_span(x.last.spend.nf)));
    start_cheat_proof_facts(x.router, x.recover.facts);
    assert_eq!(reason(x.safe.recover_grant(x.recover.spend)), 'F2_CONTROLLER');
    start_cheat_caller_address(pool, addr(CONTROLLER));
    x.api.recover_grant(x.recover.spend);
    assert!(x.api.get_agent_grant(x.id).revoked);
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.pay.spend.next_budget);
    assert_eq!(x.e.tree.get_leaf_count(), 8);
}

#[test]
#[feature("safe_dispatcher")]
fn exclusive_expiry() {
    let x = setup();
    x.api.agent_pay(x.pay.spend);
    start_cheat_proof_facts(x.router, x.last.facts);
    start_cheat_block_timestamp_global(EXPIRES);
    assert_eq!(reason(x.safe.agent_pay(x.last.spend)), 'F2_EXPIRED');
    start_cheat_caller_address(x.api.contract_address, addr(CONTROLLER));
    start_cheat_proof_facts(x.router, x.conflict.facts);
    x.api.recover_grant(x.conflict.spend);
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.pay.spend.next_budget);
}

#[test]
#[feature("safe_dispatcher")]
fn bound_caller_mode_grant_budget_and_receipt() {
    let x = setup();
    let pool = x.api.contract_address;
    let pay = x.pay.spend;
    start_cheat_caller_address(pool, addr(CONTROLLER));
    assert_eq!(reason(x.safe.agent_pay(pay)), 'F2_AGENT');
    assert_eq!(reason(x.safe.recover_grant(pay)), 'F2_RECOVERY');
    assert_eq!(reason(x.safe.recover_grant(AgentSpend { next_budget: 0, ..pay })), 'NO_ROUTE');
    assert_eq!(reason(x.safe.create_agent_grant(x.key, addr(AGENT), 0, EXPIRES)), 'F2_TERMS');
    let other = x.api.create_agent_grant(x.key, addr(AGENT), x.initial + 1, EXPIRES);
    start_cheat_caller_address(pool, addr(AGENT));
    assert_eq!(reason(x.safe.agent_pay(AgentSpend { grant: other, ..pay })), 'NO_ROUTE');
    let changed = AgentSpend { next_budget: pay.next_budget + 1, ..pay };
    assert_eq!(reason(x.safe.agent_pay(changed)), 'NO_ROUTE');
    let forged = AgentSpend { receipt: pay.receipt + 1, ..pay };
    assert_eq!(reason(x.safe.agent_pay(forged)), 'NO_ROUTE');
    assert_eq!(reason(x.safe.agent_pay(AgentSpend { next_budget: 0, ..pay })), 'F2_BUDGET');
    assert_eq!(reason(x.safe.agent_pay(AgentSpend { next_budget: x.initial, ..pay })), 'F2_UNCHANGED');
    assert_eq!(reason(x.safe.agent_pay(AgentSpend { change: pay.payment, ..pay })), 'NO_ROUTE');
    let mut changed = pay;
    changed.payment.ciphertext = pay.change.ciphertext;
    assert_eq!(reason(x.safe.agent_pay(changed)), 'NO_ROUTE');
    start_cheat_proof_facts(x.router, x.exit_facts);
    assert_eq!(reason(x.safe.agent_pay(pay)), 'NO_ROUTE');
    start_cheat_proof_facts(x.router, x.pay.facts);
    assert_eq!(reason(x.safe.agent_pay(AgentSpend { valid_until: 2400, ..pay })), 'NO_ROUTE');
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.initial);
    assert_eq!(x.api.get_agent_grant(other).budget, x.initial + 1);
    assert_eq!(x.e.tree.get_leaf_count(), 4);
    x.api.agent_pay(pay);
}

#[test]
fn wallet_and_lean_vectors() {
    start_cheat_chain_id_global('SN_SEPOLIA');
    let statement = deploy("F2Statement", array![]);
    start_cheat_caller_address(statement, addr(0));
    let mut rows = read_txt(@FileTrait::new("src/tests/test_pool_v4/f2_private.txt")).span();
    let mut accepted = 0;
    let mut rejected = 0;
    while !rows.is_empty() {
        let binding: felt252 = Serde::deserialize(ref rows).unwrap();
        let data: Span<felt252> = Serde::deserialize(ref rows).unwrap();
        let mut cd = array![];
        data.serialize(ref cd);
        let result = starknet::syscalls::call_contract_syscall(
            statement, selector!("__execute__"), cd.span(),
        );
        if binding == 0 {
            assert!(result.is_err(), "accepted malformed row {}", rejected);
            rejected += 1;
        } else {
            assert!(result.is_ok());
            let (pool, actual) = f2::spend('SN_SEPOLIA', data);
            assert_eq!(pool, 0x456);
            assert_eq!(binding, actual);
            accepted += 1;
        }
    }
    assert_eq!(accepted, 5);
    assert_eq!(rejected, 95);
}

#[test]
#[feature("safe_dispatcher")]
fn competing_proofs_in_reverse_order() {
    let x = setup();
    start_cheat_proof_facts(x.router, x.stale.facts);
    x.api.agent_pay(x.stale.spend);
    start_cheat_proof_facts(x.router, x.pay.facts);
    assert_eq!(reason(x.safe.agent_pay(x.pay.spend)), 'NO_ROUTE');
    assert!(!x.e.pool.get_nullifier_spent(to_span(x.pay.spend.nf)));
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.stale.spend.next_budget);
    assert_eq!(x.e.tree.get_leaf_count(), 6);
}
