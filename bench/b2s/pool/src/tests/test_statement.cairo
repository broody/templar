//! Tests for the real `R0Statement` account contract, its message format, its caller-0 guard,
//! its `PROVE_ONLY` validation rules, and its integration with `RoutingAdapter`.
use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, MessageToL1SpyTrait, declare, spy_messages_to_l1,
    start_cheat_block_number_global, start_cheat_caller_address, start_cheat_chain_id_global,
    start_cheat_max_fee_global, start_cheat_proof_facts, start_cheat_resource_bounds_global,
    start_cheat_tip_global, start_cheat_transaction_version_global, test_address,
};
use starknet::syscalls::call_contract_syscall;
use starknet::{ContractAddress, ResourcesBounds, SyscallResultTrait};
use crate::pool_v4::R0;
use crate::routing_adapter::Route;
use crate::spend::{IVerifierDispatcher, IVerifierDispatcherTrait};
use super::statement_vectors::{
    BINDING_SHADOW, BINDING_TRANSFER, CHAIN, POOL_SHADOW, POOL_TRANSFER, bad_conservation_calldata,
    shadow_calldata, transfer_calldata,
};

const OS_PROGRAM: felt252 = 0x53f6c9fcfd31d27279ff7d7e422b44623550a732b59fe193354a7316a96daa1;
const BASE_BLOCK: u64 = 1000;
const LAND_BLOCK: u64 = 1020;

fn deploy_statement() -> (ContractAddress, felt252) {
    let class = declare("R0Statement").unwrap_syscall().contract_class();
    let (addr, _) = class.deploy(@array![]).unwrap_syscall();
    (addr, (*class.class_hash).into())
}

fn deploy_router(pool: felt252, statement: ContractAddress, class: felt252) -> ContractAddress {
    let pool_addr: ContractAddress = pool.try_into().unwrap();
    declare("PoolV4")
        .unwrap_syscall()
        .contract_class()
        .deploy_at(@array![test_address().into(), 0, 1500, 100, 4096, 86400], pool_addr)
        .unwrap_syscall();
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
    let mut args = array![pool, R0];
    array![route].span().serialize(ref args);
    let (router, _) = declare("RoutingAdapter")
        .unwrap_syscall()
        .contract_class()
        .deploy(@args)
        .unwrap_syscall();
    router
}

fn call_span(
    to: ContractAddress, selector: felt252, data: Array<felt252>,
) -> Result<Span<felt252>, Array<felt252>> {
    let mut cd = array![];
    data.span().serialize(ref cd);
    call_contract_syscall(to, selector, cd.span())
}

/// Message hash preimage expected by `RoutingAdapter` for a route pinned to `(statement, class)`.
fn adapter_message_hash(
    statement: ContractAddress, class: felt252, pool: felt252, binding: felt252,
) -> felt252 {
    poseidon_hash_span(
        array![statement.into(), 0, 5, class, 'TMPZR0_DIRECT_B2S', CHAIN, pool, binding].span(),
    )
}

/// Poseidon hash over `(from, to, payload.len(), payload...)`, matching Starknet OS proof facts.
fn emitted_message_hash(from: ContractAddress, to: felt252, payload: Span<felt252>) -> felt252 {
    let mut preimage = array![from.into(), to, payload.len().into()];
    preimage.append_span(payload);
    poseidon_hash_span(preimage.span())
}

fn proof_facts_for(message_hash: felt252) -> Span<felt252> {
    array![
        'PROOF2', 'VIRTUAL_SNOS', OS_PROGRAM, 'VIRTUAL_SNOS0', BASE_BLOCK.into(), 0xb10c, 0, 1,
        message_hash,
    ]
        .span()
}

fn zero_price_bounds() -> Span<ResourcesBounds> {
    array![
        ResourcesBounds { resource: 'L1_GAS', max_amount: 10, max_price_per_unit: 0 },
        ResourcesBounds { resource: 'L2_GAS', max_amount: 10, max_price_per_unit: 0 },
        ResourcesBounds { resource: 'L1_DATA', max_amount: 10, max_price_per_unit: 0 },
    ]
        .span()
}

fn set_honest_v3_tx() {
    start_cheat_transaction_version_global(3);
    start_cheat_max_fee_global(0);
    start_cheat_tip_global(0);
    start_cheat_resource_bounds_global(zero_price_bounds());
}

#[test]
fn statement_emits_expected_message_for_transfer_and_shadow() {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(LAND_BLOCK);
    let (statement, class) = deploy_statement();
    let zero: ContractAddress = 0.try_into().unwrap();
    start_cheat_caller_address(statement, zero);

    let mut spy = spy_messages_to_l1();
    call_span(statement, selector!("__execute__"), transfer_calldata()).unwrap_syscall();
    call_span(statement, selector!("__execute__"), shadow_calldata()).unwrap_syscall();

    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 2);

    let expected = [(POOL_TRANSFER, BINDING_TRANSFER), (POOL_SHADOW, BINDING_SHADOW)].span();
    for i in 0..2_usize {
        let (from, msg) = messages.at(i);
        assert!(*from == statement);
        let to: felt252 = (*msg.to_address).into();
        assert_eq!(to, 0);
        let (pool, binding) = *expected.at(i);
        assert!(
            msg.payload.span() == array![class, 'TMPZR0_DIRECT_B2S', CHAIN, pool, binding].span(),
        );
        let hash = emitted_message_hash(*from, to, msg.payload.span());
        assert_eq!(hash, adapter_message_hash(statement, class, pool, binding));

        // Confirm a live RoutingAdapter pinned to this statement accepts the emitted message hash.
        let router = deploy_router(pool, statement, class);
        let pool_addr: ContractAddress = pool.try_into().unwrap();
        start_cheat_caller_address(router, pool_addr);
        start_cheat_proof_facts(router, proof_facts_for(hash));
        assert!(
            IVerifierDispatcher { contract_address: router }
                .verify(array![].span(), array![CHAIN, pool, binding].span()),
        );
    }
}

#[test]
fn statement_refuses_nonzero_caller() {
    start_cheat_chain_id_global(CHAIN);
    let (statement, _) = deploy_statement();
    let mut spy = spy_messages_to_l1();

    let err = call_span(statement, selector!("__execute__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'OS_ONLY');
    assert_eq!(spy.get_messages().messages.len(), 0);
}

#[test]
fn statement_refuses_invalid_spend_without_message() {
    start_cheat_chain_id_global(CHAIN);
    let (statement, _) = deploy_statement();
    let zero: ContractAddress = 0.try_into().unwrap();
    start_cheat_caller_address(statement, zero);
    let mut spy = spy_messages_to_l1();

    let err = call_span(statement, selector!("__execute__"), bad_conservation_calldata())
        .unwrap_err();
    assert_eq!(*err.at(0), 'conservation');
    assert_eq!(spy.get_messages().messages.len(), 0);

    // Notes commit to the transaction chain id, so running a Sepolia spend on mainnet fails.
    start_cheat_chain_id_global('SN_MAIN');
    let err = call_span(statement, selector!("__execute__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'roots differ');
    assert_eq!(spy.get_messages().messages.len(), 0);
}

#[test]
fn library_call_account_cannot_spoof_statement_route() {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(LAND_BLOCK);
    let (statement, class) = deploy_statement();
    let attacker_class_obj = declare("LibraryCallAccount").unwrap_syscall().contract_class();
    let (attacker, _) = attacker_class_obj.deploy(@array![class]).unwrap_syscall();
    let attacker_class: felt252 = (*attacker_class_obj.class_hash).into();
    let zero: ContractAddress = 0.try_into().unwrap();
    start_cheat_caller_address(attacker, zero);

    let mut spy = spy_messages_to_l1();
    call_span(attacker, selector!("__execute__"), transfer_calldata()).unwrap_syscall();
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);

    let (from, msg) = messages.at(0);
    assert!(*from == attacker);
    assert!(*from != statement);
    assert_eq!(*msg.payload.at(0), attacker_class);
    assert!(*msg.payload.at(0) != class);

    let attacker_hash = emitted_message_hash(*from, (*msg.to_address).into(), msg.payload.span());
    assert!(
        attacker_hash != adapter_message_hash(statement, class, POOL_TRANSFER, BINDING_TRANSFER),
    );

    // A live RoutingAdapter pinned to R0Statement rejects the attacker's emitted message hash.
    let router = deploy_router(POOL_TRANSFER, statement, class);
    let pool_addr: ContractAddress = POOL_TRANSFER.try_into().unwrap();
    start_cheat_caller_address(router, pool_addr);
    start_cheat_proof_facts(router, proof_facts_for(attacker_hash));
    let mut verify_cd = array![];
    ArrayTrait::<felt252>::new().span().serialize(ref verify_cd);
    array![CHAIN, POOL_TRANSFER, BINDING_TRANSFER].span().serialize(ref verify_cd);
    let err = call_contract_syscall(router, selector!("verify"), verify_cd.span()).unwrap_err();
    assert_eq!(*err.at(0), 'NO_ROUTE');

    // A bad spend through the library call still panics inside the relation.
    let err = call_span(attacker, selector!("__execute__"), bad_conservation_calldata())
        .unwrap_err();
    assert_eq!(*err.at(0), 'conservation');
}

#[test]
fn validate_accepts_honest_v3_context() {
    let (statement, _) = deploy_statement();
    set_honest_v3_tx();
    let res = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_syscall();
    assert_eq!(*res.at(0), 'VALID');
}

#[test]
fn validate_refuses_nonzero_tip() {
    let (statement, _) = deploy_statement();
    set_honest_v3_tx();
    start_cheat_tip_global(1);
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');
}

#[test]
fn validate_refuses_nonzero_resource_prices() {
    let (statement, _) = deploy_statement();
    set_honest_v3_tx();

    // Nonzero L1_GAS price.
    start_cheat_resource_bounds_global(
        array![
            ResourcesBounds { resource: 'L1_GAS', max_amount: 10, max_price_per_unit: 1 },
            ResourcesBounds { resource: 'L2_GAS', max_amount: 10, max_price_per_unit: 0 },
            ResourcesBounds { resource: 'L1_DATA', max_amount: 10, max_price_per_unit: 0 },
        ]
            .span(),
    );
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');

    // Nonzero L2_GAS price.
    start_cheat_resource_bounds_global(
        array![
            ResourcesBounds { resource: 'L1_GAS', max_amount: 10, max_price_per_unit: 0 },
            ResourcesBounds { resource: 'L2_GAS', max_amount: 10, max_price_per_unit: 1 },
            ResourcesBounds { resource: 'L1_DATA', max_amount: 10, max_price_per_unit: 0 },
        ]
            .span(),
    );
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');

    // Nonzero L1_DATA price.
    start_cheat_resource_bounds_global(
        array![
            ResourcesBounds { resource: 'L1_GAS', max_amount: 10, max_price_per_unit: 0 },
            ResourcesBounds { resource: 'L2_GAS', max_amount: 10, max_price_per_unit: 0 },
            ResourcesBounds { resource: 'L1_DATA', max_amount: 10, max_price_per_unit: 1 },
        ]
            .span(),
    );
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');
}

#[test]
fn validate_refuses_version_1() {
    let (statement, _) = deploy_statement();
    set_honest_v3_tx();
    start_cheat_transaction_version_global(1);

    // Version 1 with zero max_fee and zero-price bounds still fails the version check.
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');

    // Version 1 with zero max_fee and empty resource bounds also fails the version check.
    start_cheat_resource_bounds_global(array![].span());
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');
}

#[test]
fn validate_refuses_nonzero_max_fee() {
    let (statement, _) = deploy_statement();
    set_honest_v3_tx();

    // Version 3 with nonzero max_fee fails the max_fee check even when tip and prices are zero.
    start_cheat_max_fee_global(1);
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');

    start_cheat_max_fee_global(1000000000000000000);
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');
}

#[test]
fn validate_refuses_version_1_with_nonzero_max_fee() {
    let (statement, _) = deploy_statement();
    start_cheat_transaction_version_global(1);
    start_cheat_max_fee_global(1000000000000000000);
    start_cheat_tip_global(0);
    start_cheat_resource_bounds_global(array![].span());
    let err = call_span(statement, selector!("__validate__"), transfer_calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'PROVE_ONLY');
}
