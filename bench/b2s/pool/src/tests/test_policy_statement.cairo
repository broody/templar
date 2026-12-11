//! Admission and message tests for the P1 virtual-execution account.
use core::poseidon::poseidon_hash_span;
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, MessageToL1SpyTrait, declare, spy_messages_to_l1,
    start_cheat_caller_address, start_cheat_chain_id_global, start_cheat_max_fee_global,
    start_cheat_resource_bounds_global, start_cheat_tip_global, start_cheat_transaction_version_global,
};
use starknet::syscalls::call_contract_syscall;
use starknet::{ContractAddress, ResourcesBounds, SyscallResultTrait};
use super::policy_statement_vectors::{CHAIN, POOL, BINDING, calldata};

fn deploy() -> (ContractAddress, felt252) {
    let class = declare("P1Statement").unwrap_syscall().contract_class();
    let (addr, _) = class.deploy(@array![]).unwrap_syscall();
    (addr, (*class.class_hash).into())
}

fn call_span(to: ContractAddress, selector: felt252, data: Array<felt252>) -> Result<Span<felt252>, Array<felt252>> {
    let mut cd = array![];
    data.span().serialize(ref cd);
    call_contract_syscall(to, selector, cd.span())
}

fn honest() {
    start_cheat_transaction_version_global(3);
    start_cheat_max_fee_global(0);
    start_cheat_tip_global(0);
    start_cheat_resource_bounds_global(array![
        ResourcesBounds { resource: 'L1_GAS', max_amount: 10, max_price_per_unit: 0 },
        ResourcesBounds { resource: 'L2_GAS', max_amount: 10, max_price_per_unit: 0 },
        ResourcesBounds { resource: 'L1_DATA', max_amount: 10, max_price_per_unit: 0 },
    ].span());
}

#[test]
fn one_message_with_p1_tag_and_binding() {
    start_cheat_chain_id_global(CHAIN);
    let (account, class) = deploy();
    let zero: ContractAddress = 0.try_into().unwrap();
    start_cheat_caller_address(account, zero);
    let mut spy = spy_messages_to_l1();
    call_span(account, selector!("__execute__"), calldata()).unwrap_syscall();
    let messages = spy.get_messages().messages;
    assert_eq!(messages.len(), 1);
    let (from, msg) = messages.at(0);
    assert!(*from == account);
    assert_eq!((*msg.to_address).into(), 0);
    assert!(msg.payload.span() == array![class, 'TMPZP1_DIRECT_B2S', CHAIN, POOL, BINDING].span());
    let p1 = poseidon_hash_span(array![account.into(), 0, 5, class, 'TMPZP1_DIRECT_B2S', CHAIN, POOL, BINDING].span());
    let r0 = poseidon_hash_span(array![account.into(), 0, 5, class, 'TMPZR0_DIRECT_B2S', CHAIN, POOL, BINDING].span());
    assert!(p1 != r0);
}

#[test]
fn execute_rejects_non_os_caller() {
    let (account, _) = deploy();
    let mut spy = spy_messages_to_l1();
    let err = call_span(account, selector!("__execute__"), calldata()).unwrap_err();
    assert_eq!(*err.at(0), 'OS_ONLY');
    assert_eq!(spy.get_messages().messages.len(), 0);
}

#[test]
fn validate_accepts_only_prove_context() {
    let (account, _) = deploy();
    honest();
    assert_eq!(*call_span(account, selector!("__validate__"), calldata()).unwrap_syscall().at(0), 'VALID');
    start_cheat_transaction_version_global(1);
    assert_eq!(*call_span(account, selector!("__validate__"), calldata()).unwrap_err().at(0), 'PROVE_ONLY');
    honest();
    start_cheat_max_fee_global(1);
    assert_eq!(*call_span(account, selector!("__validate__"), calldata()).unwrap_err().at(0), 'PROVE_ONLY');
    honest();
    start_cheat_tip_global(1);
    assert_eq!(*call_span(account, selector!("__validate__"), calldata()).unwrap_err().at(0), 'PROVE_ONLY');
    honest();
    start_cheat_resource_bounds_global(array![
        ResourcesBounds { resource: 'L1_GAS', max_amount: 1, max_price_per_unit: 1 },
    ].span());
    assert_eq!(*call_span(account, selector!("__validate__"), calldata()).unwrap_err().at(0), 'PROVE_ONLY');
}
