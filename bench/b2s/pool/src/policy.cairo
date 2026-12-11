//! Pool-side P1 statement, binding and controller authorization.
use core::poseidon::poseidon_hash_span;
use starknet::syscalls::{call_contract_syscall, get_class_hash_at_syscall};
use starknet::{ContractAddress, SyscallResultTrait};
use crate::digest::read_u256;
use crate::spend::Withdrawal;

pub const FIXED: u8 = 1;
pub const MAX_POLICY_DATA: u32 = 256;
pub const POLICY_OK: felt252 = 'TEMPLAR_POLICY_OK';
pub const AUTH_TAG: u32 = 0;
pub const AUTH_CHAIN: u32 = 1;
pub const AUTH_POOL: u32 = 2;
pub const AUTH_POLICY_ID: u32 = 4;
pub const AUTH_HANDLE: u32 = 5;
pub const AUTH_INDEX: u32 = 6;
pub const AUTH_KIND: u32 = 7;
pub const AUTH_LEN: u32 = 16;

#[derive(Copy, Drop, Serde)]
pub struct PolicySpend {
    pub chain: felt252,
    pub pool: ContractAddress,
    pub token: felt252,
    pub root: Span<felt252>,
    pub nullifier: Span<felt252>,
    pub commitments: Span<felt252>,
    pub delivery0: felt252,
    pub delivery1: felt252,
    pub withdrawal: Withdrawal,
    pub controller: ContractAddress,
    pub controller_class: felt252,
    pub handle: felt252,
    pub policy_id: Span<felt252>,
    pub deadline: u64,
    pub not_before: u64,
    pub index: u8,
    pub kind: u8,
    pub x: u128,
    pub data: felt252,
    pub binding: felt252,
}

#[starknet::interface]
pub trait ITemplarPolicyController<T> {
    fn templar_apply_policy(ref self: T, authorization: Span<felt252>, data: Span<felt252>) -> felt252;
}

pub fn key(d: u256) -> felt252 {
    poseidon_hash_span(array![d.low.into(), d.high.into()].span())
}

pub fn key_or_zero(d: u256) -> felt252 {
    if d == 0 { 0 } else { key(d) }
}

pub fn policy_binding(s: @PolicySpend) -> felt252 {
    assert(s.root.len() == 2 && s.nullifier.len() == 2 && s.policy_id.len() == 2, 'DIGEST_LENGTH');
    assert(s.commitments.len() == 4, 'COMMITMENT_LENGTH');
    let _ = read_u256(*s.root);
    let _ = read_u256(*s.nullifier);
    let _ = read_u256(*s.policy_id);
    let _ = read_u256(s.commitments.slice(0, 2));
    let _ = read_u256(s.commitments.slice(2, 2));
    let w = *s.withdrawal;
    let mut b = array!['TMP1_BIND_B2S', *s.chain, (*s.pool).into(), *s.token];
    b.append_span(*s.root); b.append_span(*s.nullifier); b.append_span(*s.commitments);
    b.append(*s.delivery0); b.append(*s.delivery1); b.append(w.recipient.into()); b.append(w.amount.into());
    b.append((*s.controller).into()); b.append(*s.controller_class); b.append(*s.handle);
    b.append_span(*s.policy_id);
    b.append((*s.deadline).into()); b.append((*s.not_before).into()); b.append((*s.index).into());
    b.append((*s.kind).into()); b.append((*s.x).into()); b.append(*s.data);
    poseidon_hash_span(b.span())
}

pub fn authorization(s: @PolicySpend) -> Array<felt252> {
    let w = *s.withdrawal;
    let cms = *s.commitments;
    array![
        'TEMPLAR_POLICY_V1', *s.chain, (*s.pool).into(), *s.token, key(read_u256(*s.policy_id)), *s.handle,
        (*s.index).into(), (*s.kind).into(), (*s.x).into(), key(read_u256(*s.nullifier)), (*s.not_before).into(),
        (*s.deadline).into(), key_or_zero(read_u256(cms.slice(0, 2))), key_or_zero(read_u256(cms.slice(2, 2))),
        w.recipient.into(), w.amount.into(),
    ]
}

pub fn call_controller(s: @PolicySpend, this: ContractAddress, data: Span<felt252>) {
    let controller = *s.controller;
    assert(controller.into() != 0 && controller != this, 'POLICY_CONTROLLER');
    let class = get_class_hash_at_syscall(controller).unwrap_syscall();
    assert(class.into() != 0 && class.into() == *s.controller_class, 'CONTROLLER_CLASS');
    let mut calldata = array![];
    authorization(s).span().serialize(ref calldata);
    data.serialize(ref calldata);
    let ret = call_contract_syscall(controller, selector!("templar_apply_policy"), calldata.span()).unwrap_syscall();
    assert(ret.len() == 1 && *ret.at(0) == POLICY_OK, 'CONTROLLER_RETURN');
}
