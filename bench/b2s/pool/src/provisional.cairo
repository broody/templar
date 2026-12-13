//! Pool-facing API for F1. Origins are private inputs to the statement.
use starknet::ContractAddress;
use crate::spend::{Output, Withdrawal};

#[derive(Copy, Drop, Serde)]
pub struct ProvisionalSpend {
    pub root: u256,
    pub decisions: u256,
    pub through: u64,
    pub valid_until: u64,
    pub nf0: u256,
    pub nf1: u256,
    pub outputs: Span<Output>,
    pub withdrawal: Withdrawal,
}

#[starknet::interface]
pub trait IProvisional<TState> {
    fn initialize_provisional(
        ref self: TState, verifier: ContractAddress, config: crate::spigot::GateConfig,
    );
    fn flag_review(ref self: TState, serial: u64);
    fn get_decision_node(self: @TState, level: u32, index: u32) -> u256;
    fn apply_provisional(ref self: TState, spend: ProvisionalSpend, proof: Span<felt252>);
}
