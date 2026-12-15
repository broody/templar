//! Experimental public pool interface. Only agent_pay belongs on the agent allowlist.
use starknet::ContractAddress;
use crate::spend::Output;

pub const F2: felt252 = 'F2';

#[derive(Copy, Drop, Serde, starknet::Store)]
pub struct AgentGrant {
    pub controller: ContractAddress,
    pub key_id: felt252,
    pub agent: ContractAddress,
    pub budget: felt252,
    pub expires: u64,
    pub revoked: bool,
}

#[derive(Copy, Drop, Serde)]
pub struct AgentSpend {
    pub grant: felt252,
    pub valid_until: u64,
    pub next_budget: felt252,
    pub receipt: felt252,
    pub root: u256,
    pub nf: u256,
    pub payment: Output,
    pub change: Output,
}

#[starknet::interface]
pub trait IAgents<TState> {
    fn initialize_agents(ref self: TState, verifier: ContractAddress);
    fn create_agent_grant(
        ref self: TState, key_id: felt252, agent: ContractAddress, budget: felt252, expires: u64,
    ) -> felt252;
    fn get_agent_grant(self: @TState, id: felt252) -> AgentGrant;
    fn revoke_agent_grant(ref self: TState, id: felt252);
    fn agent_pay(ref self: TState, spend: AgentSpend);
    fn recover_grant(ref self: TState, spend: AgentSpend);
}
