//! Templar's R0 statement account over Blake2s notes.
//!
//! This account runs only under virtual execution. Validation requires transaction version 3,
//! zero max fee, zero tip, and zero resource prices so it can never pay for a real transaction.
//! Execution enforces the caller-0 guard, runs the Blake2s R0 relation against the transaction's
//! chain id, and emits one L2-to-L1 message
//! `[class_hash, 'TMPZR0_DIRECT_B2S', chain, pool, binding]` to the proof facts.
use starknet::SyscallResultTrait;
use starknet::syscalls::get_execution_info_v3_syscall;

pub const MESSAGE_TAG: felt252 = 'TMPZR0_DIRECT_B2S';

/// Rejects any transaction that is not version 3 or carries a nonzero fee, tip, or resource price.
fn prove_only() {
    let info = get_execution_info_v3_syscall().unwrap_syscall();
    assert(info.tx_info.version == 3, 'PROVE_ONLY');
    assert(info.tx_info.max_fee == 0, 'PROVE_ONLY');
    assert(info.tx_info.tip == 0, 'PROVE_ONLY');
    for bound in info.tx_info.resource_bounds {
        assert(*bound.max_price_per_unit == 0, 'PROVE_ONLY');
    }
}

#[starknet::contract(account)]
pub mod R0Statement {
    use starknet::syscalls::{
        get_class_hash_at_syscall, get_execution_info_v3_syscall, send_message_to_l1_syscall,
    };
    use starknet::{SyscallResultTrait, get_caller_address, get_contract_address};
    use templar_b2s_relation::spend::spend;
    use super::MESSAGE_TAG;

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn __validate__(self: @ContractState, data: Span<felt252>) -> felt252 {
        super::prove_only();
        'VALID'
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, data: Span<felt252>) {
        assert(get_caller_address().into() == 0, 'OS_ONLY');
        let chain = get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id;
        let [_, pool, binding] = spend(chain, data);
        let class_hash = get_class_hash_at_syscall(get_contract_address()).unwrap_syscall();
        send_message_to_l1_syscall(
            0, array![class_hash.into(), MESSAGE_TAG, chain, pool, binding].span(),
        )
            .unwrap_syscall();
    }
}

/// Virtual-execution account for the P1 policy relation.
#[starknet::contract(account)]
pub mod P1Statement {
    use starknet::syscalls::{
        get_class_hash_at_syscall, get_execution_info_v3_syscall, send_message_to_l1_syscall,
    };
    use starknet::{SyscallResultTrait, get_caller_address, get_contract_address};
    use templar_b2s_relation::policy::spend;

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn __validate__(self: @ContractState, data: Span<felt252>) -> felt252 {
        super::prove_only();
        'VALID'
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, data: Span<felt252>) {
        assert(get_caller_address().into() == 0, 'OS_ONLY');
        let chain = get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id;
        let [_, pool, binding] = spend(chain, data);
        let class_hash = get_class_hash_at_syscall(get_contract_address()).unwrap_syscall();
        send_message_to_l1_syscall(
            0, array![class_hash.into(), 'TMPZP1_DIRECT_B2S', chain, pool, binding].span(),
        ).unwrap_syscall();
    }
}

/// Virtual-execution account for the F1 finite review relation.
#[starknet::contract(account)]
pub mod F1Statement {
    use starknet::syscalls::{
        get_class_hash_at_syscall, get_execution_info_v3_syscall, send_message_to_l1_syscall,
    };
    use starknet::{SyscallResultTrait, get_caller_address, get_contract_address};
    use templar_b2s_relation::provisional::{MESSAGE, spend};

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn __validate__(self: @ContractState, data: Span<felt252>) -> felt252 {
        super::prove_only();
        'VALID'
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, data: Span<felt252>) {
        assert(get_caller_address().into() == 0, 'OS_ONLY');
        let chain = get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id;
        let [_, pool, binding] = spend(chain, data);
        let class_hash = get_class_hash_at_syscall(get_contract_address()).unwrap_syscall();
        send_message_to_l1_syscall(
            0, array![class_hash.into(), MESSAGE, chain, pool, binding].span(),
        ).unwrap_syscall();
    }
}
