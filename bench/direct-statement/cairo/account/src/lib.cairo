//! Statement accounts for the direct R0 spend, one per note-hash suite. Virtual execution only:
//! each runs the relation on its calldata and emits `[class_hash, tag, chain, pool, binding]` to
//! the proof facts, as the R0 V6 statement account does. Measurement prototypes: unreviewed.
use starknet::syscalls::{get_class_hash_at_syscall, get_execution_info_v3_syscall, send_message_to_l1_syscall};
use starknet::{SyscallResultTrait, get_caller_address, get_contract_address};

/// Zero tip and zero prices: the account can only be proved, never pay for a real transaction.
fn prove_only() {
    let info = get_execution_info_v3_syscall().unwrap_syscall();
    assert(info.tx_info.tip == 0, 'PROVE_ONLY');
    for bound in info.tx_info.resource_bounds {
        assert(*bound.max_price_per_unit == 0, 'PROVE_ONLY');
    }
}

fn emit(tag: felt252, statement: [felt252; 3]) {
    assert(get_caller_address().into() == 0, 'OS_ONLY');
    let chain = get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id;
    let [c, pool, binding] = statement;
    assert(c == chain, 'chain');
    let class_hash = get_class_hash_at_syscall(get_contract_address()).unwrap_syscall();
    send_message_to_l1_syscall(0, array![class_hash.into(), tag, chain, pool, binding].span()).unwrap_syscall();
}

fn tx_chain() -> felt252 {
    get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id
}

#[starknet::contract(account)]
pub mod BlakeStatement {
    use templar_direct_relation::blake::{BlakeSuite, Digest};
    use templar_direct_relation::spend::spend;

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn __validate__(self: @ContractState, data: Span<felt252>) -> felt252 {
        super::prove_only();
        'VALID'
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, data: Span<felt252>) {
        super::emit('TMPZR0_DIRECT_B2S', spend::<Digest, BlakeSuite>(super::tx_chain(), data));
    }
}

#[starknet::contract(account)]
pub mod PoseidonStatement {
    use templar_direct_relation::poseidon::PoseidonSuite;
    use templar_direct_relation::spend::spend;

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn __validate__(self: @ContractState, data: Span<felt252>) -> felt252 {
        super::prove_only();
        'VALID'
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, data: Span<felt252>) {
        super::emit('TMPZR0_DIRECT_PSN', spend::<felt252, PoseidonSuite>(super::tx_chain(), data));
    }
}
