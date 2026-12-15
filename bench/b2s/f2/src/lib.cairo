//! Local F2 prototype. One final note becomes a payment and deterministic grant change.
pub mod relation;

#[starknet::contract(account)]
pub mod F2Statement {
    use starknet::syscalls::{
        get_class_hash_at_syscall, get_execution_info_v3_syscall, send_message_to_l1_syscall,
    };
    use starknet::{SyscallResultTrait, get_caller_address, get_contract_address};
    use super::relation::{MESSAGE, spend};

    #[storage]
    struct Storage {}

    #[external(v0)]
    fn __validate__(self: @ContractState, data: Span<felt252>) -> felt252 {
        let info = get_execution_info_v3_syscall().unwrap_syscall();
        assert(info.tx_info.version == 3, 'PROVE_ONLY');
        assert(info.tx_info.max_fee == 0 && info.tx_info.tip == 0, 'PROVE_ONLY');
        for bound in info.tx_info.resource_bounds {
            assert(*bound.max_price_per_unit == 0, 'PROVE_ONLY');
        }
        'VALID'
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, data: Span<felt252>) {
        assert(get_caller_address().into() == 0, 'OS_ONLY');
        let chain = get_execution_info_v3_syscall().unwrap_syscall().tx_info.chain_id;
        let (pool, binding) = spend(chain, data);
        let class_hash = get_class_hash_at_syscall(get_contract_address()).unwrap_syscall();
        send_message_to_l1_syscall(
            0, array![class_hash.into(), MESSAGE, chain, pool, binding].span(),
        )
            .unwrap_syscall();
    }
}
