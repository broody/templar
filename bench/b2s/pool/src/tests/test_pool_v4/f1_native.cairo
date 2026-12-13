//! Replay public data from bench/b2s/prove_f1.py. The native verifier runs off-chain.
//! Here only the OS handoff and the synthetic environment are simulated.
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_timestamp_global,
    start_cheat_caller_address, start_cheat_chain_id_global, start_cheat_proof_facts,
    stop_cheat_caller_address, test_address,
};
use starknet::{ContractAddress, SyscallResultTrait};
use templar_b2s_relation::provisional::MESSAGE;
use crate::digest::{read_u256, to_span};
use crate::pool_v4::{F1, IPoolV4Dispatcher, IPoolV4DispatcherTrait, IPoolV4SafeDispatcher};
use crate::provisional::{IProvisionalDispatcher, IProvisionalDispatcherTrait, ProvisionalSpend};
use crate::routing_adapter::Route;
use crate::spend::{IERC20Dispatcher, IERC20DispatcherTrait, delivery_digest};
use crate::spigot::{ISpigotDispatcherTrait, Request};
use crate::tree::{ITreeV4Dispatcher, ITreeV4DispatcherTrait};
use super::spigot::{authorize, config, gate};
use super::{E, Env, Q, START, T, W, addr, at_block, deploy, pool_args};

const TIME: u64 = 1789977600;

fn deploy_at(name: ByteArray, address: ContractAddress, args: Array<felt252>) {
    let class = declare(name).unwrap_syscall().contract_class();
    class.deploy_at(@args, address).unwrap_syscall();
}

fn deposit_native(e: Env, amount: u128, ref data: Span<felt252>) -> u64 {
    let inner: u256 = Serde::deserialize(ref data).unwrap();
    let ciphertext = data.slice(0, 10);
    data = data.slice(10, data.len() - 10);
    let request = Request {
        funder: test_address(), amount, inner, delivery: delivery_digest(ciphertext),
    };
    let serial = authorize(e, request);
    e.pool.deposit(e.erc20.contract_address, amount, to_span(inner), ciphertext);
    serial
}

#[test]
fn f1_native_public_replay() {
    start_cheat_chain_id_global('SN_SEPOLIA');
    at_block(START);
    start_cheat_block_timestamp_global(TIME);
    let mut data = read_txt(@FileTrait::new("src/tests/test_pool_v4/f1_public.txt")).span();
    let statement: ContractAddress = Serde::deserialize(ref data).unwrap();
    let statement_class: felt252 = Serde::deserialize(ref data).unwrap();
    let facts = data.slice(0, 28);
    data = data.slice(28, data.len() - 28);
    let pool = addr(0x456);
    let token = addr(0x789);
    deploy_at("PoolV4", pool, pool_args(test_address(), true, E, Q, W, T));
    deploy_at("E2EToken", token, array![test_address().into(), 1000000, 0]);
    deploy_at("F1Statement", statement, array![]);
    let e = Env {
        pool: IPoolV4Dispatcher { contract_address: pool },
        safe: IPoolV4SafeDispatcher { contract_address: pool },
        tree: ITreeV4Dispatcher { contract_address: pool },
        erc20: IERC20Dispatcher { contract_address: token },
    };
    e.erc20.approve(pool, 1000000);
    // The routing labels are fixture configuration, outside the bootloader preimage.
    let route = Route {
        statement,
        statement_class,
        account_tag: MESSAGE,
        os_program: *facts.at(0),
        proof_version: 'PROOF2',
        proof_variant: 'VIRTUAL_SNOS',
        output_version: 'VIRTUAL_SNOS0',
        max_proof_age: 1024,
    };
    let mut args = array![pool.into(), F1];
    array![route].span().serialize(ref args);
    let router = deploy("RoutingAdapter", args);
    let live = IProvisionalDispatcher { contract_address: pool };
    live.initialize_provisional(router, config(e));
    let a = deposit_native(e, 350, ref data);
    let b = deposit_native(e, 250, ref data);
    for i in 0..4_u32 {
        if i == 2 {
            start_cheat_caller_address(pool, config(e).reviewer);
            live.flag_review(b);
            start_cheat_block_timestamp_global(TIME + 3601);
            gate(e).resolve_review(a);
            stop_cheat_caller_address(pool);
        }
        let mut words = array![route.proof_version, route.proof_variant];
        words.append_span(facts.slice(i * 7, 7));
        start_cheat_proof_facts(router, words.span());
        let spend: ProvisionalSpend = Serde::deserialize(ref data).unwrap();
        assert_eq!(spend.root, read_u256(e.tree.get_root()));
        live.apply_provisional(spend, array![].span());
    }
    assert!(data.is_empty());
    assert_eq!(e.tree.get_leaf_count(), 14);
    assert_eq!(e.erc20.balance_of(addr(67)), 275);
    assert_eq!(e.pool.get_held(token.into()), 325);
    assert_eq!(gate(e).get_usage().unresolved, 250);
}
