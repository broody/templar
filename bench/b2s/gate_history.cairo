// Appended to the spigot test module in a disposable copy by check_gate_histories.py.
// Each scenario uses a fresh pool. Only funding and review entry points are called.
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{load, map_entry_address};
use crate::provisional::{IProvisionalDispatcher, IProvisionalDispatcherTrait};
use crate::spigot::Usage;

#[derive(Drop, Copy, Serde)]
struct Frame {
    now: u64,
    action: u8,
    serial: u64,
    who: felt252,
    amount: u128,
    enhanced: bool,
    error: felt252,
    usage: Usage,
    held: u128,
    leaves: u64,
    root: u256,
    charge: u128,
    deadline: u64,
    origin: u32,
}

#[feature("safe_dispatcher")]
fn history_frame(e: Env, live: IProvisionalDispatcher, frame: Frame) {
    start_cheat_block_timestamp_global(frame.now);
    let pool = e.pool.contract_address;
    let token = e.erc20.contract_address;
    if frame.action == 0 {
        let funder = addr(frame.who);
        if frame.usage.mode != PAUSED {
            let r = request(funder, frame.amount);
            let serial = authorize(e, r);
            assert_eq!(frame.serial, serial);
            if frame.enhanced {
                endorse(e, r, serial);
            }
        }
        let before = e.erc20.balance_of(funder);
        start_cheat_caller_address(pool, funder);
        if frame.error == 0 {
            e.pool.deposit(token, frame.amount, digest(7), payload(1));
        } else {
            assert_eq!(
                reason(e.safe.deposit(token, frame.amount, digest(7), payload(1))), frame.error,
            );
        }
        stop_cheat_caller_address(pool);
        let debit: u256 = if frame.error == 0 { frame.amount.into() } else { 0 };
        assert_eq!(e.erc20.balance_of(funder) + debit, before);
    } else if frame.action == 1 {
        mode(e, frame.usage.mode);
    } else {
        start_cheat_caller_address(pool, config(e).reviewer);
        if frame.action == 2 {
            live.flag_review(frame.serial);
        } else {
            assert_eq!(frame.action, 3);
            gate(e).resolve_review(frame.serial);
        }
        stop_cheat_caller_address(pool);
    }
    assert_eq!(gate(e).get_usage(), frame.usage);
    assert_eq!(e.tree.get_leaf_count(), frame.leaves);
    assert_eq!(e.pool.get_held(token.into()), frame.held.into());
    assert_eq!(e.erc20.balance_of(pool), frame.held.into());
    assert_eq!(live.get_decision_node(32, 0), frame.root);
    let review = gate(e).get_review(frame.serial);
    assert_eq!(review.amount, frame.charge);
    assert_eq!(review.cutoff, frame.deadline);
    let slot = map_entry_address(selector!("origins"), array![frame.serial.into()].span());
    assert_eq!(*load(pool, slot, 1).at(0), frame.origin.into());
}

fn run_history(path: ByteArray) {
    let e = fresh(true);
    start_cheat_block_timestamp_global(TIME);
    let pool = e.pool.contract_address;
    let token = e.erc20.contract_address;
    let live = IProvisionalDispatcher { contract_address: pool };
    live.initialize_provisional(deploy("MockVerifier", array![1]), config(e));
    for i in 0..4_u32 {
        let who = addr(200 + i.into());
        e.erc20.transfer(who, 100000);
        start_cheat_caller_address(token, who);
        e.erc20.approve(pool, 100000);
        stop_cheat_caller_address(token);
    }
    let raw = read_txt(@FileTrait::new(path));
    let mut data = raw.span();
    assert!(!data.is_empty());
    while !data.is_empty() {
        let frame: Frame = Serde::deserialize(ref data).unwrap();
        history_frame(e, live, frame);
    }
}
