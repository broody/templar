// Added to the spigot test module in a disposable copy by f1_storage.py.
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::{load, map_entry_address};
use crate::provisional::{
    IProvisionalDispatcher, IProvisionalDispatcherTrait, IProvisionalSafeDispatcher,
    IProvisionalSafeDispatcherTrait,
};
use crate::spigot::{Usage, Grant, Review};

#[derive(Drop, Copy, Serde)]
struct Attempt {
    now: u64,
    kind: u8,
    caller: felt252,
    amount: u128,
    arg: u64,
    aux: u64,
    inspect: u64,
    ok: bool,
    last: u64,
    serial: u64,
    tight: bool,
    usage: Usage,
    held: u128,
    count: u64,
    root: u256,
    grant: Grant,
    review: Review,
    origin: u32,
}

#[feature("safe_dispatcher")]
fn attempt(e: Env, a: Attempt) {
    let pool = e.pool.contract_address;
    let token = e.erc20.contract_address;
    let r = request(test_address(), a.amount);
    let access = IProvisionalSafeDispatcher { contract_address: pool };
    start_cheat_block_timestamp_global(a.now);
    let caller = if a.caller == 1 { test_address() } else { addr(a.caller) };
    start_cheat_caller_address(pool, caller);
    let ok = match a.kind {
        0 => safe(e).authorize_deposit(r, a.arg, a.now + a.aux).is_ok(),
        1 => safe(e).endorse_deposit(r, a.arg).is_ok(),
        2 => safe(e).revoke_deposit(r, a.arg).is_ok(),
        3 => safe(e).set_incident_mode(a.arg, a.aux.try_into().unwrap()).is_ok(),
        4 => access.flag_review(a.arg).is_ok(),
        5 => safe(e).resolve_review(a.arg).is_ok(),
        _ => {
            if a.kind == 7 { e.erc20.approve(pool, 0); }
            let asset = if a.kind == 8 { addr(4) } else { token };
            let res = e.safe.deposit(asset, a.amount, digest(a.arg.into()), payload(a.aux.into()));
            if a.kind == 7 {
                assert_eq!(reason(res), 'INSUFFICIENT_ALLOWANCE');
                e.erc20.approve(pool, 1000000);
                false
            } else {
                res.is_ok()
            }
        },
    };
    stop_cheat_caller_address(pool);
    assert_eq!(ok, a.ok);
    assert_eq!(*load(pool, selector!("gate_last"), 1).at(0), a.last.into());
    assert_eq!(*load(pool, selector!("gate_serial"), 1).at(0), a.serial.into());
    assert_eq!(*load(pool, selector!("gate_tight"), 1).at(0), if a.tight { 1 } else { 0 });
    // The failed attempt may have used a time older than the committed clock.
    start_cheat_block_timestamp_global(a.last);
    assert_eq!(gate(e).get_usage(), a.usage);
    assert_eq!(gate(e).get_grant(r), a.grant);
    assert_eq!(gate(e).get_review(a.inspect), a.review);
    let slot = map_entry_address(selector!("origins"), array![a.inspect.into()].span());
    assert_eq!(*load(pool, slot, 1).at(0), a.origin.into());
    assert_eq!(e.pool.get_held(token.into()), a.held.into());
    assert_eq!(e.erc20.balance_of(pool), a.held.into());
    assert_eq!(e.erc20.balance_of(test_address()) + a.held.into(), 1000000);
    assert_eq!(e.tree.get_leaf_count(), a.count);
    let live = IProvisionalDispatcher { contract_address: pool };
    assert_eq!(live.get_decision_node(32, 0), a.root);
}

fn lifecycle(nodes: bool, path: ByteArray) {
    let e = fresh(nodes);
    start_cheat_block_timestamp_global(TIME);
    let live = IProvisionalDispatcher { contract_address: e.pool.contract_address };
    live.initialize_provisional(deploy("MockVerifier", array![1]), config(e));
    let raw = read_txt(@FileTrait::new(path));
    let mut data = raw.span();
    assert!(!data.is_empty());
    while !data.is_empty() {
        attempt(e, Serde::deserialize(ref data).unwrap());
    }
}
