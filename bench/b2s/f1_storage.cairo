// Appended only in a disposable copy of the native F1 test module.
use snforge_std::{load, map_entry_address, mock_call};
use crate::provisional::{IProvisionalSafeDispatcher, IProvisionalSafeDispatcherTrait};
use super::reason;

fn next_digest(ref stream: Span<felt252>) -> u256 {
    Serde::deserialize(ref stream).unwrap()
}

fn fixture_request(mut data: Span<felt252>, amount: u128) -> Request {
    let inner = next_digest(ref data);
    Request { funder: test_address(), amount, inner, delivery: delivery_digest(data.slice(0, 10)) }
}

fn prepare_grants(e: Env, data: Span<felt252>) -> (Request, Request) {
    let a = fixture_request(data, 350);
    let b = fixture_request(data.slice(12, 12), 250);
    let stale = authorize(e, a);
    super::spigot::mode(e, crate::spigot::NORMAL);
    gate(e).revoke_deposit(a, stale);
    assert_eq!(gate(e).get_grant(a).serial, 0);
    assert_eq!(authorize(e, b), 2);
    assert_eq!(authorize(e, a), 3);
    (a, b)
}

fn consume_grant(e: Env, r: Request, ref data: Span<felt252>) -> u64 {
    let id = gate(e).get_grant(r).serial;
    let inner = next_digest(ref data);
    e.pool.deposit(e.erc20.contract_address, r.amount, to_span(inner), data.slice(0, 10));
    data = data.slice(10, data.len() - 10);
    assert_eq!(gate(e).get_grant(r).serial, 0);
    id
}

fn check_snapshot(e: Env, live: IProvisionalDispatcher, ref stream: Span<felt252>) {
    let pool = e.pool.contract_address;
    let count: u64 = Serde::deserialize(ref stream).unwrap();
    assert_eq!(e.tree.get_leaf_count(), count);
    assert_eq!(*load(pool, selector!("gate_last"), 1).at(0), *stream.pop_front().unwrap());
    let held: u128 = Serde::deserialize(ref stream).unwrap();
    assert_eq!(e.pool.get_held(e.erc20.contract_address.into()), held.into());
    assert_eq!(e.erc20.balance_of(pool), held.into());
    let usage = gate(e).get_usage();
    assert_eq!(usage.unresolved, Serde::deserialize(ref stream).unwrap());
    assert_eq!(usage.version, Serde::deserialize(ref stream).unwrap());
    for id in 1..4_u64 {
        let review = gate(e).get_review(id);
        assert_eq!(review.amount, Serde::deserialize(ref stream).unwrap());
        assert_eq!(review.cutoff, Serde::deserialize(ref stream).unwrap());
        let slot = map_entry_address(selector!("origins"), array![id.into()].span());
        assert_eq!(*load(pool, slot, 1).at(0), *stream.pop_front().unwrap());
    }
    assert_eq!(read_u256(e.tree.get_root()), next_digest(ref stream));
    assert_eq!(live.get_decision_node(32, 0), next_digest(ref stream));

    let stamps: u32 = Serde::deserialize(ref stream).unwrap();
    for _ in 0..stamps {
        let key = next_digest(ref stream);
        let stamp: u64 = Serde::deserialize(ref stream).unwrap();
        assert_eq!(e.tree.get_root_superseded_at(to_span(key)), stamp);
    }
    let spent: u32 = Serde::deserialize(ref stream).unwrap();
    assert_eq!(*load(pool, selector!("nullifier_count"), 1).at(0), spent.into());
    for _ in 0..spent {
        let nf = next_digest(ref stream);
        let bit: bool = Serde::deserialize(ref stream).unwrap();
        assert_eq!(e.pool.get_nullifier_spent(to_span(nf)), bit);
    }
    for level in 0..33_u32 {
        let empty = next_digest(ref stream);
        assert_eq!(crate::digest::to_u256(crate::tree::zero_digest(level)), empty);
        for index in 0..2_u32 {
            let slot = map_entry_address(selector!("decisions"), array![level.into(), index.into()].span());
            let raw = next_digest(ref stream);
            assert_eq!(read_u256(load(pool, slot, 2).span()), raw);
            let value = if raw == 0 { empty } else { raw };
            assert_eq!(live.get_decision_node(level, index), value);
        }
        let frontier = map_entry_address(selector!("frontier"), array![level.into()].span());
        assert_eq!(read_u256(load(pool, frontier, 2).span()), next_digest(ref stream));
        let width: u64 = Serde::deserialize(ref stream).unwrap();
        for i in 0..width {
            let key = crate::tree::node_key(level, i);
            let slot = map_entry_address(selector!("nodes"), array![key].span());
            assert_eq!(read_u256(load(pool, slot, 2).span()), next_digest(ref stream));
        }
    }
}

// Fail only the first token transfer. The caller retries the identical spend.
#[feature("safe_dispatcher")]
fn check_reverted_payout(
    e: Env, live: IProvisionalDispatcher, spend: ProvisionalSpend, ref stream: Span<felt252>,
) {
    let safe = IProvisionalSafeDispatcher { contract_address: e.pool.contract_address };
    let history = e.pool.get_accumulators();
    let counts = e.pool.get_counts();
    mock_call(e.erc20.contract_address, selector!("transfer"), false, 1);
    assert_eq!(reason(safe.apply_provisional(spend, array![].span())), 'TRANSFER_FAILED');
    assert_eq!(e.pool.get_accumulators(), history);
    assert_eq!(e.pool.get_counts(), counts);
    assert!(!e.pool.get_nullifier_spent(to_span(spend.nf0)));
    assert!(!e.pool.get_nullifier_spent(to_span(spend.nf1)));
    check_snapshot(e, live, ref stream);
}
