//! Admission and rollback at the actual pool entry points. Spending uses MockVerifier.
use snforge_std::{
    start_cheat_block_timestamp_global, start_cheat_caller_address, stop_cheat_caller_address,
    test_address,
};
use starknet::{ContractAddress, get_block_timestamp};
use crate::assets::{IAssetReceiverSafeDispatcher, IAssetReceiverSafeDispatcherTrait};
use crate::pool_v4::{IPoolV4DispatcherTrait, IPoolV4SafeDispatcherTrait};
use crate::spend::{IERC20DispatcherTrait, delivery_digest};
use crate::spigot::{
    GateConfig, ISpigotDispatcher, ISpigotDispatcherTrait, ISpigotSafeDispatcher,
    ISpigotSafeDispatcherTrait, Limits, NORMAL, PAUSED, Request, STRICT,
};
use crate::tree::ITreeV4DispatcherTrait;
use super::{Env, addr, deploy, digest, fresh, payload, reason, swap, withdraw};

const TIME: u64 = 108000;
const REVIEWER: felt252 = 0x432;
const GUARDIAN: felt252 = 0x876;

pub(crate) fn config(e: Env) -> GateConfig {
    GateConfig {
        token: e.erc20.contract_address,
        screener: test_address(),
        reviewer: addr(REVIEWER),
        guardian: addr(GUARDIAN),
        hour: Limits { ordinary: 600, hard: 1000 },
        day: Limits { ordinary: 1500, hard: 1800 },
        outstanding: 2000,
        review_seconds: 3600,
        approval_ttl: 600,
    }
}

fn gated() -> Env {
    let e = fresh(true);
    start_cheat_block_timestamp_global(TIME);
    let verifier = deploy("MockVerifier", array![1]);
    e.pool.initialize_gated(verifier, verifier, config(e));
    e
}

pub(crate) fn gate(e: Env) -> ISpigotDispatcher {
    ISpigotDispatcher { contract_address: e.pool.contract_address }
}

pub(crate) fn safe(e: Env) -> ISpigotSafeDispatcher {
    ISpigotSafeDispatcher { contract_address: e.pool.contract_address }
}

fn request(funder: ContractAddress, amount: u128) -> Request {
    Request {
        funder, amount, inner: u256 { low: 7, high: 8 }, delivery: delivery_digest(payload(1)),
    }
}

pub(crate) fn authorize(e: Env, r: Request) -> u64 {
    gate(e).authorize_deposit(r, gate(e).get_usage().version, get_block_timestamp() + 600)
}

fn endorse(e: Env, r: Request, serial: u64) {
    start_cheat_caller_address(e.pool.contract_address, addr(REVIEWER));
    gate(e).endorse_deposit(r, serial);
    stop_cheat_caller_address(e.pool.contract_address);
}

pub(crate) fn mode(e: Env, level: u8) {
    start_cheat_caller_address(e.pool.contract_address, addr(GUARDIAN));
    gate(e).set_incident_mode(gate(e).get_usage().version, level);
    stop_cheat_caller_address(e.pool.contract_address);
}

fn fund(e: Env, amount: u128, enhanced: bool) -> u64 {
    let r = request(test_address(), amount);
    let id = authorize(e, r);
    if enhanced {
        endorse(e, r, id);
    }
    e.pool.deposit(e.erc20.contract_address, amount, digest(7), payload(1));
    id
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_bootstrap_is_atomic_and_immutable() {
    let e = fresh(false);
    let v = addr(33);
    let c = config(e);
    let bad = GateConfig { reviewer: test_address(), ..c };
    assert_eq!(reason(e.safe.initialize_gated(v, v, bad)), 'GATE_ROLES');
    let bad = GateConfig { guardian: c.reviewer, ..c };
    assert_eq!(reason(e.safe.initialize_gated(v, v, bad)), 'GATE_ROLES');
    let bad = GateConfig { review_seconds: 0, ..c };
    assert_eq!(reason(e.safe.initialize_gated(v, v, bad)), 'GATE_TIMES');
    let bad = GateConfig { hour: Limits { ordinary: 8, hard: 8 }, ..c };
    assert_eq!(reason(e.safe.initialize_gated(v, v, bad)), 'GATE_LIMITS');
    start_cheat_caller_address(e.pool.contract_address, addr(REVIEWER));
    assert_eq!(reason(e.safe.initialize_gated(v, v, c)), 'NOT_OWNER');
    stop_cheat_caller_address(e.pool.contract_address);
    e.pool.initialize_gated(v, v, c);
    assert_eq!(gate(e).get_gate_config(), c);
    assert_eq!(reason(e.safe.initialize(v, v, array![].span())), 'INITIALIZED');
    assert_eq!(reason(e.safe.initialize_gated(v, v, c)), 'INITIALIZED');
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_exact_grant_replay_and_revocation() {
    let e = gated();
    let token = e.erc20.contract_address;
    let r = request(test_address(), 10);
    let id = authorize(e, r);
    assert_eq!(reason(e.safe.deposit(token, 9, digest(7), payload(1))), 'GATE_GRANT');
    assert_eq!(reason(e.safe.deposit(token, 10, digest(8), payload(1))), 'GATE_GRANT');
    assert_eq!(reason(e.safe.deposit(token, 10, digest(7), payload(2))), 'GATE_GRANT');
    assert_eq!(reason(e.safe.deposit(addr(22), 10, digest(7), payload(1))), 'GATE_TOKEN');
    start_cheat_caller_address(e.pool.contract_address, addr(99));
    assert_eq!(reason(e.safe.deposit(token, 10, digest(7), payload(1))), 'GATE_GRANT');
    stop_cheat_caller_address(e.pool.contract_address);
    gate(e).revoke_deposit(r, id);
    assert_eq!(reason(e.safe.deposit(token, 10, digest(7), payload(1))), 'GATE_GRANT');
    let next = authorize(e, r);
    assert!(next > id);
    assert_eq!(reason(safe(e).revoke_deposit(r, id)), 'GATE_SERIAL');
    e.pool.deposit(token, 10, digest(7), payload(1));
    assert_eq!(reason(e.safe.deposit(token, 10, digest(7), payload(1))), 'GATE_GRANT');
    assert_eq!(e.tree.get_leaf_count(), 1);
    assert_eq!(gate(e).get_review(next).amount, 10);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_grant_replacement_and_same_mode_renewal() {
    let e = gated();
    let r = request(test_address(), 700);
    let token = e.erc20.contract_address;
    let first = authorize(e, r);
    endorse(e, r, first);
    assert!(gate(e).get_grant(r).enhanced);
    let second = authorize(e, r);
    assert!(second > first);
    assert!(!gate(e).get_grant(r).enhanced);
    assert_eq!(reason(e.safe.deposit(token, 700, digest(7), payload(1))), 'GATE_ENDORSEMENT');
    endorse(e, r, second);
    let before = gate(e).get_usage();
    assert_eq!(before.mode, NORMAL);
    mode(e, NORMAL);
    assert_eq!(gate(e).get_usage().version, before.version + 1);
    assert_eq!(reason(e.safe.deposit(token, 700, digest(7), payload(1))), 'GATE_GRANT');
    assert_eq!(gate(e).get_usage().hour, 0);
    fund(e, 700, true);
    assert_eq!(gate(e).get_usage().hour, 700);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_crossing_order_and_second_funder_share_limits() {
    let e = gated();
    let pool = e.pool.contract_address;
    let token = e.erc20.contract_address;
    let other = addr(99);
    let r = request(other, 400);
    let id = authorize(e, r);
    fund(e, 600, false);
    e.erc20.transfer(other, 400);
    start_cheat_caller_address(token, other);
    e.erc20.approve(pool, 400);
    stop_cheat_caller_address(token);
    start_cheat_caller_address(pool, other);
    assert_eq!(reason(e.safe.deposit(token, 400, digest(7), payload(1))), 'GATE_ENDORSEMENT');
    stop_cheat_caller_address(pool);
    assert_eq!(e.erc20.balance_of(other), 400);
    assert!(!gate(e).get_usage().tight);
    endorse(e, r, id);
    start_cheat_caller_address(pool, other);
    e.pool.deposit(token, 400, digest(7), payload(1));
    stop_cheat_caller_address(pool);
    let extra = request(test_address(), 1);
    endorse(e, extra, authorize(e, extra));
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_FLOW_CAP');
    assert_eq!(gate(e).get_usage().hour, 1000);
    assert!(gate(e).get_usage().tight);
    assert_eq!(e.erc20.balance_of(pool), 1000);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_conservative_boundaries_reset_and_idle_wrap() {
    let e = gated();
    fund(e, 200, false);
    start_cheat_block_timestamp_global(TIME + 300);
    fund(e, 500, true);
    start_cheat_block_timestamp_global(TIME + 3600);
    assert_eq!(gate(e).get_usage().hour, 700);
    start_cheat_block_timestamp_global(TIME + 3900);
    assert_eq!(gate(e).get_usage().hour, 500);
    assert!(gate(e).get_usage().tight);
    let r = request(test_address(), 1);
    authorize(e, r);
    let token = e.erc20.contract_address;
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_ENDORSEMENT');
    start_cheat_block_timestamp_global(TIME + 4200);
    assert!(!gate(e).get_usage().tight);
    e.pool.deposit(token, 1, digest(7), payload(1));
    assert_eq!(gate(e).get_usage().hour, 1);
    assert_eq!(gate(e).get_usage().day, 701);
    start_cheat_block_timestamp_global(TIME + 50 * 3600);
    assert_eq!(gate(e).get_usage().day, 0);
    fund(e, 25, false);
    assert_eq!(gate(e).get_usage().day, 25);
    start_cheat_block_timestamp_global(TIME);
    assert_eq!(reason(safe(e).get_usage()), 'GATE_CLOCK');
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_daily_and_unresolved_caps_and_one_time_release() {
    let e = gated();
    let token = e.erc20.contract_address;
    let first = fund(e, 1000, true);
    start_cheat_block_timestamp_global(TIME + 3600);
    assert_eq!(reason(safe(e).resolve_review(first)), 'GATE_REVIEWER');
    start_cheat_caller_address(e.pool.contract_address, addr(REVIEWER));
    assert_eq!(reason(safe(e).resolve_review(first)), 'GATE_CUTOFF');
    stop_cheat_caller_address(e.pool.contract_address);
    start_cheat_block_timestamp_global(TIME + 3900);
    fund(e, 800, true);
    let r = request(test_address(), 1);
    endorse(e, r, authorize(e, r));
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_FLOW_CAP');
    start_cheat_block_timestamp_global(TIME + 26 * 3600);
    fund(e, 200, false);
    authorize(e, r);
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_OPEN_CAP');
    start_cheat_caller_address(e.pool.contract_address, addr(REVIEWER));
    gate(e).resolve_review(first);
    assert_eq!(reason(safe(e).resolve_review(first)), 'GATE_REVIEW');
    stop_cheat_caller_address(e.pool.contract_address);
    assert_eq!(gate(e).get_usage().unresolved, 1000);
    assert_eq!(gate(e).get_usage().hour, 200);
    e.pool.deposit(token, 1, digest(7), payload(1));
    assert_eq!(gate(e).get_usage().unresolved, 1001);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_incident_versions_roles_and_expiry() {
    let e = gated();
    let pool = e.pool.contract_address;
    let token = e.erc20.contract_address;
    let r = request(test_address(), 1);
    let id = authorize(e, r);
    assert_eq!(reason(safe(e).set_incident_mode(1, STRICT)), 'GATE_GUARDIAN');
    assert_eq!(reason(safe(e).endorse_deposit(r, id)), 'GATE_REVIEWER');
    assert_eq!(reason(safe(e).authorize_deposit(r, 1, TIME + 601)), 'GATE_EXPIRY');
    start_cheat_caller_address(pool, addr(REVIEWER));
    assert_eq!(reason(safe(e).authorize_deposit(r, 1, TIME + 1)), 'GATE_SCREENER');
    stop_cheat_caller_address(pool);
    mode(e, STRICT);
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_GRANT');
    assert_eq!(reason(safe(e).authorize_deposit(r, 1, TIME + 1)), 'GATE_VERSION');
    let fresh = authorize(e, r);
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_ENDORSEMENT');
    start_cheat_caller_address(pool, addr(REVIEWER));
    assert_eq!(reason(safe(e).endorse_deposit(r, id)), 'GATE_SERIAL');
    stop_cheat_caller_address(pool);
    endorse(e, r, fresh);
    start_cheat_block_timestamp_global(TIME + 600);
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_EXPIRED');
    fund(e, 1, true);
    assert!(!gate(e).get_usage().tight);
    authorize(e, r);
    mode(e, PAUSED);
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_PAUSED');
    assert_eq!(reason(safe(e).authorize_deposit(r, 3, TIME + 601)), 'GATE_PAUSED');
    mode(e, NORMAL);
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_GRANT');
    fund(e, 1, false);
    assert_eq!(gate(e).get_usage().hour, 2);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_failed_pull_rolls_back_all_accounting() {
    let e = gated();
    let pool = e.pool.contract_address;
    let r = request(test_address(), 700);
    let id = authorize(e, r);
    endorse(e, r, id);
    e.erc20.approve(pool, 0);
    let initial = gate(e).get_usage();
    let result = e.safe.deposit(e.erc20.contract_address, 700, digest(7), payload(1));
    assert!(result.is_err());
    assert_eq!(gate(e).get_usage(), initial);
    assert_eq!(gate(e).get_review(id).amount, 0);
    assert_eq!(gate(e).get_grant(r).serial, id);
    assert_eq!(e.tree.get_leaf_count(), 0);
    e.erc20.approve(pool, 700);
    e.pool.deposit(e.erc20.contract_address, 700, digest(7), payload(1));
    assert_eq!(gate(e).get_usage().hour, 700);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_other_ingress_disabled_but_pause_does_not_block_payout() {
    let e = gated();
    let token = e.erc20.contract_address;
    let hooks = IAssetReceiverSafeDispatcher { contract_address: e.pool.contract_address };
    let me = test_address();
    let empty = array![].span();
    assert_eq!(reason(hooks.on_erc721_received(me, me, 1, empty)), 'GATE_EXTERNAL_ROUTE');
    assert_eq!(reason(hooks.on_erc1155_received(me, me, 1, 1, empty)), 'GATE_EXTERNAL_ROUTE');
    let (sp, intent) = swap(e, 90, addr(99), 1, token, 1);
    assert_eq!(reason(e.safe.apply_spend_with_invoke(sp, intent, empty)), 'GATE_EXTERNAL_ROUTE');
    fund(e, 600, false);
    mode(e, PAUSED);
    let before = gate(e).get_usage();
    e.pool.apply_spend(withdraw(e, 102, 300), empty);
    assert_eq!(e.pool.get_held(token.into()), 300);
    assert_eq!(gate(e).get_usage(), before);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_clock_cannot_rewind_past_approval_or_release() {
    let e = gated();
    let r = request(test_address(), 1);
    start_cheat_block_timestamp_global(TIME + 10);
    let id = authorize(e, r);
    start_cheat_block_timestamp_global(TIME + 9);
    let token = e.erc20.contract_address;
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_CLOCK');
    start_cheat_block_timestamp_global(TIME + 10);
    e.pool.deposit(token, 1, digest(7), payload(1));
    start_cheat_block_timestamp_global(TIME + 3611);
    start_cheat_caller_address(e.pool.contract_address, addr(REVIEWER));
    gate(e).resolve_review(id);
    stop_cheat_caller_address(e.pool.contract_address);
    start_cheat_block_timestamp_global(TIME + 3610);
    assert_eq!(reason(safe(e).authorize_deposit(r, 1, TIME + 3700)), 'GATE_CLOCK');
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_daily_crossing_with_idle_hour_and_exact_reset() {
    let e = gated();
    let token = e.erc20.contract_address;
    fund(e, 600, false);
    start_cheat_block_timestamp_global(TIME + 7200);
    fund(e, 600, false);
    start_cheat_block_timestamp_global(TIME + 14400);
    fund(e, 300, false);
    let r = request(test_address(), 1);
    let id = authorize(e, r);
    assert_eq!(reason(e.safe.deposit(token, 1, digest(7), payload(1))), 'GATE_ENDORSEMENT');
    endorse(e, r, id);
    e.pool.deposit(token, 1, digest(7), payload(1));
    assert!(gate(e).get_usage().tight);
    start_cheat_block_timestamp_global(TIME + 25 * 3600);
    assert!(!gate(e).get_usage().tight);
    assert_eq!(gate(e).get_usage().day, 901);
    assert!(!crate::spigot::above_reset(450, config(e).hour));
    assert!(crate::spigot::above_reset(451, config(e).hour));
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_failed_publication_rolls_back_pull_and_open_review() {
    let e = gated();
    let r = request(test_address(), 500);
    let id = authorize(e, r);
    let pool = e.pool.contract_address;
    snforge_std::store(pool, selector!("tree_count"), array![0x100000000].span());
    let before = e.erc20.balance_of(test_address());
    assert_eq!(
        reason(e.safe.deposit(e.erc20.contract_address, 500, digest(7), payload(1))), 'TREE_FULL',
    );
    assert_eq!(e.erc20.balance_of(test_address()), before);
    assert_eq!(e.erc20.balance_of(pool), 0);
    assert_eq!(gate(e).get_review(id).amount, 0);
    assert_eq!(gate(e).get_grant(r).serial, id);
    assert_eq!(gate(e).get_usage().day, 0);
}

#[test]
#[feature("safe_dispatcher")]
fn spigot_matches_lean_replay() {
    let e = gated();
    let mut admitted: u64 = 0;
    for (
        time, amount, enhanced, ok, hour, day, unresolved, tight,
    ) in super::spigot_vectors::cases() {
        start_cheat_block_timestamp_global(time);
        let r = request(test_address(), amount);
        let id = authorize(e, r);
        if enhanced {
            endorse(e, r, id);
        }
        let result = e.safe.deposit(e.erc20.contract_address, amount, digest(7), payload(1));
        assert_eq!(result.is_ok(), ok);
        if ok {
            admitted += 1;
        }
        let usage = gate(e).get_usage();
        assert_eq!(usage.hour, hour);
        assert_eq!(usage.day, day);
        assert_eq!(usage.unresolved, unresolved);
        assert_eq!(usage.tight, tight);
        assert_eq!(e.tree.get_leaf_count(), admitted);
        assert_eq!(e.erc20.balance_of(e.pool.contract_address), unresolved.into());
    }
}
