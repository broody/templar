//! Single-asset admission rules. Durations use block timestamps in seconds.
//! The initializer selects ordinary or F1 note eligibility separately.
use starknet::ContractAddress;

pub const NORMAL: u8 = 0;
pub const STRICT: u8 = 1;
pub const PAUSED: u8 = 2;

#[derive(Copy, Drop, Serde, starknet::Store, Debug, PartialEq)]
pub struct Limits {
    pub ordinary: u128,
    pub hard: u128,
}

#[derive(Copy, Drop, Serde, starknet::Store, Debug, PartialEq)]
pub struct GateConfig {
    pub token: ContractAddress,
    pub screener: ContractAddress,
    pub reviewer: ContractAddress,
    pub guardian: ContractAddress,
    pub hour: Limits,
    pub day: Limits,
    pub outstanding: u128,
    pub review_seconds: u64,
    pub approval_ttl: u64,
}

#[derive(Copy, Drop, Serde, Debug, PartialEq)]
pub struct Usage {
    pub hour: u128,
    pub day: u128,
    pub unresolved: u128,
    /// Volume latch after applying the reset rule, before the next request.
    pub tight: bool,
    pub mode: u8,
    pub version: u64,
}

#[derive(Copy, Drop, Serde, Debug, PartialEq)]
pub struct Request {
    pub funder: ContractAddress,
    pub amount: u128,
    pub inner: u256,
    pub delivery: felt252,
}

pub type OrderKey = (ContractAddress, u128, u256, felt252);

pub fn key(r: Request) -> OrderKey {
    (r.funder, r.amount, r.inner, r.delivery)
}

#[derive(Copy, Drop, Serde, starknet::Store, Debug, PartialEq, Default)]
pub struct Grant {
    pub serial: u64,
    pub version: u64,
    pub expires: u64,
    pub enhanced: bool,
}

#[derive(Copy, Drop, Serde, starknet::Store, Debug, PartialEq, Default)]
pub struct Review {
    pub amount: u128,
    pub cutoff: u64,
}

#[derive(Copy, Drop, starknet::Store)]
pub struct Bucket {
    pub epoch: u64,
    pub amount: u128,
}

#[starknet::interface]
pub trait ISpigot<TState> {
    fn get_gate_config(self: @TState) -> GateConfig;
    fn get_usage(self: @TState) -> Usage;
    fn get_grant(self: @TState, request: Request) -> Grant;
    fn get_review(self: @TState, serial: u64) -> Review;
    fn set_incident_mode(ref self: TState, expected_version: u64, mode: u8);
    fn authorize_deposit(
        ref self: TState, request: Request, expected_version: u64, expires: u64,
    ) -> u64;
    fn endorse_deposit(ref self: TState, request: Request, serial: u64);
    fn revoke_deposit(ref self: TState, request: Request, serial: u64);
    fn resolve_review(ref self: TState, serial: u64);
}

fn valid_limits(limits: Limits) -> bool {
    limits.ordinary > 0 && limits.ordinary < limits.hard
}

pub fn validate(config: GateConfig) {
    assert(config.token.into() != 0, 'GATE_TOKEN');
    assert(
        config.screener.into() != 0
            && config.reviewer.into() != 0
            && config.guardian.into() != 0
            && config.screener != config.reviewer
            && config.guardian != config.screener
            && config.guardian != config.reviewer
            && config.token != config.screener
            && config.token != config.reviewer
            && config.token != config.guardian,
        'GATE_ROLES',
    );
    assert(
        valid_limits(config.hour) && valid_limits(config.day) && config.outstanding > 0,
        'GATE_LIMITS',
    );
    assert(config.review_seconds > 0 && config.approval_ttl > 0, 'GATE_TIMES');
}

// Widen before multiplication. At exactly 75% the corresponding meter has cooled.
pub fn above_reset(used: u128, limits: Limits) -> bool {
    let v: u256 = used.into();
    let soft: u256 = limits.ordinary.into();
    v * 4 > soft * 3
}

pub fn check_grant(grant: Grant, version: u64, now: u64) {
    assert(grant.serial != 0 && grant.version == version, 'GATE_GRANT');
    assert(now < grant.expires, 'GATE_EXPIRED');
}

/// Returns the new volume latch. Never persist an incident as a volume crossing.
pub fn check_capacity(config: GateConfig, usage: Usage, amount: u128, enhanced: bool) -> bool {
    assert(usage.mode != PAUSED, 'GATE_PAUSED');
    // Subtract from the limit, so even an oversized request cannot wrap a sum.
    assert(
        amount <= config.hour.hard - usage.hour && amount <= config.day.hard - usage.day,
        'GATE_FLOW_CAP',
    );
    assert(amount <= config.outstanding - usage.unresolved, 'GATE_OPEN_CAP');
    let tight = usage.tight || usage.hour
        + amount > config.hour.ordinary || usage.day
        + amount > config.day.ordinary;
    assert(enhanced || (!tight && usage.mode == NORMAL), 'GATE_ENDORSEMENT');
    tight
}
