//! Templar's R0 spend relation over Blake2s notes, run directly in Cairo.
pub mod blake;
pub mod spend;
pub mod policy;
pub mod provisional;
pub mod policy_hash;

/// Standalone executable entry point returning `[chain, pool, binding]` for one spend.
#[executable]
fn main(chain: felt252, data: Span<felt252>) -> Array<felt252> {
    let [c, p, b] = spend::spend(chain, data);
    array![c, p, b]
}

#[executable]
fn policy_main(chain: felt252, data: Span<felt252>) -> Array<felt252> {
    let [c, p, b] = policy::spend(chain, data);
    array![c, p, b]
}

#[executable]
fn provisional_main(chain: felt252, data: Span<felt252>) -> Array<felt252> {
    let [c, p, b] = provisional::spend(chain, data);
    array![c, p, b]
}
