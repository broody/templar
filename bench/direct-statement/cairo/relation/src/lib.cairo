//! The R0 spend relation proven directly in Cairo, with Blake2s or felt252 Poseidon note hashing.
//! Measurement prototype for `bench/direct-statement`: unreviewed, never to be deployed.
pub mod blake;
pub mod poseidon;
pub mod spend;

/// Standalone runs: `[chain, pool, binding]` for one spend's calldata.
#[executable]
fn main_blake(chain: felt252, data: Span<felt252>) -> Array<felt252> {
    let [c, p, b] = spend::spend::<blake::Digest, blake::BlakeSuite>(chain, data);
    array![c, p, b]
}

#[executable]
fn main_poseidon(chain: felt252, data: Span<felt252>) -> Array<felt252> {
    let [c, p, b] = spend::spend::<felt252, poseidon::PoseidonSuite>(chain, data);
    array![c, p, b]
}
