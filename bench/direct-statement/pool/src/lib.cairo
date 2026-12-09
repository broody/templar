//! Measurement pools for the direct statement: the pool work of a deposit and a spend, written once
//! over the statement's note-hash suite (`common.cairo`) and deployed for Blake2s and for felt252
//! Poseidon notes. Measurement only, never to be deployed.
pub mod blake_pool;
pub mod common;
pub mod mock_verifier;
pub mod poseidon_pool;
pub mod test_token;
pub mod zeros;
#[cfg(test)]
mod tests;
