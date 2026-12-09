//! Blake2s digest helpers for Pool V4.
//!
//! Digests are 256-bit Blake2s digests stored on chain as `u256`. They travel in calldata and
//! events as two felts, the low u128 half followed by the high u128 half. All note and tree
//! hashing delegates directly to `templar_b2s_relation::blake`, so the pool and the statement
//! cannot disagree.
use templar_b2s_relation::blake;
pub use templar_b2s_relation::blake::Digest;

/// Number of felts per 256-bit digest in calldata and events.
pub const DIGEST_FELTS: u32 = 2;

/// Reads a 256-bit digest from calldata as `u256`, checking length and u128 range.
pub fn read_u256(words: Span<felt252>) -> u256 {
    assert(words.len() == DIGEST_FELTS, 'DIGEST_LENGTH');
    let low: u128 = (*words.at(0)).try_into().expect('DIGEST_WORD');
    let high: u128 = (*words.at(1)).try_into().expect('DIGEST_WORD');
    u256 { low, high }
}

/// Reads a 256-bit digest from calldata into its eight little-endian u32 words.
pub fn read_digest(words: Span<felt252>) -> Digest {
    blake::from_u256(read_u256(words))
}

/// Converts a stored `u256` digest to its two-felt calldata and event representation.
pub fn to_span(u: u256) -> Span<felt252> {
    array![u.low.into(), u.high.into()].span()
}

/// Converts a digest to its two-felt calldata and event representation.
pub fn digest_to_span(d: Digest) -> Span<felt252> {
    let [lo, hi] = blake::to_felts(d);
    array![lo, hi].span()
}

pub fn to_u256(d: Digest) -> u256 {
    blake::to_u256(d)
}

pub fn from_u256(u: u256) -> Digest {
    blake::from_u256(u)
}

pub fn is_zero(d: Digest) -> bool {
    blake::is_zero(d)
}

pub fn eq(a: Digest, b: Digest) -> bool {
    blake::eq(a, b)
}

/// Returns whether a calldata digest span has any nonzero felt.
pub fn is_active(words: Span<felt252>) -> bool {
    let mut active = false;
    for w in words {
        if *w != 0 {
            active = true;
        }
    }
    active
}

/// Computes an ordinary note commitment using the relation's Blake2s suite.
pub fn commitment(chain: felt252, pool: felt252, asset: felt252, amount: u128, inner: Digest) -> Digest {
    blake::note(chain, pool, asset, amount, inner)
}

/// Computes a Merkle tree node using the relation's Blake2s suite.
pub fn node(level: u32, left: Digest, right: Digest) -> Digest {
    blake::node(level, left, right)
}
