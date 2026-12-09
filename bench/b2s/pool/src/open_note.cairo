//! Open notes for Pool V4 (`docs/open-note-spec.md`, ADR-0023): transaction-local destinations
//! filled by one external call, ABI-compatible with upstream adapters.
//!
//! An R0 spend authorizes one execution through its `intent` felt, computed as a Poseidon hash
//! over the adapter, call, budget (the spend's withdrawal), and ordered destinations. The pool
//! recomputes `intent`, pays the budget, calls the adapter, matches the returned
//! `OpenNoteDeposit` entries to the destinations, pulls the proceeds, and appends each funded
//! note's Blake2s commitment computed on chain from the actual amount.
//!
//! Two execution kinds exist:
//! - `INVOKE`: `privacy_invoke(calldata)` for stateless anonymizers (e.g. swaps or lending).
//! - `COMPUTE`: `privacy_invoke_with_computation([identity_commitment] ++ calldata)` for
//!   allowlisted shadow-account anonymizers. `identity_commitment = Poseidon(partial, 0)` where
//!   `partial = Poseidon('TEMPLAR_IDENTITY_V1', identity_lo, identity_hi)` hashes the two felts
//!   of the proven 256-bit Blake2s identity handle. The public nonce must be zero so shadow
//!   accounts stay separated by the private `scope` and cannot be enumerated on chain.
use core::hash::HashStateTrait;
use core::poseidon::{PoseidonTrait, poseidon_hash_span};
use starknet::ContractAddress;
use crate::digest::{is_zero, read_digest, read_u256};
use crate::spend::{Spend, Withdrawal, delivery_digest};

pub const INVOKE: u8 = 0;
pub const COMPUTE: u8 = 1;
pub const MAX_DESTINATIONS: u32 = 2;
pub const MAX_CALLDATA: u32 = 64;
/// Private outputs and funded open notes together, per transaction.
pub const MAX_NOTES: u32 = 4;

/// One open-note destination: a note of `token` for the owner committed by `inner` (two felts,
/// low u128 then high u128, as a deposit's `inner`), funded with at least `minimum`, with
/// `ciphertext` as its ten-felt delivery payload.
#[derive(Copy, Drop, Serde)]
pub struct OpenDestination {
    pub note_id: felt252,
    pub token: ContractAddress,
    pub minimum: u128,
    pub inner: Span<felt252>,
    pub ciphertext: Span<felt252>,
}

#[derive(Copy, Drop, Serde)]
pub struct ExecutionIntent {
    pub kind: u8,
    pub adapter: ContractAddress,
    /// Reserved; must be zero (shadow accounts are separated by the private scope).
    pub nonce: felt252,
    /// Last block number at which the execution may settle.
    pub expiry: u64,
    pub calldata: Span<felt252>,
    pub destinations: Span<OpenDestination>,
}

/// Wire layout matching upstream `privacy::objects::OpenNoteDeposit`.
#[derive(Copy, Drop, Serde)]
pub struct OpenNoteDeposit {
    pub note_id: felt252,
    pub token: ContractAddress,
    pub amount: u128,
}

pub fn selector_of(kind: u8) -> felt252 {
    if kind == INVOKE {
        selector!("privacy_invoke")
    } else {
        assert(kind == COMPUTE, 'EXECUTION_KIND');
        selector!("privacy_invoke_with_computation")
    }
}

/// Computes the execution intent hash for `spend` and `intent`.
pub fn hash_intent(spend: @Spend, intent: @ExecutionIntent) -> felt252 {
    hash_intent_of(*spend.chain, (*spend.pool).into(), *spend.asset, *spend.withdrawal, intent)
}

/// Computes `Poseidon('OPEN_EXEC_V1', chain, pool, asset, kind, adapter, nonce, budget_recipient,
/// budget_amount, expiry, selector, |calldata|, calldata..., |destinations|, (note_id, token,
/// minimum, inner_lo, inner_hi, delivery_digest)...)`.
pub fn hash_intent_of(
    chain: felt252,
    pool: felt252,
    asset: felt252,
    w: Withdrawal,
    intent: @ExecutionIntent,
) -> felt252 {
    assert(intent.calldata.len() <= MAX_CALLDATA, 'CALLDATA_LIMIT');
    let n = intent.destinations.len();
    assert(n > 0 && n <= MAX_DESTINATIONS, 'OPEN_NOTE_COUNT');
    assert(*intent.nonce == 0, 'EXECUTION_NONCE');
    let mut data = array![
        'OPEN_EXEC_V1',
        chain,
        pool,
        asset,
        (*intent.kind).into(),
        (*intent.adapter).into(),
        *intent.nonce,
        w.recipient.into(),
        w.amount.into(),
        (*intent.expiry).into(),
        selector_of(*intent.kind),
        intent.calldata.len().into(),
    ];
    data.append_span(*intent.calldata);
    data.append(n.into());
    for i in 0..n {
        let d = *intent.destinations.at(i);
        // Checked before any external effect: a zero `inner` would fund a note nobody can open.
        assert(d.note_id != 0, 'OPEN_NOTE_ID');
        assert(d.token.into() != 0, 'OPEN_NOTE_TOKEN');
        assert(d.minimum != 0, 'OPEN_NOTE_MINIMUM');
        assert(!is_zero(read_digest(d.inner)), 'OPEN_NOTE_INNER');
        for j in 0..i {
            assert((*intent.destinations.at(j)).note_id != d.note_id, 'DUPLICATE_NOTE_ID');
        }
        data.append(d.note_id);
        data.append(d.token.into());
        data.append(d.minimum.into());
        data.append_span(d.inner);
        data.append(delivery_digest(d.ciphertext));
    }
    poseidon_hash_span(data.span())
}

/// Computes the partial commitment of a proven 256-bit Blake2s identity handle (two felts).
pub fn partial_commitment(identity: Span<felt252>) -> felt252 {
    let _ = read_u256(identity);
    poseidon_hash_span(array!['TEMPLAR_IDENTITY_V1', *identity.at(0), *identity.at(1)].span())
}

/// Upstream's `commitment_from_partial`: `Poseidon(partial, nonce)`.
pub fn identity_commitment(partial: felt252, nonce: felt252) -> felt252 {
    PoseidonTrait::new().update(partial).update(nonce).finalize()
}
