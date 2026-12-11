//! R0 spend data, delivery digest, binding, token/verifier interfaces, and mock verifier for Pool V4.
//!
//! The binding matches `templar_b2s_relation::spend::spend` field for field:
//! `Poseidon('TMR0_BIND_B2S', chain, pool, asset, root, nf0, nf1, cm0, d0, cm1, d1,
//! recipient, amount, intent, identity, valid_until)`.
//! Each 256-bit Blake2s digest travels as two felts, low u128 then high u128.
use core::poseidon::poseidon_hash_span;
use starknet::ContractAddress;
use templar_b2s_relation::blake::BINDING_TAG;
use crate::digest::{DIGEST_FELTS, is_active};

#[derive(Copy, Drop, Serde)]
pub struct Output {
    /// Two felts: low u128, then high u128 of the 256-bit Blake2s note commitment.
    pub commitment: Span<felt252>,
    pub ciphertext: Span<felt252>,
}

#[derive(Copy, Drop, Serde)]
pub struct Withdrawal {
    /// Zero with a zero amount when the spend withdraws nothing.
    pub recipient: ContractAddress,
    pub amount: u128,
}

/// Public spend data for an R0 Blake2s spend.
#[derive(Copy, Drop, Serde)]
pub struct Spend {
    pub chain: felt252,
    pub pool: ContractAddress,
    /// Asset identifier on exit (a withdrawal or an intent), or zero for an in-pool transfer.
    pub asset: felt252,
    /// Two felts: a Blake2s root accepted by the pool's tree.
    pub root: Span<felt252>,
    /// Four felts: two 256-bit Blake2s nullifiers (dummy input's included).
    pub nullifiers: Span<felt252>,
    /// Exactly two outputs, both with a nonzero commitment and a ciphertext.
    pub outputs: Span<Output>,
    pub withdrawal: Withdrawal,
    /// Zero for an ordinary spend, or the felt252 Poseidon execution intent otherwise.
    pub intent: felt252,
    /// Two felts: the 256-bit Blake2s shadow-account identity handle, or `[0, 0]` when unused.
    pub identity: Span<felt252>,
    /// Last block number at which the pool accepts the spend.
    pub valid_until: u64,
    pub binding: felt252,
}

/// Felts in a note ciphertext (`PAYLOAD_LENGTH`).
pub const PAYLOAD_LENGTH: u32 = 10;
/// Bytes in a note ciphertext: ten full 31-byte words (`docs/wallet-formats-spec.md` §6.1).
pub const NOTE_BYTES: felt252 = 310;
/// Every word of a byte payload is below 2^248 (31 bytes).
pub const WORD_BOUND: u256 = 0x100000000000000000000000000000000000000000000000000000000000000;

/// Delivery digest of a 310-byte note ciphertext: `Poseidon('CTRL_DELIVERY_V1', 310, w0, ..., w9)`.
/// The byte length keeps it apart from the M31 pool's 304-byte sealed boxes, which also take ten
/// felts.
pub fn delivery_digest(ciphertext: Span<felt252>) -> felt252 {
    assert(ciphertext.len() == PAYLOAD_LENGTH, 'PAYLOAD_LENGTH');
    let mut data = array!['CTRL_DELIVERY_V1', NOTE_BYTES];
    for word in ciphertext {
        let integer: u256 = (*word).into();
        assert(integer < WORD_BOUND, 'PAYLOAD_WORD');
        data.append(*word);
    }
    poseidon_hash_span(data.span())
}

/// Computes `(binding, delivery0, delivery1)` from `s` so the pool hashes each ciphertext once.
pub fn compute_binding_and_deliveries(s: @Spend) -> (felt252, felt252, felt252) {
    assert(s.root.len() == DIGEST_FELTS, 'ROOT_LENGTH');
    assert(s.nullifiers.len() == 2 * DIGEST_FELTS, 'INPUT_COUNT');
    assert(s.outputs.len() == 2, 'OUTPUT_COUNT');
    assert(s.identity.len() == DIGEST_FELTS, 'IDENTITY_LENGTH');
    let o0 = *s.outputs.at(0);
    let o1 = *s.outputs.at(1);
    assert(o0.commitment.len() == DIGEST_FELTS, 'COMMITMENT_LENGTH');
    assert(is_active(o0.commitment), 'ZERO_COMMITMENT');
    let d0 = delivery_digest(o0.ciphertext);
    assert(o1.commitment.len() == DIGEST_FELTS, 'COMMITMENT_LENGTH');
    assert(is_active(o1.commitment), 'ZERO_COMMITMENT');
    let d1 = delivery_digest(o1.ciphertext);
    let mut data = array![BINDING_TAG, *s.chain, (*s.pool).into(), *s.asset];
    data.append_span(*s.root);
    data.append_span(*s.nullifiers);
    data.append_span(o0.commitment);
    data.append(d0);
    data.append_span(o1.commitment);
    data.append(d1);
    let w = *s.withdrawal;
    data.append(w.recipient.into());
    data.append(w.amount.into());
    data.append(*s.intent);
    data.append_span(*s.identity);
    data.append((*s.valid_until).into());
    (poseidon_hash_span(data.span()), d0, d1)
}

/// Computes the statement binding for `s`.
pub fn compute_binding(s: @Spend) -> felt252 {
    let (binding, _, _) = compute_binding_and_deliveries(s);
    binding
}

#[starknet::interface]
pub trait IVerifier<TState> {
    fn verify(self: @TState, proof: Span<felt252>, public_inputs: Span<felt252>) -> bool;
}

#[starknet::interface]
pub trait IERC20<TState> {
    fn approve(ref self: TState, spender: ContractAddress, amount: u256) -> bool;
    fn transfer(ref self: TState, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(
        ref self: TState, sender: ContractAddress, recipient: ContractAddress, amount: u256,
    ) -> bool;
    fn balance_of(self: @TState, account: ContractAddress) -> u256;
}

/// Test-only stand-in verifier with a fixed verdict set at deployment.
#[starknet::contract]
pub mod MockVerifier {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};

    #[storage]
    struct Storage {
        verdict: bool,
    }

    #[constructor]
    fn constructor(ref self: ContractState, verdict: bool) {
        self.verdict.write(verdict);
    }

    #[abi(embed_v0)]
    impl VerifierImpl of super::IVerifier<ContractState> {
        fn verify(self: @ContractState, proof: Span<felt252>, public_inputs: Span<felt252>) -> bool {
            self.verdict.read()
        }
    }
}
