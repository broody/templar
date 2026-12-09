//! A verifier that accepts every proof: the pools' verifier call, measured without a real proof
//! check (as the M31 measurement pools did).
#[starknet::contract]
pub mod MockVerifier {
    use crate::common::IVerifier;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Verifier of IVerifier<ContractState> {
        fn verify(self: @ContractState, proof: Span<felt252>, public_inputs: Span<felt252>) -> bool {
            true
        }
    }
}
