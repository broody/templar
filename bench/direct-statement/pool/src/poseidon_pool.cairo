//! The measurement pool for felt252 Poseidon notes (`common.cairo` over `PoseidonSuite`). Measurement only.
#[starknet::contract]
pub mod PoseidonPool {
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_block_number};
    use templar_direct_relation::poseidon::PoseidonSuite;
    use crate::common::{self, IPool, PoolState, ROOT_WINDOW, Spend};
    use crate::zeros::poseidon_zero;

    fn store(d: felt252) -> felt252 {
        d
    }

    fn load(d: felt252) -> felt252 {
        d
    }

    #[storage]
    struct Storage {
        verifier: ContractAddress,
        locked: bool,
        frontier: Map<u32, felt252>,
        count: u64,
        root: felt252,
        superseded_at: Map<felt252, u64>,
        nullifiers: Map<felt252, bool>,
        delivery_digests: Map<u64, felt252>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        NotePublished: NotePublished,
        NullifierSpent: NullifierSpent,
        Deposited: Deposited,
        Withdrawn: Withdrawn,
    }

    #[derive(Drop, starknet::Event)]
    pub struct NotePublished {
        pub index: u64,
        pub commitment: felt252,
        pub digest: felt252,
        pub ciphertext: Span<felt252>,
    }

    #[derive(Drop, starknet::Event)]
    pub struct NullifierSpent {
        pub nullifier: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Deposited {
        pub token: ContractAddress,
        pub amount: u128,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Withdrawn {
        pub token: ContractAddress,
        pub recipient: ContractAddress,
        pub amount: u128,
    }

    #[constructor]
    fn constructor(ref self: ContractState, verifier: ContractAddress) {
        self.verifier.write(verifier);
        self.root.write(store(State::zero(common::TREE_DEPTH)));
    }

    impl State of PoolState<ContractState, felt252> {
        fn frontier(self: @ContractState, level: u32) -> felt252 {
            load(self.frontier.read(level))
        }

        fn set_frontier(ref self: ContractState, level: u32, d: felt252) {
            self.frontier.write(level, store(d));
        }

        fn count(self: @ContractState) -> u64 {
            self.count.read()
        }

        fn record_root(ref self: ContractState, root: felt252, count: u64) {
            self.superseded_at.write(self.root.read(), get_block_number() + 1);
            self.root.write(store(root));
            self.count.write(count);
        }

        fn root_known(self: @ContractState, root: felt252) -> bool {
            let k = store(root);
            if k == self.root.read() {
                return true;
            }
            let s = self.superseded_at.read(k);
            s != 0 && get_block_number() < s + ROOT_WINDOW
        }

        fn spend_nullifier(ref self: ContractState, nf: felt252) {
            let k = store(nf);
            assert(!self.nullifiers.read(k), 'NULLIFIER_USED');
            self.nullifiers.write(k, true);
            self.emit(NullifierSpent { nullifier: k });
        }

        fn note_published(ref self: ContractState, index: u64, commitment: felt252, digest: felt252, ciphertext: Span<felt252>) {
            self.delivery_digests.write(index, digest);
            self.emit(NotePublished { index, commitment: store(commitment), digest, ciphertext });
        }

        fn zero(level: u32) -> felt252 {
            poseidon_zero(level)
        }

        fn verifier(self: @ContractState) -> ContractAddress {
            self.verifier.read()
        }
    }

    fn start(ref self: ContractState) {
        assert(!self.locked.read(), 'REENTRANCY');
        self.locked.write(true);
    }

    #[abi(embed_v0)]
    impl Pool of IPool<ContractState> {
        fn deposit(ref self: ContractState, token: ContractAddress, amount: u128, inner: Span<felt252>, ciphertext: Span<felt252>) {
            start(ref self);
            common::deposit::<ContractState, felt252, State, PoseidonSuite>(ref self, token, amount, inner, ciphertext);
            self.emit(Deposited { token, amount });
            self.locked.write(false);
        }

        fn apply_spend(ref self: ContractState, spend: Spend, binding: felt252, proof: Span<felt252>) {
            start(ref self);
            common::apply_spend::<ContractState, felt252, State, PoseidonSuite>(ref self, spend, binding, proof);
            let w = spend.withdrawal;
            if w.amount != 0 {
                self.emit(Withdrawn { token: spend.token, recipient: w.recipient, amount: w.amount });
            }
            self.locked.write(false);
        }

        fn get_root(self: @ContractState) -> Span<felt252> {
            array![self.root.read()].span()
        }

        fn get_count(self: @ContractState) -> u64 {
            self.count.read()
        }
    }
}
