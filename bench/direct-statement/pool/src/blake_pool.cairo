//! The measurement pool for Blake2s notes (`common.cairo` over `BlakeSuite`). Measurement only.
#[starknet::contract]
pub mod BlakePool {
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_block_number};
    use templar_direct_relation::blake::{BlakeSuite, Digest};
    use crate::common::{self, IPool, PoolState, ROOT_WINDOW, Spend};
    use crate::zeros::blake_zero;

    const SHIFT_32: NonZero<u128> = 0x100000000;

    fn half(w0: u32, w1: u32, w2: u32, w3: u32) -> u128 {
        w0.into() + w1.into() * 0x100000000 + w2.into() * 0x10000000000000000 + w3.into() * 0x1000000000000000000000000
    }

    fn split(x: u128) -> (u32, u32, u32, u32) {
        let (q, w0) = DivRem::div_rem(x, SHIFT_32);
        let (q, w1) = DivRem::div_rem(q, SHIFT_32);
        let (w3, w2) = DivRem::div_rem(q, SHIFT_32);
        (w0.try_into().unwrap(), w1.try_into().unwrap(), w2.try_into().unwrap(), w3.try_into().unwrap())
    }

    /// A digest as stored: the low and high u128 of its eight little-endian words.
    fn store(d: Digest) -> u256 {
        let [a, b, c, e, f, g, h, i] = d.unbox();
        u256 { low: half(a, b, c, e), high: half(f, g, h, i) }
    }

    fn load(u: u256) -> Digest {
        let (a, b, c, e) = split(u.low);
        let (f, g, h, i) = split(u.high);
        BoxTrait::new([a, b, c, e, f, g, h, i])
    }

    #[storage]
    struct Storage {
        verifier: ContractAddress,
        locked: bool,
        frontier: Map<u32, u256>,
        count: u64,
        root: u256,
        superseded_at: Map<u256, u64>,
        nullifiers: Map<u256, bool>,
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
        pub commitment: u256,
        pub digest: felt252,
        pub ciphertext: Span<felt252>,
    }

    #[derive(Drop, starknet::Event)]
    pub struct NullifierSpent {
        pub nullifier: u256,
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

    impl State of PoolState<ContractState, Digest> {
        fn frontier(self: @ContractState, level: u32) -> Digest {
            load(self.frontier.read(level))
        }

        fn set_frontier(ref self: ContractState, level: u32, d: Digest) {
            self.frontier.write(level, store(d));
        }

        fn count(self: @ContractState) -> u64 {
            self.count.read()
        }

        fn record_root(ref self: ContractState, root: Digest, count: u64) {
            self.superseded_at.write(self.root.read(), get_block_number() + 1);
            self.root.write(store(root));
            self.count.write(count);
        }

        fn root_known(self: @ContractState, root: Digest) -> bool {
            let k = store(root);
            if k == self.root.read() {
                return true;
            }
            let s = self.superseded_at.read(k);
            s != 0 && get_block_number() < s + ROOT_WINDOW
        }

        fn spend_nullifier(ref self: ContractState, nf: Digest) {
            let k = store(nf);
            assert(!self.nullifiers.read(k), 'NULLIFIER_USED');
            self.nullifiers.write(k, true);
            self.emit(NullifierSpent { nullifier: k });
        }

        fn note_published(ref self: ContractState, index: u64, commitment: Digest, digest: felt252, ciphertext: Span<felt252>) {
            self.delivery_digests.write(index, digest);
            self.emit(NotePublished { index, commitment: store(commitment), digest, ciphertext });
        }

        fn zero(level: u32) -> Digest {
            BoxTrait::new(blake_zero(level))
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
            common::deposit::<ContractState, Digest, State, BlakeSuite>(ref self, token, amount, inner, ciphertext);
            self.emit(Deposited { token, amount });
            self.locked.write(false);
        }

        fn apply_spend(ref self: ContractState, spend: Spend, binding: felt252, proof: Span<felt252>) {
            start(ref self);
            common::apply_spend::<ContractState, Digest, State, BlakeSuite>(ref self, spend, binding, proof);
            let w = spend.withdrawal;
            if w.amount != 0 {
                self.emit(Withdrawn { token: spend.token, recipient: w.recipient, amount: w.amount });
            }
            self.locked.write(false);
        }

        fn get_root(self: @ContractState) -> Span<felt252> {
            let r = self.root.read();
            array![r.low.into(), r.high.into()].span()
        }

        fn get_count(self: @ContractState) -> u64 {
            self.count.read()
        }
    }
}
