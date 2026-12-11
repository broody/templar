//! Test-only open-note adapters, fee tokens, replaceable statement stand-ins, and tree harness for
//! Pool V4 and routing adapter tests.
use starknet::ContractAddress;
use crate::open_note::OpenNoteDeposit;

#[derive(Copy, Drop, Serde)]
pub struct Proceeds {
    pub note_id: felt252,
    pub token: ContractAddress,
    pub amount: u128,
}

#[starknet::interface]
pub trait IMockSwapAdapter<T> {
    fn privacy_invoke(
        ref self: T, in_token: ContractAddress, in_amount: u128, proceeds: Span<Proceeds>,
    ) -> Span<OpenNoteDeposit>;
}

#[starknet::interface]
pub trait IMockShadowAnonymizer<T> {
    fn privacy_invoke_with_computation(
        ref self: T, identity_commitment: felt252, proceeds: Span<Proceeds>,
    ) -> (Span<OpenNoteDeposit>, Span<ContractAddress>);
    fn last_identity_commitment(self: @T) -> felt252;
}

fn pay_out(proceeds: Span<Proceeds>) -> Span<OpenNoteDeposit> {
    let caller = starknet::get_caller_address();
    let mut deposits = array![];
    for p in proceeds {
        // Approve the total for this token, so two proceeds in one token can both be pulled.
        let mut total: u256 = 0;
        for q in proceeds {
            if *q.token == *p.token {
                total += (*q.amount).into();
            }
        }
        let token = crate::spend::IERC20Dispatcher { contract_address: *p.token };
        crate::spend::IERC20DispatcherTrait::approve(token, caller, total);
        deposits.append(OpenNoteDeposit { note_id: *p.note_id, token: *p.token, amount: *p.amount });
    }
    deposits.span()
}

/// Upstream-shaped swap adapter (`privacy_invoke` returning `Span<OpenNoteDeposit>`).
#[starknet::contract]
pub mod MockSwapAdapter {
    use starknet::{ContractAddress, get_contract_address};
    use crate::open_note::OpenNoteDeposit;
    use crate::spend::{IERC20Dispatcher, IERC20DispatcherTrait};
    use super::Proceeds;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Impl of super::IMockSwapAdapter<ContractState> {
        fn privacy_invoke(
            ref self: ContractState,
            in_token: ContractAddress,
            in_amount: u128,
            proceeds: Span<Proceeds>,
        ) -> Span<OpenNoteDeposit> {
            let held = IERC20Dispatcher { contract_address: in_token }
                .balance_of(get_contract_address());
            assert(held >= in_amount.into(), 'BUDGET_NOT_RECEIVED');
            super::pay_out(proceeds)
        }
    }
}

/// Upstream-shaped shadow-account anonymizer (`privacy_invoke_with_computation`).
#[starknet::contract]
pub mod MockShadowAnonymizer {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_contract_address};
    use crate::open_note::OpenNoteDeposit;
    use super::Proceeds;

    #[storage]
    struct Storage {
        last: felt252,
    }

    #[abi(embed_v0)]
    impl Impl of super::IMockShadowAnonymizer<ContractState> {
        fn privacy_invoke_with_computation(
            ref self: ContractState, identity_commitment: felt252, proceeds: Span<Proceeds>,
        ) -> (Span<OpenNoteDeposit>, Span<ContractAddress>) {
            self.last.write(identity_commitment);
            (super::pay_out(proceeds), array![get_contract_address()].span())
        }

        fn last_identity_commitment(self: @ContractState) -> felt252 {
            self.last.read()
        }
    }
}

#[starknet::interface]
pub trait IEvil<T> {
    fn privacy_invoke(
        ref self: T,
        pool: ContractAddress,
        token: ContractAddress,
        amount: u128,
        note_id: felt252,
        mode: u8,
    ) -> Span<OpenNoteDeposit>;
}

#[starknet::interface]
pub trait IExtra<T> {
    fn privacy_invoke(
        ref self: T, token: ContractAddress, amount: u128, note_id: felt252,
    ) -> (Span<OpenNoteDeposit>, felt252);
}

/// Adversarial adapter: mode 0 honest, 1 re-enters Pool V4, 3 under-approves by 1, 5 tries to pull
/// from the pool, 6 returns no deposit, 7 returns a foreign `note_id`.
#[starknet::contract]
pub mod EvilAdapter {
    use starknet::{ContractAddress, get_caller_address, get_contract_address};
    use crate::open_note::OpenNoteDeposit;
    use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait};
    use crate::spend::{IERC20Dispatcher, IERC20DispatcherTrait};

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Impl of super::IEvil<ContractState> {
        fn privacy_invoke(
            ref self: ContractState,
            pool: ContractAddress,
            token: ContractAddress,
            amount: u128,
            note_id: felt252,
            mode: u8,
        ) -> Span<OpenNoteDeposit> {
            let erc = IERC20Dispatcher { contract_address: token };
            if mode == 1 {
                erc.approve(pool, 10);
                IPoolV4Dispatcher { contract_address: pool }
                    .deposit(
                        token, 10, array![1, 2].span(), array![1, 2, 3, 4, 5, 6, 7, 8, 9, 10].span(),
                    );
            }
            if mode == 6 {
                return array![].span();
            }
            // B1: re-enter the registry or the contact entry point from inside the callback.
            if mode == 8 {
                let mut pk = array![];
                for _ in 0..112_u32 {
                    pk.append(3);
                }
                IPoolV4Dispatcher { contract_address: pool }
                    .register(array![1, 2].span(), pk.span());
            }
            if mode == 9 {
                let mut record = array![];
                for _ in 0..184_u32 {
                    record.append(4);
                }
                IPoolV4Dispatcher { contract_address: pool }.publish_contact(record.span());
            }
            if mode == 7 {
                erc.approve(get_caller_address(), amount.into());
                return array![OpenNoteDeposit { note_id: note_id + 1, token, amount }].span();
            }
            if mode == 3 {
                erc.approve(get_caller_address(), (amount - 1).into());
            } else if mode == 5 {
                erc.transfer_from(pool, get_contract_address(), 1);
                erc.approve(get_caller_address(), amount.into());
            } else {
                erc.approve(get_caller_address(), amount.into());
            }
            array![OpenNoteDeposit { note_id, token, amount }].span()
        }
    }
}

/// Adversarial adapter that appends an unexpected trailing felt after its `Span<OpenNoteDeposit>`.
#[starknet::contract]
pub mod ExtraAdapter {
    use starknet::{ContractAddress, get_caller_address};
    use crate::open_note::OpenNoteDeposit;
    use crate::spend::{IERC20Dispatcher, IERC20DispatcherTrait};

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl Impl of super::IExtra<ContractState> {
        fn privacy_invoke(
            ref self: ContractState, token: ContractAddress, amount: u128, note_id: felt252,
        ) -> (Span<OpenNoteDeposit>, felt252) {
            IERC20Dispatcher { contract_address: token }
                .approve(get_caller_address(), amount.into());
            (array![OpenNoteDeposit { note_id, token, amount }].span(), 0)
        }
    }
}

/// Fee-on-transfer token whose `transfer_from` delivers one unit less than requested.
#[starknet::contract]
pub mod FeeToken {
    use starknet::storage::{Map, StorageMapReadAccess, StorageMapWriteAccess};
    use starknet::{ContractAddress, get_caller_address};
    use crate::spend::IERC20;

    #[storage]
    struct Storage {
        balances: Map<ContractAddress, u256>,
        allowances: Map<(ContractAddress, ContractAddress), u256>,
    }

    #[abi(embed_v0)]
    impl Erc20Impl of IERC20<ContractState> {
        fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
            self.allowances.write((get_caller_address(), spender), amount);
            true
        }

        fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
            let s = get_caller_address();
            self.balances.write(s, self.balances.read(s) - amount);
            self.balances.write(recipient, self.balances.read(recipient) + amount);
            true
        }

        fn transfer_from(
            ref self: ContractState,
            sender: ContractAddress,
            recipient: ContractAddress,
            amount: u256,
        ) -> bool {
            let sp = get_caller_address();
            self.allowances.write((sender, sp), self.allowances.read((sender, sp)) - amount);
            self.balances.write(sender, self.balances.read(sender) - amount);
            self.balances.write(recipient, self.balances.read(recipient) + amount - 1);
            true
        }

        fn balance_of(self: @ContractState, account: ContractAddress) -> u256 {
            self.balances.read(account)
        }
    }

    #[external(v0)]
    fn faucet(ref self: ContractState, to: ContractAddress, amount: u256) {
        self.balances.write(to, self.balances.read(to) + amount);
    }
}

/// Fee-on-top token (F17): charges the sender `amount + 1` while delivering `amount`, toggled per
/// direction (`pull` for `transfer_from`, `push` for `transfer`).
#[starknet::interface]
pub trait IFeeOnTop<T> {
    fn set_fees(ref self: T, pull: bool, push: bool);
    fn faucet(ref self: T, to: ContractAddress, amount: u256);
}

#[starknet::contract]
pub mod FeeOnTopToken {
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address};
    use crate::spend::IERC20;

    #[storage]
    struct Storage {
        balances: Map<ContractAddress, u256>,
        allowances: Map<(ContractAddress, ContractAddress), u256>,
        pull: bool,
        push: bool,
    }

    #[abi(embed_v0)]
    impl Erc20Impl of IERC20<ContractState> {
        fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
            self.allowances.write((get_caller_address(), spender), amount);
            true
        }

        fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
            let s = get_caller_address();
            let fee = if self.push.read() {
                1
            } else {
                0
            };
            self.balances.write(s, self.balances.read(s) - amount - fee);
            self.balances.write(recipient, self.balances.read(recipient) + amount);
            true
        }

        fn transfer_from(
            ref self: ContractState,
            sender: ContractAddress,
            recipient: ContractAddress,
            amount: u256,
        ) -> bool {
            let sp = get_caller_address();
            let fee = if self.pull.read() {
                1
            } else {
                0
            };
            self.allowances.write((sender, sp), self.allowances.read((sender, sp)) - amount);
            self.balances.write(sender, self.balances.read(sender) - amount - fee);
            self.balances.write(recipient, self.balances.read(recipient) + amount);
            true
        }

        fn balance_of(self: @ContractState, account: ContractAddress) -> u256 {
            self.balances.read(account)
        }
    }

    #[abi(embed_v0)]
    impl FeeImpl of super::IFeeOnTop<ContractState> {
        fn set_fees(ref self: ContractState, pull: bool, push: bool) {
            self.pull.write(pull);
            self.push.write(push);
        }

        fn faucet(ref self: ContractState, to: ContractAddress, amount: u256) {
            self.balances.write(to, self.balances.read(to) + amount);
        }
    }
}

#[starknet::interface]
pub trait IReplaceable<T> {
    fn replace(ref self: T, class_hash: starknet::ClassHash);
}

/// Stand-in statement account whose class can change in tests of the routing adapter's class checks.
#[starknet::contract]
pub mod ReplaceableStatement {
    use starknet::SyscallResultTrait;
    use starknet::syscalls::replace_class_syscall;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl ReplaceableImpl of super::IReplaceable<ContractState> {
        fn replace(ref self: ContractState, class_hash: starknet::ClassHash) {
            replace_class_syscall(class_hash).unwrap_syscall();
        }
    }
}

/// Second replaceable class so tests can swap a statement's class away and back.
#[starknet::contract]
pub mod ReplaceableStatementB {
    use starknet::SyscallResultTrait;
    use starknet::syscalls::replace_class_syscall;

    #[storage]
    struct Storage {}

    #[abi(embed_v0)]
    impl ReplaceableImpl of super::IReplaceable<ContractState> {
        fn replace(ref self: ContractState, class_hash: starknet::ClassHash) {
            replace_class_syscall(class_hash).unwrap_syscall();
        }
    }

    /// Distinguishes this class hash from `ReplaceableStatement`.
    #[external(v0)]
    fn which(self: @ContractState) -> felt252 {
        'B'
    }
}

/// Minimal contract embedding `tree_v4_component` for standalone tree tests.
#[starknet::interface]
pub trait ITreeHarness<TState> {
    fn insert_leaf(ref self: TState, leaf: Span<felt252>) -> u64;
    fn insert_two(ref self: TState, leaf0: Span<felt252>, leaf1: Span<felt252>) -> u64;
}

#[starknet::contract]
pub mod TreeHarness {
    use crate::digest::read_digest;
    use crate::tree::tree_v4_component;
    use crate::tree::tree_v4_component::TreeV4InternalTrait;

    component!(path: tree_v4_component, storage: tree, event: TreeEvent);

    #[storage]
    pub struct Storage {
        #[substorage(v0)]
        pub tree: tree_v4_component::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        TreeEvent: tree_v4_component::Event,
    }

    #[constructor]
    fn constructor(ref self: ContractState, store_nodes: bool, root_window: u64) {
        self.tree.initializer(store_nodes, root_window);
    }

    #[abi(embed_v0)]
    impl TreeImpl = tree_v4_component::TreeV4<ContractState>;

    #[abi(embed_v0)]
    impl HarnessImpl of super::ITreeHarness<ContractState> {
        fn insert_leaf(ref self: ContractState, leaf: Span<felt252>) -> u64 {
            self.tree.insert_leaf(read_digest(leaf))
        }

        fn insert_two(ref self: ContractState, leaf0: Span<felt252>, leaf1: Span<felt252>) -> u64 {
            self.tree.insert_two(read_digest(leaf0), read_digest(leaf1))
        }
    }
}

/// Account that delegates `__execute__` to a target class hash via `library_call_syscall`.
/// Used to verify that library-calling `R0Statement` emits from the caller's own address and class.
#[starknet::contract(account)]
pub mod LibraryCallAccount {
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::syscalls::library_call_syscall;
    use starknet::{ClassHash, SyscallResultTrait};

    #[storage]
    struct Storage {
        target: ClassHash,
    }

    #[constructor]
    fn constructor(ref self: ContractState, target: ClassHash) {
        self.target.write(target);
    }

    #[external(v0)]
    fn __validate__(self: @ContractState, data: Span<felt252>) -> felt252 {
        'VALID'
    }

    #[external(v0)]
    fn __execute__(ref self: ContractState, data: Span<felt252>) {
        let mut cd = array![];
        data.serialize(ref cd);
        library_call_syscall(self.target.read(), selector!("__execute__"), cd.span())
            .unwrap_syscall();
    }
}

/// Emits one event with `n` data felts, to check the event data limit in tests.
#[starknet::contract]
pub mod EventSizeProbe {
    #[storage]
    struct Storage {}

    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        Probe: Probe,
    }

    #[derive(Drop, starknet::Event)]
    struct Probe {
        data: Span<felt252>,
    }

    #[external(v0)]
    fn emit_data(ref self: ContractState, n: u32) {
        let mut data = array![];
        for i in 0..n {
            data.append(i.into());
        }
        self.emit(Probe { data: data.span() });
    }
}
