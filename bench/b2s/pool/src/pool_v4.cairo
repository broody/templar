//! Templar Pool V4: Pool V3's behaviour for R0 spends over 256-bit Blake2s notes.
//!
//! Changes from Pool V3 (`bench/m31-pool/cairo/src/pool_v3.cairo`):
//! - Digests (roots, nullifiers, commitments, deposit `inner`, and identity handles) are 256-bit
//!   Blake2s digests, travelling as two felts and stored as `u256`.
//! - Note commitments and tree nodes call `templar_b2s_relation::blake` directly.
//! - The depth-32 tree keeps V3's block-height root window and adds the complete-left-node
//!   frontier rule.
//! - Spend binding uses `TMR0_BIND_B2S` matching `templar_b2s_relation::spend::spend`.
//! - Policy spends use their own P1 verifier kind and settlement entry point.
//!
//! B1 (`docs/pool-v4-spec.md` §11) adds post-quantum delivery:
//! - 310-byte note ciphertexts (`spend.cairo`);
//! - a write-once recipient registry, with no `receiver` uniqueness (§7.1);
//! - contact records (§7.2);
//! - five running accumulators with per-stream counts and checkpoints (§7.3 to §7.5).
//!
//! The default initializer keeps the existing rules for ERC20/ERC721/ERC1155 deposits and payouts, F17
//! exact-balance checks, `valid_until` expiry with `E` and `Q`, one-time `initialize`, timelocked
//! `propose`/`apply`/`cancel`, two-step ownership, events and views.
//! `initialize_gated` enables the admission pilot. `initialize_provisional` selects F1 only.
use starknet::ContractAddress;

/// The verifier kinds supported by Pool V4.
pub const R0: felt252 = 'R0';
pub const P1: felt252 = 'P1';
pub const F1: felt252 = 'F1';

/// A checkpoint of each accumulator every this many events of its stream (pool V4 spec §7.5).
pub const CHECKPOINT_INTERVAL: u64 = 1024;
/// Accumulator tags, which also name each stream's checkpoints (formats spec §7.1).
pub const ACC_CONTACT_TAG: felt252 = 'TMPL_ACC_CNT_V1';
pub const ACC_NOTE_TAG: felt252 = 'TMPL_ACC_NOTE_V1';
pub const ACC_NF_TAG: felt252 = 'TMPL_ACC_NF_V1';
pub const ACC_OPEN_TAG: felt252 = 'TMPL_ACC_OPEN_V1';
pub const ACC_ASSET_TAG: felt252 = 'TMPL_ACC_ASSET_V1';
pub const CONTACT_ITEM_TAG: felt252 = 'TMPL_CNT_V1';
pub const REGISTRY_COMMIT_TAG: felt252 = 'TMPL_REG_V1';
/// Byte lengths bound into the registry commitment and the contact digest.
pub const REGISTRY_ENTRY_BYTES: felt252 = 3489;
pub const CONTACT_RECORD_BYTES: felt252 = 5681;
/// `pk_kem` is 3,457 bytes: 111 full words and a 16-byte last word.
pub const REGISTRY_PK_FELTS: u32 = 112;
/// A contact record is 5,681 bytes: 183 full words and an 8-byte last word.
pub const CONTACT_RECORD_FELTS: u32 = 184;

/// Each stream's count (pool V4 spec §3.2). `notes` is the tree's leaf count.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct Counts {
    pub contacts: u64,
    pub notes: u64,
    pub nullifiers: u64,
    pub open_fundings: u64,
    pub assets: u64,
}

/// The five running accumulators (pool V4 spec §7.3).
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct Accumulators {
    pub contact: felt252,
    pub note: felt252,
    pub nullifier: felt252,
    pub open_funded: felt252,
    pub asset: felt252,
}

#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct Parameters {
    /// `E`, in blocks.
    pub expiry_window: u64,
    /// `Q`, in blocks.
    pub quantum: u64,
    /// `W`, in blocks.
    pub root_window: u64,
    /// `T`, in seconds.
    pub timelock: u64,
}

#[starknet::interface]
pub trait IPoolV4<TState> {
    fn deposit(
        ref self: TState,
        token: ContractAddress,
        amount: u128,
        inner: Span<felt252>,
        ciphertext: Span<felt252>,
    );
    fn apply_spend(ref self: TState, spend: crate::spend::Spend, proof: Span<felt252>);
    fn apply_policy_spend(
        ref self: TState, spend: crate::policy::PolicySpend, data: Span<felt252>,
        ciphertexts: Span<Span<felt252>>, proof: Span<felt252>,
    );
    fn apply_spend_with_invoke(
        ref self: TState,
        spend: crate::spend::Spend,
        intent: crate::open_note::ExecutionIntent,
        proof: Span<felt252>,
    );
    fn get_nullifier_spent(self: @TState, nullifier: Span<felt252>) -> bool;
    fn get_delivery_digest(self: @TState, index: u64) -> felt252;
    fn get_asset(self: @TState, asset: felt252) -> crate::assets::AssetInfo;
    fn get_contract_standard(self: @TState, contract: ContractAddress) -> u16;
    fn get_held(self: @TState, asset: felt252) -> u256;
    fn get_parameters(self: @TState) -> Parameters;
    /// Registers the caller's own address, write-once (pool V4 spec §7.1). The pool doesn't refuse
    /// a `receiver` that another address registered.
    fn register(ref self: TState, receiver: Span<felt252>, pk_kem: Span<felt252>);
    /// Publishes a 184-felt contact record (pool V4 spec §7.2).
    fn publish_contact(ref self: TState, record: Span<felt252>);
    /// Views for tests, tools and indexers. Wallets prove the storage slots instead (§11).
    fn get_registry_commitment(self: @TState, address: ContractAddress) -> felt252;
    fn get_registration_contact_count(self: @TState, address: ContractAddress) -> u64;
    fn get_counts(self: @TState) -> Counts;
    fn get_accumulators(self: @TState) -> Accumulators;
    /// Returns `(value, block)` of checkpoint `k` of `stream`, or `(0, 0)` if none was written.
    fn get_checkpoint(self: @TState, stream: felt252, k: u64) -> (felt252, u64);
    /// Sets both verifiers and the initial shadow-class allowlist once, before any deposit.
    fn initialize(
        ref self: TState,
        r0_verifier: ContractAddress,
        p1_verifier: ContractAddress,
        shadow_classes: Span<starknet::ClassHash>,
    );
    /// Alternative one-time bootstrap for the single-asset admission pilot.
    fn initialize_gated(
        ref self: TState,
        r0_verifier: ContractAddress,
        p1_verifier: ContractAddress,
        config: crate::spigot::GateConfig,
    );
    /// Proposes an owner change applicable within `[eta, eta + T]`.
    /// `key` is `R0` or `P1` (value: verifier address), or a shadow class hash (value: 1 or 0).
    fn propose(ref self: TState, key: felt252, value: felt252);
    fn apply(ref self: TState, key: felt252);
    fn cancel(ref self: TState, key: felt252);
    /// Returns the pending `(value, eta)` for `key`, or `(0, 0)` when none.
    fn get_proposal(self: @TState, key: felt252) -> (felt252, u64);
    fn get_verifier(self: @TState, kind: felt252) -> ContractAddress;
    /// Starts a two-step ownership transfer to `new_owner`; zero cancels a pending transfer.
    fn transfer_ownership(ref self: TState, new_owner: ContractAddress);
    fn accept_ownership(ref self: TState);
    fn get_owner(self: @TState) -> ContractAddress;
    fn get_pending_owner(self: @TState) -> ContractAddress;
    fn is_shadow_class(self: @TState, class_hash: starknet::ClassHash) -> bool;
}

#[starknet::contract]
pub mod PoolV4 {
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::{call_contract_syscall, get_class_hash_at_syscall};
    use starknet::{
        ClassHash, ContractAddress, SyscallResultTrait, get_block_number, get_block_timestamp,
        get_caller_address, get_contract_address, get_tx_info,
    };
    use templar_b2s_relation::provisional as f1;
    use crate::provisional::ProvisionalSpend;
    use super::F1;
    use crate::assets::{
        AssetInfo, ERC1155, ERC20, ERC721, IAssetReceiver, IERC1155Dispatcher,
        IERC1155DispatcherTrait, IERC1155_ID, IERC1155_RECEIVER_ID, IERC721Dispatcher,
        IERC721DispatcherTrait, IERC721_ID, IERC721_RECEIVER_ID, ISRC5Dispatcher,
        ISRC5DispatcherTrait, ISRC5_ID, asset_id, below_bound,
    };
    use crate::digest::{
        DIGEST_FELTS, Digest, commitment, from_u256, node, is_active, is_zero, read_digest, read_u256, to_u256,
    };
    use crate::open_note::{
        COMPUTE, ExecutionIntent, INVOKE, MAX_NOTES, OpenNoteDeposit, hash_intent_of,
        identity_commitment, partial_commitment, selector_of,
    };
    use crate::policy::{PolicySpend, FIXED, MAX_POLICY_DATA, call_controller, key, policy_binding};
    use core::poseidon::poseidon_hash_span;
    use crate::spend::{
        IERC20Dispatcher, IERC20DispatcherTrait, IVerifierDispatcher, IVerifierDispatcherTrait,
        Spend, WORD_BOUND, compute_binding_and_deliveries, delivery_digest,
    };
    use crate::spigot::{
        self, Bucket, GateConfig, Grant, OrderKey, Request, Review, Usage, PAUSED,
    };
    use crate::tree::tree_v4_component;
    use crate::tree::tree_v4_component::TreeV4InternalTrait;
    use super::{
        ACC_ASSET_TAG, ACC_CONTACT_TAG, ACC_NF_TAG, ACC_NOTE_TAG, ACC_OPEN_TAG, Accumulators,
        CHECKPOINT_INTERVAL, CONTACT_ITEM_TAG, CONTACT_RECORD_BYTES, CONTACT_RECORD_FELTS, Counts,
        Parameters, R0, P1, REGISTRY_COMMIT_TAG, REGISTRY_ENTRY_BYTES, REGISTRY_PK_FELTS,
    };

    component!(path: tree_v4_component, storage: tree, event: TreeEvent);

    // Current bucket plus the full window of prior buckets, including the oldest overlap.
    const HOUR_WIDTH: u64 = 300;
    const HOUR_SLOTS: u64 = 13;
    const DAY_WIDTH: u64 = 3600;
    const DAY_SLOTS: u64 = 25;

    /// Hook `data`: two `inner` felts, then the ten-felt ciphertext.
    const HOOK_DATA_LEN: u32 = DIGEST_FELTS + 10;
    /// Bound on `E` and `Q` so `block + E + Q` never overflows.
    const MAX_BLOCKS: u64 = 0xffffffff;
    /// Bound on `pk_kem`'s 16-byte last word.
    const TWO_128: u256 = 0x100000000000000000000000000000000;
    /// Bound on a contact record's 8-byte last word.
    const TWO_64: u256 = 0x10000000000000000;

    #[storage]
    pub struct Storage {
        owner: ContractAddress,
        pending_owner: ContractAddress,
        /// Keyed by verifier kind (R0 and P1, or F1 alone).
        verifiers: Map<felt252, ContractAddress>,
        /// Proposals keyed by a verifier kind or a shadow class hash. Zero eta means no proposal.
        pending_values: Map<felt252, felt252>,
        pending_etas: Map<felt252, u64>,
        expiry_window: u64,
        quantum: u64,
        timelock: u64,
        /// Spent 256-bit Blake2s nullifiers.
        nullifiers: Map<u256, bool>,
        delivery_digests: Map<u64, felt252>,
        shadow_classes: Map<ClassHash, bool>,
        locked: bool,
        // A nonzero version selects gated admission permanently at bootstrap.
        gate_config: GateConfig,
        gate_version: u64,
        gate_mode: u8,
        gate_serial: u64,
        gate_last: u64,
        gate_tight: bool,
        gate_open: u128,
        gate_buckets: Map<(u64, u64), Bucket>,
        gate_grants: Map<OrderKey, Grant>,
        gate_reviews: Map<u64, Review>,
        origins: Map<u64, u32>,
        decisions: Map<(u32, u32), u256>,
        assets: Map<felt252, AssetInfo>,
        contract_standard: Map<ContractAddress, u16>,
        held: Map<felt252, u256>,
        // B1 (pool V4 spec §3.2). Wallets prove these slots by name, so the names are fixed.
        registry_commitments: Map<ContractAddress, felt252>,
        registration_contact_counts: Map<ContractAddress, u64>,
        contact_count: u64,
        nullifier_count: u64,
        open_funded_count: u64,
        asset_count: u64,
        contact_accumulator: felt252,
        note_accumulator: felt252,
        nullifier_accumulator: felt252,
        open_funded_accumulator: felt252,
        asset_accumulator: felt252,
        checkpoint_values: Map<(felt252, u64), felt252>,
        checkpoint_blocks: Map<(felt252, u64), u64>,
        #[substorage(v0)]
        pub tree: tree_v4_component::Storage,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        TreeEvent: tree_v4_component::Event,
        GateConfigured: GateConfigured,
        IncidentChanged: IncidentChanged,
        Admission: Admission,
        Decision: Decision,
        ReviewClosed: ReviewClosed,
        NotePublished: NotePublished,
        NullifierSpent: NullifierSpent,
        Deposited: Deposited,
        Withdrawn: Withdrawn,
        AssetRegistered: AssetRegistered,
        ShadowClassSet: ShadowClassSet,
        OpenNoteFunded: OpenNoteFunded,
        VerifierChanged: VerifierChanged,
        Proposed: Proposed,
        Cancelled: Cancelled,
        OwnershipTransferStarted: OwnershipTransferStarted,
        OwnershipTransferred: OwnershipTransferred,
        RecipientRegistered: RecipientRegistered,
        ContactPublished: ContactPublished,
        PolicySettled: PolicySettled,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct GateConfigured {
        pub config: GateConfig,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct IncidentChanged {
        pub version: u64,
        pub mode: u8,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct Admission {
        #[key]
        pub serial: u64,
        pub version: u64,
        pub enhanced: bool,
        pub cutoff: u64,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct Decision {
        #[key]
        pub serial: u64,
        pub origin: u32,
        pub code: u8,
        pub root: u256,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct ReviewClosed {
        #[key]
        pub serial: u64,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct NotePublished {
        pub index: u64,
        pub commitment: u256,
        pub digest: felt252,
        pub ciphertext: Span<felt252>,
    }

    /// `position` is the event's place in its stream (pool V4 spec §3.4). It is not hashed.
    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct NullifierSpent {
        pub position: u64,
        pub nullifier: u256,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct Deposited {
        pub asset: felt252,
        pub amount: u128,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct Withdrawn {
        pub asset: felt252,
        pub recipient: ContractAddress,
        pub amount: u128,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct PolicySettled {
        pub nullifier: felt252,
        pub controller: ContractAddress,
        pub handle: felt252,
        pub policy_id: felt252,
        pub outcome: u8,
        pub x: u128,
        pub first_index: u64,
        pub by_controller: bool,
    }

    /// Indexers must read this event from the pool's address only.
    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct AssetRegistered {
        pub position: u64,
        pub asset: felt252,
        pub standard: u16,
        pub contract: ContractAddress,
        pub id: u256,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct ShadowClassSet {
        pub class_hash: ClassHash,
        pub allowed: bool,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct OpenNoteFunded {
        pub position: u64,
        pub note_id: felt252,
        pub index: u64,
        pub token: ContractAddress,
        pub amount: u128,
    }

    /// One registry entry (pool V4 spec §3.4). `address` is a key, so a payer can fetch one entry.
    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct RecipientRegistered {
        #[key]
        pub address: ContractAddress,
        pub contact_count: u64,
        pub commitment: felt252,
        pub receiver: u256,
        pub pk_kem: Span<felt252>,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct ContactPublished {
        pub contact_index: u64,
        pub record: Span<felt252>,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct VerifierChanged {
        #[key]
        pub kind: felt252,
        pub verifier: ContractAddress,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct Proposed {
        #[key]
        pub key: felt252,
        pub value: felt252,
        pub eta: u64,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct Cancelled {
        #[key]
        pub key: felt252,
        pub value: felt252,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct OwnershipTransferStarted {
        pub previous_owner: ContractAddress,
        pub new_owner: ContractAddress,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct OwnershipTransferred {
        pub previous_owner: ContractAddress,
        pub new_owner: ContractAddress,
    }

    /// `E`, `Q`, and `W` are in blocks, and `T` is in seconds.
    /// `W >= E + Q` ensures a root read at `latest` stays valid through the derived `valid_until`.
    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        store_nodes: bool,
        expiry_window: u64,
        quantum: u64,
        root_window: u64,
        timelock: u64,
    ) {
        assert(owner.into() != 0, 'ZERO_OWNER');
        assert(quantum != 0 && quantum <= MAX_BLOCKS && expiry_window <= MAX_BLOCKS, 'EXPIRY_RULES');
        assert(root_window >= expiry_window + quantum, 'ROOT_WINDOW');
        assert(timelock != 0, 'TIMELOCK');
        self.owner.write(owner);
        self.expiry_window.write(expiry_window);
        self.quantum.write(quantum);
        self.timelock.write(timelock);
        self.tree.initializer(store_nodes, root_window);
        self.emit(OwnershipTransferred { previous_owner: 0.try_into().unwrap(), new_owner: owner });
    }

    #[abi(embed_v0)]
    impl TreeImpl = tree_v4_component::TreeV4<ContractState>;

    #[abi(embed_v0)]
    impl PoolImpl of super::IPoolV4<ContractState> {
        /// ERC20 deposit. Pulls `amount` and checks both the pool's and the caller's exact deltas.
        fn deposit(
            ref self: ContractState,
            token: ContractAddress,
            amount: u128,
            inner: Span<felt252>,
            ciphertext: Span<felt252>,
        ) {
            self.start();
            let inner = read_digest(inner);
            assert(token.into() != 0 && amount != 0 && !is_zero(inner), 'BAD_DEPOSIT');
            let asset: felt252 = token.into();
            // An identifier registered as an NFT asset is never an ERC20 address.
            assert(self.assets.read(asset).standard == 0, 'ASSET_REGISTERED');
            self.record_standard(token, ERC20);
            let digest = delivery_digest(ciphertext);
            let cm = if self.gate_version.read() != 0 {
                let (serial, cutoff) = self
                    .charge_admission(
                        token,
                        Request {
                            funder: get_caller_address(),
                            amount,
                            inner: to_u256(inner),
                            delivery: digest,
                        },
                    );
                if self.provisional() {
                    let origin: u32 = self.tree.tree_count.read().try_into().expect('TREE_FULL');
                    self.origins.write(serial, origin);
                    let value = f1::Value {
                        total: amount,
                        first: f1::Lot { amount, origin, cutoff },
                        second: Default::default(),
                    };
                    f1::commitment(
                        get_tx_info().unbox().chain_id,
                        get_contract_address().into(),
                        asset,
                        inner,
                        value,
                    )
                } else {
                    self.note(asset, amount, inner)
                }
            } else {
                self.note(asset, amount, inner)
            };
            pull_exact(token, get_caller_address(), amount, 'DEPOSIT_AMOUNT');
            self.held.write(asset, self.held.read(asset) + amount.into());
            self.publish(cm, digest, ciphertext);
            self.emit(Deposited { asset, amount });
            self.locked.write(false);
        }

        fn apply_policy_spend(
            ref self: ContractState, spend: PolicySpend, data: Span<felt252>,
            ciphertexts: Span<Span<felt252>>, proof: Span<felt252>,
        ) {
            self.start();
            assert(!self.provisional(), 'F1_ONLY');
            let this = get_contract_address();
            assert(spend.chain == get_tx_info().unbox().chain_id, 'WRONG_CHAIN');
            assert(spend.pool == this, 'WRONG_POOL');
            assert(spend.token != 0 && below_bound(spend.token), 'BAD_ASSET');
            assert(ciphertexts.len() == 2, 'CIPHERTEXT_COUNT');
            let binding = policy_binding(@spend);
            assert(binding == spend.binding, 'BAD_BINDING');
            let mut notes: Array<(Digest, felt252, Span<felt252>)> = array![];
            let deliveries = [spend.delivery0, spend.delivery1];
            for j in 0..2_u32 {
                let cm_words = spend.commitments.slice(2 * j, 2);
                let cm = read_digest(cm_words);
                let ct = *ciphertexts.at(j);
                let delivery = *deliveries.span().at(j);
                if is_zero(cm) {
                    assert(ct.is_empty() && delivery == 0, 'INACTIVE_PAYLOAD');
                } else {
                    assert(delivery != 0 && delivery_digest(ct) == delivery, 'DELIVERY');
                    notes.append((cm, delivery, ct));
                }
            }
            let public = array![spend.chain, this.into(), binding];
            let verifier = self.verifiers.read(P1);
            assert(verifier.into() != 0, 'NO_POLICY_VERIFIER');
            assert(IVerifierDispatcher { contract_address: verifier }.verify(proof, public.span()), 'PROOF_REJECTED');
            assert(self.tree.root_is_valid(read_u256(spend.root)), 'UNKNOWN_ROOT');
            let nf = read_u256(spend.nullifier);
            self.spend_nullifier(nf);
            assert(data.len() <= MAX_POLICY_DATA, 'POLICY_DATA_LIMIT');
            assert(poseidon_hash_span(data) == spend.data, 'POLICY_DATA');
            assert(spend.index < 4 && (spend.kind == 1 || spend.kind == 2), 'POLICY_KIND');
            assert((spend.kind == 1) == (spend.x == 0), 'POLICY_X');
            let block = get_block_number();
            assert(block >= spend.not_before, 'POLICY_NOT_BEFORE');
            let w = spend.withdrawal;
            assert((w.recipient.into() != 0) == (w.amount != 0), 'BAD_WITHDRAWAL');
            if spend.index == 0 {
                assert(spend.kind == FIXED && w.amount == 0 && !is_zero(read_digest(spend.commitments.slice(0, 2))), 'REFUND_SHAPE');
            }
            let by_controller = block <= spend.deadline;
            if by_controller { call_controller(@spend, this, data); }
            else { assert(spend.index == 0, 'POLICY_EXPIRED'); }
            let first = self.tree.tree_count.read();
            if !notes.is_empty() { self.append_notes(notes.span()); }
            if w.amount != 0 { self.pay_out(spend.token, w.recipient, w.amount); }
            else { assert(!notes.is_empty(), 'EMPTY_OUTPUT'); }
            self.emit(PolicySettled {
                nullifier: key(nf), controller: spend.controller, handle: spend.handle,
                policy_id: key(read_u256(spend.policy_id)), outcome: spend.index, x: spend.x,
                first_index: first, by_controller,
            });
            self.locked.write(false);
        }

        fn apply_spend(ref self: ContractState, spend: Spend, proof: Span<felt252>) {
            self.start();
            assert(!self.provisional(), 'F1_ONLY');
            assert(spend.intent == 0 && !is_active(spend.identity), 'INTENT_NEEDS_INVOKE');
            let (d0, d1) = self.verify_spend(@spend, proof);
            let pending = self.outputs(@spend, d0, d1);
            self.append_notes(pending.span());
            let w = spend.withdrawal;
            if w.amount != 0 {
                self.pay_out(spend.asset, w.recipient, w.amount);
            }
            self.locked.write(false);
        }

        fn apply_spend_with_invoke(
            ref self: ContractState,
            spend: Spend,
            intent: ExecutionIntent,
            proof: Span<felt252>,
        ) {
            self.start();
            assert(self.gate_version.read() == 0, 'GATE_EXTERNAL_ROUTE');
            let this = get_contract_address();
            assert(
                spend.intent != 0
                    && spend.intent == hash_intent_of(
                        spend.chain, spend.pool.into(), spend.asset, spend.withdrawal, @intent,
                    ),
                'EXECUTION_INTENT',
            );
            assert(get_block_number() <= intent.expiry, 'EXECUTION_EXPIRED');
            assert(intent.adapter.into() != 0 && intent.adapter != this, 'EXECUTION_ADAPTER');
            let class = get_class_hash_at_syscall(intent.adapter).unwrap_syscall();
            if intent.kind == COMPUTE {
                assert(is_active(spend.identity), 'IDENTITY_REQUIRED');
                assert(self.shadow_classes.read(class), 'COMPUTE_TARGET');
            } else {
                assert(intent.kind == INVOKE && !is_active(spend.identity), 'IDENTITY_UNEXPECTED');
                // A shadow class acts for an identity; INVOKE carries no proven one (F18).
                assert(!self.shadow_classes.read(class), 'INVOKE_TARGET');
            }
            let (d0, d1) = self.verify_spend(@spend, proof);
            // Executions move ERC20 only, on both sides.
            let asset: ContractAddress = spend.asset.try_into().expect('EXECUTION_ASSET');
            assert(self.contract_standard.read(asset) == ERC20, 'EXECUTION_ASSET');
            let mut pending = self.outputs(@spend, d0, d1);
            let created = pending.len();
            let n = intent.destinations.len();
            assert(created + n <= MAX_NOTES, 'TOTAL_NOTE_COUNT');
            // Destinations are ERC20, checked before any external effect.
            for dest in intent.destinations {
                let token: felt252 = (*dest.token).into();
                assert(self.assets.read(token).standard == 0, 'ASSET_REGISTERED');
                self.record_standard(*dest.token, ERC20);
            }
            // The budget (possibly zero; `verify_spend` ties a zero one to a zero recipient) goes
            // to the recipient the intent names, never the pool.
            let w = spend.withdrawal;
            if w.amount != 0 {
                self.pay_out(spend.asset, w.recipient, w.amount);
            }
            let mut calldata = array![];
            if intent.kind == COMPUTE {
                calldata.append(identity_commitment(partial_commitment(spend.identity), 0));
            }
            calldata.append_span(intent.calldata);
            let mut ret = call_contract_syscall(
                intent.adapter, selector_of(intent.kind), calldata.span(),
            )
                .unwrap_syscall();
            let deposits: Span<OpenNoteDeposit> = Serde::deserialize(ref ret)
                .expect('INVOKE_RETURN');
            if intent.kind == COMPUTE && !ret.is_empty() {
                let _associated: Span<ContractAddress> = Serde::deserialize(ref ret)
                    .expect('INVOKE_RETURN');
            }
            assert(ret.is_empty(), 'INVOKE_RETURN');
            assert(deposits.len() == n, 'OPEN_NOTE_COUNT');
            for i in 0..n {
                let d = *deposits.at(i);
                let dest = *intent.destinations.at(i);
                assert(d.note_id == dest.note_id, 'OPEN_NOTE_ID');
                assert(d.token == dest.token, 'OPEN_NOTE_TOKEN');
                assert(d.amount != 0 && d.amount >= dest.minimum, 'OPEN_NOTE_AMOUNT');
                let token: felt252 = dest.token.into();
                pull_exact(dest.token, intent.adapter, d.amount, 'OPEN_NOTE_FUNDING');
                self.held.write(token, self.held.read(token) + d.amount.into());
                let cm = self.note(token, d.amount, read_digest(dest.inner));
                pending.append((cm, delivery_digest(dest.ciphertext), dest.ciphertext));
            }
            let first = self.append_notes(pending.span());
            for i in 0..n {
                let dest = *intent.destinations.at(i);
                let index = first + created.into() + i.into();
                self.fund_open_note(dest.note_id, index, dest.token, (*deposits.at(i)).amount);
            }
            self.locked.write(false);
        }

        fn get_nullifier_spent(self: @ContractState, nullifier: Span<felt252>) -> bool {
            self.nullifiers.read(read_u256(nullifier))
        }

        fn get_delivery_digest(self: @ContractState, index: u64) -> felt252 {
            assert(index < self.tree.tree_count.read(), 'UNKNOWN_INDEX');
            self.delivery_digests.read(index)
        }

        fn get_asset(self: @ContractState, asset: felt252) -> AssetInfo {
            self.assets.read(asset)
        }

        fn get_contract_standard(self: @ContractState, contract: ContractAddress) -> u16 {
            self.contract_standard.read(contract)
        }

        fn get_held(self: @ContractState, asset: felt252) -> u256 {
            self.held.read(asset)
        }

        fn get_parameters(self: @ContractState) -> Parameters {
            Parameters {
                expiry_window: self.expiry_window.read(),
                quantum: self.quantum.read(),
                root_window: self.tree.root_window.read(),
                timelock: self.timelock.read(),
            }
        }

        fn register(ref self: ContractState, receiver: Span<felt252>, pk_kem: Span<felt252>) {
            self.start();
            let caller = get_caller_address();
            assert(caller.into() != 0, 'ZERO_CALLER');
            assert(self.registry_commitments.read(caller) == 0, 'ALREADY_REGISTERED');
            let r = read_u256(receiver);
            assert(r != 0, 'ZERO_RECEIVER');
            assert(pk_kem.len() == REGISTRY_PK_FELTS, 'PK_KEM_LENGTH');
            let mut data = array![
                REGISTRY_COMMIT_TAG, caller.into(), REGISTRY_ENTRY_BYTES, r.low.into(),
                r.high.into(),
            ];
            let mut nonzero = false;
            let mut i: u32 = 0;
            for word in pk_kem {
                let w: u256 = (*word).into();
                let bound = if i == REGISTRY_PK_FELTS - 1 {
                    TWO_128
                } else {
                    WORD_BOUND
                };
                assert(w < bound, 'PK_KEM_WORD');
                if *word != 0 {
                    nonzero = true;
                }
                data.append(*word);
                i += 1;
            }
            assert(nonzero, 'ZERO_PK_KEM');
            let commitment = poseidon_hash_span(data.span());
            assert(commitment != 0, 'ZERO_REGISTRY_COMMITMENT');
            let contact_count = self.contact_count.read();
            self.registry_commitments.write(caller, commitment);
            self.registration_contact_counts.write(caller, contact_count);
            self
                .emit(
                    RecipientRegistered {
                        address: caller, contact_count, commitment, receiver: r, pk_kem,
                    },
                );
            self.locked.write(false);
        }

        fn publish_contact(ref self: ContractState, record: Span<felt252>) {
            self.start();
            assert(record.len() == CONTACT_RECORD_FELTS, 'RECORD_LENGTH');
            let mut data = array![CONTACT_ITEM_TAG, CONTACT_RECORD_BYTES];
            let mut i: u32 = 0;
            for word in record {
                let w: u256 = (*word).into();
                let bound = if i == CONTACT_RECORD_FELTS - 1 {
                    TWO_64
                } else {
                    WORD_BOUND
                };
                assert(w < bound, 'RECORD_WORD');
                data.append(*word);
                i += 1;
            }
            let contact_index = self.contact_count.read();
            let digest = poseidon_hash_span(data.span());
            let acc = poseidon_hash_span(
                array![ACC_CONTACT_TAG, self.contact_accumulator.read(), contact_index.into(), digest]
                    .span(),
            );
            self.contact_accumulator.write(acc);
            self.contact_count.write(contact_index + 1);
            self.checkpoint(ACC_CONTACT_TAG, contact_index, acc);
            self.emit(ContactPublished { contact_index, record });
            self.locked.write(false);
        }

        fn get_registry_commitment(self: @ContractState, address: ContractAddress) -> felt252 {
            self.registry_commitments.read(address)
        }

        fn get_registration_contact_count(self: @ContractState, address: ContractAddress) -> u64 {
            self.registration_contact_counts.read(address)
        }

        fn get_counts(self: @ContractState) -> Counts {
            Counts {
                contacts: self.contact_count.read(),
                notes: self.tree.tree_count.read(),
                nullifiers: self.nullifier_count.read(),
                open_fundings: self.open_funded_count.read(),
                assets: self.asset_count.read(),
            }
        }

        fn get_accumulators(self: @ContractState) -> Accumulators {
            Accumulators {
                contact: self.contact_accumulator.read(),
                note: self.note_accumulator.read(),
                nullifier: self.nullifier_accumulator.read(),
                open_funded: self.open_funded_accumulator.read(),
                asset: self.asset_accumulator.read(),
            }
        }

        fn get_checkpoint(self: @ContractState, stream: felt252, k: u64) -> (felt252, u64) {
            (self.checkpoint_values.read((stream, k)), self.checkpoint_blocks.read((stream, k)))
        }

        /// Allowed once while no verifier is set and the tree is empty.
        fn initialize(
            ref self: ContractState,
            r0_verifier: ContractAddress,
            p1_verifier: ContractAddress,
            shadow_classes: Span<ClassHash>,
        ) {
            self.only_owner();
            assert(!self.initialized(), 'INITIALIZED');
            assert(self.tree.tree_count.read() == 0, 'TREE_NOT_EMPTY');
            assert(r0_verifier.into() != 0, 'ZERO_VERIFIER');
            assert(p1_verifier.into() != 0, 'ZERO_VERIFIER');
            self.verifiers.write(R0, r0_verifier);
            self.verifiers.write(P1, p1_verifier);
            self.emit(VerifierChanged { kind: R0, verifier: r0_verifier });
            self.emit(VerifierChanged { kind: P1, verifier: p1_verifier });
            for class_hash in shadow_classes {
                assert((*class_hash).into() != 0, 'ZERO_CLASS');
                self.shadow_classes.write(*class_hash, true);
                self.emit(ShadowClassSet { class_hash: *class_hash, allowed: true });
            }
        }

        fn initialize_gated(
            ref self: ContractState,
            r0_verifier: ContractAddress,
            p1_verifier: ContractAddress,
            config: GateConfig,
        ) {
            super::IPoolV4::initialize(ref self, r0_verifier, p1_verifier, array![].span());
            self.install_gate(config);
        }

        fn propose(ref self: ContractState, key: felt252, value: felt252) {
            self.only_owner();
            if is_kind(key) {
                assert(self.verifiers.read(R0).into() != 0, 'NOT_INITIALIZED');
                let verifier: ContractAddress = value.try_into().expect('VERIFIER_ADDRESS');
                assert(verifier.into() != 0, 'ZERO_VERIFIER');
            } else {
                let class_hash: ClassHash = key.try_into().expect('SHADOW_CLASS');
                assert(class_hash.into() != 0, 'ZERO_CLASS');
                assert(value == 0 || value == 1, 'SHADOW_VALUE');
            }
            let (old, old_eta) = self.pending(key);
            if old_eta != 0 {
                self.emit(Cancelled { key, value: old });
            }
            let eta = get_block_timestamp() + self.timelock.read();
            self.pending_values.write(key, value);
            self.pending_etas.write(key, eta);
            self.emit(Proposed { key, value, eta });
        }

        /// Applies a pending proposal within `[eta, eta + T]`. After `eta + T`, the proposal lapses.
        fn apply(ref self: ContractState, key: felt252) {
            self.only_owner();
            let (value, eta) = self.pending(key);
            let now = get_block_timestamp();
            assert(eta != 0, 'NO_PROPOSAL');
            assert(now >= eta, 'TIMELOCK');
            assert(now <= eta + self.timelock.read(), 'PROPOSAL_LAPSED');
            self.clear(key);
            if is_kind(key) {
                let verifier: ContractAddress = value.try_into().unwrap();
                self.verifiers.write(key, verifier);
                self.emit(VerifierChanged { kind: key, verifier });
            } else {
                let class_hash: ClassHash = key.try_into().unwrap();
                let allowed = value != 0;
                self.shadow_classes.write(class_hash, allowed);
                self.emit(ShadowClassSet { class_hash, allowed });
            }
        }

        fn cancel(ref self: ContractState, key: felt252) {
            self.only_owner();
            let (value, eta) = self.pending(key);
            assert(eta != 0, 'NO_PROPOSAL');
            self.clear(key);
            self.emit(Cancelled { key, value });
        }

        fn get_proposal(self: @ContractState, key: felt252) -> (felt252, u64) {
            self.pending(key)
        }

        fn get_verifier(self: @ContractState, kind: felt252) -> ContractAddress {
            assert(is_kind(kind) || kind == F1, 'VERIFIER_KIND');
            self.verifiers.read(kind)
        }

        fn transfer_ownership(ref self: ContractState, new_owner: ContractAddress) {
            self.only_owner();
            self.pending_owner.write(new_owner);
            self.emit(OwnershipTransferStarted { previous_owner: self.owner.read(), new_owner });
        }

        fn accept_ownership(ref self: ContractState) {
            let caller = get_caller_address();
            assert(caller.into() != 0 && caller == self.pending_owner.read(), 'NOT_PENDING_OWNER');
            let previous_owner = self.owner.read();
            self.owner.write(caller);
            self.pending_owner.write(0.try_into().unwrap());
            self.emit(OwnershipTransferred { previous_owner, new_owner: caller });
        }

        fn get_owner(self: @ContractState) -> ContractAddress {
            self.owner.read()
        }

        fn get_pending_owner(self: @ContractState) -> ContractAddress {
            self.pending_owner.read()
        }

        fn is_shadow_class(self: @ContractState, class_hash: ClassHash) -> bool {
            self.shadow_classes.read(class_hash)
        }
    }

    #[abi(embed_v0)]
    impl SpigotImpl of spigot::ISpigot<ContractState> {
        fn get_gate_config(self: @ContractState) -> GateConfig {
            self.gate_config.read()
        }

        fn get_usage(self: @ContractState) -> Usage {
            self.usage_at(self.gate_config.read(), get_block_timestamp())
        }

        fn get_grant(self: @ContractState, request: Request) -> Grant {
            self.gate_grants.read(spigot::key(request))
        }

        fn get_review(self: @ContractState, serial: u64) -> Review {
            self.gate_reviews.read(serial)
        }

        fn set_incident_mode(ref self: ContractState, expected_version: u64, mode: u8) {
            let config = self.gate_admin();
            assert(get_caller_address() == config.guardian, 'GATE_GUARDIAN');
            assert(mode <= PAUSED, 'GATE_MODE');
            self.check_version(expected_version);
            // Even renewing the same mode invalidates all outstanding grants.
            let version = expected_version + 1;
            self.gate_version.write(version);
            self.gate_mode.write(mode);
            self.emit(IncidentChanged { version, mode });
        }

        fn authorize_deposit(
            ref self: ContractState, request: Request, expected_version: u64, expires: u64,
        ) -> u64 {
            let config = self.gate_admin();
            assert(get_caller_address() == config.screener, 'GATE_SCREENER');
            self.check_version(expected_version);
            assert(self.gate_mode.read() != PAUSED, 'GATE_PAUSED');
            let now = get_block_timestamp();
            assert(expires > now && expires - now <= config.approval_ttl, 'GATE_EXPIRY');
            assert(
                request.amount > 0
                    && request.inner != 0
                    && request.funder.into() != 0
                    && request.delivery != 0,
                'GATE_REQUEST',
            );
            let serial = self.gate_serial.read() + 1;
            self.gate_serial.write(serial);
            self
                .gate_grants
                .write(
                    spigot::key(request),
                    Grant { serial, version: expected_version, expires, enhanced: false },
                );
            serial
        }

        fn endorse_deposit(ref self: ContractState, request: Request, serial: u64) {
            let config = self.gate_admin();
            assert(get_caller_address() == config.reviewer, 'GATE_REVIEWER');
            let key = spigot::key(request);
            let mut grant = self.gate_grants.read(key);
            spigot::check_grant(grant, self.gate_version.read(), get_block_timestamp());
            assert(grant.serial == serial, 'GATE_SERIAL');
            grant.enhanced = true;
            self.gate_grants.write(key, grant);
        }

        fn revoke_deposit(ref self: ContractState, request: Request, serial: u64) {
            let config = self.gate_admin();
            let caller = get_caller_address();
            assert(caller == config.screener || caller == config.reviewer, 'GATE_REVOKER');
            let key = spigot::key(request);
            assert(serial != 0 && self.gate_grants.read(key).serial == serial, 'GATE_SERIAL');
            self.gate_grants.write(key, Default::default());
        }

        // Positive resolution releases the admission budget. In F1 it also seals the lot
        // for retirement. No decision can change a rolling meter or recall an exit.
        fn resolve_review(ref self: ContractState, serial: u64) {
            let config = self.gate_admin();
            assert(get_caller_address() == config.reviewer, 'GATE_REVIEWER');
            let review = self.gate_reviews.read(serial);
            assert(review.amount != 0, 'GATE_REVIEW');
            assert(get_block_timestamp() > review.cutoff, 'GATE_CUTOFF');
            if self.provisional() {
                self.decide(serial, f1::SEALED);
            }
            self.gate_reviews.write(serial, Default::default());
            self.gate_open.write(self.gate_open.read() - review.amount);
            self.emit(ReviewClosed { serial });
        }
    }

    #[generate_trait]
    impl GateInternalImpl of GateInternalTrait {
        fn install_gate(ref self: ContractState, config: GateConfig) {
            spigot::validate(config);
            let pool = get_contract_address();
            assert(
                pool != config.token
                    && pool != config.screener
                    && pool != config.reviewer
                    && pool != config.guardian,
                'GATE_SELF',
            );
            self.gate_config.write(config);
            self.gate_version.write(1);
            self.gate_last.write(get_block_timestamp());
            self.emit(GateConfigured { config });
        }

        fn gate_admin(ref self: ContractState) -> GateConfig {
            assert(!self.locked.read(), 'REENTRANCY');
            assert(self.gate_version.read() != 0, 'GATE_DISABLED');
            let now = get_block_timestamp();
            assert(now >= self.gate_last.read(), 'GATE_CLOCK');
            self.gate_last.write(now);
            self.gate_config.read()
        }

        fn check_version(self: @ContractState, expected: u64) {
            assert(self.gate_version.read() == expected, 'GATE_VERSION');
        }

        // Keep the entire oldest overlapping bucket. Each lookup checks its full
        // epoch so a wrap after an idle period cannot resurrect an old charge.
        fn volume(self: @ContractState, now: u64, width: u64, slots: u64) -> u128 {
            let current = now / width;
            let mut offset = 0;
            let mut sum = 0;
            while offset < slots && offset <= current {
                let epoch = current - offset;
                let bucket = self.gate_buckets.read((width, epoch % slots));
                if bucket.epoch == epoch {
                    sum += bucket.amount;
                }
                offset += 1;
            }
            sum
        }

        fn record_volume(ref self: ContractState, now: u64, width: u64, slots: u64, amount: u128) {
            let epoch = now / width;
            let key = (width, epoch % slots);
            let prior = self.gate_buckets.read(key);
            let amount = if prior.epoch == epoch {
                prior.amount + amount
            } else {
                amount
            };
            self.gate_buckets.write(key, Bucket { epoch, amount });
        }

        fn usage_at(self: @ContractState, config: GateConfig, now: u64) -> Usage {
            let version = self.gate_version.read();
            assert(version != 0, 'GATE_DISABLED');
            assert(now >= self.gate_last.read(), 'GATE_CLOCK');
            let hour = self.volume(now, HOUR_WIDTH, HOUR_SLOTS);
            let day = self.volume(now, DAY_WIDTH, DAY_SLOTS);
            let tight = self.gate_tight.read()
                && (spigot::above_reset(hour, config.hour) || spigot::above_reset(day, config.day));
            Usage {
                hour,
                day,
                unresolved: self.gate_open.read(),
                tight,
                mode: self.gate_mode.read(),
                version,
            }
        }

        fn charge_admission(ref self: ContractState, token: ContractAddress, request: Request) -> (u64, u64) {
            let config = self.gate_config.read();
            assert(token == config.token, 'GATE_TOKEN');
            assert(self.gate_mode.read() != PAUSED, 'GATE_PAUSED');
            let now = get_block_timestamp();
            let key = spigot::key(request);
            let grant = self.gate_grants.read(key);
            spigot::check_grant(grant, self.gate_version.read(), now);
            let usage = self.usage_at(config, now);
            let amount = request.amount;
            let tight = spigot::check_capacity(config, usage, amount, grant.enhanced);
            let cutoff = now + config.review_seconds;
            self.gate_grants.write(key, Default::default());
            self.record_volume(now, HOUR_WIDTH, HOUR_SLOTS, amount);
            self.record_volume(now, DAY_WIDTH, DAY_SLOTS, amount);
            self.gate_tight.write(tight);
            self.gate_last.write(now);
            self.gate_open.write(usage.unresolved + amount);
            self.gate_reviews.write(grant.serial, Review { amount, cutoff });
            self
                .emit(
                    Admission {
                        serial: grant.serial,
                        version: grant.version,
                        enhanced: grant.enhanced,
                        cutoff,
                    },
                );
            (grant.serial, cutoff)
        }
    }

    #[abi(embed_v0)]
    impl ProvisionalImpl of crate::provisional::IProvisional<ContractState> {
        fn initialize_provisional(
            ref self: ContractState, verifier: ContractAddress, config: GateConfig,
        ) {
            self.only_owner();
            assert(!self.initialized(), 'INITIALIZED');
            assert(self.tree.tree_count.read() == 0, 'TREE_NOT_EMPTY');
            assert(verifier.into() != 0 && verifier != get_contract_address(), 'ZERO_VERIFIER');
            self.install_gate(config);
            self.verifiers.write(F1, verifier);
            self.emit(VerifierChanged { kind: F1, verifier });
        }

        fn flag_review(ref self: ContractState, serial: u64) {
            let config = self.gate_admin();
            assert(self.provisional(), 'F1_DISABLED');
            assert(get_caller_address() == config.reviewer, 'GATE_REVIEWER');
            let review = self.gate_reviews.read(serial);
            assert(review.amount != 0, 'GATE_REVIEW');
            assert(get_block_timestamp() <= review.cutoff, 'F1_TOO_LATE');
            // A flag is terminal. It does not release the unresolved principal.
            self.decide(serial, f1::FLAGGED);
        }

        fn get_decision_node(self: @ContractState, level: u32, index: u32) -> u256 {
            assert(self.provisional(), 'F1_DISABLED');
            assert(level <= 32, 'F1_LEVEL');
            self.decision_node(level, index)
        }

        fn apply_provisional(
            ref self: ContractState, spend: ProvisionalSpend, proof: Span<felt252>,
        ) {
            self.start();
            assert(self.provisional(), 'F1_DISABLED');
            let now = get_block_timestamp();
            assert(now >= self.gate_last.read(), 'GATE_CLOCK');
            assert(now <= spend.through, 'F1_EXPIRED');
            self.gate_last.write(now);
            let block = get_block_number();
            let q = self.quantum.read();
            assert(spend.valid_until != 0 && block <= spend.valid_until, 'SPEND_EXPIRED');
            assert(spend.valid_until % q == 0, 'VALID_UNTIL_GRID');
            assert(spend.valid_until <= block + self.expiry_window.read() + q, 'VALID_UNTIL_AHEAD');
            assert(self.tree.root_is_valid(spend.root), 'UNKNOWN_ROOT');
            // Zero means that no decision authorizes a transfer or maturation.
            assert(
                spend.decisions == 0 || spend.decisions == self.decision_node(32, 0), 'F1_STALE',
            );
            let w = spend.withdrawal;
            assert((w.recipient.into() != 0) == (w.amount != 0), 'BAD_WITHDRAWAL');
            let chain = get_tx_info().unbox().chain_id;
            let token: felt252 = self.gate_config.read().token.into();
            let ctx = f1::Context {
                pool: get_contract_address().into(),
                token,
                decisions: spend.decisions,
                through: spend.through,
                valid_until: spend.valid_until,
                recipient: w.recipient.into(),
                withdrawal: w.amount,
            };
            assert(spend.outputs.len() == 3, 'F1_OUTPUTS');
            let mut published = array![];
            let mut notes = array![];
            for o in spend.outputs {
                let delivery = delivery_digest(*o.ciphertext);
                let cm = read_u256(*o.commitment);
                published.append(f1::Published { commitment: cm, delivery });
                notes.append((from_u256(cm), delivery, *o.ciphertext));
            }
            let binding = f1::binding(
                chain, ctx, spend.root, spend.nf0, spend.nf1, published.span(),
            );
            let verifier = IVerifierDispatcher { contract_address: self.verifiers.read(F1) };
            assert(
                verifier.verify(proof, array![chain, ctx.pool, binding].span()), 'PROOF_REJECTED',
            );
            self.spend_nullifier(spend.nf0);
            self.spend_nullifier(spend.nf1);
            self.append_notes(notes.span());
            if w.amount != 0 {
                self.pay_out(token, w.recipient, w.amount);
            }
            self.locked.write(false);
        }
    }

    #[generate_trait]
    impl ProvisionalInternalImpl of ProvisionalInternalTrait {
        fn provisional(self: @ContractState) -> bool {
            self.verifiers.read(F1).into() != 0
        }

        fn initialized(self: @ContractState) -> bool {
            self.verifiers.read(R0).into() != 0 || self.provisional()
        }

        fn decision_node(self: @ContractState, level: u32, index: u32) -> u256 {
            let value = self.decisions.read((level, index));
            if value == 0 {
                to_u256(crate::tree::zero_digest(level))
            } else {
                value
            }
        }

        // The tree's only mutations are zero -> flagged and zero -> sealed.
        fn decide(ref self: ContractState, serial: u64, code: u8) {
            let origin = self.origins.read(serial);
            assert(self.decisions.read((0, origin)) == 0, 'F1_DECIDED');
            let mut cur: u256 = code.into();
            let mut index = origin;
            self.decisions.write((0, index), cur);
            for level in 0..32_u32 {
                let other = from_u256(self.decision_node(level, index ^ 1));
                let here = from_u256(cur);
                cur =
                    if index % 2 == 0 {
                        to_u256(node(level, here, other))
                    } else {
                        to_u256(node(level, other, here))
                    };
                assert(cur != 0, 'F1_ZERO_NODE');
                index /= 2;
                self.decisions.write((level + 1, index), cur);
            }
            self.emit(Decision { serial, origin, code, root: cur });
        }
    }

    /// Push deposits of ERC721 and ERC1155, plus SRC5 interface answers.
    #[abi(embed_v0)]
    impl ReceiverImpl of IAssetReceiver<ContractState> {
        fn on_erc721_received(
            ref self: ContractState,
            operator: ContractAddress,
            from: ContractAddress,
            token_id: u256,
            data: Span<felt252>,
        ) -> felt252 {
            self.start();
            assert(self.gate_version.read() == 0, 'GATE_EXTERNAL_ROUTE');
            let contract = get_caller_address();
            let (inner, ciphertext) = parse_hook_data(data);
            let asset = self.register_asset(ERC721, contract, token_id);
            let this = get_contract_address();
            assert(IERC721Dispatcher { contract_address: contract }.owner_of(token_id) == this, 'NOT_RECEIVED');
            assert(self.held.read(asset) == 0, 'ALREADY_HELD');
            self.held.write(asset, 1);
            self.publish(self.note(asset, 1, inner), delivery_digest(ciphertext), ciphertext);
            self.emit(Deposited { asset, amount: 1 });
            self.locked.write(false);
            IERC721_RECEIVER_ID
        }

        fn on_erc1155_received(
            ref self: ContractState,
            operator: ContractAddress,
            from: ContractAddress,
            token_id: u256,
            value: u256,
            data: Span<felt252>,
        ) -> felt252 {
            self.start();
            assert(self.gate_version.read() == 0, 'GATE_EXTERNAL_ROUTE');
            let contract = get_caller_address();
            let amount: u128 = value.try_into().expect('AMOUNT_RANGE');
            assert(amount != 0, 'BAD_DEPOSIT');
            let (inner, ciphertext) = parse_hook_data(data);
            let asset = self.register_asset(ERC1155, contract, token_id);
            let held = self.held.read(asset) + value;
            let this = get_contract_address();
            assert(
                IERC1155Dispatcher { contract_address: contract }.balance_of(this, token_id) >= held,
                'NOT_RECEIVED',
            );
            self.held.write(asset, held);
            self.publish(self.note(asset, amount, inner), delivery_digest(ciphertext), ciphertext);
            self.emit(Deposited { asset, amount });
            self.locked.write(false);
            IERC1155_RECEIVER_ID
        }

        fn on_erc1155_batch_received(
            ref self: ContractState,
            operator: ContractAddress,
            from: ContractAddress,
            token_ids: Span<u256>,
            values: Span<u256>,
            data: Span<felt252>,
        ) -> felt252 {
            core::panic_with_felt252('BATCH_DEPOSIT')
        }

        fn supports_interface(self: @ContractState, interface_id: felt252) -> bool {
            interface_id == ISRC5_ID
                || (self.gate_version.read() == 0
                    && (interface_id == IERC1155_RECEIVER_ID
                        || interface_id == IERC721_RECEIVER_ID))
        }
    }

    /// Parses `data = inner (2 felts) || ciphertext (10 felts)` with a nonzero canonical `inner`.
    fn parse_hook_data(data: Span<felt252>) -> (Digest, Span<felt252>) {
        assert(data.len() == HOOK_DATA_LEN, 'HOOK_DATA');
        let inner = read_digest(data.slice(0, DIGEST_FELTS));
        assert(!is_zero(inner), 'BAD_DEPOSIT');
        (inner, data.slice(DIGEST_FELTS, 10))
    }

    /// Returns whether a proposal key names a verifier. Other keys name shadow class hashes.
    fn is_kind(key: felt252) -> bool {
        key == R0 || key == P1
    }

    /// Pulls `amount` of an ERC20 from `from`, checking both exact balance deltas (F17).
    fn pull_exact(token: ContractAddress, from: ContractAddress, amount: u128, error: felt252) {
        let this = get_contract_address();
        let erc = IERC20Dispatcher { contract_address: token };
        let before = erc.balance_of(this);
        let from_before = erc.balance_of(from);
        assert(erc.transfer_from(from, this, amount.into()), 'TRANSFER_FAILED');
        let after = erc.balance_of(this);
        let from_after = erc.balance_of(from);
        let a: u256 = amount.into();
        assert(after >= before && after - before == a, error);
        assert(from_before >= from_after && from_before - from_after == a, error);
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        /// Enforces the bootstrap gate and reentrancy lock.
        fn start(ref self: ContractState) {
            assert(self.initialized(), 'NOT_INITIALIZED');
            assert(!self.locked.read(), 'REENTRANCY');
            self.locked.write(true);
        }

        fn only_owner(self: @ContractState) {
            assert(get_caller_address() == self.owner.read(), 'NOT_OWNER');
        }

        fn pending(self: @ContractState, key: felt252) -> (felt252, u64) {
            (self.pending_values.read(key), self.pending_etas.read(key))
        }

        fn clear(ref self: ContractState, key: felt252) {
            self.pending_values.write(key, 0);
            self.pending_etas.write(key, 0);
        }

        /// Computes a Blake2s note commitment for this chain and pool.
        fn note(self: @ContractState, asset: felt252, amount: u128, inner: Digest) -> Digest {
            commitment(get_tx_info().unbox().chain_id, get_contract_address().into(), asset, amount, inner)
        }

        /// Fixes `contract` to `standard` on first use and rejects conflicting standards later.
        fn record_standard(ref self: ContractState, contract: ContractAddress, standard: u16) {
            let recorded = self.contract_standard.read(contract);
            if recorded == 0 {
                self.contract_standard.write(contract, standard);
            } else {
                assert(recorded == standard, 'STANDARD_MISMATCH');
            }
        }

        /// Computes and registers an ERC721 or ERC1155 asset identifier on its first deposit.
        /// Renamed from `register` by B1, so it doesn't clash with the registry entry point.
        fn register_asset(
            ref self: ContractState, standard: u16, contract: ContractAddress, id: u256,
        ) -> felt252 {
            self.record_standard(contract, standard);
            let asset = asset_id(standard, contract, id);
            if self.assets.read(asset).standard != 0 {
                return asset;
            }
            assert(below_bound(asset), 'ASSET_RANGE');
            let at: ContractAddress = asset.try_into().unwrap();
            assert(get_class_hash_at_syscall(at).unwrap_syscall().into() == 0, 'ASSET_COLLISION');
            let interface = if standard == ERC721 {
                IERC721_ID
            } else {
                IERC1155_ID
            };
            assert(ISRC5Dispatcher { contract_address: contract }.supports_interface(interface), 'NOT_A_TOKEN');
            self.assets.write(asset, AssetInfo { standard, contract, id });
            let position = self.asset_count.read();
            let acc = poseidon_hash_span(
                array![
                    ACC_ASSET_TAG, self.asset_accumulator.read(), asset, standard.into(),
                    contract.into(), id.low.into(), id.high.into(),
                ]
                    .span(),
            );
            self.asset_accumulator.write(acc);
            self.asset_count.write(position + 1);
            self.checkpoint(ACC_ASSET_TAG, position, acc);
            self.emit(AssetRegistered { position, asset, standard, contract, id });
            asset
        }

        /// Checks context, expiry, exit rule, binding, verifier verdict, root window, and fresh
        /// nullifiers. Marks both nullifiers spent and returns `(delivery0, delivery1)`.
        fn verify_spend(ref self: ContractState, spend: @Spend, proof: Span<felt252>) -> (felt252, felt252) {
            let this = get_contract_address();
            assert(*spend.chain == get_tx_info().unbox().chain_id, 'WRONG_CHAIN');
            assert(*spend.pool == this, 'WRONG_POOL');
            let b = get_block_number();
            let valid_until = *spend.valid_until;
            assert(valid_until != 0 && b <= valid_until, 'SPEND_EXPIRED');
            let quantum = self.quantum.read();
            assert(valid_until % quantum == 0, 'VALID_UNTIL_GRID');
            assert(valid_until <= b + self.expiry_window.read() + quantum, 'VALID_UNTIL_AHEAD');
            let w = *spend.withdrawal;
            assert((w.recipient.into() != 0) == (w.amount != 0), 'BAD_WITHDRAWAL');
            let exits = w.amount != 0 || *spend.intent != 0;
            assert((*spend.asset != 0) == exits, 'EXIT_RULE');
            assert(below_bound(*spend.asset), 'ASSET_RANGE');
            let (binding, d0, d1) = compute_binding_and_deliveries(spend);
            assert(binding == *spend.binding, 'BAD_BINDING');
            // Check canonical u128 halves on the identity handle too.
            let _ = read_u256(*spend.identity);
            let public = array![*spend.chain, this.into(), binding];
            let verifier = self.verifiers.read(R0);
            assert(
                IVerifierDispatcher { contract_address: verifier }.verify(proof, public.span()),
                'PROOF_REJECTED',
            );
            assert(self.tree.root_is_valid(read_u256(*spend.root)), 'UNKNOWN_ROOT');
            let mut nullifiers = *spend.nullifiers;
            while let Some(words) = nullifiers.multi_pop_front::<2>() {
                self.spend_nullifier(read_u256(words.unbox().span()));
            }
            (d0, d1)
        }

        /// Builds both spend outputs with their precomputed delivery digests.
        fn outputs(
            self: @ContractState, spend: @Spend, d0: felt252, d1: felt252,
        ) -> Array<(Digest, felt252, Span<felt252>)> {
            let o0 = *spend.outputs.at(0);
            let o1 = *spend.outputs.at(1);
            array![
                (read_digest(o0.commitment), d0, o0.ciphertext),
                (read_digest(o1.commitment), d1, o1.ciphertext),
            ]
        }

        /// Pays `amount` of `asset` to `recipient` by standard.
        /// Decrements `held` before the external call and checks the post-transfer balance/owner.
        fn pay_out(ref self: ContractState, asset: felt252, recipient: ContractAddress, amount: u128) {
            let this = get_contract_address();
            assert(recipient.into() != 0 && recipient != this, 'BAD_RECIPIENT');
            let held = self.held.read(asset);
            assert(held >= amount.into(), 'HELD_UNDERFLOW');
            self.held.write(asset, held - amount.into());
            let info = self.assets.read(asset);
            if info.standard == 0 {
                let erc = IERC20Dispatcher { contract_address: asset.try_into().unwrap() };
                let before = erc.balance_of(this);
                assert(erc.transfer(recipient, amount.into()), 'TRANSFER_FAILED');
                let after = erc.balance_of(this);
                assert(before >= after && before - after == amount.into(), 'PAYOUT_AMOUNT');
            } else if info.standard == ERC1155 {
                let erc = IERC1155Dispatcher { contract_address: info.contract };
                let before = erc.balance_of(this, info.id);
                erc.safe_transfer_from(this, recipient, info.id, amount.into(), array![].span());
                assert(before - erc.balance_of(this, info.id) == amount.into(), 'PAYOUT_AMOUNT');
            } else {
                assert(info.standard == ERC721 && amount == 1, 'NFT_AMOUNT');
                let erc = IERC721Dispatcher { contract_address: info.contract };
                erc.transfer_from(this, recipient, info.id);
                assert(erc.owner_of(info.id) == recipient, 'PAYOUT_OWNER');
            }
            self.emit(Withdrawn { asset, recipient, amount });
        }

        /// Appends `notes` in order, two per `insert_two` pass, and returns the first leaf index.
        fn append_notes(ref self: ContractState, notes: Span<(Digest, felt252, Span<felt252>)>) -> u64 {
            let first = self.tree.tree_count.read();
            let mut i = 0;
            while i < notes.len() {
                if i + 1 < notes.len() {
                    let (cm0, _, _) = *notes.at(i);
                    let (cm1, _, _) = *notes.at(i + 1);
                    self.tree.insert_two(cm0, cm1);
                    i += 2;
                } else {
                    let (cm, _, _) = *notes.at(i);
                    self.tree.insert_leaf(cm);
                    i += 1;
                }
            }
            for k in 0..notes.len() {
                let (cm, digest, ciphertext) = *notes.at(k);
                self.emit_note(first + k.into(), cm, digest, ciphertext);
            }
            first
        }

        fn publish(ref self: ContractState, commitment: Digest, digest: felt252, ciphertext: Span<felt252>) {
            let index = self.tree.insert_leaf(commitment);
            self.emit_note(index, commitment, digest, ciphertext);
        }

        /// Writes a checkpoint right after the event at `position` when `position + 1` is a
        /// multiple of the interval (pool V4 spec §7.5). It never reads a stored count: the tree
        /// advances `tree_count` before `append_notes` folds any note.
        fn checkpoint(ref self: ContractState, stream: felt252, position: u64, value: felt252) {
            let n = position + 1;
            if n % CHECKPOINT_INTERVAL == 0 {
                let k = n / CHECKPOINT_INTERVAL;
                self.checkpoint_values.write((stream, k), value);
                self.checkpoint_blocks.write((stream, k), get_block_number());
            }
        }

        /// Records one note's delivery digest, folds `note_accumulator`, writes any due checkpoint
        /// and emits `NotePublished`. Every note goes through here (pool V4 spec §7.4).
        fn emit_note(
            ref self: ContractState,
            index: u64,
            commitment: Digest,
            digest: felt252,
            ciphertext: Span<felt252>,
        ) {
            assert(digest != 0, 'ZERO_DELIVERY');
            self.delivery_digests.write(index, digest);
            let cm = to_u256(commitment);
            let acc = poseidon_hash_span(
                array![
                    ACC_NOTE_TAG, self.note_accumulator.read(), index.into(), cm.low.into(),
                    cm.high.into(), digest,
                ]
                    .span(),
            );
            self.note_accumulator.write(acc);
            self.checkpoint(ACC_NOTE_TAG, index, acc);
            self.emit(NotePublished { index, commitment: cm, digest, ciphertext });
        }

        /// Marks one nullifier spent, folds `nullifier_accumulator` and emits `NullifierSpent`.
        fn spend_nullifier(ref self: ContractState, nf: u256) {
            assert(nf != 0, 'ZERO_NULLIFIER');
            assert(!self.nullifiers.read(nf), 'NULLIFIER_USED');
            self.nullifiers.write(nf, true);
            let position = self.nullifier_count.read();
            let acc = poseidon_hash_span(
                array![ACC_NF_TAG, self.nullifier_accumulator.read(), nf.low.into(), nf.high.into()]
                    .span(),
            );
            self.nullifier_accumulator.write(acc);
            self.nullifier_count.write(position + 1);
            self.checkpoint(ACC_NF_TAG, position, acc);
            self.emit(NullifierSpent { position, nullifier: nf });
        }

        /// Folds one funded open note into `open_funded_accumulator` and emits `OpenNoteFunded`.
        fn fund_open_note(
            ref self: ContractState,
            note_id: felt252,
            index: u64,
            token: ContractAddress,
            amount: u128,
        ) {
            let position = self.open_funded_count.read();
            let acc = poseidon_hash_span(
                array![
                    ACC_OPEN_TAG, self.open_funded_accumulator.read(), note_id, index.into(),
                    token.into(), amount.into(),
                ]
                    .span(),
            );
            self.open_funded_accumulator.write(acc);
            self.open_funded_count.write(position + 1);
            self.checkpoint(ACC_OPEN_TAG, position, acc);
            self.emit(OpenNoteFunded { position, note_id, index, token, amount });
        }
    }
}
