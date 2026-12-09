//! The Pool V4 note tree: a depth-32 append-only Blake2s Merkle tree with roots accepted by block
//! height (`tree_v3.cairo`, `docs/account-bound-note-spec.md` §8.3).
//!
//! - The current root is always accepted, so a quiet pool never freezes.
//! - When an append replaces root `R`, the tree records the replacing block plus one in
//!   `superseded_at[R]`, so 0 always means "never replaced", even at block 0.
//! - A replaced root stays valid while `block_number - replacing_block <= W`.
//! - A root never recorded is unknown.
//! - Frontier mode stores a frontier slot only for a complete left node (`complete`).

pub const TREE_DEPTH: u32 = 32;

#[starknet::interface]
pub trait ITreeV4<TState> {
    fn get_root(self: @TState) -> Span<felt252>;
    fn get_leaf_count(self: @TState) -> u64;
    /// Returns whether a spend may use `root` at the current block height.
    fn root_is_known(self: @TState, root: Span<felt252>) -> bool;
    /// Returns the block that replaced `root` plus one, or 0 if never replaced.
    fn get_root_superseded_at(self: @TState, root: Span<felt252>) -> u64;
    /// Returns the stored node at `(level, index)`, or the empty-subtree digest (nodes mode only).
    fn get_node(self: @TState, level: u32, index: u64) -> Span<felt252>;
}

pub fn zero_digest(level: u32) -> crate::digest::Digest {
    BoxTrait::new(crate::zeros::blake_zero(level))
}

pub fn node_key(level: u32, index: u64) -> felt252 {
    let level: felt252 = level.into();
    level * 0x10000000000000000 + index.into()
}

/// Whether the node at `index` on a level whose nodes cover `span` leaves is complete once the tree
/// holds `count` leaves. A left node's frontier slot is read only by appends into its right
/// sibling, which all come after the node is complete; the append that completes it writes it.
/// So only complete left nodes are stored. `tree_v3.cairo` stores every left node on the path,
/// which costs one slot write per level and changes no root.
fn complete(index: u64, span: u64, count: u64) -> bool {
    (index + 1) * span <= count
}

#[starknet::component]
pub mod tree_v4_component {
    use starknet::get_block_number;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use crate::digest::{
        Digest, digest_to_span, from_u256, is_zero, node, read_u256, to_span, to_u256,
    };
    use super::{TREE_DEPTH, complete, node_key, zero_digest};

    #[storage]
    pub struct Storage {
        pub store_nodes: bool,
        /// Nodes mode: node digests keyed by `node_key(level, index)`. Zero means empty subtree.
        pub nodes: Map<felt252, u256>,
        /// Frontier mode: the latest complete left child at each level.
        pub frontier: Map<u32, u256>,
        pub tree_count: u64,
        pub tree_root: u256,
        /// Maps a superseded root digest to the replacing block number plus one.
        pub superseded_at: Map<u256, u64>,
        pub root_window: u64,
    }

    #[embeddable_as(TreeV4)]
    pub impl TreeV4Impl<
        TContractState, +HasComponent<TContractState>,
    > of super::ITreeV4<ComponentState<TContractState>> {
        fn get_root(self: @ComponentState<TContractState>) -> Span<felt252> {
            to_span(self.tree_root.read())
        }

        fn get_leaf_count(self: @ComponentState<TContractState>) -> u64 {
            self.tree_count.read()
        }

        fn root_is_known(self: @ComponentState<TContractState>, root: Span<felt252>) -> bool {
            self.root_is_valid(read_u256(root))
        }

        fn get_root_superseded_at(self: @ComponentState<TContractState>, root: Span<felt252>) -> u64 {
            self.superseded_at.read(read_u256(root))
        }

        fn get_node(self: @ComponentState<TContractState>, level: u32, index: u64) -> Span<felt252> {
            assert(self.store_nodes.read(), 'NODES_NOT_STORED');
            let stored = self.nodes.read(node_key(level, index));
            if stored == 0 {
                digest_to_span(zero_digest(level))
            } else {
                to_span(stored)
            }
        }
    }

    #[generate_trait]
    pub impl TreeV4InternalImpl<
        TContractState, +HasComponent<TContractState>,
    > of TreeV4InternalTrait<TContractState> {
        /// Fixes the storage mode and root window `W`, setting the root to the empty tree's root.
        fn initializer(ref self: ComponentState<TContractState>, store_nodes: bool, root_window: u64) {
            assert(root_window != 0 && root_window <= 0xffffffff, 'ROOT_WINDOW');
            self.store_nodes.write(store_nodes);
            self.root_window.write(root_window);
            self.tree_root.write(to_u256(zero_digest(TREE_DEPTH)));
        }

        /// Returns whether `root` is the current root or was replaced at most `W` blocks ago.
        fn root_is_valid(self: @ComponentState<TContractState>, root: u256) -> bool {
            if root == self.tree_root.read() {
                return true;
            }
            let s = self.superseded_at.read(root);
            // Replaced at block `s - 1`, so accepted while `block - (s - 1) <= W`.
            s != 0 && get_block_number() < s + self.root_window.read()
        }

        /// Appends `leaf` and returns its leaf index.
        fn insert_leaf(ref self: ComponentState<TContractState>, leaf: Digest) -> u64 {
            assert(!is_zero(leaf), 'ZERO_LEAF');
            let store_nodes = self.store_nodes.read();
            let idx = self.tree_count.read();
            assert(idx < 0x100000000, 'TREE_FULL');
            let count = idx + 1;
            if store_nodes {
                self.nodes.write(node_key(0, idx), to_u256(leaf));
            }
            let mut cur = leaf;
            let mut index = idx;
            let mut span: u64 = 1;
            let mut level: u32 = 0;
            while level < TREE_DEPTH {
                let left_child = index % 2 == 0;
                cur = if left_child {
                    if !store_nodes && complete(index, span, count) {
                        self.frontier.write(level, to_u256(cur));
                    }
                    node(level, cur, zero_digest(level))
                } else {
                    let left = if store_nodes {
                        let stored = self.nodes.read(node_key(level, index - 1));
                        if stored == 0 {
                            zero_digest(level)
                        } else {
                            from_u256(stored)
                        }
                    } else {
                        from_u256(self.frontier.read(level))
                    };
                    node(level, left, cur)
                };
                index = index / 2;
                span = span * 2;
                level += 1;
                if store_nodes {
                    self.nodes.write(node_key(level, index), to_u256(cur));
                }
            }
            self.record_root(cur, count);
            idx
        }

        /// Appends `leaf0` and `leaf1` at `idx` and `idx + 1` in one pass.
        /// Both paths run while they differ, the meeting node runs once, and the shared path above
        /// runs once. The intermediate root after `leaf0` is never recorded. Returns `idx`.
        fn insert_two(ref self: ComponentState<TContractState>, leaf0: Digest, leaf1: Digest) -> u64 {
            assert(!is_zero(leaf0) && !is_zero(leaf1), 'ZERO_LEAF');
            let store_nodes = self.store_nodes.read();
            let idx = self.tree_count.read();
            assert(idx + 1 < 0x100000000, 'TREE_FULL');
            let count = idx + 2;
            if store_nodes {
                self.nodes.write(node_key(0, idx), to_u256(leaf0));
                self.nodes.write(node_key(0, idx + 1), to_u256(leaf1));
            }
            let mut c0 = leaf0;
            let mut c1 = leaf1;
            let mut a = idx;
            let mut span: u64 = 1;
            let mut level: u32 = 0;
            let mut merged = false;
            let mut cur = leaf0;
            while level < TREE_DEPTH && !merged {
                if a % 2 == 0 {
                    if !store_nodes && complete(a, span, count) {
                        self.frontier.write(level, to_u256(c0));
                    }
                    cur = node(level, c0, c1);
                    merged = true;
                } else {
                    let left = if store_nodes {
                        let stored = self.nodes.read(node_key(level, a - 1));
                        if stored == 0 {
                            zero_digest(level)
                        } else {
                            from_u256(stored)
                        }
                    } else {
                        from_u256(self.frontier.read(level))
                    };
                    if !store_nodes && complete(a + 1, span, count) {
                        self.frontier.write(level, to_u256(c1));
                    }
                    c0 = node(level, left, c0);
                    c1 = node(level, c1, zero_digest(level));
                }
                a = a / 2;
                span = span * 2;
                level += 1;
                if store_nodes {
                    if merged {
                        self.nodes.write(node_key(level, a), to_u256(cur));
                    } else {
                        self.nodes.write(node_key(level, a), to_u256(c0));
                        self.nodes.write(node_key(level, a + 1), to_u256(c1));
                    }
                }
            }
            let mut index = a;
            while level < TREE_DEPTH {
                let left_child = index % 2 == 0;
                cur = if left_child {
                    if !store_nodes && complete(index, span, count) {
                        self.frontier.write(level, to_u256(cur));
                    }
                    node(level, cur, zero_digest(level))
                } else {
                    let left = if store_nodes {
                        let stored = self.nodes.read(node_key(level, index - 1));
                        if stored == 0 {
                            zero_digest(level)
                        } else {
                            from_u256(stored)
                        }
                    } else {
                        from_u256(self.frontier.read(level))
                    };
                    node(level, left, cur)
                };
                index = index / 2;
                span = span * 2;
                level += 1;
                if store_nodes {
                    self.nodes.write(node_key(level, index), to_u256(cur));
                }
            }
            self.record_root(cur, count);
            idx
        }

        /// Records `root` as current and updates `tree_count`. The replaced root starts its window.
        fn record_root(ref self: ComponentState<TContractState>, root: Digest, count: u64) {
            self.superseded_at.write(self.tree_root.read(), get_block_number() + 1);
            self.tree_root.write(to_u256(root));
            self.tree_count.write(count);
        }
    }
}
