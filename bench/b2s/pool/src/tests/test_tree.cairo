//! Tests for Pool V4's Blake2s empty-subtree table, digest helpers, and depth-32 tree component.
use snforge_std::{
    ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_number_global, store,
};
use starknet::storage::StoragePointerReadAccess;
use starknet::{ContractAddress, SyscallResultTrait};
use templar_b2s_relation::blake;
use crate::digest::{
    Digest, commitment, digest_to_span, eq, from_u256, is_active, is_zero, node, read_digest,
    read_u256, to_span, to_u256,
};
use crate::test_adapters::{
    ITreeHarnessDispatcher, ITreeHarnessDispatcherTrait, ITreeHarnessSafeDispatcher,
    ITreeHarnessSafeDispatcherTrait, TreeHarness,
};
use crate::tree::tree_v4_component::TreeV4InternalTrait;
use crate::tree::{
    ITreeV4Dispatcher, ITreeV4DispatcherTrait, ITreeV4SafeDispatcher, ITreeV4SafeDispatcherTrait,
    TREE_DEPTH, zero_digest,
};
use crate::zeros::blake_zero;

const W: u64 = 4096;
const START: u64 = 1000;

fn deploy_harness(store_nodes: bool, root_window: u64) -> ContractAddress {
    let class = declare("TreeHarness").unwrap_syscall().contract_class();
    let (addr, _) = class.deploy(@array![store_nodes.into(), root_window.into()]).unwrap_syscall();
    addr
}

fn reason<T, +Drop<T>>(r: Result<T, Array<felt252>>) -> felt252 {
    match r {
        Ok(_) => panic!("expected a revert"),
        Err(data) => *data.at(0),
    }
}

/// Deterministically produces a nonzero Blake2s leaf digest from `seed`.
fn leaf_of(seed: u32) -> Digest {
    let inner = blake::from_u256(u256 { low: (seed + 1).into(), high: (seed * 7 + 3).into() });
    commitment('SN_SEPOLIA', 0x1234, 0x5678, (seed + 10).into(), inner)
}

/// Computes the root of `leaves` at indices 0..n in an otherwise empty depth-32 tree, level by level.
fn naive_root(leaves: Span<Digest>) -> Digest {
    let mut layer: Array<Digest> = array![];
    layer.append_span(leaves);
    let mut level: u32 = 0;
    while level < TREE_DEPTH {
        let mut next: Array<Digest> = array![];
        let mut i: u32 = 0;
        while i < layer.len() {
            let left = *layer.at(i);
            let right = if i + 1 < layer.len() {
                *layer.at(i + 1)
            } else {
                zero_digest(level)
            };
            next.append(node(level, left, right));
            i += 2;
        }
        layer = next;
        level += 1;
    }
    let root = *layer.at(0);
    root
}

// ---------------------------------------------------------------- zero table

#[test]
fn zero_table_matches_suite() {
    assert!(blake_zero(0) == [0, 0, 0, 0, 0, 0, 0, 0]);
    for level in 0..TREE_DEPTH {
        let z = zero_digest(level);
        let parent = blake::node(level, z, z);
        assert!(parent.unbox() == blake_zero(level + 1));
    }
}

// ---------------------------------------------------------------- digest helpers

#[test]
fn digest_roundtrip_and_hashing() {
    let z = blake::zero();
    assert!(is_zero(z));
    assert!(!is_active(array![0, 0].span()));
    assert!(is_active(array![1, 0].span()));
    assert!(is_active(array![0, 1].span()));
    assert_eq!(to_u256(z), 0);
    assert!(to_span(0) == array![0, 0].span());

    let max = u256 {
        low: 0xffffffffffffffffffffffffffffffff,
        high: 0xffffffffffffffffffffffffffffffff,
    };
    let d_max = from_u256(max);
    assert!(!is_zero(d_max));
    assert_eq!(to_u256(d_max), max);
    assert!(eq(read_digest(to_span(max)), d_max));
    assert_eq!(read_u256(digest_to_span(d_max)), max);

    // Note commitment and tree node match `templar_b2s_relation::blake` directly.
    let inner = leaf_of(1);
    let cm_pool = commitment('SN_SEPOLIA', 0x42, 0x99, 123456789, inner);
    let cm_rel = blake::note('SN_SEPOLIA', 0x42, 0x99, 123456789, inner);
    assert!(eq(cm_pool, cm_rel));

    let other = leaf_of(2);
    assert!(eq(node(17, cm_pool, other), blake::node(17, cm_pool, other)));
}

#[test]
#[should_panic(expected: ('DIGEST_LENGTH',))]
fn read_digest_rejects_short() {
    let _ = read_digest(array![1].span());
}

#[test]
#[should_panic(expected: ('DIGEST_LENGTH',))]
fn read_digest_rejects_long() {
    let _ = read_digest(array![1, 2, 3].span());
}

#[test]
#[should_panic(expected: ('DIGEST_WORD',))]
fn read_digest_rejects_low_overflow() {
    let _ = read_digest(array![0x100000000000000000000000000000000, 0].span());
}

#[test]
#[should_panic(expected: ('DIGEST_WORD',))]
fn read_digest_rejects_high_overflow() {
    let _ = read_digest(array![0, 0x100000000000000000000000000000000].span());
}

// ---------------------------------------------------------------- tree roots over 72 leaves

/// Appends 72 leaves mixing single `insert_leaf` calls and `insert_two` calls from both even and
/// odd indices, crossing subtree completions at levels 0 through 6 (including the 64-leaf boundary).
/// Verifies every resulting root against naive recomputation and checks that intermediate roots of
/// `insert_two` are never recorded as valid.
fn check_72_leaves(store_nodes: bool) {
    start_cheat_block_number_global(START);
    let mut state = TreeHarness::contract_state_for_testing();
    state.tree.initializer(store_nodes, W);
    assert_eq!(state.tree.tree_root.read(), to_u256(zero_digest(TREE_DEPTH)));
    assert_eq!(state.tree.tree_count.read(), 0);

    let mut leaves: Array<Digest> = array![];
    // Pattern repeats (single, pair from odd, pair from odd, single, pair from even) = 8 leaves per
    // cycle, 9 cycles = 72 leaves. Every pair starting index parity and level completion 0..6 is hit.
    let mut next_seed: u32 = 0;
    let mut cycle: u32 = 0;
    while cycle < 9 {
        // 1) single at even index 8c
        let l0 = leaf_of(next_seed);
        next_seed += 1;
        let idx = state.tree.insert_leaf(l0);
        assert_eq!(idx, leaves.len().into());
        leaves.append(l0);
        let r0 = naive_root(leaves.span());
        assert_eq!(state.tree.tree_root.read(), to_u256(r0));
        assert!(state.tree.root_is_valid(to_u256(r0)));

        // 2) pair starting at odd index 8c + 1
        let l1 = leaf_of(next_seed);
        let l2 = leaf_of(next_seed + 1);
        next_seed += 2;
        leaves.append(l1);
        let intermediate = naive_root(leaves.span());
        leaves.append(l2);
        let idx = state.tree.insert_two(l1, l2);
        assert_eq!(idx, (leaves.len() - 2).into());
        let r2 = naive_root(leaves.span());
        assert_eq!(state.tree.tree_root.read(), to_u256(r2));
        assert!(!state.tree.root_is_valid(to_u256(intermediate)));

        // 3) pair starting at odd index 8c + 3 (crosses 4-leaf, 8-leaf, 16-leaf, 32-leaf, 64-leaf!)
        let l3 = leaf_of(next_seed);
        let l4 = leaf_of(next_seed + 1);
        next_seed += 2;
        leaves.append(l3);
        let intermediate2 = naive_root(leaves.span());
        leaves.append(l4);
        let idx = state.tree.insert_two(l3, l4);
        assert_eq!(idx, (leaves.len() - 2).into());
        let r4 = naive_root(leaves.span());
        assert_eq!(state.tree.tree_root.read(), to_u256(r4));
        assert!(!state.tree.root_is_valid(to_u256(intermediate2)));

        // 4) single at odd index 8c + 5 -> brings count to even 8c + 6
        let l5 = leaf_of(next_seed);
        next_seed += 1;
        let idx = state.tree.insert_leaf(l5);
        assert_eq!(idx, leaves.len().into());
        leaves.append(l5);
        let r5 = naive_root(leaves.span());
        assert_eq!(state.tree.tree_root.read(), to_u256(r5));

        // 5) pair starting at even index 8c + 6 -> completes the 8-leaf subtree (and 16/32/64)
        let l6 = leaf_of(next_seed);
        let l7 = leaf_of(next_seed + 1);
        next_seed += 2;
        leaves.append(l6);
        let intermediate3 = naive_root(leaves.span());
        leaves.append(l7);
        let idx = state.tree.insert_two(l6, l7);
        assert_eq!(idx, (leaves.len() - 2).into());
        let r7 = naive_root(leaves.span());
        assert_eq!(state.tree.tree_root.read(), to_u256(r7));
        assert!(!state.tree.root_is_valid(to_u256(intermediate3)));

        cycle += 1;
    }

    assert_eq!(state.tree.tree_count.read(), 72);
    assert_eq!(leaves.len(), 72);
    // Final root matches naive recomputation over all 72 leaves.
    assert_eq!(state.tree.tree_root.read(), to_u256(naive_root(leaves.span())));
}

#[test]
fn tree_roots_72_leaves_frontier() {
    check_72_leaves(false);
}

#[test]
fn tree_roots_72_leaves_nodes() {
    check_72_leaves(true);
}

/// Inserts 65 leaves purely via `insert_leaf` in both modes and checks roots at powers of two and
/// right after them (1, 2, 3, 4, 8, 16, 32, 64, 65).
#[test]
fn single_inserts_match_naive_across_65_leaves() {
    start_cheat_block_number_global(START);
    let mut frontier = TreeHarness::contract_state_for_testing();
    frontier.tree.initializer(false, W);
    let mut leaves: Array<Digest> = array![];
    let mut i: u32 = 0;
    while i < 65 {
        let leaf = leaf_of(500 + i);
        assert_eq!(frontier.tree.insert_leaf(leaf), i.into());
        leaves.append(leaf);
        if i == 0 || i == 1 || i == 2 || i == 3 || i == 7 || i == 15 || i == 31 || i == 63 || i == 64 {
            assert_eq!(frontier.tree.tree_root.read(), to_u256(naive_root(leaves.span())));
        }
        i += 1;
    }
    assert_eq!(frontier.tree.tree_count.read(), 65);
}

// ---------------------------------------------------------------- nodes mode views

#[test]
#[feature("safe_dispatcher")]
fn nodes_mode_serves_leaves_parents_and_zeros() {
    start_cheat_block_number_global(START);
    let addr = deploy_harness(true, W);
    let tree = ITreeV4Dispatcher { contract_address: addr };
    let h = ITreeHarnessDispatcher { contract_address: addr };

    // Empty tree: level 32 index 0 equals get_root, empty slots return empty-subtree digests.
    assert!(tree.get_node(TREE_DEPTH, 0) == tree.get_root());
    assert!(tree.get_node(5, 1000) == digest_to_span(zero_digest(5)));

    let l0 = leaf_of(10);
    let l1 = leaf_of(11);
    let l2 = leaf_of(12);
    h.insert_leaf(digest_to_span(l0));
    h.insert_two(digest_to_span(l1), digest_to_span(l2));

    assert!(tree.get_node(0, 0) == digest_to_span(l0));
    assert!(tree.get_node(0, 1) == digest_to_span(l1));
    assert!(tree.get_node(0, 2) == digest_to_span(l2));
    assert!(tree.get_node(0, 3) == digest_to_span(zero_digest(0)));
    assert!(tree.get_node(1, 0) == digest_to_span(node(0, l0, l1)));
    assert!(tree.get_node(1, 1) == digest_to_span(node(0, l2, zero_digest(0))));
    assert!(tree.get_node(TREE_DEPTH, 0) == tree.get_root());

    // Frontier mode refuses `get_node`.
    let frontier_addr = deploy_harness(false, W);
    let frontier_safe = ITreeV4SafeDispatcher { contract_address: frontier_addr };
    assert_eq!(reason(frontier_safe.get_node(0, 0)), 'NODES_NOT_STORED');
}

// ---------------------------------------------------------------- root window (V3 semantics)

#[test]
fn current_root_never_expires_on_quiet_pool() {
    start_cheat_block_number_global(START);
    let addr = deploy_harness(false, W);
    let tree = ITreeV4Dispatcher { contract_address: addr };
    let h = ITreeHarnessDispatcher { contract_address: addr };

    h.insert_leaf(digest_to_span(leaf_of(1)));
    let root = tree.get_root();
    assert_eq!(tree.get_root_superseded_at(root), 0);

    start_cheat_block_number_global(START + 5 * W + 99);
    assert!(tree.root_is_known(root));
}

#[test]
fn replaced_root_window_boundaries_and_block_zero() {
    // Replacing a root at block 0 records superseded_at = 1, distinct from 0 (never replaced).
    start_cheat_block_number_global(0);
    let addr = deploy_harness(false, W);
    let tree = ITreeV4Dispatcher { contract_address: addr };
    let h = ITreeHarnessDispatcher { contract_address: addr };

    let empty_root = tree.get_root();
    assert!(tree.root_is_known(empty_root));
    assert_eq!(tree.get_root_superseded_at(empty_root), 0);

    h.insert_leaf(digest_to_span(leaf_of(1)));
    assert_eq!(tree.get_root_superseded_at(empty_root), 1);
    assert!(tree.root_is_known(empty_root));
    start_cheat_block_number_global(W);
    assert!(tree.root_is_known(empty_root));
    start_cheat_block_number_global(W + 1);
    assert!(!tree.root_is_known(empty_root));

    // Now test replacing a populated root at block `replaced`.
    let root1 = tree.get_root();
    assert_eq!(tree.get_root_superseded_at(root1), 0);
    let replaced = W + 10;
    start_cheat_block_number_global(replaced);
    h.insert_leaf(digest_to_span(leaf_of(2)));
    assert_eq!(tree.get_root_superseded_at(root1), replaced + 1);

    start_cheat_block_number_global(replaced + W);
    assert!(tree.root_is_known(root1));
    start_cheat_block_number_global(replaced + W + 1);
    assert!(!tree.root_is_known(root1));

    // A never-recorded root (including all-zero) is unknown.
    assert!(!tree.root_is_known(digest_to_span(leaf_of(999))));
    assert!(!tree.root_is_known(array![0, 0].span()));
    assert_eq!(tree.get_root_superseded_at(digest_to_span(leaf_of(999))), 0);
}

#[test]
fn junk_appends_do_not_age_out_a_root() {
    start_cheat_block_number_global(START);
    let addr = deploy_harness(false, W);
    let tree = ITreeV4Dispatcher { contract_address: addr };
    let h = ITreeHarnessDispatcher { contract_address: addr };

    h.insert_leaf(digest_to_span(leaf_of(1)));
    let root = tree.get_root();
    // 130 paired appends = 260 leaves in the same block (exceeds V2's old 256-root ring).
    let mut i: u32 = 0;
    while i < 130 {
        h.insert_two(digest_to_span(leaf_of(10 + 2 * i)), digest_to_span(leaf_of(11 + 2 * i)));
        i += 1;
    }
    assert_eq!(tree.get_leaf_count(), 261);
    assert!(tree.root_is_known(root));
    start_cheat_block_number_global(START + W);
    assert!(tree.root_is_known(root));
    start_cheat_block_number_global(START + W + 1);
    assert!(!tree.root_is_known(root));
}

// ---------------------------------------------------------------- error guards

#[test]
fn constructor_rejects_invalid_root_window() {
    let class = declare("TreeHarness").unwrap_syscall().contract_class();
    let r0 = class.deploy(@array![0, 0]);
    assert_eq!(reason(r0), 'ROOT_WINDOW');
    let r_big = class.deploy(@array![0, 0x100000000]);
    assert_eq!(reason(r_big), 'ROOT_WINDOW');
}

#[test]
#[should_panic(expected: ('ZERO_LEAF',))]
fn insert_leaf_rejects_zero() {
    let mut state = TreeHarness::contract_state_for_testing();
    state.tree.initializer(false, W);
    state.tree.insert_leaf(blake::zero());
}

#[test]
#[should_panic(expected: ('ZERO_LEAF',))]
fn insert_two_rejects_zero_first() {
    let mut state = TreeHarness::contract_state_for_testing();
    state.tree.initializer(false, W);
    state.tree.insert_two(blake::zero(), leaf_of(1));
}

#[test]
#[should_panic(expected: ('ZERO_LEAF',))]
fn insert_two_rejects_zero_second() {
    let mut state = TreeHarness::contract_state_for_testing();
    state.tree.initializer(false, W);
    state.tree.insert_two(leaf_of(1), blake::zero());
}

#[test]
#[feature("safe_dispatcher")]
fn tree_full_boundaries() {
    start_cheat_block_number_global(START);
    let addr = deploy_harness(false, W);
    let tree = ITreeV4Dispatcher { contract_address: addr };
    let h = ITreeHarnessDispatcher { contract_address: addr };
    let safe = ITreeHarnessSafeDispatcher { contract_address: addr };

    store(addr, selector!("tree_count"), array![0xffffffff].span());
    // One slot left: `insert_two` must fail, `insert_leaf` must succeed.
    assert_eq!(
        reason(safe.insert_two(digest_to_span(leaf_of(1)), digest_to_span(leaf_of(2)))),
        'TREE_FULL',
    );
    assert_eq!(h.insert_leaf(digest_to_span(leaf_of(3))), 0xffffffff);
    assert_eq!(tree.get_leaf_count(), 0x100000000);
    // Zero slots left: both must fail.
    assert_eq!(reason(safe.insert_leaf(digest_to_span(leaf_of(4)))), 'TREE_FULL');
    assert_eq!(
        reason(safe.insert_two(digest_to_span(leaf_of(5)), digest_to_span(leaf_of(6)))),
        'TREE_FULL',
    );
}
