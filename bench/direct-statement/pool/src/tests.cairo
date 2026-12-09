//! Correctness and gas of the two measurement pools. Gas is read in-test around one call on a warm
//! pool, as `bench/m31-pool` measured the M31 pools (agreeing with `--gas-report` within 0.1%).
use core::testing::get_available_gas;
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, test_address};
use starknet::{ContractAddress, SyscallResultTrait, get_tx_info};
use templar_direct_relation::blake::{BlakeSuite, Digest};
use templar_direct_relation::poseidon::PoseidonSuite;
use templar_direct_relation::spend::Suite;
use crate::common::{IERC20Dispatcher, IERC20DispatcherTrait, IPoolDispatcher, IPoolDispatcherTrait, Output, Spend, Withdrawal, compute_binding, delivery_digest};
use crate::zeros::{blake_zero, poseidon_zero};

const WARM: u32 = 4;
const RECIPIENT: felt252 = 0xb0b;

fn deploy(name: ByteArray, data: Array<felt252>) -> ContractAddress {
    let (address, _) = declare(name).unwrap_syscall().contract_class().deploy(@data).unwrap_syscall();
    address
}

fn payload() -> Span<felt252> {
    array![1, 2, 3, 4, 5, 6, 7, 8, 9, 10].span()
}

/// A digest in the suite's encoding: two felts for Blake2s, one for Poseidon.
fn digest(seed: felt252, width: u32) -> Span<felt252> {
    if width == 2 {
        array![seed, seed + 1].span()
    } else {
        array![seed].span()
    }
}

#[derive(Drop, Copy)]
struct Setup {
    pool: IPoolDispatcher,
    token: IERC20Dispatcher,
    width: u32,
}

fn setup(name: ByteArray, width: u32) -> Setup {
    let verifier = deploy("MockVerifier", array![]);
    let pool = deploy(name, array![verifier.into()]);
    let token = deploy("E2EToken", array![test_address().into(), 1000000000, 0]);
    let t = IERC20Dispatcher { contract_address: token };
    t.approve(pool, 1000000000);
    Setup { pool: IPoolDispatcher { contract_address: pool }, token: t, width }
}

fn deposit(s: Setup, seed: felt252) {
    s.pool.deposit(s.token.contract_address, 100, digest(seed, s.width), payload());
}

/// A spend under the current root: two fresh nullifiers, two outputs, an optional withdrawal.
fn spend<D, impl S: Suite<D>, +Drop<D>>(s: Setup, seed: felt252, withdrawn: u128) -> (Spend, felt252) {
    let mut nullifiers: Array<felt252> = array![];
    nullifiers.append_span(digest(seed, s.width));
    nullifiers.append_span(digest(seed + 10, s.width));
    let outputs = array![
        Output { commitment: digest(seed + 20, s.width), ciphertext: payload() },
        Output { commitment: digest(seed + 30, s.width), ciphertext: payload() },
    ];
    let recipient: ContractAddress = if withdrawn != 0 { RECIPIENT.try_into().unwrap() } else { 0.try_into().unwrap() };
    let identity = if s.width == 2 { array![0, 0].span() } else { array![0].span() };
    let spend = Spend {
        chain: get_tx_info().unbox().chain_id, pool: s.pool.contract_address, token: s.token.contract_address,
        root: s.pool.get_root(), nullifiers: nullifiers.span(), outputs: outputs.span(),
        withdrawal: Withdrawal { recipient, amount: withdrawn }, intent: 0, identity, valid_until: 1000000,
    };
    let d = delivery_digest(payload());
    (spend, compute_binding::<D, S>(@spend, d, d))
}

fn warm<D, impl S: Suite<D>, +Drop<D>>(name: ByteArray, width: u32) -> Setup {
    let s = setup(name, width);
    let mut i = 0;
    while i < WARM {
        deposit(s, (i * 100 + 1000).into());
        i += 1;
    }
    let (sp, b) = spend::<D, S>(s, 5000, 0);
    s.pool.apply_spend(sp, b, array![].span());
    s
}

fn measure<D, impl S: Suite<D>, +Drop<D>>(label: ByteArray, name: ByteArray, width: u32) {
    let s = warm::<D, S>(name.clone(), width);
    let g = get_available_gas();
    deposit(s, 7000);
    println!("GAS {} deposit {}", label, g - get_available_gas());
    let (sp, b) = spend::<D, S>(s, 8000, 0);
    let g = get_available_gas();
    s.pool.apply_spend(sp, b, array![].span());
    println!("GAS {} transfer {}", label, g - get_available_gas());
    let (sp, b) = spend::<D, S>(s, 9000, 50);
    let g = get_available_gas();
    s.pool.apply_spend(sp, b, array![].span());
    println!("GAS {} withdrawal {}", label, g - get_available_gas());
}

#[test]
fn gas_blake() {
    measure::<Digest, BlakeSuite>("blake", "BlakePool", 2);
}

#[test]
fn gas_poseidon() {
    measure::<felt252, PoseidonSuite>("poseidon", "PoseidonPool", 1);
}

/// One depth-32 path of node hashes, alone: the hashing in each append.
#[test]
fn gas_path() {
    let mut cur: Digest = BoxTrait::new(blake_zero(5));
    let g = get_available_gas();
    for level in 0..32_u32 {
        cur = BlakeSuite::node(level, cur, BoxTrait::new(blake_zero(level)));
    }
    println!("GAS blake path32 {}", g - get_available_gas());
    let mut cur = poseidon_zero(5);
    let g = get_available_gas();
    for level in 0..32_u32 {
        cur = PoseidonSuite::node(level, cur, poseidon_zero(level));
    }
    println!("GAS poseidon path32 {}", g - get_available_gas());
}

#[test]
fn zero_tables_match_the_suites() {
    for level in 0..32_u32 {
        let z = BlakeSuite::node(level, BoxTrait::new(blake_zero(level)), BoxTrait::new(blake_zero(level)));
        assert(z.unbox() == blake_zero(level + 1), 'blake zero');
        assert(PoseidonSuite::node(level, poseidon_zero(level), poseidon_zero(level)) == poseidon_zero(level + 1), 'poseidon zero');
    }
}

/// The root of `leaves` at indices 0.. in an otherwise empty depth-32 tree, level by level.
fn naive_root<D, impl S: Suite<D>, +Drop<D>, +Copy<D>>(leaves: Span<D>, zero: Span<D>) -> D {
    let mut layer: Array<D> = array![];
    layer.append_span(leaves);
    for level in 0..32_u32 {
        let mut next: Array<D> = array![];
        let mut i = 0;
        while i < layer.len() {
            let right = if i + 1 < layer.len() { *layer.at(i + 1) } else { *zero.at(level) };
            next.append(S::node(level, *layer.at(i), right));
            i += 2;
        }
        layer = next;
    }
    let root = *layer.at(0);
    root
}

/// Deposits and spends land the leaves the test expects, at the root a naive recomputation gives:
/// 36 leaves, so subtrees complete at levels 0 to 5 and batched appends start at odd and even indices.
fn check_root<D, impl S: Suite<D>, +Drop<D>, +Copy<D>>(name: ByteArray, width: u32, zero: Span<D>) {
    let s = setup(name, width);
    let chain = get_tx_info().unbox().chain_id;
    let mut leaves: Array<D> = array![];
    let mut k: u32 = 0;
    // Odd and even starting indices for the batched two-leaf append.
    while k < 12 {
        let seed: felt252 = (k * 100 + 1000).into();
        deposit(s, seed);
        let mut inner = digest(seed, width);
        leaves.append(S::note(chain, s.pool.contract_address.into(), s.token.contract_address.into(), 100, S::read(ref inner)));
        let (sp, b) = spend::<D, S>(s, (k * 100 + 5000).into(), 0);
        s.pool.apply_spend(sp, b, array![].span());
        let mut c0 = *sp.outputs.at(0).commitment;
        let mut c1 = *sp.outputs.at(1).commitment;
        leaves.append(S::read(ref c0));
        leaves.append(S::read(ref c1));
        k += 1;
    }
    let mut got = s.pool.get_root();
    assert(S::eq(S::read(ref got), naive_root::<D, S>(leaves.span(), zero)), 'root');
    assert(s.pool.get_count() == 36, 'count');
}

#[test]
fn blake_pool_root_matches() {
    let mut zero: Array<Digest> = array![];
    for level in 0..33_u32 {
        zero.append(BoxTrait::new(blake_zero(level)));
    }
    check_root::<Digest, BlakeSuite>("BlakePool", 2, zero.span());
}

#[test]
fn poseidon_pool_root_matches() {
    let mut zero: Array<felt252> = array![];
    for level in 0..33_u32 {
        zero.append(poseidon_zero(level));
    }
    check_root::<felt252, PoseidonSuite>("PoseidonPool", 1, zero.span());
}

#[test]
#[should_panic(expected: 'NULLIFIER_USED')]
fn replayed_nullifier_refused() {
    let s = setup("BlakePool", 2);
    deposit(s, 1000);
    let (sp, b) = spend::<Digest, BlakeSuite>(s, 5000, 0);
    s.pool.apply_spend(sp, b, array![].span());
    let (sp, b) = spend::<Digest, BlakeSuite>(s, 5000, 0);
    s.pool.apply_spend(sp, b, array![].span());
}

#[test]
#[should_panic(expected: 'BAD_BINDING')]
fn wrong_binding_refused() {
    let s = setup("PoseidonPool", 1);
    deposit(s, 1000);
    let (sp, b) = spend::<felt252, PoseidonSuite>(s, 5000, 0);
    s.pool.apply_spend(sp, b + 1, array![].span());
}

// Per-call L1 data gas: each test below is a warm pool plus at most one call. The test totals
// differ by that call's L1 data gas (the `bench/m31-pool` method).
fn one_call<D, impl S: Suite<D>, +Drop<D>>(name: ByteArray, width: u32, op: u8) {
    let s = warm::<D, S>(name, width);
    if op == 1 {
        deposit(s, 7000);
    } else if op == 2 || op == 3 {
        let (sp, b) = spend::<D, S>(s, 8000, if op == 3 { 50 } else { 0 });
        s.pool.apply_spend(sp, b, array![].span());
    }
}

#[test]
fn l1_blake_base() {
    one_call::<Digest, BlakeSuite>("BlakePool", 2, 0);
}
#[test]
fn l1_blake_deposit() {
    one_call::<Digest, BlakeSuite>("BlakePool", 2, 1);
}
#[test]
fn l1_blake_transfer() {
    one_call::<Digest, BlakeSuite>("BlakePool", 2, 2);
}
#[test]
fn l1_blake_withdrawal() {
    one_call::<Digest, BlakeSuite>("BlakePool", 2, 3);
}
#[test]
fn l1_poseidon_base() {
    one_call::<felt252, PoseidonSuite>("PoseidonPool", 1, 0);
}
#[test]
fn l1_poseidon_deposit() {
    one_call::<felt252, PoseidonSuite>("PoseidonPool", 1, 1);
}
#[test]
fn l1_poseidon_transfer() {
    one_call::<felt252, PoseidonSuite>("PoseidonPool", 1, 2);
}
#[test]
fn l1_poseidon_withdrawal() {
    one_call::<felt252, PoseidonSuite>("PoseidonPool", 1, 3);
}
