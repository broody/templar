//! Relation-to-pool policy refund and route separation.
use core::poseidon::poseidon_hash_span;
use core::testing::get_available_gas;
use snforge_std::{ContractClassTrait, DeclareResultTrait, declare, start_cheat_block_number_global, start_cheat_chain_id_global, start_cheat_proof_facts, test_address};
use starknet::syscalls::get_class_hash_at_syscall;
use starknet::{ContractAddress, SyscallResultTrait};
use templar_b2s_relation::{blake, policy as relation, policy_hash as ph};
use crate::digest::digest_to_span;
use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait, IPoolV4SafeDispatcher, IPoolV4SafeDispatcherTrait, R0, P1, ACC_NF_TAG, ACC_NOTE_TAG};
use crate::policy::{PolicySpend, policy_binding};
use crate::routing_adapter::Route;
use crate::spend::{IERC20Dispatcher, IERC20DispatcherTrait, Output, Spend, Withdrawal, compute_binding, delivery_digest};
use crate::tree::{ITreeV4Dispatcher, ITreeV4DispatcherTrait};
use crate::test_nft::{IMintDispatcher, IMintDispatcherTrait};

const CHAIN: felt252 = 'SN_SEPOLIA';
const OS_PROGRAM: felt252 = 0x53f6c9fcfd31d27279ff7d7e422b44623550a732b59fe193354a7316a96daa1;
fn addr(x: felt252) -> ContractAddress { x.try_into().unwrap() }
fn dep(name: ByteArray, args: Array<felt252>) -> ContractAddress {
    let (address, _) = declare(name).unwrap_syscall().contract_class().deploy(@args).unwrap_syscall();
    address
}
fn payload(n: felt252) -> Span<felt252> { array![n,2,3,4,5,6,7,8,9,10].span() }
fn d(lo: u128, hi: u128) -> blake::Digest { blake::from_u256(u256 { low: lo, high: hi }) }
fn append(ref data: Array<felt252>, value: blake::Digest) { blake::append(value, ref data); }
fn route(pool: ContractAddress, kind: felt252, account: ContractAddress, class: felt252, tag: felt252) -> ContractAddress {
    let r = Route { statement: account, statement_class: class, account_tag: tag, os_program: OS_PROGRAM,
        proof_version: 'PROOF2', proof_variant: 'VIRTUAL_SNOS', output_version: 'VIRTUAL_SNOS0', max_proof_age: 1024 };
    let mut args = array![pool.into(), kind];
    array![r].span().serialize(ref args);
    dep("RoutingAdapter", args)
}
fn facts(account: ContractAddress, class: felt252, tag: felt252, pool: ContractAddress, binding: felt252) -> Span<felt252> {
    let message = poseidon_hash_span(array![account.into(), 0, 5, class, tag, CHAIN, pool.into(), binding].span());
    array!['PROOF2','VIRTUAL_SNOS',OS_PROGRAM,'VIRTUAL_SNOS0',1000,0xb10c,0,1,message].span()
}

#[derive(Copy, Drop)]
struct Env {
    pool: IPoolV4Dispatcher,
    safe: IPoolV4SafeDispatcher,
    tree: ITreeV4Dispatcher,
    p1_router: ContractAddress,
    r0_router: ContractAddress,
    p1_account: ContractAddress,
    r0_account: ContractAddress,
    p1_class: felt252,
    r0_class: felt252,
    token: ContractAddress,
}

fn env() -> Env {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(1020);
    let pool = dep("PoolV4", array![test_address().into(),1,1500,100,4096,86400]);
    let p1_account = dep("P1Statement", array![]);
    let r0_account = dep("R0Statement", array![]);
    let p1_class = get_class_hash_at_syscall(p1_account).unwrap_syscall().into();
    let r0_class = get_class_hash_at_syscall(r0_account).unwrap_syscall().into();
    let p1_router = route(pool, P1, p1_account, p1_class, 'TMPZP1_DIRECT_B2S');
    let r0_router = route(pool, R0, r0_account, r0_class, 'TMPZR0_DIRECT_B2S');
    let p = IPoolV4Dispatcher { contract_address: pool };
    p.initialize(r0_router, p1_router, array![].span());
    let token = dep("E2EToken", array![test_address().into(),1000000,0]);
    IERC20Dispatcher { contract_address: token }.approve(pool, 1000000);
    Env { pool: p, safe: IPoolV4SafeDispatcher { contract_address: pool }, tree: ITreeV4Dispatcher { contract_address: pool },
          p1_router, r0_router, p1_account, r0_account, p1_class, r0_class, token }
}

fn refund(e: Env) -> PolicySpend {
    let cap=d(11,12); let rho=d(13,14); let salt=d(15,16); let rest=d(17,18);
    let zero=blake::zero();
    let out=ph::Output { active: true, receiver: d(19,20), rho: d(21,22), amount: 100, delivery: delivery_digest(payload(2)) };
    let inactive=ph::Output { active: false, receiver: zero, rho: zero, amount: 0, delivery: 0 };
    let chosen=ph::outcome(1,0,out,inactive,0,0);
    let policy=ph::policy(0,0,0,1000,salt,chosen,rest);
    let pnk=ph::pnk(cap);
    let inner=blake::inner(ph::precv(pnk,policy),rho);
    e.pool.deposit(e.token,100,digest_to_span(inner),payload(1));
    let cm=blake::note(CHAIN,e.pool.contract_address.into(),e.token.into(),100,inner);
    let nf=blake::nullifier(pnk,cm,0);
    let pid=ph::policy_id(CHAIN,e.pool.contract_address.into(),e.token.into(),100,policy);
    let output=blake::note(CHAIN,e.pool.contract_address.into(),e.token.into(),100,blake::inner(out.receiver,out.rho));
    let data_hash=poseidon_hash_span(array![].span());
    let mut calldata=array![e.pool.contract_address.into(),e.token.into(),0,0,0,1000,0,1,0,0,data_hash,0,0];
    append(ref calldata,cap); append(ref calldata,rho); calldata.append(100); calldata.append(0); append(ref calldata,salt);
    for _ in 0..4_u32 { append(ref calldata,zero); };
    append(ref calldata,rest);
    calldata.append(1); append(ref calldata,out.receiver); append(ref calldata,out.rho); calldata.append(100); calldata.append(out.delivery);
    calldata.append_span(array![0,0,0,0,0,0,0].span());
    for level in 0..32_u32 { calldata.append_span(e.tree.get_node(level,1)); };
    let [_,_,binding]=relation::spend(CHAIN,calldata.span());
    let mut cms=array![]; append(ref cms,output); append(ref cms,zero);
    let sp=PolicySpend { chain: CHAIN, pool: e.pool.contract_address, token: e.token.into(), root: e.tree.get_root(),
        nullifier: digest_to_span(nf), commitments: cms.span(), delivery0: out.delivery, delivery1: 0,
        withdrawal: Withdrawal { recipient: addr(0), amount: 0 }, controller: addr(0), controller_class: 0,
        handle: 0, policy_id: digest_to_span(pid), deadline: 1000, not_before: 0, index: 0, kind: 1, x: 0,
        data: data_hash, binding };
    assert_eq!(policy_binding(@sp), binding);
    sp
}

#[test]
fn deposit_to_deadline_refund_and_accumulators() {
    let e=env(); let sp=refund(e);
    let before=e.pool.get_accumulators(); let counts=e.pool.get_counts();
    start_cheat_proof_facts(e.p1_router,facts(e.p1_account,e.p1_class,'TMPZP1_DIRECT_B2S',e.pool.contract_address,sp.binding));
    let gas=get_available_gas();
    e.pool.apply_policy_spend(sp,array![].span(),array![payload(2),array![].span()].span(),array![].span());
    println!("GAS policy refund {}",gas-get_available_gas());
    let after=e.pool.get_accumulators(); let nf=crate::digest::read_u256(sp.nullifier); let cm=crate::digest::read_u256(sp.commitments.slice(0,2));
    assert_eq!(after.nullifier,poseidon_hash_span(array![ACC_NF_TAG,before.nullifier,nf.low.into(),nf.high.into()].span()));
    assert_eq!(after.note,poseidon_hash_span(array![ACC_NOTE_TAG,before.note,counts.notes.into(),cm.low.into(),cm.high.into(),sp.delivery0].span()));
    assert_eq!(e.pool.get_counts().nullifiers,counts.nullifiers+1);
    assert_eq!(e.pool.get_counts().notes,counts.notes+1);
}

#[test]
#[feature("safe_dispatcher")]
fn r0_facts_cannot_settle_policy() {
    let e=env(); let sp=refund(e);
    start_cheat_proof_facts(e.p1_router,facts(e.r0_account,e.r0_class,'TMPZR0_DIRECT_B2S',e.pool.contract_address,sp.binding));
    let err=e.safe.apply_policy_spend(sp,array![].span(),array![payload(2),array![].span()].span(),array![].span()).unwrap_err();
    assert_eq!(*err.at(0),'NO_ROUTE');
}

fn r0_spend(e: Env) -> Spend {
    let output0 = Output { commitment: array![31,32].span(), ciphertext: payload(3) };
    let output1 = Output { commitment: array![33,34].span(), ciphertext: payload(4) };
    let mut sp = Spend { chain: CHAIN, pool: e.pool.contract_address, asset: 0, root: e.tree.get_root(),
        nullifiers: array![41,42,43,44].span(), outputs: array![output0,output1].span(),
        withdrawal: Withdrawal { recipient: addr(0), amount: 0 }, intent: 0, identity: array![0,0].span(),
        valid_until: 2600, binding: 0 };
    sp.binding = compute_binding(@sp);
    sp
}

#[test]
#[feature("safe_dispatcher")]
fn p1_facts_cannot_settle_r0() {
    let e=env(); let p1=refund(e); let r0=r0_spend(e);
    start_cheat_proof_facts(e.r0_router,facts(e.p1_account,e.p1_class,'TMPZP1_DIRECT_B2S',e.pool.contract_address,p1.binding));
    assert_eq!(*e.safe.apply_spend(r0,array![].span()).unwrap_err().at(0),'NO_ROUTE');
}

#[test]
#[feature("safe_dispatcher")]
fn each_route_rejects_the_other_tag_and_binding() {
    let e=env(); let p1=refund(e); let r0=r0_spend(e);
    let cts=array![payload(2),array![].span()];
    start_cheat_proof_facts(e.p1_router,facts(e.p1_account,e.p1_class,'TMPZR0_DIRECT_B2S',e.pool.contract_address,p1.binding));
    assert_eq!(*e.safe.apply_policy_spend(p1,array![].span(),cts.span(),array![].span()).unwrap_err().at(0),'NO_ROUTE');
    start_cheat_proof_facts(e.p1_router,facts(e.p1_account,e.p1_class,'TMPZP1_DIRECT_B2S',e.pool.contract_address,r0.binding));
    assert_eq!(*e.safe.apply_policy_spend(p1,array![].span(),cts.span(),array![].span()).unwrap_err().at(0),'NO_ROUTE');
    start_cheat_proof_facts(e.r0_router,facts(e.r0_account,e.r0_class,'TMPZP1_DIRECT_B2S',e.pool.contract_address,r0.binding));
    assert_eq!(*e.safe.apply_spend(r0,array![].span()).unwrap_err().at(0),'NO_ROUTE');
    start_cheat_proof_facts(e.r0_router,facts(e.r0_account,e.r0_class,'TMPZR0_DIRECT_B2S',e.pool.contract_address,p1.binding));
    assert_eq!(*e.safe.apply_spend(r0,array![].span()).unwrap_err().at(0),'NO_ROUTE');
}

fn append_output(ref cd: Array<felt252>, out: ph::Output) {
    cd.append(if out.active { 1 } else { 0 });
    append(ref cd,out.receiver); append(ref cd,out.rho); cd.append(out.amount.into()); cd.append(out.delivery);
}

/// Shape 1 is a fixed release, 2 is a split, and 3 is a withdrawal.
fn controlled(e: Env, shape: u8) -> (PolicySpend, Span<Span<felt252>>) {
    let cap=d(51,52); let rho=d(53,54); let salt=d(55,56);
    let zero=blake::zero(); let o0=d(57,58); let o2=d(59,60); let o3=d(61,62);
    let controller=if shape == 2 { dep("MockPolicyController",array![0]) } else { dep("PolicyEscrow",array![e.pool.contract_address.into()]) };
    let class: felt252=get_class_hash_at_syscall(controller).unwrap_syscall().into();
    let handle: felt252=test_address().into();
    let kind: u8=if shape == 2 { 2 } else { 1 };
    let x: u128=if shape == 2 { 40 } else { 0 };
    let recipient: felt252=if shape == 3 { 0xb0b } else { 0 };
    let withdrawal: u128=if shape == 3 { 100 } else { 0 };
    let active=shape != 3;
    let inactive=ph::Output { active: false, receiver: zero, rho: zero, amount: 0, delivery: 0 };
    let out0=if active { ph::Output { active: true, receiver: d(63,64), rho: d(65,66), amount: if shape == 2 { 0 } else { 40 }, delivery: delivery_digest(payload(2)) } } else { inactive };
    let out1=if active { ph::Output { active: true, receiver: d(67,68), rho: d(69,70), amount: if shape == 2 { 0 } else { 60 }, delivery: delivery_digest(payload(3)) } } else { inactive };
    let chosen=ph::outcome(kind,0,out0,out1,recipient,withdrawal);
    let policy=ph::policy(controller.into(),class,handle,2000,salt,o0,ph::orest(chosen,o2,o3));
    let pnk=ph::pnk(cap); let inner=blake::inner(ph::precv(pnk,policy),rho);
    e.pool.deposit(e.token,100,digest_to_span(inner),payload(1));
    let cm=blake::note(CHAIN,e.pool.contract_address.into(),e.token.into(),100,inner);
    let nf=blake::nullifier(pnk,cm,0);
    let pid=ph::policy_id(CHAIN,e.pool.contract_address.into(),e.token.into(),100,policy);
    let amount0: u128=if active { 40 } else { 0 };
    let amount1: u128=if active { 60 } else { 0 };
    let cm0=if active { blake::note(CHAIN,e.pool.contract_address.into(),e.token.into(),amount0,blake::inner(out0.receiver,out0.rho)) } else { zero };
    let cm1=if active { blake::note(CHAIN,e.pool.contract_address.into(),e.token.into(),amount1,blake::inner(out1.receiver,out1.rho)) } else { zero };
    let data_hash=poseidon_hash_span(array![].span());
    let mut cd=array![e.pool.contract_address.into(),e.token.into(),controller.into(),class,handle,2000,1,kind.into(),0,x.into(),data_hash,recipient,withdrawal.into()];
    append(ref cd,cap); append(ref cd,rho); cd.append(100); cd.append(0); append(ref cd,salt);
    append(ref cd,o0); append(ref cd,zero); append(ref cd,o2); append(ref cd,o3); append(ref cd,zero);
    append_output(ref cd,out0); append_output(ref cd,out1);
    for level in 0..32_u32 { cd.append_span(e.tree.get_node(level,1)); };
    let [_,_,binding]=relation::spend(CHAIN,cd.span());
    let mut cms=array![]; append(ref cms,cm0); append(ref cms,cm1);
    let sp=PolicySpend { chain: CHAIN, pool: e.pool.contract_address, token: e.token.into(), root: e.tree.get_root(),
        nullifier: digest_to_span(nf), commitments: cms.span(), delivery0: out0.delivery, delivery1: out1.delivery,
        withdrawal: Withdrawal { recipient: addr(recipient), amount: withdrawal }, controller, controller_class: class,
        handle, policy_id: digest_to_span(pid), deadline: 2000, not_before: 0, index: 1, kind, x, data: data_hash, binding };
    assert_eq!(policy_binding(@sp),binding);
    if shape != 2 {
        crate::policy_escrow::IPolicyEscrowDispatcherTrait::approve(
            crate::policy_escrow::IPolicyEscrowDispatcher { contract_address: controller }, crate::policy::key(blake::to_u256(pid)), 1,
        );
    }
    let cts=if active { array![payload(2),payload(3)].span() } else { array![array![].span(),array![].span()].span() };
    (sp,cts)
}

fn settle_controlled(shape: u8) {
    let e=env(); let (sp,cts)=controlled(e,shape);
    start_cheat_proof_facts(e.p1_router,facts(e.p1_account,e.p1_class,'TMPZP1_DIRECT_B2S',e.pool.contract_address,sp.binding));
    e.pool.apply_policy_spend(sp,array![].span(),cts,array![].span());
    assert!(e.pool.get_nullifier_spent(sp.nullifier));
    assert_eq!(e.tree.get_leaf_count(),if shape == 3 { 1 } else { 3 });
    if shape == 3 { assert_eq!(IERC20Dispatcher { contract_address: e.token }.balance_of(addr(0xb0b)),100); }
}

#[test]
fn deposit_to_fixed_release_with_escrow_approval() { settle_controlled(1); }
#[test]
fn deposit_to_split_with_controller() { settle_controlled(2); }
#[test]
fn deposit_to_withdrawal_with_escrow_approval() { settle_controlled(3); }

#[starknet::interface]
trait IERC721SafeTransfer<T> {
    fn safe_transfer_from(ref self: T, from: ContractAddress, to: ContractAddress, token_id: u256, data: Span<felt252>);
}

fn benchmark_policy(store_nodes: bool) {
    start_cheat_chain_id_global(CHAIN);
    start_cheat_block_number_global(1020);
    let me=test_address();
    let verifier=dep("MockVerifier",array![1]);
    let pool_addr=dep("PoolV4",array![me.into(),store_nodes.into(),1500,100,4096,86400]);
    let pool=IPoolV4Dispatcher { contract_address: pool_addr };
    let tree=ITreeV4Dispatcher { contract_address: pool_addr };
    pool.initialize(verifier,verifier,array![].span());
    let token=dep("E2EToken",array![me.into(),1000000,0]);
    IERC20Dispatcher { contract_address: token }.approve(pool_addr,1000000);
    for i in 0..4_u32 {
        let s: felt252=(i*100+1000).into();
        pool.deposit(token,100,array![s,s+1].span(),payload(1));
    }
    let nft=dep("TestERC721",array![]);
    IMintDispatcher { contract_address: nft }.mint(me,1,1);
    let mut nftdata=array![2000,2001]; nftdata.append_span(payload(1));
    IERC721SafeTransferDispatcher { contract_address: nft }.safe_transfer_from(me,pool_addr,1,nftdata.span());
    let mut r0=Spend { chain: CHAIN, pool: pool_addr, asset: 0, root: tree.get_root(),
        nullifiers: array![5000,5001,5010,5011].span(), outputs: array![
            Output { commitment: array![5020,5021].span(), ciphertext: payload(2) },
            Output { commitment: array![5030,5031].span(), ciphertext: payload(3) },
        ].span(), withdrawal: Withdrawal { recipient: addr(0), amount: 0 }, intent: 0,
        identity: array![0,0].span(), valid_until: 2600, binding: 0 };
    r0.binding=compute_binding(@r0);
    pool.apply_spend(r0,array![].span());
    let mut sp=PolicySpend { chain: CHAIN, pool: pool_addr, token: token.into(), root: tree.get_root(),
        nullifier: array![6000,6001].span(), commitments: array![6010,6011,0,0].span(),
        delivery0: delivery_digest(payload(2)), delivery1: 0, withdrawal: Withdrawal { recipient: addr(0), amount: 0 },
        controller: addr(0), controller_class: 0, handle: 0, policy_id: array![6020,6021].span(),
        deadline: 1000, not_before: 0, index: 0, kind: 1, x: 0, data: poseidon_hash_span(array![].span()), binding: 0 };
    sp.binding=policy_binding(@sp);
    let g=get_available_gas();
    pool.apply_policy_spend(sp,array![].span(),array![payload(2),array![].span()].span(),array![].span());
    println!("GAS policy warm nodes={} refund={}",store_nodes,g-get_available_gas());
}

#[test]
fn gas_b2s_policy_frontier() { benchmark_policy(false); }
#[test]
fn gas_b2s_policy_nodes() { benchmark_policy(true); }
