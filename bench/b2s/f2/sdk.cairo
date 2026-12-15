//! Execute the exact registration, session signature and calldata produced by session.mjs.
use core::poseidon::poseidon_hash_span;
use outis::account::{IAccountDispatcher, IAccountDispatcherTrait};
use outis::session::session::{ISessionableDispatcher, ISessionableDispatcherTrait, Session};
use outis::signer::signer_signature::{Signer, StarknetSigner};
use snforge_std::fs::{FileTrait, read_txt};
use snforge_std::signature::stark_curve::StarkCurveKeyPairImpl;
use snforge_std::signature::{KeyPair, KeyPairTrait};
use snforge_std::{
    start_cheat_account_contract_address_global, start_cheat_caller_address,
    start_cheat_resource_bounds_global, start_cheat_signature_global, start_cheat_tip_global,
    start_cheat_transaction_hash_global, start_cheat_transaction_version_global,
    stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::{ResourcesBounds, VALIDATED};
use crate::agents::IAgentsDispatcherTrait;
use super::{AGENT, addr, deploy_at, setup};

// Independent V3 reconstruction for the fixed sdk_fixture.mjs transaction only.
// The two empty lists are paymaster data and account deployment data.
fn fixture_hash(calls: Span<Call>, facts: Span<felt252>) -> felt252 {
    let name_shift: felt252 = 0x1000000000000000000000000000000000000000000000000;
    let amount_shift: felt252 = 0x100000000000000000000000000000000;
    let fees = poseidon_hash_span(
        array![
            0, 'L1_GAS' * name_shift, 'L2_GAS' * name_shift + 7 * amount_shift + 1,
            'L1_DATA' * name_shift,
        ]
            .span(),
    );
    let empty = poseidon_hash_span(array![].span());
    let mut calldata = array![];
    calls.serialize(ref calldata);
    assert_eq!(facts.len(), 9);
    poseidon_hash_span(
        array![
            'invoke', 3, AGENT, fees, empty, 'SN_SEPOLIA', 0, 0, empty,
            poseidon_hash_span(calldata.span()), poseidon_hash_span(facts),
        ]
            .span(),
    )
}

#[test]
fn sdk_payment() {
    let x = setup();
    let pool = x.api.contract_address;
    stop_cheat_caller_address(pool);
    let agent = addr(AGENT);
    let owner: KeyPair<felt252, felt252> = KeyPairTrait::generate();
    let mut ctor = array![];
    Signer::Starknet(StarknetSigner { pubkey: owner.public_key.try_into().unwrap() })
        .serialize(ref ctor);
    Option::<Signer>::None.serialize(ref ctor);
    deploy_at("OutisAccount", agent, ctor);
    let sessions = ISessionableDispatcher { contract_address: agent };
    let account = IAccountDispatcher { contract_address: agent };
    let mut data = read_txt(@FileTrait::new("src/tests/test_pool_v4/f2_sdk.txt")).span();
    let id: felt252 = Serde::deserialize(ref data).unwrap();
    let session: Session = Serde::deserialize(ref data).unwrap();
    let methods = Serde::deserialize(ref data).unwrap();
    let messages = Serde::deserialize(ref data).unwrap();
    assert!(session.pool == addr(0) && session.spending_limits.is_empty());
    start_cheat_caller_address(agent, agent);
    sessions.register_session(session, methods, messages);
    assert!(sessions.is_session_registered(id));

    let tx: felt252 = Serde::deserialize(ref data).unwrap();
    let calls: Span<Call> = Serde::deserialize(ref data).unwrap();
    let signature = Serde::deserialize(ref data).unwrap();
    assert!(data.is_empty());
    assert_eq!(calls.len(), 1);
    assert_eq!(*calls.at(0).to, pool);
    assert_eq!(*calls.at(0).selector, selector!("agent_pay"));
    let mut args = array![];
    x.pay.spend.serialize(ref args);
    assert!(*calls.at(0).calldata == args.span());
    assert_eq!(tx, fixture_hash(calls, x.pay.facts));
    assert_ne!(tx, fixture_hash(calls, x.stale.facts));
    start_cheat_caller_address(agent, addr(0));
    start_cheat_account_contract_address_global(agent);
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(tx);
    start_cheat_signature_global(signature);
    start_cheat_tip_global(0);
    start_cheat_resource_bounds_global(
        array![
            ResourcesBounds { resource: 'L1_GAS', max_amount: 0, max_price_per_unit: 0 },
            ResourcesBounds { resource: 'L2_GAS', max_amount: 7, max_price_per_unit: 1 },
            ResourcesBounds { resource: 'L1_DATA', max_amount: 0, max_price_per_unit: 0 },
        ]
            .span(),
    );
    assert_eq!(account.__validate__(array![*calls.at(0)]), VALIDATED);
    account.__execute__(array![*calls.at(0)]);
    assert_eq!(sessions.get_session_fees(id).spent, 7);
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.pay.spend.next_budget);
}
