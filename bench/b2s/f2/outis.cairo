//! Optional Outis 0.6.0 integration. The protocol transaction context and proof facts
//! are synthetic. Only account registration uses a simulated owner self-call.
use core::poseidon::poseidon_hash_span;
use outis::account::{IAccountDispatcher, IAccountDispatcherTrait};
use outis::offchain_message::IMerkleLeafHash;
use outis::session::session::{
    AllowedMethod, FeeLimit, ISessionableDispatcher, ISessionableDispatcherTrait, Session,
    SessionToken,
};
use outis::session::session_hash::MerkleLeafHash;
use outis::signer::signer_signature::{
    Signer, SignerSignature, StarknetSignature, StarknetSigner, starknet_signer_guid,
};
use snforge_std::signature::stark_curve::{StarkCurveKeyPairImpl, StarkCurveSignerImpl};
use snforge_std::signature::{KeyPair, KeyPairTrait, SignerTrait};
use snforge_std::{
    EventSpyTrait, EventsFilterTrait, spy_events, start_cheat_account_contract_address_global,
    start_cheat_caller_address, start_cheat_resource_bounds_global, start_cheat_signature_global,
    start_cheat_tip_global, start_cheat_transaction_hash_global,
    start_cheat_transaction_version_global, stop_cheat_caller_address,
};
use starknet::account::Call;
use starknet::{ResourcesBounds, VALIDATED};
use crate::agents::IAgentsDispatcherTrait;
use crate::tree::ITreeV4DispatcherTrait;
use super::{AGENT, TIME, addr, deploy_at, setup};

fn invoke(method: felt252) {
    let x = setup();
    let pool = x.api.contract_address;
    // Remove the pool caller override. Outis itself has to make the call.
    stop_cheat_caller_address(pool);
    let agent = addr(AGENT);
    let owner: KeyPair<felt252, felt252> = KeyPairTrait::generate();
    let key: KeyPair<felt252, felt252> = KeyPairTrait::generate();
    let mut ctor = array![];
    Signer::Starknet(StarknetSigner { pubkey: owner.public_key.try_into().unwrap() })
        .serialize(ref ctor);
    Option::<Signer>::None.serialize(ref ctor);
    deploy_at("OutisAccount", agent, ctor);
    let sessions = ISessionableDispatcher { contract_address: agent };
    let account = IAccountDispatcher { contract_address: agent };
    let pay = selector!("agent_pay");
    let permitted = Call { to: pool, selector: pay, calldata: array![].span() };
    let session = Session {
        expires_at: TIME + 86400,
        allowed_methods_root: permitted.get_merkle_leaf(),
        allowed_messages_root: 0,
        spending_limits: array![].span(),
        fee_limit: FeeLimit { amount: 100, period: 0 },
        metadata_hash: 0,
        session_key_guid: starknet_signer_guid(key.public_key),
        pool: addr(0),
    };
    start_cheat_caller_address(agent, agent);
    let mut spy = spy_events();
    sessions
        .register_session(
            session,
            array![AllowedMethod { contract: pool, selector: pay }].span(),
            array![].span(),
        );
    let events = spy.get_events().emitted_by(agent).events;
    let (_, event) = events.at(0);
    let id = *event.data.at(0);
    assert!(sessions.is_session_registered(id));

    let mut args = array![];
    x.pay.spend.serialize(ref args);
    let call = Call { to: pool, selector: method, calldata: args.span() };
    let tx = 'synthetic invoke';
    let (r, s) = key.sign(poseidon_hash_span(array![tx, id].span())).unwrap();
    let signer = StarknetSigner { pubkey: key.public_key.try_into().unwrap() };
    let token = SessionToken {
        session,
        session_signature: SignerSignature::Starknet((signer, StarknetSignature { r, s })),
        proofs: array![array![].span()].span(),
    };
    let mut signature = array!['session', 'transaction'];
    token.serialize(ref signature);
    start_cheat_caller_address(agent, addr(0));
    start_cheat_account_contract_address_global(agent);
    start_cheat_transaction_version_global(3);
    start_cheat_transaction_hash_global(tx);
    start_cheat_signature_global(signature.span());
    start_cheat_tip_global(0);
    start_cheat_resource_bounds_global(
        array![ResourcesBounds { resource: 'L2_GAS', max_amount: 7, max_price_per_unit: 1 }].span(),
    );
    assert_eq!(account.__validate__(array![call]), VALIDATED);
    account.__execute__(array![call]);
    assert_eq!(sessions.get_session_fees(id).spent, 7);
    assert_eq!(x.api.get_agent_grant(x.id).budget, x.pay.spend.next_budget);
    assert_eq!(x.e.tree.get_leaf_count(), 6);
}

#[test]
fn approved_agent_method() {
    invoke(selector!("agent_pay"));
}

#[test]
#[should_panic(expected: 'session/invalid-call')]
fn recovery_not_in_session() {
    invoke(selector!("recover_grant"));
}
