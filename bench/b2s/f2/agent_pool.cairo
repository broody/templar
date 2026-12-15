// Inserted inside the isolated PoolV4 module by sandbox.py.
use templar_f2::relation as f2;
use crate::agents::{AgentGrant, AgentSpend, F2};
use crate::routing_adapter::{IRoutingAdapterDispatcher, IRoutingAdapterDispatcherTrait};

#[derive(Drop, starknet::Event)]
pub struct GrantUpdated {
    #[key]
    pub id: felt252,
    pub budget: felt252,
    pub revoked: bool,
}

// An ordered receipt is enough to track allowance even for an unfamiliar input.
// The position comes from tree insertion, never from the agent.
#[derive(Drop, starknet::Event)]
pub struct AgentSettled {
    #[key]
    pub id: felt252,
    pub recovery: bool,
    pub nf: u256,
    pub change: u256,
    pub change_position: u64,
    pub next_budget: felt252,
    pub receipt: felt252,
}

#[abi(embed_v0)]
impl AgentsImpl of crate::agents::IAgents<ContractState> {
    fn initialize_agents(ref self: ContractState, verifier: ContractAddress) {
        self.only_owner();
        self.start();
        assert(self.provisional() && self.tree.tree_count.read() == 0, 'F2_BOOTSTRAP');
        assert(self.verifiers.read(F2).into() == 0, 'F2_FROZEN');
        assert(verifier.into() != 0 && verifier != self.verifiers.read(F1), 'F2_VERIFIER');
        let router = IRoutingAdapterDispatcher { contract_address: verifier };
        assert(router.get_kind() == F2 && router.get_pool() == get_contract_address(), 'F2_ROUTE');
        self.verifiers.write(F2, verifier);
        self.emit(VerifierChanged { kind: F2, verifier });
        self.locked.write(false);
    }

    fn create_agent_grant(
        ref self: ContractState, key_id: felt252, agent: ContractAddress, budget: felt252, expires: u64,
    ) -> felt252 {
        self.start();
        assert(self.verifiers.read(F2).into() != 0, 'F2_DISABLED');
        let controller = get_caller_address();
        assert(controller.into() != 0 && agent.into() != 0 && controller != agent, 'F2_ACCOUNTS');
        assert(key_id != 0 && budget != 0 && expires > get_block_timestamp(), 'F2_TERMS');
        let id = poseidon_hash_span(
            array![
                'TMF2P_GRANT', get_tx_info().unbox().chain_id, get_contract_address().into(),
                self.gate_config.read().token.into(), controller.into(), key_id, agent.into(),
                budget, expires.into(),
            ]
                .span(),
        );
        assert(id != 0 && self.agent_grants.read(id).key_id == 0, 'F2_EXISTS');
        let g = AgentGrant { controller, key_id, agent, budget, expires, revoked: false };
        self.agent_grants.write(id, g);
        self.emit(GrantUpdated { id, budget, revoked: false });
        self.locked.write(false);
        id
    }

    fn get_agent_grant(self: @ContractState, id: felt252) -> AgentGrant {
        self.agent_grants.read(id)
    }

    fn revoke_agent_grant(ref self: ContractState, id: felt252) {
        self.start();
        let mut g = self.agent_grants.read(id);
        assert(g.key_id != 0 && g.controller == get_caller_address(), 'F2_CONTROLLER');
        g.revoked = true;
        self.agent_grants.write(id, g);
        self.emit(GrantUpdated { id, budget: g.budget, revoked: true });
        self.locked.write(false);
    }

    fn agent_pay(ref self: ContractState, spend: AgentSpend) {
        self.settle_agent(spend, false);
    }

    fn recover_grant(ref self: ContractState, spend: AgentSpend) {
        self.settle_agent(spend, true);
    }
}

#[generate_trait]
impl AgentInternalImpl of AgentInternalTrait {
    fn settle_agent(ref self: ContractState, spend: AgentSpend, recovery: bool) {
        self.start();
        let now = get_block_timestamp();
        assert(now >= self.gate_last.read(), 'GATE_CLOCK');
        let mut g = self.agent_grants.read(spend.grant);
        assert(g.key_id != 0, 'F2_UNKNOWN');
        if recovery {
            assert(get_caller_address() == g.controller, 'F2_CONTROLLER');
        } else {
            assert(get_caller_address() == g.agent, 'F2_AGENT');
            assert(!g.revoked, 'F2_REVOKED');
            assert(now < g.expires, 'F2_EXPIRED');
        }
        let block = get_block_number();
        let q = self.quantum.read();
        assert(spend.valid_until != 0 && block <= spend.valid_until, 'SPEND_EXPIRED');
        assert(spend.valid_until % q == 0, 'VALID_UNTIL_GRID');
        assert(spend.valid_until <= block + self.expiry_window.read() + q, 'VALID_UNTIL_AHEAD');
        assert(self.tree.root_is_valid(spend.root), 'UNKNOWN_ROOT');
        let chain = get_tx_info().unbox().chain_id;
        let ctx = f2::Context {
            pool: get_contract_address().into(),
            token: self.gate_config.read().token.into(),
            grant: spend.grant,
            key_id: g.key_id,
            recovery: if recovery {
                1
            } else {
                0
            },
            valid_until: spend.valid_until,
        };
        let payment = f1::Published {
            commitment: read_u256(spend.payment.commitment),
            delivery: delivery_digest(spend.payment.ciphertext),
        };
        let change = f1::Published {
            commitment: read_u256(spend.change.commitment),
            delivery: delivery_digest(spend.change.ciphertext),
        };
        // A competing agent payment makes this proof stale. Controller recovery
        // needs no budget opening and survives any intervening budget update.
        let update = f2::Transition {
            prior: if recovery { 0 } else { g.budget },
            next_budget: spend.next_budget,
            receipt: spend.receipt,
        };
        let binding = f2::binding(chain, ctx, update, spend.root, spend.nf, payment, change);
        let verifier = IVerifierDispatcher { contract_address: self.verifiers.read(F2) };
        assert(
            verifier.verify(array![].span(), array![chain, ctx.pool, binding].span()),
            'PROOF_REJECTED',
        );
        self.gate_last.write(now);
        self.spend_nullifier(spend.nf);
        if !recovery {
            g.budget = spend.next_budget;
            self.agent_grants.write(spend.grant, g);
        }
        let first = self
            .append_notes(
                array![
                    (from_u256(payment.commitment), payment.delivery, spend.payment.ciphertext),
                    (from_u256(change.commitment), change.delivery, spend.change.ciphertext),
                ]
                    .span(),
            );
        self.emit(AgentSettled {
            id: spend.grant, recovery, nf: spend.nf, change: change.commitment,
            change_position: first + 1, next_budget: spend.next_budget, receipt: spend.receipt,
        });
        self.locked.write(false);
    }
}
