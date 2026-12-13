//! Routing adapter for Pool V4. F1 uses a single frozen route.
//!
//! Each route pins eight fields: statement address, statement class, account message tag (for the
//! direct Blake2s R0 statement, `'TMPZR0_DIRECT_B2S'`), OS program, proof version, proof variant,
//! output version, and maximum proof age. Verification checks the nine-felt proof facts, matches
//! one active route against the OS-enforced L2-to-L1 message hash
//! `Poseidon(statement, 0, 5, statement_class, account_tag, chain, pool, binding)`, re-reads the
//! statement's class hash (`ROUTE_CLASS`), and enforces that route's proof age bound.
//!
//! Route changes are timelocked using the pool's owner and timelock constant `T`. Proposing and
//! applying require this adapter to be the pool's active verifier of its kind. Cancelling works at any time.
//! Removed keys are retired permanently. The class is immutable.
use starknet::ContractAddress;

/// Eight pinned fields for one statement route, in their fixed Serde order.
#[derive(Copy, Drop, Serde, PartialEq, Debug, starknet::Store)]
pub struct Route {
    pub statement: ContractAddress,
    pub statement_class: felt252,
    pub account_tag: felt252,
    pub os_program: felt252,
    pub proof_version: felt252,
    pub proof_variant: felt252,
    pub output_version: felt252,
    pub max_proof_age: u64,
}

/// A pending route addition (`Some(route)`) or removal (`None`), applicable within `[eta, eta + T]`.
#[derive(Copy, Drop, Serde, PartialEq, Debug)]
pub struct RouteProposal {
    pub statement: ContractAddress,
    pub route: Option<Route>,
    pub eta: u64,
}

pub const MAX_ROUTES: u32 = 4;
pub const MAX_PENDING: u32 = 2;

#[starknet::interface]
pub trait IRoutingAdapter<TState> {
    fn get_pool(self: @TState) -> ContractAddress;
    fn get_kind(self: @TState) -> felt252;
    /// Returns the full active route set in arbitrary order.
    fn get_routes(self: @TState) -> Array<Route>;
    fn get_route(self: @TState, statement: ContractAddress) -> Option<Route>;
    /// Returns every pending proposal, including lapsed ones.
    fn get_route_proposals(self: @TState) -> Array<RouteProposal>;
    fn propose_route(ref self: TState, statement: ContractAddress, route: Option<Route>);
    fn apply_route(ref self: TState, statement: ContractAddress);
    fn cancel_route(ref self: TState, statement: ContractAddress);
}

#[starknet::contract]
pub mod RoutingAdapter {
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::{get_class_hash_at_syscall, get_execution_info_v3_syscall};
    use starknet::{
        ContractAddress, SyscallResultTrait, get_block_timestamp, get_caller_address,
        get_contract_address,
    };
    use crate::pool_v4::{IPoolV4Dispatcher, IPoolV4DispatcherTrait, R0, P1, F1};
    use crate::spend::IVerifier;
    use super::{IRoutingAdapter, MAX_PENDING, MAX_ROUTES, Route, RouteProposal};

    const NONE: u8 = 0;
    const ADDITION: u8 = 1;
    const REMOVAL: u8 = 2;

    #[storage]
    struct Storage {
        pool: ContractAddress,
        kind: felt252,
        /// Active routes keyed by statement address. `statement == 0` marks an absent key.
        routes: Map<ContractAddress, Route>,
        route_keys: Map<u32, ContractAddress>,
        n_routes: u32,
        /// Pending proposals keyed by statement address: `NONE`, `ADDITION`, or `REMOVAL`.
        proposal_kind: Map<ContractAddress, u8>,
        proposal_route: Map<ContractAddress, Route>,
        proposal_eta: Map<ContractAddress, u64>,
        proposal_keys: Map<u32, ContractAddress>,
        n_proposals: u32,
        /// Keys whose removal has applied. Retired keys can never be added again.
        retired: Map<ContractAddress, bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RouteProposed: RouteProposed,
        RouteCancelled: RouteCancelled,
        RouteSet: RouteSet,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct RouteProposed {
        #[key]
        pub statement: ContractAddress,
        pub route: Option<Route>,
        pub eta: u64,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct RouteCancelled {
        #[key]
        pub statement: ContractAddress,
        pub route: Option<Route>,
    }

    #[derive(Drop, starknet::Event, PartialEq, Debug)]
    pub struct RouteSet {
        #[key]
        pub statement: ContractAddress,
        pub route: Option<Route>,
    }

    #[constructor]
    fn constructor(ref self: ContractState, pool: ContractAddress, kind: felt252, routes: Span<Route>) {
        assert(pool.into() != 0, 'ZERO_ADDRESS');
        assert(kind == R0 || kind == P1 || kind == F1, 'ADAPTER_KIND');
        assert(routes.len() >= 1 && routes.len() <= MAX_ROUTES, 'ROUTE_COUNT');
        if kind == F1 {
            assert(routes.len() == 1, 'F1_ONE_ROUTE');
            assert(*routes.at(0).account_tag == templar_b2s_relation::provisional::MESSAGE, 'F1_TAG');
        }
        self.pool.write(pool);
        self.kind.write(kind);
        for route in routes {
            assert(!self.is_active(*route.statement), 'DUPLICATE_ROUTE');
            self.check_route(*route);
            self.add(*route);
        }
    }

    #[abi(embed_v0)]
    impl VerifierImpl of IVerifier<ContractState> {
        fn verify(self: @ContractState, proof: Span<felt252>, public_inputs: Span<felt252>) -> bool {
            assert(proof.is_empty(), 'PROOF_IN_TX_ONLY');
            let pool = self.pool.read();
            assert(get_caller_address() == pool, 'ONLY_POOL');
            assert(public_inputs.len() == 3, 'PUBLIC_LENGTH');
            let info = get_execution_info_v3_syscall().unwrap_syscall();
            let chain = *public_inputs.at(0);
            assert(chain == info.tx_info.chain_id, 'WRONG_CHAIN');
            assert(*public_inputs.at(1) == pool.into(), 'WRONG_POOL');
            let facts = info.tx_info.proof_facts;
            assert(facts.len() == 9, 'PROOF_FACTS_LENGTH');
            assert(*facts.at(7) == 1, 'MESSAGE_COUNT');
            // Match one active route against proof facts and the OS-enforced L2-to-L1 message hash.
            let mut matched: Option<Route> = Option::None;
            let mut i = 0;
            let n = self.n_routes.read();
            while i < n {
                let r = self.routes.read(self.route_keys.read(i));
                if *facts.at(0) == r.proof_version
                    && *facts.at(1) == r.proof_variant
                    && *facts.at(2) == r.os_program
                    && *facts.at(3) == r.output_version {
                    let message = array![
                        r.statement.into(),
                        0,
                        5,
                        r.statement_class,
                        r.account_tag,
                        chain,
                        *public_inputs.at(1),
                        *public_inputs.at(2),
                    ];
                    if *facts.at(8) == poseidon_hash_span(message.span()) {
                        matched = Option::Some(r);
                        break;
                    }
                }
                i += 1;
            }
            let route = matched.expect('NO_ROUTE');
            // Defence-in-depth class check runs before the age bound.
            assert(self.class_of(route.statement) == route.statement_class, 'ROUTE_CLASS');
            let base: u64 = (*facts.at(4)).try_into().expect('BASE_BLOCK');
            let current = info.block_info.block_number;
            assert(base < current, 'PROOF_AGE');
            assert(current - base <= route.max_proof_age, 'PROOF_AGE');
            true
        }
    }

    #[abi(embed_v0)]
    impl RoutingAdapterImpl of IRoutingAdapter<ContractState> {
        fn get_pool(self: @ContractState) -> ContractAddress {
            self.pool.read()
        }

        fn get_kind(self: @ContractState) -> felt252 {
            self.kind.read()
        }

        fn get_routes(self: @ContractState) -> Array<Route> {
            let mut out = array![];
            let mut i = 0;
            let n = self.n_routes.read();
            while i < n {
                out.append(self.routes.read(self.route_keys.read(i)));
                i += 1;
            }
            out
        }

        fn get_route(self: @ContractState, statement: ContractAddress) -> Option<Route> {
            if self.is_active(statement) {
                Option::Some(self.routes.read(statement))
            } else {
                Option::None
            }
        }

        fn get_route_proposals(self: @ContractState) -> Array<RouteProposal> {
            let mut out = array![];
            let mut i = 0;
            let n = self.n_proposals.read();
            while i < n {
                let statement = self.proposal_keys.read(i);
                out.append(
                    RouteProposal {
                        statement,
                        route: self.proposed(statement),
                        eta: self.proposal_eta.read(statement),
                    },
                );
                i += 1;
            }
            out
        }

        fn propose_route(ref self: ContractState, statement: ContractAddress, route: Option<Route>) {
            self.only_owner();
            self.only_active();
            assert(self.kind.read() != F1, 'F1_FROZEN');
            match route {
                Option::Some(r) => {
                    assert(r.statement == statement, 'ROUTE_KEY');
                    assert(!self.is_active(statement), 'ROUTE_EXISTS');
                    assert(!self.retired.read(statement), 'ROUTE_RETIRED');
                    self.check_route(r);
                    assert(self.n_routes.read() + 1 <= MAX_ROUTES, 'ROUTE_COUNT');
                },
                Option::None => { assert(self.is_active(statement), 'NOT_A_ROUTE'); },
            }
            let old = self.proposal_kind.read(statement);
            if old != NONE {
                self.emit(RouteCancelled { statement, route: self.proposed(statement) });
            } else {
                assert(self.n_proposals.read() < MAX_PENDING, 'PENDING_FULL');
                let n = self.n_proposals.read();
                self.proposal_keys.write(n, statement);
                self.n_proposals.write(n + 1);
            }
            let eta = get_block_timestamp() + self.timelock();
            match route {
                Option::Some(r) => {
                    self.proposal_kind.write(statement, ADDITION);
                    self.proposal_route.write(statement, r);
                },
                Option::None => { self.proposal_kind.write(statement, REMOVAL); },
            }
            self.proposal_eta.write(statement, eta);
            self.emit(RouteProposed { statement, route, eta });
        }

        fn apply_route(ref self: ContractState, statement: ContractAddress) {
            self.only_owner();
            self.only_active();
            assert(self.kind.read() != F1, 'F1_FROZEN');
            let kind = self.proposal_kind.read(statement);
            assert(kind != NONE, 'NO_PROPOSAL');
            let eta = self.proposal_eta.read(statement);
            let now = get_block_timestamp();
            assert(now >= eta, 'TIMELOCK');
            assert(now <= eta + self.timelock(), 'PROPOSAL_LAPSED');
            if kind == ADDITION {
                let r = self.proposal_route.read(statement);
                assert(!self.is_active(statement), 'ROUTE_EXISTS');
                assert(!self.retired.read(statement), 'ROUTE_RETIRED');
                assert(self.class_of(statement) == r.statement_class, 'ROUTE_CLASS');
                assert(self.n_routes.read() + 1 <= MAX_ROUTES, 'ROUTE_COUNT');
                self.clear(statement);
                self.add(r);
            } else {
                assert(self.is_active(statement), 'NOT_A_ROUTE');
                assert(self.n_routes.read() > 1, 'LAST_ROUTE');
                self.clear(statement);
                self.remove(statement);
                self.retired.write(statement, true);
                self.emit(RouteSet { statement, route: Option::None });
            }
        }

        fn cancel_route(ref self: ContractState, statement: ContractAddress) {
            self.only_owner();
            assert(self.proposal_kind.read(statement) != NONE, 'NO_PROPOSAL');
            let route = self.proposed(statement);
            self.clear(statement);
            self.emit(RouteCancelled { statement, route });
        }
    }

    #[generate_trait]
    impl InternalImpl of InternalTrait {
        fn pool(self: @ContractState) -> IPoolV4Dispatcher {
            IPoolV4Dispatcher { contract_address: self.pool.read() }
        }

        fn only_owner(self: @ContractState) {
            assert(get_caller_address() == self.pool().get_owner(), 'NOT_OWNER');
        }

        fn only_active(self: @ContractState) {
            assert(self.pool().get_verifier(self.kind.read()) == get_contract_address(), 'NOT_ACTIVE');
        }

        fn timelock(self: @ContractState) -> u64 {
            self.pool().get_parameters().timelock
        }

        fn class_of(self: @ContractState, address: ContractAddress) -> felt252 {
            get_class_hash_at_syscall(address).unwrap_syscall().into()
        }

        fn is_active(self: @ContractState, statement: ContractAddress) -> bool {
            statement.into() != 0 && self.routes.read(statement).statement == statement
        }

        fn check_route(self: @ContractState, r: Route) {
            assert(
                r.statement.into() != 0
                    && r.statement_class != 0
                    && r.account_tag != 0
                    && r.os_program != 0
                    && r.proof_version != 0
                    && r.proof_variant != 0
                    && r.output_version != 0
                    && r.max_proof_age != 0,
                'BAD_ROUTE',
            );
            let p = self.pool().get_parameters();
            assert(r.max_proof_age <= p.expiry_window + p.quantum, 'PROOF_AGE_BOUND');
            assert(
                r.statement != self.pool.read() && r.statement != get_contract_address(),
                'ROUTE_ADDRESS',
            );
            assert(self.class_of(r.statement) == r.statement_class, 'ROUTE_CLASS');
        }

        fn add(ref self: ContractState, r: Route) {
            let n = self.n_routes.read();
            self.route_keys.write(n, r.statement);
            self.n_routes.write(n + 1);
            self.routes.write(r.statement, r);
            self.emit(RouteSet { statement: r.statement, route: Option::Some(r) });
        }

        fn remove(ref self: ContractState, statement: ContractAddress) {
            let n = self.n_routes.read();
            let mut i = 0;
            while i < n {
                if self.route_keys.read(i) == statement {
                    self.route_keys.write(i, self.route_keys.read(n - 1));
                    break;
                }
                i += 1;
            }
            self.n_routes.write(n - 1);
            self.routes.write(statement, zero_route());
        }

        fn proposed(self: @ContractState, statement: ContractAddress) -> Option<Route> {
            if self.proposal_kind.read(statement) == ADDITION {
                Option::Some(self.proposal_route.read(statement))
            } else {
                Option::None
            }
        }

        fn clear(ref self: ContractState, statement: ContractAddress) {
            let n = self.n_proposals.read();
            let mut i = 0;
            while i < n {
                if self.proposal_keys.read(i) == statement {
                    self.proposal_keys.write(i, self.proposal_keys.read(n - 1));
                    break;
                }
                i += 1;
            }
            self.n_proposals.write(n - 1);
            self.proposal_kind.write(statement, NONE);
            self.proposal_route.write(statement, zero_route());
            self.proposal_eta.write(statement, 0);
        }
    }

    fn zero_route() -> Route {
        Route {
            statement: 0.try_into().unwrap(),
            statement_class: 0,
            account_tag: 0,
            os_program: 0,
            proof_version: 0,
            proof_variant: 0,
            output_version: 0,
            max_proof_age: 0,
        }
    }
}
