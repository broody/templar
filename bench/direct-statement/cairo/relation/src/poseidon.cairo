//! felt252 Poseidon note hashing (STRK20's hash). A two-input hash is one Hades permutation with the
//! domain in the capacity element; the note commitment and the nullifier use `poseidon_hash_span`
//! with the domain first. Digests are single felts.
use core::poseidon::{hades_permutation, poseidon_hash_span};
use super::spend::{Suite, next};

fn h2(domain: felt252, x: felt252, y: felt252) -> felt252 {
    let (a, _, _) = hades_permutation(x, y, domain);
    a
}

pub impl PoseidonSuite of Suite<felt252> {
    fn read(ref data: Span<felt252>) -> felt252 {
        next(ref data)
    }

    fn is_zero(d: felt252) -> bool {
        d == 0
    }

    fn eq(a: felt252, b: felt252) -> bool {
        a == b
    }

    fn zero() -> felt252 {
        0
    }

    fn auth(sk: felt252) -> felt252 {
        h2('TMPL_AUTH', sk, 0)
    }

    fn nk(sk: felt252) -> felt252 {
        h2('TMPL_NK', sk, 0)
    }

    fn owner(ak: felt252, nk: felt252) -> felt252 {
        h2('TMPL_OWNER', ak, nk)
    }

    fn identity(ak: felt252, scope: felt252) -> felt252 {
        h2('TMPL_IDENTITY', ak, scope)
    }

    fn inner(receiver: felt252, rho: felt252) -> felt252 {
        h2('TMPL_INNER', receiver, rho)
    }

    fn note(chain: felt252, pool: felt252, token: felt252, amount: u128, inner: felt252) -> felt252 {
        poseidon_hash_span(array!['TMPL_NOTE', chain, pool, token, amount.into(), inner].span())
    }

    fn node(level: u32, left: felt252, right: felt252) -> felt252 {
        h2('TMPL_NODE' + level.into(), left, right)
    }

    fn nullifier(nk: felt252, cm: felt252, position: u32) -> felt252 {
        poseidon_hash_span(array!['TMPL_NF', nk, cm, position.into()].span())
    }

    fn append(d: felt252, ref out: Array<felt252>) {
        out.append(d)
    }

    fn binding_tag() -> felt252 {
        'TMR0_BIND_PSN'
    }
}
