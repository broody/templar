//! Blake2s note hashing: RFC 7693 BLAKE2s-256 through Cairo's Blake opcode. The domain is in the
//! personalisation field and the version and tree level in the salt, so each domain starts from its
//! own chaining state (IV xor the parameter block, `reference.py consts`). `ak`, `nk`, the identity
//! handle and the nullifier use keyed mode. Digests are eight little-endian u32 words and travel in
//! calldata as two felts, the low and the high u128.
use core::blake::{blake2s_compress, blake2s_finalize};
use super::spend::{Suite, next};

pub type Digest = Box<[u32; 8]>;

const AUTH: [u32; 8] = [0x6b08c647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x13b49858];
const NK: [u32; 8] = [0x6b08c647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x04bf8657];
const OWNER: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x09ae9a56];
const IDENTITY: [u32; 8] = [0x6b08c647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x0fae8950];
const INNER: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x09ae8350];
const NOTE: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x1eb48257];
const NODE: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x1ea48257];
const NF: [u32; 8] = [0x6b08c647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x04bf8b57];

const SHIFT_32: NonZero<u128> = 0x100000000;

fn split(x: u128) -> (u32, u32, u32, u32) {
    let (q, w0) = DivRem::div_rem(x, SHIFT_32);
    let (q, w1) = DivRem::div_rem(q, SHIFT_32);
    let (w3, w2) = DivRem::div_rem(q, SHIFT_32);
    (w0.try_into().unwrap(), w1.try_into().unwrap(), w2.try_into().unwrap(), w3.try_into().unwrap())
}

fn join(w0: u32, w1: u32, w2: u32, w3: u32) -> felt252 {
    w0.into() + w1.into() * 0x100000000 + w2.into() * 0x10000000000000000
        + w3.into() * 0x1000000000000000000000000
}

/// A felt252 as 32 little-endian bytes, in words.
fn felt_words(x: felt252) -> [u32; 8] {
    let v: u256 = x.into();
    let (a, b, c, d) = split(v.low);
    let (e, f, g, h) = split(v.high);
    [a, b, c, d, e, f, g, h]
}

/// One 64-byte block, finalized: `left ‖ right` unkeyed, or a padded key (`right` zero) keyed with
/// an empty message.
#[inline(never)]
fn block(h0: [u32; 8], left: [u32; 8], right: [u32; 8]) -> Digest {
    let [l0, l1, l2, l3, l4, l5, l6, l7] = left;
    let [r0, r1, r2, r3, r4, r5, r6, r7] = right;
    blake2s_finalize(
        BoxTrait::new(h0), 64,
        BoxTrait::new([l0, l1, l2, l3, l4, l5, l6, l7, r0, r1, r2, r3, r4, r5, r6, r7]),
    )
}

/// Keyed with a message of `len` bytes (at most 64): the padded key block, then the message block.
#[inline(never)]
fn keyed(h0: [u32; 8], key: [u32; 8], msg: [u32; 16], len: u32) -> Digest {
    let [k0, k1, k2, k3, k4, k5, k6, k7] = key;
    let s = blake2s_compress(
        BoxTrait::new(h0), 64, BoxTrait::new([k0, k1, k2, k3, k4, k5, k6, k7, 0, 0, 0, 0, 0, 0, 0, 0]),
    );
    blake2s_finalize(s, 64 + len, BoxTrait::new(msg))
}

const ZERO: [u32; 8] = [0, 0, 0, 0, 0, 0, 0, 0];

pub impl BlakeSuite of Suite<Digest> {
    fn read(ref data: Span<felt252>) -> Digest {
        let low: u128 = next(ref data).try_into().expect('digest range');
        let high: u128 = next(ref data).try_into().expect('digest range');
        let (a, b, c, d) = split(low);
        let (e, f, g, h) = split(high);
        BoxTrait::new([a, b, c, d, e, f, g, h])
    }

    fn is_zero(d: Digest) -> bool {
        d.unbox() == ZERO
    }

    fn eq(a: Digest, b: Digest) -> bool {
        a.unbox() == b.unbox()
    }

    fn zero() -> Digest {
        BoxTrait::new(ZERO)
    }

    fn auth(sk: Digest) -> Digest {
        block(AUTH, sk.unbox(), ZERO)
    }

    fn nk(sk: Digest) -> Digest {
        block(NK, sk.unbox(), ZERO)
    }

    fn owner(ak: Digest, nk: Digest) -> Digest {
        block(OWNER, ak.unbox(), nk.unbox())
    }

    fn identity(ak: Digest, scope: Digest) -> Digest {
        let [s0, s1, s2, s3, s4, s5, s6, s7] = scope.unbox();
        keyed(IDENTITY, ak.unbox(), [s0, s1, s2, s3, s4, s5, s6, s7, 0, 0, 0, 0, 0, 0, 0, 0], 32)
    }

    fn inner(receiver: Digest, rho: Digest) -> Digest {
        block(INNER, receiver.unbox(), rho.unbox())
    }

    /// `chain ‖ pool ‖ token ‖ amount ‖ inner`: 144 bytes, three blocks.
    fn note(chain: felt252, pool: felt252, token: felt252, amount: u128, inner: Digest) -> Digest {
        let [c0, c1, c2, c3, c4, c5, c6, c7] = felt_words(chain);
        let [p0, p1, p2, p3, p4, p5, p6, p7] = felt_words(pool);
        let [t0, t1, t2, t3, t4, t5, t6, t7] = felt_words(token);
        let (a0, a1, a2, a3) = split(amount);
        let [i0, i1, i2, i3, i4, i5, i6, i7] = inner.unbox();
        let s = blake2s_compress(
            BoxTrait::new(NOTE), 64,
            BoxTrait::new([c0, c1, c2, c3, c4, c5, c6, c7, p0, p1, p2, p3, p4, p5, p6, p7]),
        );
        let s = blake2s_compress(
            s, 128, BoxTrait::new([t0, t1, t2, t3, t4, t5, t6, t7, a0, a1, a2, a3, i0, i1, i2, i3]),
        );
        blake2s_finalize(s, 144, BoxTrait::new([i4, i5, i6, i7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
    }

    /// The level is the salt's second word, so it xors into word 5 of the chaining state.
    fn node(level: u32, left: Digest, right: Digest) -> Digest {
        let [h0, h1, h2, h3, h4, h5, h6, h7] = NODE;
        block([h0, h1, h2, h3, h4, h5 ^ level, h6, h7], left.unbox(), right.unbox())
    }

    /// Keyed by `nk`, over `cm ‖ position` (36 bytes).
    fn nullifier(nk: Digest, cm: Digest, position: u32) -> Digest {
        let [m0, m1, m2, m3, m4, m5, m6, m7] = cm.unbox();
        keyed(NF, nk.unbox(), [m0, m1, m2, m3, m4, m5, m6, m7, position, 0, 0, 0, 0, 0, 0, 0], 36)
    }

    fn append(d: Digest, ref out: Array<felt252>) {
        let [a, b, c, d, e, f, g, h] = d.unbox();
        out.append(join(a, b, c, d));
        out.append(join(e, f, g, h));
    }

    fn binding_tag() -> felt252 {
        'TMR0_BIND_B2S'
    }
}
