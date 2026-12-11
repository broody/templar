//! Policy Blake2s hashes over fixed little-endian word layouts.
use core::blake::{blake2s_compress, blake2s_finalize};
use super::blake::{self, Digest};
const PNK: [u32; 8] = [0x6b08c647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x04ab8349];
const PRECV: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x0da39f49];
const POLICY: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x12ac8249];
const OUTCOME: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x18b49856];
const OREST: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x08a59f56];
const POLICY_ID: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x1fa98149];
const NOTE: [u32; 8] = [0x6b08e647, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x60581f2b, 0x9b05688c, 0x53d394ff, 0x1eb48257];

#[derive(Copy, Drop)]
pub struct Output {
    pub active: bool,
    pub receiver: Digest,
    pub rho: Digest,
    pub amount: u128,
    pub delivery: felt252,
}

const SHIFT8: NonZero<u32> = 0x100;
const SHIFT16: NonZero<u32> = 0x10000;
const SHIFT24: NonZero<u32> = 0x1000000;

// Each helper packs adjacent source words that straddle a 32-bit message word.
#[inline(never)]
fn mix(a: u32, b: u32, divisor: NonZero<u32>, scale: u32) -> u32 {
    let (a_hi, _) = DivRem::div_rem(a, divisor);
    let (_, b_lo) = DivRem::div_rem(b, divisor);
    a_hi + b_lo * scale
}
fn mix16(a: u32, b: u32) -> u32 { mix(a, b, SHIFT16, 0x10000) }
fn mix8(a: u32, b: u32) -> u32 { mix(a, b, SHIFT8, 0x1000000) }
fn mix24(a: u32, b: u32) -> u32 { mix(a, b, SHIFT24, 0x100) }
#[inline(never)]
fn prefix16(prefix: u32, b: u32) -> u32 {
    prefix + mix16(0, b)
}
#[inline(never)]
fn prefix24(prefix: u32, b: u32) -> u32 {
    prefix + mix24(0, b)
}
#[inline(never)]
fn header(a: u32, active: u32, b: u32) -> u32 {
    mix24(a, 0) + prefix16(active * 0x100, b)
}
#[inline(never)]
fn transition(a: u32, active: u32, b: u32) -> u32 {
    mix16(a, active) + mix8(0, b)
}

#[inline(never)]
fn block(h: [u32; 8], left: Digest, right: Digest) -> Digest {
    let [a,b,c,d,e,f,g,h0] = left.unbox();
    let [i,j,k,l,m,n,o,p] = right.unbox();
    blake2s_finalize(BoxTrait::new(h), 64, BoxTrait::new([a,b,c,d,e,f,g,h0,i,j,k,l,m,n,o,p]))
}

pub fn pnk(cap: Digest) -> Digest {
    block(PNK, cap, blake::zero())
}
pub fn precv(pnk: Digest, policy: Digest) -> Digest { block(PRECV, pnk, policy) }
pub fn orest(o1: Digest, o2: Digest, o3: Digest) -> Digest {
    let [a,b,c,d,e,f,g,h] = o1.unbox();
    let [i,j,k,l,m,n,o,p] = o2.unbox();
    let [q,r,s,t,u,v,w,x] = o3.unbox();
    let state = blake2s_compress(BoxTrait::new(OREST), 64, BoxTrait::new([a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p]));
    blake2s_finalize(state, 96, BoxTrait::new([q,r,s,t,u,v,w,x,0,0,0,0,0,0,0,0]))
}


#[inline(never)]
fn push_words(ref dst: Array<u32>, words: [u32; 8]) {
    let [a,b,c,d,e,f,g,h] = words;
    dst.append(a); dst.append(b); dst.append(c); dst.append(d);
    dst.append(e); dst.append(f); dst.append(g); dst.append(h);
}

#[inline(never)]
fn felt_words(value: felt252) -> [u32; 8] { blake::felt_words(value) }

#[inline(never)]
fn split(value: u128) -> (u32, u32, u32, u32) { blake::split(value) }

#[inline(never)]
fn push_amount(ref dst: Array<u32>, value: u128) {
    let (a,b,c,d) = split(value);
    dst.append(a); dst.append(b); dst.append(c); dst.append(d);
}

#[inline(never)]
fn push_pairwise(ref dst: Array<u32>, src: Span<u32>, shift16: bool) {
    let mut i: u32 = 1;
    while i < src.len() {
        let a = *src.at(i - 1);
        let b = *src.at(i);
        dst.append(if shift16 { mix16(a, b) } else { mix8(a, b) });
        i += 1;
    };
}

#[inline(never)]
fn pad_words(ref dst: Array<u32>, count: u32) {
    let mut i: u32 = 0;
    while i < count { dst.append(0); i += 1; };
}

/// The message words are fixed-width limbs, padded to whole 16-word blocks.
#[inline(never)]
fn hash_words(h: [u32; 8], mut words: Span<u32>, bytes: u32) -> Digest {
    let mut state = BoxTrait::new(h);
    let mut count: u32 = 0;
    loop {
        let block = *words.multi_pop_front::<16>().unwrap();
        if words.is_empty() { return blake2s_finalize(state, bytes.into(), block); };
        count += 64;
        state = blake2s_compress(state, count.into(), block);
    }
}

/// POLICY begins with two bytes. Each subsequent field is offset by 16 bits.
#[inline(never)]
pub fn policy(controller: felt252, class: felt252, handle: felt252, deadline: u64, salt: Digest, o0: Digest, rest: Digest) -> Digest {
    let mut src = array![];
    push_words(ref src, felt_words(controller));
    push_words(ref src, felt_words(class));
    push_words(ref src, felt_words(handle));
    let (d0,d1,_,_) = split(deadline.into());
    src.append(d0); src.append(d1);
    push_words(ref src, salt.unbox());
    push_words(ref src, o0.unbox());
    push_words(ref src, rest.unbox());
    let mut words = array![prefix16(0x101, *src.at(0))];
    push_pairwise(ref words, src.span(), true);
    words.append(mix16(*src.at(src.len()-1), 0));
    pad_words(ref words, 13);
    hash_words(POLICY, words.span(), 202)
}

#[inline(never)]
fn push_output(ref dst: Array<u32>, output: Output) {
    push_words(ref dst, output.receiver.unbox());
    push_words(ref dst, output.rho.unbox());
    push_amount(ref dst, output.amount);
    push_words(ref dst, felt_words(output.delivery));
}

/// OUTCOME changes alignment from 16 to 24 bits at the second active flag.
#[inline(never)]
pub fn outcome(kind: u8, not_before: u64, out0: Output, out1: Output, recipient: felt252, withdrawal: u128) -> Digest {
    let (nb0,nb1,_,_) = split(not_before.into());
    let flag0: u32 = if out0.active { 1 } else { 0 };
    let flag1: u32 = if out1.active { 1 } else { 0 };
    let mut first = array![];
    push_output(ref first, out0);
    let mut second = array![];
    push_output(ref second, out1);
    push_words(ref second, felt_words(recipient));
    push_amount(ref second, withdrawal);
    let mut words = array![prefix24(kind.into(), nb0), mix24(nb0, nb1), header(nb1, flag0, *first.at(0))];
    push_pairwise(ref words, first.span(), true);
    words.append(transition(*first.at(first.len()-1), flag1, *second.at(0)));
    push_pairwise(ref words, second.span(), false);
    words.append(mix8(*second.at(second.len()-1), 0));
    pad_words(ref words, 9);
    hash_words(OUTCOME, words.span(), 283)
}

#[inline(never)]
fn context_hash(domain: [u32; 8], chain: felt252, pool: felt252, token: felt252, amount: u128, inner: Digest) -> Digest {
    let [c0,c1,c2,c3,c4,c5,c6,c7] = felt_words(chain);
    let [p0,p1,p2,p3,p4,p5,p6,p7] = felt_words(pool);
    let [t0,t1,t2,t3,t4,t5,t6,t7] = felt_words(token);
    let (a0,a1,a2,a3) = split(amount);
    let [i0,i1,i2,i3,i4,i5,i6,i7] = inner.unbox();
    let state = blake2s_compress(BoxTrait::new(domain), 64, BoxTrait::new([c0,c1,c2,c3,c4,c5,c6,c7,p0,p1,p2,p3,p4,p5,p6,p7]));
    let state = blake2s_compress(state, 128, BoxTrait::new([t0,t1,t2,t3,t4,t5,t6,t7,a0,a1,a2,a3,i0,i1,i2,i3]));
    blake2s_finalize(state, 144, BoxTrait::new([i4,i5,i6,i7,0,0,0,0,0,0,0,0,0,0,0,0]))
}

pub fn note(chain: felt252, pool: felt252, token: felt252, amount: u128, inner: Digest) -> Digest {
    context_hash(NOTE, chain, pool, token, amount, inner)
}

pub fn policy_id(chain: felt252, pool: felt252, token: felt252, amount: u128, policy: Digest) -> Digest {
    context_hash(POLICY_ID, chain, pool, token, amount, policy)
}
