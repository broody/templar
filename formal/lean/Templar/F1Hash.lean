/-! Executable hash functions for the F1 differential check. BLAKE2s uses the
    RFC 7693 word layout. Digests here are little-endian naturals. The Hades
    round constants are parameters, supplied by the fixture driver. -/
namespace Templar.F1.Hash

private def iv : Array UInt32 :=
  #[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

private def sigma : Array (Array Nat) := #[
  #[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
  #[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  #[11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
  #[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  #[9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
  #[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  #[12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
  #[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  #[6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
  #[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]]

private def rot (x n : UInt32) := (x >>> n) ||| (x <<< (32 - n))

private def mix (v : Array UInt32) (i j k l : Nat) (x y : UInt32) :=
  let a := v[i]! + v[j]! + x
  let d := rot (v[l]! ^^^ a) 16
  let c := v[k]! + d
  let b := rot (v[j]! ^^^ c) 12
  let a := a + b + y
  let d := rot (d ^^^ a) 8
  let c := c + d
  let b := rot (b ^^^ c) 7
  (((v.set! i a).set! j b).set! k c).set! l d

private def words (n x : Nat) := Array.ofFn fun (i : Fin n) => (x >>> (32 * i.val)).toUInt32

private def compress (h : Array UInt32) (block count : Nat) (last : Bool) : Array UInt32 := Id.run do
  let m := words 16 block
  let mut v := h ++ iv
  v := v.set! 12 (v[12]! ^^^ count.toUInt32)
  if last then v := v.set! 14 (~~~v[14]!)
  for s in sigma do
    for j in [0:4] do
      v := mix v j (4+j) (8+j) (12+j) m[s[2*j]!]! m[s[2*j+1]!]!
    for j in [0:4] do
      v := mix v j (4+(j+1)%4) (8+(j+2)%4) (12+(j+3)%4) m[s[8+2*j]!]! m[s[9+2*j]!]!
  return Array.ofFn fun (i : Fin 8) => h[i.val]! ^^^ v[i.val]! ^^^ v[i.val+8]!

private def ascii (s : String) := s.toList.foldr (fun c acc => c.toNat + 256 * acc) 0

private def init (name : String) (keyed : Bool) (level : Nat := 0) :=
  let person := words 2 (ascii name)
  let params : Array UInt32 := #[if keyed then 0x01012020 else 0x01010020,
    0, 0, 0, (ascii "TMV1").toUInt32, level.toUInt32, person[0]!, person[1]!]
  Array.ofFn fun (i : Fin 8) => iv[i.val]! ^^^ params[i.val]!

private def finish (h : Array UInt32) :=
  h.foldr (fun w n => w.toNat + 2^32 * n) 0

private def pair (name : String) (x y : Nat) (level : Nat := 0) :=
  finish (compress (init name false level) (x + 2^256 * y) 64 true)

def node (level x y : Nat) := pair "TMPLNODE" x y level
def inner (receiver rho : Nat) := pair "TMPLINNR" receiver rho
def nk (sk : Nat) := finish (compress (init "TMPLNK__" true) sk 64 true)
def auth (sk : Nat) := finish (compress (init "TMPLAUTH" true) sk 64 true)
def receiver (ak nullifierKey : Nat) := pair "TMPLOWNR" ak nullifierKey
def owner (sk : Nat) := receiver (auth sk) (nk sk)

def nullifier (sk cm position : Nat) :=
  let h := compress (init "TMPLNF__" true) (nk sk) 64 false
  finish (compress h (cm + 2^256 * position) 100 true)

theorem same_nullifier {sk sk' : Nat} (key : nk sk = nk sk') (cm position : Nat) :
    nullifier sk cm position = nullifier sk' cm position := by
  unfold nullifier
  rw [key]

def note (chain pool token amount body : Nat) :=
  let h := compress (init "TMPLNOTE" false) (chain + 2^256 * pool) 64 false
  let h := compress h (token + 2^256 * amount + 2^384 * (body % 2^128)) 128 false
  finish (compress h (body / 2^128) 144 true)

def prime := 2^251 + 17 * 2^192 + 1

def poseidon (ark : Array Nat) (xs : List Nat) : Nat := Id.run do
  let data := (xs ++ [1, 0]).toArray
  let mut a := 0
  let mut b := 0
  let mut c := 0
  for j in [0:xs.length / 2 + 1] do
    a := a + data[2*j]!
    b := b + data[2*j+1]!
    for i in [0:91] do
      let full := i < 4 || i ≥ 87
      let x := (a + ark[3*i]!) ^ (if full then 3 else 1) % prime
      let y := (b + ark[3*i+1]!) ^ (if full then 3 else 1) % prime
      let z := (c + ark[3*i+2]!) ^ 3 % prime
      a := (3*x + y + z) % prime
      b := (x + prime + z - y) % prime
      c := (x + y + 2*prime - 2*z) % prime
  return a

private theorem finish_bound (h : Array UInt32) (size : h.size = 8) : finish h < 2^256 := by
  have bounded (xs : List UInt32) :
      xs.foldr (fun w n => w.toNat + 2^32 * n) 0 < (2^32)^xs.length := by
    induction xs with
    | nil => simp
    | cons x xs ih =>
      rw [List.foldr_cons, List.length_cons, Nat.pow_succ (2^32) xs.length]
      have := x.toNat_lt
      omega
  have bound := bounded h.toList
  rw [Array.length_toList, size, Array.foldr_toList] at bound
  exact bound

theorem owner_bound (sk : Nat) : owner sk < 2^256 := by
  unfold owner receiver pair
  apply finish_bound
  exact Array.size_ofFn

theorem node_bound (level x y : Nat) : node level x y < 2^256 := by
  unfold node pair
  apply finish_bound
  exact Array.size_ofFn

theorem note_bound (chain pool token amount body : Nat) :
    note chain pool token amount body < 2^256 := by
  unfold note
  apply finish_bound
  exact Array.size_ofFn

end Templar.F1.Hash
