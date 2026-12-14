import Templar.F1Storage

/-! The decision map stores a single touched path and treats a zero word
    as an empty subtree. Every newly computed internal node must be nonzero. -/
namespace Templar.F1.Storage
open Merkle Provisional Settlement
attribute [local irreducible] Hash.node

def sibling (i : Nat) := if i%2 = 0 then i+1 else i-1

theorem sibling_xor (i : Nat) : i ^^^ 1 = sibling i := by
  have b : ((i ^^^ 1) / 2) = i/2 := by
    simp [Nat.xor_div_two]
  have bit : (i ^^^ 1) % 2 = (i%2) ^^^ (1%2) := by
    exact Nat.xor_mod_two_pow (n := 1)
  unfold sibling
  split
  · rename_i even
    rw [even] at bit
    change (i ^^^ 1) % 2 = 1 at bit
    omega
  · have odd : i%2 = 1 := by omega
    rw [odd] at bit
    simp at bit
    omega

def decidePath : Nat → Nat → Memory → Nat → Nat → Result
  | 0, _, m, i, x =>
    ⟨cons (Patch.write ⟨i,i,x,x⟩ (m 0)) (rest m), x, x != 0⟩
  | h+1, l, m, i, x =>
    let other := read l (m 0) (sibling i)
    let parent := if i%2 = 0 then Hash.node l x other else Hash.node l other x
    let next := decidePath h (l+1) (rest m) (i/2) parent
    ⟨cons (Patch.write ⟨i,i,x,x⟩ (m 0)) next.mem, next.value, x != 0 && next.ok⟩

theorem decide_refines {h l m i x old new span}
    (before : Fits true 0 h l span old m)
    (change : Changes old new ⟨i,i,x,x⟩) (bound : i < 2^h)
    (ok : (decidePath h l m i x).ok = true) :
    let r := decidePath h l m i x
    Fits true 0 h l span new r.mem ∧ r.value = Merkle.root Hash.node l new h := by
  induction h generalizing l span m i x old new with
  | zero =>
    have ix : i = 0 := by simpa using bound
    have nz : x ≠ 0 := by simpa [decidePath] using ok
    refine ⟨fun _ => write_fits (before rfl) change (by simp [Patch.readable, nz]) _, ?_⟩
    change x = new 0
    exact change.x.symm.trans (congrArg new ix)
  | succ h ih =>
    obtain ⟨head, tail⟩ := before
    simp only [decidePath, Bool.and_eq_true, bne_iff_ne] at ok
    let other := read l (m 0) (sibling i)
    let y := if i%2 = 0 then Hash.node l x other else Hash.node l other x
    have eq : parents Hash.node l new (i/2) = y := by
      have ne : sibling i ≠ i := by unfold sibling; split <;> omega
      have side : other = new (sibling i) :=
        (head (sibling i)).trans (change.other _ ne ne)
      have at_i : new i = x := change.x
      unfold y
      rw [side]
      change Hash.node l (new (2*(i/2))) (new (2*(i/2)+1)) = _
      split
      · rw [show 2*(i/2) = i by omega, at_i, show sibling i = i+1 by simp [sibling, *]]
      · rw [show 2*(i/2)+1 = i by omega, at_i, show 2*(i/2) = sibling i by
              unfold sibling; split <;> omega]
    have next : Changes (parents Hash.node l old) (parents Hash.node l new)
        ⟨i/2,i/2,y,y⟩ := ⟨eq, eq, fun k => parent_other change l k⟩
    rw [Nat.pow_succ] at bound
    have ans := ih tail next (by omega) ok.2
    exact ⟨⟨write_fits head change (by simp [Patch.readable, ok.1]) _, ans.1⟩, ans.2⟩

def Decisions (m : Memory) (status : Nat → Status) : Prop :=
  Fits true 0 32 0 1 (fun i => code (status i)) m

theorem leaf_read {m status} (h : Decisions m status) (i) : (m 0).nodes i = code (status i) := by
  obtain ⟨head, _⟩ := h
  have eq : read 0 (m 0) i = code (status i) := head i
  by_cases z : (m 0).nodes i = 0 <;> simpa [read, zero, z] using eq

theorem decide_writes {m status i v} (h : Decisions m status)
    (bound : i < 2^32) (ok : (decidePath 32 0 m i (code v)).ok = true) :
    let status' := fun j => if j = i then v else status j
    let r := decidePath 32 0 m i (code v)
    Decisions r.mem status' ∧ r.value = Merkle.root Hash.node 0 (fun j => code (status' j)) 32 := by
  apply decide_refines h _ bound ok
  exact ⟨by simp, by simp, fun j ne _ => by simp_all⟩

theorem map_root {n h l span row m} (hfit : Fits true n h l span row m) :
    read (l+h) (m h) 0 = Merkle.root Hash.node l row h := by
  induction h generalizing l span row m with
  | zero => exact hfit rfl 0
  | succ h ih =>
    rw [show l+h.succ = (l+1)+h by omega]
    exact ih hfit.2

theorem live_read {m} {s : Settlement.State} (h : Decisions m s.status) :
    read 32 (m 32) 0 = Settlement.State.live s := map_root h

end Templar.F1.Storage
