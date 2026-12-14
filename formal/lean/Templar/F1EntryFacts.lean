import Templar.F1Widths

/-! User-visible consequences for the configured F1 calls. These theorems
    take the decoded ABI and raw spans at the pool boundary. -/
namespace Templar.F1.Cairo
open Admission Lifetime
attribute [local irreducible] Hash.poseidon Hash.note Hash.node Storage.climb Storage.decidePath
variable {c : Rules} {s : Lifetime.System} {ark : Array Nat}

/-- The exact ciphertext and digest halves select the grant. Return the
    authorization, debit, new review and the insertion index together. -/
theorem admitted {a z} (h : Lifetime.Reachable c s)
    (asset : c.cfg.token ≠ 0) (window : 0 < c.policy.reviewSeconds)
    (ok : execute ark c (project c s) (.fund a) = some z) :
    ∃ r q, r.funder = a.caller ∧ a.token = c.cfg.token ∧ r.amount = a.amount ∧
      halves r.inner = a.inner ∧ delivery ark a.words = some r.delivery ∧
      Authority c s r q ∧ Admit c.policy s.reg r a.time.now q ∧
      a.success = true ∧ a.after = a.before + a.amount ∧
      a.senderBefore = a.senderAfter + a.amount ∧
      z.grants.lookup r = none ∧ z.origins q.serial = s.store.notes.count ∧
      z.reviews q.serial = some (a.amount,a.time.now + c.policy.reviewSeconds) ∧
      z.unresolved = s.reg.gate.unresolved + a.amount ∧
      z.store = s.store.admit a.time
        (leaf c.cfg r (z.origins q.serial) (a.time.now + c.policy.reviewSeconds)) a.amount := by
  simp [execute, guard, Option.bind_eq_some_iff] at ok
  obtain ⟨r,raw,act,pull⟩ := ok
  obtain ⟨caller,volume,digest,words⟩ := request_ok raw
  rw [deposit_eq h asset window, Option.map_eq_some_iff] at act
  obtain ⟨next,admitOK,rfl⟩ := act
  obtain ⟨_,_,token,_⟩ := admit_iff.mp admitOK
  obtain ⟨q,authority,grant,rfl⟩ := deposit_authority h admitOK
  obtain ⟨tx,inbound,debit⟩ := (pull_iff ..).mp pull
  refine ⟨r,q,caller,token,volume,digest,words,authority,grant,tx,inbound,debit,?_⟩
  simp only [project, funding, record, Spigot.put, Spigot.charge, entry, review_add,
    replaceAt, ite_true, ← volume, true_and]
  rfl

theorem payout_failure {x a p}
    (raw : publicInput ark c.cfg a.packet = some p)
    (withdraw : p.ctx.withdrawal ≠ 0)
    (bad : ¬ (a.success = true ∧ a.before = a.after + p.ctx.withdrawal)) :
    commit ark c x (.pay a) = x := by
  simp [commit, execute, raw, spend, guard, payout_iff, withdraw, bad,
    show (failure : Option PUnit) = none from rfl]

/-- Even after any further sequence, this serial cannot be decided again.
    The second call can be a different action, caller, or time. -/
theorem decided {caller id now act z} (h : Lifetime.Reachable c s)
    (ok : execute ark c (project c s) (.review caller id now act) = some z) :
    caller = c.roles.reviewer ∧
    ∃ (a : Spigot.Entry) (next : Lifetime.System), (project c s).reviews id = some (a.amount,a.time + c.policy.reviewSeconds) ∧
      a.serial = id ∧ z = project c next ∧ Lifetime.Reachable c next ∧
      Lifetime.decideReview c s caller id now act = some next ∧
      (match act with
        | .flag => now ≤ a.time + c.policy.reviewSeconds ∧
            z.unresolved = s.reg.gate.unresolved
        | .approve => a.time + c.policy.reviewSeconds < now ∧
            z.unresolved + a.amount = s.reg.gate.unresolved ∧ z.reviews id = none) ∧
      ∀ y, Steps c next y → ∀ other later action,
        execute ark c (project c y) (.review other id later action) = none := by
  rw [execute, review_eq h, Option.map_eq_some_iff] at ok
  obtain ⟨next,call,rfl⟩ := ok
  obtain ⟨role,final,_⟩ := decision_final h call
  have post := reaches h (review_step call)
  have lookup := call
  simp [Lifetime.decideReview, guard, Option.bind_eq_some_iff] at lookup
  obtain ⟨_,l,a,u,hit,⟨timing,_⟩,_,rfl⟩ := lookup
  obtain ⟨serial,enough,clear⟩ := review_facts h hit
  refine ⟨role,a,_,?_,serial,rfl,post,call,?_,?_⟩
  · simp [project,select_review,hit]
  · cases act <;> simp [Sierra.Pool.flag, Sierra.Pool.approve] at timing
    · exact ⟨timing.2,rfl⟩
    · refine ⟨timing.2, Nat.sub_add_cancel enough, ?_⟩
      change reviews c.policy (l ++ u) id = none
      simp [clear, replaceAt]
  · intro y path other later action
    obtain ⟨nodes,time,steps⟩ := post
    have live : Lifetime.Reachable c y := by
      induction path with
      | refl => exact ⟨nodes,time,steps⟩
      | next _ step ih => exact reaches ih step
    rw [execute, review_eq live, final y path other later action]
    rfl

end Templar.F1.Cairo
