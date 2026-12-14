import Templar.F1Calls

/-! Recover the authorizations behind an accepted funding request. This is
    an existence statement about a path of calls ending in the given state.
    Grant version and serial come from the issuing state. An enhancement
    requires a later endorsement for that same request and serial. -/
namespace Templar.F1.Lifetime
open Admission Spigot
attribute [local irreducible] Hash.node Hash.note Storage.climb Storage.decidePath

variable {c : Rules} {s z : System} {r : Request} {q : Grant}

def Authority (c : Rules) (s : System) (r : Request) (q : Grant) : Prop :=
  ∃ before issuedAt afterIssue, Reachable c before ∧
    q.serial = before.reg.grants.lastSerial + 1 ∧
    q.version = before.reg.grants.version ∧
    issuedAt < q.expires ∧ q.expires - issuedAt ≤ c.roles.ttl ∧
    control c before c.roles.screener issuedAt (.issue r q.version q.expires) = some afterIssue ∧
    Steps c afterIssue s ∧
    (q.enhanced = true → ∃ ready atTime endorsed, Steps c afterIssue ready ∧
      control c ready c.roles.reviewer atTime (.endorse r q.serial) = some endorsed ∧
      Steps c endorsed s)

theorem Authority.next (ok : Authority c s r q) (step : Step c s z) :
    Authority c z r q := by
  obtain ⟨b,t,y,prior,id,v,exp,ttl,call,path,enh⟩ := ok
  refine ⟨b,t,y,prior,id,v,exp,ttl,call,.next path step,?_⟩
  intro e
  obtain ⟨ready,u,a,p,action,suffix⟩ := enh e
  exact ⟨ready,u,a,p,action,.next suffix step⟩

private theorem admin_control {caller now act g} (later : s.store.last ≤ now)
    (ok : manage c.roles s.reg.grants caller now act = some g) :
    control c s caller now act = some (admin s now g) := by
  simp [control, guard, later, ok]

private theorem admin_authority (prior : Reachable c s)
    (ih : ∀ r q, s.reg.grants.lookup r = some q → Authority c s r q)
    {caller now act g} (later : s.store.last ≤ now)
    (ok : manage c.roles s.reg.grants caller now act = some g)
    (found : g.lookup r = some q) : Authority c (admin s now g) r q := by
  have preserve (old : s.reg.grants.lookup r = some q) :=
    (ih _ _ old).next (.admin later ok)
  have call := admin_control later ok
  cases act with
  | rotate v m =>
    simp only [manage] at ok
    split at ok
    · cases ok; exact preserve found
    · contradiction
  | issue req v exp =>
    simp only [manage] at ok
    split at ok
    · rename_i h
      obtain ⟨rfl,rfl,_,before,ttl,_,_⟩ := h
      cases ok
      by_cases eq : r = req
      · subst req
        rw [replacement_clears_endorsement] at found
        cases found
        exact ⟨s,now,_,prior,rfl,rfl,before,ttl,call,.refl,by simp⟩
      · exact preserve (by simpa [issue, put, eq] using found)
    · contradiction
  | endorse req id =>
    simp [manage, endorse, guard, Option.bind_eq_some_iff] at ok
    obtain ⟨role, u, liveU, serial, rfl⟩ := ok
    by_cases eq : r = req
    · subst req
      simp only [put, ite_true, Option.some.injEq] at found
      subst q
      obtain ⟨b,t,y,reach,num,v,exp,ttl,issued,path,_⟩ := ih _ _ ((live_iff ..).mp liveU).1
      rw [role, ← serial] at call
      exact ⟨b,t,y,reach,num,v,exp,ttl,issued,.next path (control_step call),
        fun _ => ⟨s,now,_,path,call,.refl⟩⟩
    · exact preserve (by simpa [put, eq] using found)
  | revoke req id =>
    simp [manage, guard, Option.bind_eq_some_iff] at ok
    obtain ⟨_, _, _, _, _, rfl⟩ := ok
    by_cases eq : r = req
    · simp [put, eq] at found
    · exact preserve (by simpa [put, eq] using found)

theorem grant_authority (prior : Reachable c s) :
    ∀ r q, s.reg.grants.lookup r = some q → Authority c s r q := by
  obtain ⟨nodes,t,path⟩ := prior
  induction path with
  | refl => intro r q h; contradiction
  | @next s z path one ih =>
    intro r q found
    have old : Reachable c s := ⟨nodes,t,path⟩
    cases one with
    | admin later ok => exact admin_authority old ih later ok found
    | @fund _ _ req _ _ ok =>
      by_cases eq : r = req
      · simp [funding, record, put, eq] at found
      · have kept : s.reg.grants.lookup r = some q := by
          simpa [funding, record, put, eq] using found
        exact (ih _ _ kept).next (.fund ok)
    | @decide _ _ _ _ _ _ act ok =>
      have kept : s.reg.grants.lookup r = some q := by cases act <;> exact found
      exact (ih _ _ kept).next (.decide ok)
    | spend ok => exact (ih _ _ found).next (.spend ok)

/-- A live matching grant is derived from the executable call. The screener
    and (when required) reviewer transitions follow from reachability. -/
theorem deposit_authority (prior : Reachable c s) {caller token t}
    (ok : admit c s caller token r t = some z) :
    ∃ q, Authority c s r q ∧ Admit c.policy s.reg r t.now q ∧
      z = funding c s r t q := by
  obtain ⟨q,_,_,_,_,grant,_,_,_,_,eq⟩ := admit_iff.mp ok
  exact ⟨q,grant_authority prior r q ((live_iff ..).mp grant.grant).1,grant,eq⟩

end Templar.F1.Lifetime
