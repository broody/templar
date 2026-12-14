import Templar.F1GateBridge

/-! The Templar entry boundary. A call receives typed ABI fields, including
    raw digest and ciphertext spans. Token reads are observations, not an
    assumption that a transfer worked. The verifier result is computed from
    the adapter, proof argument and OS facts. An external revert is atomic. -/
namespace Templar.F1.Cairo
open Admission Lifetime R0.OS
attribute [local irreducible] Hash.poseidon Hash.node Hash.note Storage.climb Storage.decidePath
variable {c : Rules} {s : Lifetime.System} {ark : Array Nat}

theorem init_ok {owner caller verifier count now initialized nodes z}
    (ok : install c owner caller verifier count now initialized nodes = some z) :
    caller = owner ∧ initialized = false ∧ count = 0 ∧ verifier ≠ 0 ∧ verifier ≠ c.cfg.pool ∧
    c.cfg.token ≠ 0 ∧ c.roles.screener ≠ c.roles.reviewer ∧
    c.roles.guardian ≠ c.roles.screener ∧ c.roles.guardian ≠ c.roles.reviewer ∧
    0 < c.policy.reviewSeconds ∧ z = project c (start nodes now) := by
  simp [install, guard, Option.bind_eq_some_iff] at ok
  obtain ⟨⟨a,b,d,e,f⟩,⟨g,_⟩,⟨_,_,_,i,j,k,_⟩,_,⟨v,_⟩,rfl⟩ := ok
  exact ⟨a,b,d,e,f,g,i,j,k,v,rfl⟩

theorem delivery_ok {xs d} (ok : delivery ark xs = some d) :
    xs.length = 10 ∧ (∀ x ∈ xs, x < 2^248) ∧
    d = Hash.poseidon ark (0x4354524c5f44454c49564552595f5631 :: 310 :: xs) := by
  simp [delivery, guard, Option.bind_eq_some_iff] at ok
  exact ⟨ok.1,ok.2.1,ok.2.2.symm⟩

theorem request_ok {caller a inner xs r}
    (ok : request ark caller a inner xs = some r) :
    r.funder = caller ∧ r.amount = a ∧ halves r.inner = inner ∧
    delivery ark xs = some r.delivery := by
  simp [request, Option.bind_eq_some_iff] at ok
  obtain ⟨_,h,_,d,rfl⟩ := ok
  exact ⟨rfl,rfl,Wire.digest_roundtrip h,d⟩

theorem published_ok {o p} (ok : published ark o = some p) :
    halves p.cm = o.1 ∧ delivery ark o.2 = some p.delivery ∧ p.delivery ≠ 0 := by
  simp [published, guard, Option.bind_eq_some_iff] at ok
  obtain ⟨_,d,_,h,nz,rfl⟩ := ok
  exact ⟨Wire.digest_roundtrip h,d,nz⟩

theorem packet_ok {cfg a p} (ok : publicInput ark cfg a = some p) :
    p.chain = cfg.chain ∧ p.ctx = ⟨cfg.pool,cfg.token,a.decisions,a.through,a.expiry,
      a.recipient,a.amount⟩ ∧ p.root = a.root ∧ p.nf0 = a.nf0 ∧ p.nf1 = a.nf1 ∧
    ∃ x y z, a.outputs = [x,y,z] ∧ published ark x = some p.x ∧
      published ark y = some p.y ∧ published ark z = some p.z := by
  unfold publicInput at ok
  split at ok
  · rename_i x y z eq
    simp [Option.bind_eq_some_iff] at ok
    obtain ⟨_,hx,_,hy,_,hz,rfl⟩ := ok
    exact ⟨rfl,rfl,rfl,rfl,rfl,x,y,z,eq,hx,hy,hz⟩
  · contradiction

theorem pull_iff (b e u v a success) :
    exactPull b e u v a success = true ↔ success = true ∧ e = b + a ∧ u = v + a := by
  simp [exactPull]
  grind

theorem payout_iff (b e a success) :
    payout b e a success = true ↔ a = 0 ∨ (success = true ∧ b = e + a) := by
  simp [payout]
  grind

structure Incoming where
  caller : Nat
  token : Nat
  amount : Nat
  inner : List Nat
  words : List Nat
  time : Settlement.Time
  before : Nat
  after : Nat
  senderBefore : Nat
  senderAfter : Nat
  success : Bool

structure Deployment where
  verifier : Nat
  pin : Pin
  genuine : Run → Prop

structure Outgoing where
  target : Nat
  packet : Packet
  time : Settlement.Time
  adapter : Adapter
  pin : Pin
  proof : List Nat
  facts : List Nat
  before : Nat
  after : Nat
  success : Bool

inductive Call where
  | admin (caller now : Nat) (a : Admin)
  | fund (a : Incoming)
  | review (caller serial now : Nat) (a : Provisional.Action)
  | pay (a : Outgoing)

def execute (ark : Array Nat) (c : Rules) (s : Slots) : Call → Option Slots
  | .admin caller now a => adminCall c s caller now a
  | .review caller id now a => decideReview c.roles s caller id now a
  | .fund a => do
    let r ← request ark a.caller a.amount a.inner a.words
    let z ← deposit c s a.token r a.time
    guard (exactPull a.before a.after a.senderBefore a.senderAfter a.amount a.success = true)
    return z
  | .pay a => do
    let p ← publicInput ark c.cfg a.packet
    spend c.cfg s a.time p (Routing.verdict ark a.adapter a.pin p a.proof a.facts)
      a.before a.after a.success

def commit (ark : Array Nat) (c : Rules) (s : Slots) (a : Call) : Slots :=
  (execute ark c s a).getD s

theorem pull_failure (c s a)
    (bad : ¬ (a.success = true ∧ a.after = a.before + a.amount ∧
      a.senderBefore = a.senderAfter + a.amount)) :
    commit ark c s (.fund a) = s := by
  simp [commit, execute, guard, pull_iff, bad, show (failure : Option PUnit) = none from rfl]


/-- These hypotheses are needed only for a successful call. Neither a grant
    nor a decision outcome is assumed. The inventory is ghost state. -/
structure Evidence (d : Deployment) (ark : Array Nat) (c : Rules) (s : Lifetime.System)
    (a : Outgoing) (p : Public) : Prop where
  target : a.target = d.verifier
  pinned : a.pin = d.pin
  installed : Routing.Installed a.adapter a.pin a.time
  facts : Routing.attested ark d.genuine a.facts ∧ Routing.Pinned ark d.genuine a.pin ∧
    Routing.OuterBinding ark d.genuine p a.pin a.facts ∧
    ∀ run e raw w, d.genuine run → run.factWords (Hash.poseidon ark) = a.facts →
      run.emissions = [e] → e.frame.calldata = 457 :: raw →
      Settlement.Execution p.chain raw w → Settlement.Binding ark s.pool p w ∧ Binds c.cfg s.book w
  readable : (s.store.notes.publish a.time.height p).2 = true

def Boundary (d : Deployment) (ark : Array Nat) (c : Rules) (s : Lifetime.System) : Call → Prop
  | .fund a => ∀ r, request ark a.caller a.amount a.inner a.words = some r →
      (s.store.notes.single a.time.height ((Lifetime.credit c s r a.time).cm c.cfg)).2 = true
  | .pay a => ∀ p, publicInput ark c.cfg a.packet = some p → Evidence d ark c s a p
  | _ => True

variable {d : Deployment}

/-- Which ghost continuations can result from this particular input?
    For spends, restrict the witness to a recovered execution of this packet. -/
def Follows (d : Deployment) (ark : Array Nat) (c : Rules) (s z : Lifetime.System) : Call → Prop
  | .admin who now a => Lifetime.control c s who now a = some z
  | .review who id now a => Lifetime.decideReview c s who id now a = some z
  | .fund a => ∃ r, request ark a.caller a.amount a.inner a.words = some r ∧
      admit c s r.funder a.token r a.time = some z
  | .pay a => ∃ p run e raw w, publicInput ark c.cfg a.packet = some p ∧ d.genuine run ∧
      Routing.Recovery ark a.adapter d.pin a.time p a.proof a.facts run e raw w ∧
      z = payment s a.time p w

theorem success {call z} (h : Lifetime.Reachable c s)
    (asset : c.cfg.token ≠ 0) (window : 0 < c.policy.reviewSeconds)
    (ok : execute ark c (project c s) call = some z)
    (env : Boundary d ark c s call) :
    ∃ next, Step c s next ∧ z = project c next ∧ Follows d ark c s next call := by
  cases call with
  | admin caller now a =>
    rw [execute, admin_eq h, Option.map_eq_some_iff] at ok
    obtain ⟨next,act,eq⟩ := ok
    exact ⟨next,control_step act,eq.symm,act⟩
  | review caller id now a =>
    rw [execute, review_eq h, Option.map_eq_some_iff] at ok
    obtain ⟨next,act,eq⟩ := ok
    exact ⟨next,review_step act,eq.symm,act⟩
  | fund a =>
    simp [execute, guard, Option.bind_eq_some_iff] at ok
    obtain ⟨r,raw,act,_⟩ := ok
    rw [deposit_eq h asset window, Option.map_eq_some_iff] at act
    obtain ⟨next,admitted,eq⟩ := act
    exact ⟨next,admit_step admitted (env r raw),eq.symm,r,raw,admitted⟩
  | pay a =>
    simp [execute, spend, guard, Option.bind_eq_some_iff] at ok
    obtain ⟨p,raw,guards,_,rfl⟩ := ok
    have e := env p raw
    obtain ⟨os,pin,outer,bind⟩ := e.facts
    obtain ⟨run,ev,xs,w,real,recovered,_,one,_⟩ :=
      payment_from_facts h e.installed os pin outer guards e.readable bind
    rw [e.pinned] at recovered
    exact ⟨payment s a.time p w,one,rfl,p,run,ev,xs,w,raw,real,recovered,rfl⟩


/-- Evidence is local to this prefix. No obligations on rejected calls.
    The quantified continuations follow these exact calls from this state. -/
def Trace (d : Deployment) (ark : Array Nat) (c : Rules) (s : Lifetime.System) :
    List Call → Prop
  | [] => True
  | a :: tail => match execute ark c (project c s) a with
    | none => Trace d ark c s tail
    | some z => Boundary d ark c s a ∧ ∀ next, Step c s next → z = project c next →
        Follows d ark c s next a → Trace d ark c next tail

theorem refines {calls} (h : Lifetime.Reachable c s)
    (asset : c.cfg.token ≠ 0) (window : 0 < c.policy.reviewSeconds)
    (trace : Trace d ark c s calls) :
    ∃ z, Steps c s z ∧ calls.foldl (commit ark c) (project c s) = project c z := by
  induction calls generalizing s with
  | nil => exact ⟨s,.refl,rfl⟩
  | cons a tail ih =>
    rw [Trace] at trace
    rw [List.foldl_cons, commit]
    cases ok : execute ark c (project c s) a with
    | none =>
      rw [ok] at trace
      exact ih h trace
    | some z =>
      simp only [ok] at trace
      obtain ⟨next,one,eq,follows⟩ := success h asset window ok trace.1
      obtain ⟨last,path,out⟩ := ih (reaches h one) (trace.2 next one eq follows)
      refine ⟨last,?_,by simpa only [Option.getD_some,eq] using out⟩
      clear out
      induction path with
      | refl => exact .next .refl one
      | next _ step prev => exact .next prev step

theorem accounting {owner caller count now initialized nodes x calls}
    (init : install c owner caller d.verifier count now initialized nodes = some x)
    (history : Trace d ark c (start nodes now) calls) :
    let z := calls.foldl (commit ark c) x
    z.unresolved ≤ c.policy.outstanding ∧
    ∃ s, Steps c (start nodes now) s ∧ z = project c s ∧
      tally amount s.book = z.store.held ∧
      z.store.held + s.pool.paid = Spigot.principal s.reg.gate.history ∧
      finalValue s.book + s.pool.paid ≤ s.reg.gate.closed := by
  obtain ⟨_,_,_,_,_,asset,_,_,_,window,rfl⟩ := init_ok init
  obtain ⟨s,path,eq⟩ := refines ⟨nodes,now,.refl⟩ asset window history
  have h : Lifetime.Reachable c s := ⟨nodes,now,path⟩
  obtain ⟨held,funded,_⟩ := conservation h
  dsimp only
  rw [eq]
  exact ⟨(budget h).2.2,s,path,rfl,held,held ▸ funded,(budget h).2.1⟩

end Templar.F1.Cairo
