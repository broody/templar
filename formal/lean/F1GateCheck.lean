import Templar.F1Calls

/-! Compare gate_history.cairo with the lifetime transitions. Addresses
    and the constant delivery digest are symbolic on this gate-only trace.
    Inputs contain actions, never expected balances or decisions. -/
open Templar Templar.F1 Templar.F1.Lifetime Templar.F1.Admission

private def rules : Rules :=
  ⟨⟨1,2,3,4096,100,1500⟩,
    ⟨(fun | .hour => 600 | .day => 1500), (fun | .hour => 1000 | .day => 1800), 2000,3600⟩,
    ⟨1,0x432,0x876,600⟩, fun _ => 0⟩

private def tag : Result → Nat
  | .ok => 0
  | .paused => 1
  | .flow => 2
  | .outstanding => 3
  | .endorsement => 4

private def mode : Nat → Option Spigot.Mode
  | 0 => some .normal
  | 1 => some .strict
  | 2 => some .paused
  | _ => none

private def applyAction (s : Lifetime.System) (now kind arg caller enhanced : Nat) :
    Option (Lifetime.System × Nat × Result) := do
  let ver := s.reg.grants.version
  let roles := rules.roles
  match kind with
  | 0 =>
    let r : Spigot.Request := ⟨caller,arg,7 + 8 * 2^128,1⟩
    let time : Settlement.Time := ⟨now,1000⟩
    if s.reg.grants.mode = .paused then
      guard (admit rules s caller rules.cfg.token r time).isNone
      return (s,0,.paused)
    let issued ← control rules s roles.screener now (.issue r ver (now + 600))
    let id := issued.reg.grants.lastSerial
    let ready ← if enhanced = 1 then control rules issued roles.reviewer now (.endorse r id)
                else some issued
    let grant ← Spigot.live ready.reg.grants r now
    let result := capacity rules.policy ready.reg.gate ready.reg.grants.mode (entry r now grant)
    match admit rules ready caller rules.cfg.token r time with
    | none =>
      guard (result ≠ .ok)
      return (ready,id,result)
    | some next =>
      guard (result = .ok)
      guard (next.reg.grants.lookup r).isNone
      return (next,id,result)
  | 1 =>
    let m ← mode arg
    let next ← control rules s roles.guardian now (.rotate ver m)
    return (next,0,.ok)
  | 2 | 3 =>
    let action := if kind = 2 then Provisional.Action.flag else .approve
    let next ← decideReview rules s roles.reviewer arg now action
    return (next,arg,.ok)
  | _ => none

private def report (s : Lifetime.System) (now id : Nat) (result : Result) : List Nat :=
  let g := s.reg.gate
  let m := match s.reg.grants.mode with | .normal => 0 | .strict => 1 | .paused => 2
  let root := Storage.read 32 (s.store.decisions 32) 0
  let review := (select id g.pending).map (fun (_,a,_) => (a.amount,a.time + rules.policy.reviewSeconds))
  let (amount, cutoff) := review.getD (0,0)
  [id, tag result, Spigot.volume .hour g.history now, Spigot.volume .day g.history now,
    g.unresolved, (Spigot.stillTight rules.policy g now).toNat, m, s.reg.grants.version,
    s.store.held, s.store.notes.count] ++ halves root ++ [amount, cutoff, s.reg.origin id]

def main : IO Unit := do
  let input ← IO.getStdin
  let mut s := start true 108000
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    let some [reset, now, action, arg, who, enhanced] :=
      (line.trimAscii.toString.splitOn " ").mapM String.toNat?
      | throw (IO.userError "bad gate frame")
    if reset = 1 then s := start true 108000
    let some (next, id, result) := applyAction s now action arg who enhanced
      | throw (IO.userError s!"unexpected gate result for {action} at {now}")
    s := next
    unless tally Lifetime.amount s.book == s.store.held && s.pool.held == s.store.held &&
        s.pool.funded == s.reg.gate.unresolved + s.reg.gate.closed do
      throw (IO.userError "gate accounting")
    IO.println (String.intercalate " " ((report s now id result).map toString))
