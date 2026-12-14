import Templar.F1Entry

/-! Feed the translated entry points and lifetime model the same attempted
    calls. The test address is 1 and the configured token is 3. The decision
    root uses real hashing. Note roots depend on the fixture deployment and
    are checked separately in F1Replay. -/
open Templar Templar.F1 Templar.F1.Lifetime Templar.F1.Cairo

private def rules : Rules :=
  ⟨⟨1,2,3,4096,100,1500⟩,
    ⟨(fun | .hour => 600 | .day => 1500), (fun | .hour => 1000 | .day => 1800), 2000,3600⟩,
    ⟨1,0x432,0x876,600⟩, fun _ => 0⟩

private def payload (seed : Nat) := [seed,2,3,4,5,6,7,8,9,10]

private def action (ark : Array Nat) (now kind caller amount arg aux : Nat) : Option Call := do
  let r ← request ark 1 amount [7,8] (payload 1)
  match kind with
  | 0 => return .admin caller now (.issue r arg (now + aux))
  | 1 => return .admin caller now (.endorse r arg)
  | 2 => return .admin caller now (.revoke r arg)
  | 3 =>
    let m ← match aux with
      | 0 => some Spigot.Mode.normal
      | 1 => some Spigot.Mode.strict
      | 2 => some Spigot.Mode.paused
      | _ => none
    return .admin caller now (.rotate arg m)
  | 4 => return .review caller arg now .flag
  | 5 => return .review caller arg now .approve
  | 6 | 7 | 8 =>
    return .fund ⟨caller,if kind = 8 then 4 else 3,amount,[arg,arg+1],payload aux,
      ⟨now,1000⟩,0,amount,amount,0,kind != 7⟩
  | _ => none

private def model (ark : Array Nat) (s : Lifetime.System) : Call → Option Lifetime.System
  | .admin caller now a => Lifetime.control rules s caller now a
  | .review caller id now a => Lifetime.decideReview rules s caller id now a
  | .fund a => do
    let r ← request ark a.caller a.amount a.inner a.words
    guard a.success
    admit rules s a.caller a.token r a.time
  | .pay _ => none

private def report (s : Slots) (r : Spigot.Request) (id : Nat) : List Nat :=
  let now := s.store.last
  let hr := scan .hour (s.rings .hour) now
  let day := scan .day (s.rings .day) now
  let hot := s.tight && (above hr 600 || above day 1500)
  let m := match s.grants.mode with | .normal => 0 | .strict => 1 | .paused => 2
  let grant := match s.grants.lookup r with
    | none => [0,0,0,0]
    | some q => [q.serial,q.version,q.expires,q.enhanced.toNat]
  let (amount,cutoff) := (s.reviews id).getD (0,0)
  [now,s.grants.lastSerial,s.tight.toNat,hr,day,s.unresolved,hot.toNat,m,s.grants.version,
    s.store.held,s.store.notes.count] ++ halves (Storage.read 32 (s.store.decisions 32) 0) ++
    grant ++ [amount,cutoff,s.origins id]

private def numbers (s : String) := (s.trimAscii.toString.splitOn " ").mapM String.toNat?

def main : IO Unit := do
  let input ← IO.getStdin
  let some constants := numbers (← input.getLine) | throw (IO.userError "missing constants")
  let ark := constants.toArray
  let some installed := install rules 1 1 5 0 108000 false true
    | throw (IO.userError "installation failed")
  let mut slots := installed
  let mut state := start true 108000
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    let some [now,kind,caller,amount,arg,aux,id] := numbers line
      | throw (IO.userError "bad lifecycle input")
    let some call := action ark now kind caller amount arg aux
      | throw (IO.userError "bad lifecycle action")
    let some r := request ark 1 amount [7,8] (payload 1) | throw (IO.userError "bad request")
    let step := execute ark rules slots call
    let logical := model ark state call
    slots := step.getD slots
    state := logical.getD state
    let fields := report slots r id
    unless step.isSome == logical.isSome && fields == report (project rules state) r id &&
        tally Lifetime.amount state.book == slots.store.held do
      throw (IO.userError s!"model disagreement for {line}")
    IO.println (String.intercalate " " ((step.isSome.toNat :: fields).map toString))
