import Templar.F1Projection

/-! One batch of synthetic cases on stdin. Emit only the public binding and
    message digest for each accepted case. No witness words are logged. -/
open Templar.F1

/-- Synthetic fixture view only. Replay the witnessed codes, leaving unused
    leaves pending. The actual current-root premise is external to this CLI. -/
private def fixtureStatus (entries : List Entry) (i : Nat) : Templar.Provisional.Status :=
  match entries.find? (fun a => a.slot.amount != 0 && a.slot.origin == i && a.proof.code < 3) with
  | some a => a.status
  | none => .pending

private def numbers (line : String) : IO (List Nat) :=
  match (line.trimAscii.toString.splitOn " ").mapM String.toNat? with
  | some values => pure values
  | none => throw (IO.userError "expected unsigned decimal words")

def main : IO Unit := do
  let input ← IO.getStdin
  let ark := (← numbers (← input.getLine)).toArray
  unless ark.size == 273 && ark.all (· < Hash.prime) do
    throw (IO.userError "expected 273 Hades round constants")
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    let address :: cls :: chain :: raw ← numbers line | throw (IO.userError "short vector")
    let model := run chain raw
    let decoded := Sierra.WitnessIO.decode raw
    -- Compare the guards even when the note or accounting checks reject.
    if let some w := decoded then
      unless Sierra.Slots.openings chain w == w.openings chain do
        throw (IO.userError "Sierra opening checks disagree with F1")
    let entries := (decoded.map Sierra.Slots.entries).getD []
    let current := fixtureStatus entries
    let extracted := Sierra.Slots.evaluate chain current raw
    unless extracted.map Sierra.WitnessIO.preimage == model.map Candidate.words do
      throw (IO.userError "Sierra projection disagrees with F1")
    match model with
    | none => IO.println "reject"
    | some c =>
      unless entries.all (fun a =>
          Sierra.stateOf ⟨current, c.publicData.ctx.through⟩ (Sierra.Slots.source a) ==
            Sierra.statusBranch a.proof.code c.publicData.ctx.through a.slot.cutoff) do
        throw (IO.userError "fixture registry disagrees with a witnessed slot")
      let (binding, digest) := c.publicData.output ark address cls
      IO.println s!"accept {binding} {digest}"
