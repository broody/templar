import Templar.F2

/-! Synthetic F2 differential runner. Emit only the binding and message digest. -/
open Templar

private def numbers (line : String) : IO (List Nat) :=
  match (line.trimAscii.toString.splitOn " ").mapM String.toNat? with
  | some values => pure values
  | none => throw (IO.userError "expected unsigned decimal words")

def main : IO Unit := do
  let input ← IO.getStdin
  let ark := (← numbers (← input.getLine)).toArray
  unless ark.size == 273 && ark.all (· < F1.Hash.prime) do
    throw (IO.userError "expected 273 Hades round constants")
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    let address :: cls :: chain :: raw ← numbers line | throw (IO.userError "short vector")
    match F2.evaluate ark address cls chain raw with
    | none => IO.println "reject"
    | some (binding, digest) => IO.println s!"accept {binding} {digest}"
