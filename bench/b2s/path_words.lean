import Templar.F1

/-! Emit just the 25 public fields for the synthetic accepted path-study vectors. -/
def main : IO Unit := do
  let input ← IO.getStdin
  repeat
    let line ← input.getLine
    if line.isEmpty then break
    let some (chain :: raw) := (line.trimAscii.toString.splitOn " ").mapM String.toNat?
      | throw (IO.userError "expected chain and witness")
    let some candidate := Templar.F1.run chain raw
      | throw (IO.userError "expected an accepted witness")
    IO.println (String.intercalate " " (candidate.words.map toString))
