import Templar.F1Routing

/-! Build public storage expectations for the four synthetic native fixtures.
    No private calldata is printed. The verifier, chain and clocks use the
    same isolated configuration as test_pool_v4/f1_native.cairo. -/
open Templar Templar.F1 Templar.F1.Storage Templar.F1.Settlement

private def numbers (s : IO.FS.Stream) : IO (List Nat) := do
  let some ns := ((← s.getLine).trimAscii.toString.splitOn " ").mapM String.toNat?
    | throw (IO.userError "expected unsigned decimal words")
  return ns

private def emit (words : List Nat) : IO Unit :=
  IO.println (String.intercalate " " (words.map toString))

private def snapshot (s : Store) (roots nfs : List Nat) (attempted := 0) : IO Unit := do
  let n := s.notes
  emit ([n.count, s.last, s.held] ++ halves n.current ++ halves (read 32 (s.decisions 32) 0))
  emit (roots.length :: roots.flatMap (fun h => halves h ++ [n.stamp h]))
  emit (nfs.length :: nfs.flatMap (fun nf => halves nf ++ [s.nullifiers nf]))
  for level in [:33] do
    let cell := n.mem level
    -- Include the first unused slot and any positions touched before a revert.
    let width := (n.count + attempted + 2^level - 1) / 2^level + 1
    emit (halves (zero level) ++ halves ((s.decisions level).nodes 0) ++
      halves ((s.decisions level).nodes 1) ++ halves cell.frontier ++
      [width] ++ (List.range width).flatMap (fun i => halves (cell.nodes i)))

private def replay (input : IO.FS.Stream) (ark : Array Nat) (all : Bool) : IO Unit := do
  let [chain, statement, cls, program, block, first, second] ← numbers input
    | throw (IO.userError "bad configuration")
  if bad : block ≥ 2^64 then throw (IO.userError "bad height") else
  let height : Fin (2^64) := ⟨block, Nat.lt_of_not_ge bad⟩
  let cfg : Config := ⟨chain, 0x456, 0x789, 4096, 100, 1500⟩
  let header : R0.OS.Header := ⟨0x50524f4f4632, 0x5649525455414c5f534e4f53,
    program, 0x5649525455414c5f534e4f5330⟩
  let pin : R0.OS.Pin := ⟨⟨statement,cls,message⟩,header,1024⟩
  let adapter : R0.OS.Adapter := ⟨[pin], cfg.pool, cfg.pool, chain, height,
    fun i => if i = statement then cls else 0⟩
  let mut time : Time := ⟨1789977600, block⟩
  let mut s := Store.install all time.now
  let mut roots := [s.notes.current]
  let mut used := []
  snapshot s roots used
  for (cm, amount) in [(first,350), (second,250)] do
    unless (s.notes.single block cm).2 do throw (IO.userError "note sentinel")
    s := s.admit time cm amount
    roots := s.notes.current :: roots
    snapshot s roots used
  for i in [:4] do
    if i == 2 then
      for (origin, action) in [(1, Provisional.Action.flag), (0, .approve)] do
        if origin == 0 then time := {time with now := time.now + 3601}
        let path := decidePath 32 0 s.decisions origin (Provisional.code (outcome action))
        unless path.ok do throw (IO.userError "decision sentinel")
        s := s.review origin time.now action
        snapshot s roots used
    let facts ← numbers input
    let raw ← numbers input
    let some c := F1.run chain raw | throw (IO.userError "statement failed")
    let p := c.publicData
    let words := header.proofVersion :: header.proofVariant :: facts
    let v := Routing.verdict ark adapter pin p [] words
    unless s.check cfg time p v do throw (IO.userError "settlement failed")
    unless (s.notes.publish block p).2 do throw (IO.userError "note sentinel")
    let mid := (s.notes.pair block p.x.cm p.y.cm).1.current
    -- The one-leaf intermediate is not recorded by insert_two.
    let skipped := (s.notes.single block p.x.cm).1.current
    let next := s.transaction cfg time p v true
    roots := next.notes.current :: mid :: skipped :: roots
    if p.ctx.withdrawal > 0 then
      snapshot (s.transaction cfg time p v false) roots used 3
    s := next
    used := p.nf1 :: p.nf0 :: used
    snapshot s roots used

def main : IO Unit := do
  let input ← IO.getStdin
  let ark := (← numbers input).toArray
  unless ark.size == 273 do throw (IO.userError "expected Hades constants")
  for mode in [true,false] do replay input ark mode
