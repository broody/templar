import Templar.F1EntryFacts

/-! Build public storage expectations for the four synthetic native fixtures.
    No private calldata is printed. The verifier, chain and clocks use the
    same isolated configuration as test_pool_v4/f1_native.cairo. -/
open Templar Templar.F1 Templar.F1.Storage Templar.F1.Settlement
open Templar.F1.Lifetime

private def numbers (s : IO.FS.Stream) : IO (List Nat) := do
  let some ns := ((← s.getLine).trimAscii.toString.splitOn " ").mapM String.toNat?
    | throw (IO.userError "expected unsigned decimal words")
  return ns

private def emit (words : List Nat) : IO Unit :=
  IO.println (String.intercalate " " (words.map toString))

private def checkSource (cfg : Config) (b : Lifetime.Book) (n : Wire.Source) : IO Unit := do
  let some (.live claim) := b[n.position]? | throw (IO.userError "missing live input")
  let input := source n
  unless claim.cm cfg == input.cm cfg && claim.inner == input.inner &&
      claim.receiver == input.receiver && claim.value.encode == input.value.encode do
    throw (IO.userError "input claim mismatch")

private def snapshot (c : Rules) (sys : Lifetime.System) (roots nfs : List Nat)
    (attempted := 0) : IO Unit := do
  let s := sys.store
  let n := s.notes
  let g := sys.reg.gate
  let lots := stock sys.book
  let retired := Provisional.principal sys.past
  unless sys.book.length == n.count && tally amount sys.book == s.held &&
      s.held + sys.pool.paid == sys.pool.funded && sys.pool.funded == Spigot.principal g.history &&
      g.unresolved + g.closed == sys.pool.funded && g.unresolved ≤ Provisional.principal lots &&
      finalValue sys.book + sys.pool.paid == retired && retired ≤ g.closed do
    throw (IO.userError "lifetime balance mismatch")
  for a in g.history do
    let k := Admission.label c.policy sys.reg a
    let used := Provisional.qty k sys.past
    unless Provisional.qty k lots + used == a.amount &&
        (used == 0 || sys.pool.status k.origin == .sealed) do
      throw (IO.userError "per-deposit balance mismatch")
  let charge := fun id =>
    let review := (Lifetime.select id g.pending).map (fun (_,a,_) =>
      (a.amount,a.time + c.policy.reviewSeconds))
    let (value, deadline) := review.getD (0,0)
    [value, deadline, sys.reg.origin id]
  emit ([n.count, s.last, s.held, g.unresolved, sys.reg.grants.version] ++
    [1,2,3].flatMap charge ++ halves n.current ++ halves (read 32 (s.decisions 32) 0))
  emit (roots.length :: roots.flatMap (fun h => halves h ++ [n.stamp h]))
  emit (nfs.length :: nfs.flatMap (fun nf => halves nf ++ [s.nullifiers nf]))
  for level in [:33] do
    let cell := n.mem level
    -- Include the first unused slot and any positions touched before a revert.
    let width := (n.count + attempted + 2^level - 1) / 2^level + 1
    emit (halves (zero level) ++ halves ((s.decisions level).nodes 0) ++
      halves ((s.decisions level).nodes 1) ++ halves cell.frontier ++
      [width] ++ (List.range width).flatMap (fun i => halves (cell.nodes i)))

-- The public fixture uses the ProvisionalSpend ABI. Decode the fixed-width
-- outputs from its own spans, independently of the statement's private input.
private def packet (xs : List Nat) : Option Cairo.Packet := do
  let r0 :: r1 :: d0 :: d1 :: through :: expiry :: a0 :: a1 :: b0 :: b1 :: 3 :: rest := xs
    | none
  let root ← Wire.finish Wire.digest [r0,r1]
  let decisions ← Wire.finish Wire.digest [d0,d1]
  let nf0 ← Wire.finish Wire.digest [a0,a1]
  let nf1 ← Wire.finish Wire.digest [b0,b1]
  let mut tail := rest
  let mut outputs := []
  for _ in [:3] do
    let 2 :: lo :: hi :: 10 :: words := tail | none
    outputs := outputs ++ [([lo,hi], words.take 10)]
    tail := words.drop 10
  let [recipient,amount] := tail | none
  return ⟨root,decisions,through,expiry,nf0,nf1,recipient,amount,outputs⟩

private def routed (ark : Array Nat) (rules : Rules) (sys : Lifetime.System)
    (a : Cairo.Outgoing) (expected : Public) : IO Store := do
  let x := Cairo.project rules sys
  let some parsed := Cairo.publicInput ark rules.cfg a.packet
    | throw (IO.userError "bad public data")
  unless parsed.words == expected.words do throw (IO.userError "statement and public ABI differ")
  let some paid := Cairo.execute ark rules x (.pay a)
    | throw (IO.userError "payment entry failed")
  -- A valid-length ciphertext with a single different word must not work
  -- with the same OS facts, even when the commitment is unchanged.
  let (cm,head :: rest) :: others := a.packet.outputs
    | throw (IO.userError "missing public output")
  let alt := if head == 0 then 1 else 0
  let changed := {a.packet with outputs := (cm,alt :: rest) :: others}
  unless (Cairo.publicInput ark rules.cfg changed).isSome &&
      (Cairo.execute ark rules x (.pay {a with packet := changed})).isNone do
    throw (IO.userError "ciphertext substitution")
  if a.packet.amount > 0 then
    unless (Cairo.execute ark rules x (.pay {a with success := false})).isNone &&
        (Cairo.execute ark rules x (.pay {a with after := a.before})).isNone do
      throw (IO.userError "payout failure accepted")
  return paid.store


private def replay (input : IO.FS.Stream) (ark : Array Nat) (all : Bool) : IO Unit := do
  let [chain, statement, cls, program, block, alice, bob, carol, ia, da, ca, ib, db, cb] ← numbers input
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
  let rules : Rules := ⟨cfg,
    ⟨(fun | .hour => 600 | .day => 1500), (fun | .hour => 1000 | .day => 1800), 2000,3600⟩,
    ⟨1,0x432,0x876,600⟩, fun _ => alice⟩
  let mut sys := Lifetime.start all time.now
  let mut roots := [sys.store.notes.current]
  let mut used := []
  snapshot rules sys roots used
  -- Renew the mode, revoke the stale grant, then use serials 3 and 2 in that order.
  let a : Spigot.Request := ⟨1,350,ia,da⟩
  let b : Spigot.Request := ⟨1,250,ib,db⟩
  let ttl := time.now + 600
  for (caller, act) in [(1, Admission.Admin.issue a 1 ttl),
      (rules.roles.guardian, .rotate 1 .normal), (1, .revoke a 1),
      (1, .issue b 2 ttl), (1, .issue a 2 ttl)] do
    let some next := control rules sys caller time.now act | throw (IO.userError "grant failed")
    sys := next
  for (req, cm) in [(a,ca), (b,cb)] do
    let lo :: hi :: words ← numbers input | throw (IO.userError "missing deposit")
    let some r := Cairo.request ark 1 req.amount [lo,hi] words
      | throw (IO.userError "invalid raw deposit")
    unless r == req do throw (IO.userError "deposit grant key mismatch")
    unless (credit rules sys req time).cm cfg == cm && (sys.store.notes.single block cm).2 do
      throw (IO.userError "deposit mismatch")
    let some next := Lifetime.admit rules sys 1 cfg.token req time | throw (IO.userError "deposit failed")
    sys := next
    roots := sys.store.notes.current :: roots
    snapshot rules sys roots used
  for i in [:4] do
    if i == 2 then
      for (id, action) in [(2, Provisional.Action.flag), (3, .approve)] do
        if id == 3 then time := {time with now := time.now + 3601}
        let some next := decideReview rules sys rules.roles.reviewer id time.now action
          | throw (IO.userError "review failed")
        sys := next
        snapshot rules sys roots used
      unless sys.reg.gate.closed == 350 && Provisional.principal sys.past == 0 do
        throw (IO.userError "unexpected retirement at approval")
    let s := sys.store
    let facts ← numbers input
    let some published := packet (← numbers input) | throw (IO.userError "invalid spend ABI")
    let raw ← numbers input
    let some c := F1.run chain raw | throw (IO.userError "statement failed")
    let some w := Wire.decode raw | throw (IO.userError "witness failed")
    checkSource cfg sys.book w.first
    if w.dummy != 1 then
      unless w.first.position != w.second.position do throw (IO.userError "duplicate input")
      checkSource cfg sys.book w.second
    let p := c.publicData
    let words := header.proofVersion :: header.proofVariant :: facts
    let v := Routing.verdict ark adapter pin p [] words
    unless s.check cfg time p v do throw (IO.userError "settlement failed")
    unless (s.notes.publish block p).2 do throw (IO.userError "note sentinel")
    let mid := (s.notes.pair block p.x.cm p.y.cm).1.current
    -- The one-leaf intermediate is not recorded by insert_two.
    let skipped := (s.notes.single block p.x.cm).1.current
    let actual ← routed ark rules sys
      ⟨1,published,time,adapter,pin,[],words,s.held,s.held - published.amount,true⟩ p
    let logical := payment sys time p w
    unless actual.notes.current == logical.store.notes.current &&
        actual.notes.count == logical.store.notes.count && actual.held == logical.store.held &&
        actual.last == logical.store.last && actual.nullifiers p.nf0 == 1 &&
        actual.nullifiers p.nf1 == 1 do throw (IO.userError "entry store mismatch")
    let next := {logical with store := actual}
    roots := next.store.notes.current :: mid :: skipped :: roots
    if p.ctx.withdrawal > 0 then
      snapshot rules {sys with store := s.transaction cfg time p v false} roots used 3
    sys := next
    used := p.nf1 :: p.nf0 :: used
    snapshot rules sys roots used
  let balance := fun who => Provisional.owned ⟨1,1789977600 + 3600⟩ who (stock sys.book)
  unless sys.pool.paid == 275 && Provisional.principal sys.past == 275 &&
      [alice,bob,carol].map balance == [200,25,25] do
    throw (IO.userError "remaining claim mismatch")

def main : IO Unit := do
  let input ← IO.getStdin
  let ark := (← numbers input).toArray
  unless ark.size == 273 do throw (IO.userError "expected Hades constants")
  for mode in [true,false] do replay input ark mode
