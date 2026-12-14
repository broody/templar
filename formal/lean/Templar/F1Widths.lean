import Templar.F1Entry

/-! Bound the amounts used by the checked Cairo additions. The exact rolling
    caps alone would not suffice because Cairo scans whole overlapping buckets. -/
namespace Templar.F1.Cairo
open Spigot Lifetime

private def total (w : Window) (xs : List Spigot.Entry) (ks : List Nat) :=
  (ks.map fun k => (xs.map fun a => if epoch w a.time = k then a.amount else 0).sum).sum

private theorem additional (w xs a ks) (nd : ks.Nodup) :
    total w (a :: xs) ks = total w xs ks +
      if epoch w a.time ∈ ks then a.amount else 0 := by
  induction ks with
  | nil => simp [total]
  | cons k ks ih =>
    obtain ⟨fresh,rest⟩ := List.nodup_cons.mp nd
    have eq := ih rest
    simp only [total, List.map_cons, List.sum_cons, List.mem_cons] at eq ⊢
    by_cases hit : epoch w a.time = k
    · simp [hit, fresh] at eq ⊢
      omega
    · simp only [hit, false_or, ↓reduceIte] at eq ⊢
      omega

private theorem volume_cons (w : Window) (a : Spigot.Entry) (xs : List Spigot.Entry)
    (ord : Ordered (a :: xs)) {t} (past : a.time ≤ t) :
    volume w (a :: xs) t = volume w xs t +
      if epoch w a.time ∈ epochs w t then a.amount else 0 := by
  have eq (ys) (ord : Ordered ys) (before : ∀ b ∈ ys, b.time ≤ t) :
      volume w ys t = total w ys (epochs w t) :=
    congrArg List.sum (List.map_congr_left (fun k hk => ring_exact w ys t k ord before hk))
  have rest (b) (hb : b ∈ xs) := Nat.le_trans (ord.1 b hb) past
  rw [eq _ ord (by simp [past]; exact rest), eq _ ord.2 rest]
  exact additional w xs a _ (List.nodup_range' 1)

private theorem active {w k t} : k ∈ epochs w t ↔
    k ≤ epoch w t ∧ epoch w t < k + slots w := by
  simp only [epochs, List.mem_range', Nat.one_mul]
  constructor
  · rintro ⟨i, hi, hk⟩; omega
  · intro; exact ⟨k - (epoch w t + 1 - slots w), by omega, by omega⟩

private theorem empty_volume (w t) : volume w [] t = 0 := by
  unfold volume
  induction epochs w t with
  | nil => rfl
  | cons k ks ih => simp only [List.map_cons, List.sum_cons, ih]; cases k <;> rfl

private theorem decreases (w : Window) (xs : List Spigot.Entry) (ord : Ordered xs)
    {t u} (past : ∀ b ∈ xs, b.time ≤ t) (later : t ≤ u) :
    volume w xs u ≤ volume w xs t := by
  induction xs with
  | nil => simp [empty_volume]
  | cons a xs ih =>
    have before := past a (by simp)
    rw [volume_cons w a xs ord (Nat.le_trans before later), volume_cons w a xs ord before]
    apply Nat.add_le_add (ih ord.2 (fun b hb => past b (by simp [hb])))
    have h1 : epoch w a.time ≤ epoch w t := Nat.div_le_div_right before
    have h2 : epoch w t ≤ epoch w u := Nat.div_le_div_right later
    simp only [active]
    split <;> split <;> omega

theorem metered_cap {p g} (v : Valid p g) (w : Window) (t : Nat) (later : g.last ≤ t) :
    volume w g.history t ≤ p.hard w := by
  induction v with
  | empty => simp [empty_volume]
  | close _ _ late ih => exact ih (Nat.le_trans late.1 later)
  | @fund g a m prev clock fresh pos ok _ =>
    have past (b) (hb : b ∈ g.history) := Nat.le_trans (last_time prev b hb) clock
    have old := decreases w g.history (ordering prev) past later
    have bound : volume w g.history a.time + a.amount ≤ p.hard w := by
      simp only [allow, Bool.and_eq_true, decide_eq_true_eq] at ok
      cases w
      · exact ok.1.1.1.2
      · exact ok.1.1.2
    rw [show (Spigot.charge p g a).history = a :: g.history from rfl,
      volume_cons w a _ ⟨past,ordering prev⟩ later]
    split <;> omega


private theorem distinct (f : Nat → Nat) (xs : List Spigot.Entry)
    (fresh : (xs.map Spigot.Entry.serial).Nodup)
    (one : ∀ a ∈ xs, ∀ b ∈ xs, f a.serial = f b.serial → a = b) :
    (xs.map (fun x => f x.serial)).Nodup := by
  induction xs with
  | nil => simp
  | cons a xs ih =>
    simp only [List.map_cons, List.nodup_cons] at fresh ⊢
    refine ⟨?_,ih fresh.2 (fun b hb c hc => one b (by simp [hb]) c (by simp [hc]))⟩
    intro hit
    obtain ⟨b,hb,eq⟩ := List.mem_map.mp hit
    have same := one b (by simp [hb]) a (by simp) eq
    exact fresh.1 (List.mem_map.mpr ⟨b,hb,by rw [same]⟩)

private theorem paid_in {p g} (v : Valid p g) (bound : p.outstanding < 2^128) :
    Spigot.principal g.history ≤ g.history.length * 2^128 := by
  induction v with
  | empty => exact Nat.le_refl _
  | close _ _ _ ih => exact ih
  | @fund g a m _ _ _ _ ok ih =>
    simp only [allow, Bool.and_eq_true, decide_eq_true_eq] at ok
    have limit : g.unresolved + a.amount ≤ p.outstanding := ok.1.2
    simp only [Spigot.charge, Spigot.principal, List.map_cons, List.sum_cons, List.length_cons] at ih ⊢
    omega

variable {c : Rules} {s : Lifetime.System}

theorem reserve_bound (h : Lifetime.Reachable c s) (bound : c.policy.outstanding < 2^128) :
    s.store.held + s.pool.paid ≤ 2^160 := by
  have inv := reachable h
  have tr := inv.tracks
  have unique := distinct s.reg.origin s.reg.gate.history (serials tr.valid).1 tr.unique
  have len : s.reg.gate.history.length ≤ s.pool.tree.notes.length := by
    have incl : (s.reg.gate.history.map fun x => s.reg.origin x.serial) ⊆
        List.range s.pool.tree.notes.length := by
      intro i hi
      obtain ⟨a,ha,rfl⟩ := List.mem_map.mp hi
      exact List.mem_range.mpr (tr.below a ha)
    simpa using unique.length_le_of_subset incl
  obtain ⟨held,funded,_⟩ := conservation h
  rw [← held, funded]
  have total := paid_in tr.valid bound
  have room := inv.room
  omega

private theorem current_le (w xs t) :
    Spigot.read w (replay w xs) (epoch w t) ≤ volume w xs t := by
  have mem : epoch w t ∈ epochs w t := by
    rw [active]
    cases w <;> simp [slots]
  obtain ⟨l,r,eq⟩ := List.append_of_mem mem
  simp only [volume, eq, List.map_append, List.map_cons, List.sum_append, List.sum_cons]
  omega

theorem scan_bound (h : Lifetime.Reachable c s) (w now)
    (later : s.store.last ≤ now) (hard : c.policy.hard w < 2^128) :
    scan w ((project c s).rings w) now < 2^128 := by
  have inv := reachable h
  rw [inv.store.clock] at later
  change scan w (replay w s.reg.gate.history) now < _
  rw [scan_eq]
  exact Nat.lt_of_le_of_lt (metered_cap inv.tracks.valid w now
    (Nat.le_trans inv.tracks.time later)) hard

theorem additions {caller token r t z}
    (h : Lifetime.Reachable c s)
    (ok : admit c s caller token r t = some z)
    (hard : ∀ w, c.policy.hard w < 2^128) (bound : c.policy.outstanding < 2^128) :
    s.store.held + r.amount < 2^256 ∧ s.reg.gate.unresolved + r.amount < 2^128 ∧
    ∀ w, volume w s.reg.gate.history t.now + r.amount < 2^128 ∧
      Spigot.read w (replay w s.reg.gate.history) (epoch w t.now) + r.amount < 2^128 := by
  obtain ⟨q,_,_,_,_,grant,_⟩ := admit_iff.mp ok
  have cap := (Admission.capacity_eq ..).mp grant.capacityOK
  simp only [allow, Bool.and_eq_true, decide_eq_true_eq] at cap
  simp only [Admission.entry] at cap
  have unresolved := Nat.lt_of_le_of_lt cap.1.2 bound
  have held := reserve_bound h bound
  refine ⟨by omega, unresolved, fun w => ?_⟩
  have flow : volume w s.reg.gate.history t.now + r.amount < 2^128 := by
    apply Nat.lt_of_le_of_lt _ (hard w)
    cases w
    · exact cap.1.1.1.2
    · exact cap.1.1.2
  exact ⟨flow,Nat.lt_of_le_of_lt (Nat.add_le_add_right (current_le ..) _) flow⟩

end Templar.F1.Cairo
