import AgentGuard.L1.Tokens

/-! Characterizations of ordered workflows, unresolved per-key obligations
and adjacent runs of the same value in a filtered history. -/
namespace AgentGuard.L1.Spec
open AgentGuard.Protocol

theorem active_cons (give reset : Event → Bool) (e : Event) (h : List Event) :
    Active give reset (e::h) ↔ reset e = false ∧ (give e = true ∨ Active give reset h) := by
  unfold Active
  rw [recent_cons]
  cases reset e <;> simp

private theorem insert_mem (v w : Val) (pending : List Val) :
    v ∈ insertUnique w pending ↔ w = v ∨ v ∈ pending := by
  by_cases a : w ∈ pending <;> simp [insertUnique,a] <;> grind

private theorem add_trigger (v : Val) (trigger : Pattern) (b : Binding) (e : Event) (xs : List Val) :
    v ∈ (if matchesEvent trigger e then
      match e.get b.earlierField with
      | some x => insertUnique x xs
      | none => xs
    else xs) ↔ isBoundWitness trigger b v e = true ∨ v ∈ xs := by
  cases m : matchesEvent trigger e <;> cases a : e.get b.earlierField <;>
    simp [isBoundWitness,m,a,insert_mem]

private theorem clear_trigger (v : Val) (fulfill : Pattern) (b : Binding) (e : Event) (xs : List Val) :
    v ∈ (if !matchesEvent fulfill e then xs else
      match b.invalidateField with
      | none => []
      | some f => match e.get f with
        | some x => removeAll x xs
        | none => xs) ↔ isBoundInvalid (some fulfill) b v e = false ∧ v ∈ xs := by
  cases m : matchesEvent fulfill e
  · simp [isBoundInvalid,m]
  cases f : b.invalidateField with
  | none => simp [isBoundInvalid,m,f]
  | some field =>
    cases h : e.get field <;> simp [isBoundInvalid,m,f,h,removeAll] <;> grind

theorem pending_iff (v : Val) (t f : Pattern) (b : Binding) (h : List Event) :
    v ∈ specObligateBoundPending t f b h ↔
      Active (isBoundWitness t b v) (isBoundInvalid (some f) b v) h := by
  induction h with
  | nil => simp [specObligateBoundPending,Active,recent]
  | cons e h ih =>
    rw [specObligateBoundPending,stepObligateBound,active_cons]
    let xs := specObligateBoundPending t f b h
    let added := if matchesEvent t e then
        match e.get b.earlierField with
        | some x => insertUnique x xs
        | none => xs
      else xs
    exact (clear_trigger v f b e added).trans (and_congr_right fun _ =>
      (add_trigger v t b e xs).trans (or_congr_right ih))

theorem no_pending (t f : Pattern) (b : Binding) (h : List Event) :
    (specObligateBoundPending t f b h).isEmpty = true ↔
      ∀ v, ¬ Active (isBoundWitness t b v) (isBoundInvalid (some f) b v) h := by
  simp only [← pending_iff]
  cases specObligateBoundPending t f b h with
  | nil => simp
  | cons x xs =>
    constructor
    · intro bad; contradiction
    · intro bad; exact absurd (List.mem_cons_self (a := x) (l := xs)) (bad x)

abbrev currentStreak (xs : List Val) := xs.foldr (fun v p => nextStreakVal p v) (none,0)

theorem streak_head (xs : List Val) : (currentStreak xs).1 = xs.head? := by
  cases xs with
  | nil => rfl
  | cons x xs =>
    simp only [currentStreak,List.foldr_cons,nextStreakVal,List.head?_cons]
    split <;> rfl

theorem streak_length (xs : List Val) (v : Val) (same : xs.head? = some v) :
    (currentStreak xs).2 = (xs.takeWhile (· == v)).length := by
  induction xs with
  | nil => contradiction
  | cons x xs ih =>
    simp only [List.head?_cons,Option.some.injEq] at same
    subst x
    change (nextStreakVal (currentStreak xs) v).2 = _
    by_cases next : xs.head? = some v
    · simp [nextStreakVal,streak_head,next,ih next]
    · have empty : xs.takeWhile (· == v) = [] := by
        cases xs <;> simp_all
      simp [nextStreakVal,streak_head,next,empty]

end AgentGuard.L1.Spec
