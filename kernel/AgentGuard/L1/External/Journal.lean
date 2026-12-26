import AgentGuard.L1.External.DeviceStep

/-!
Physical order of a compare-and-append, for a single externally pinned
registration. Each element denotes a complete decoded durable record.
Malformed bytes, holes, aliases and unrecognized registrations give no
view. A caller never gets a continuation from reading the three logs.
-/
namespace AgentGuard.L1.Runtime.External.Journal
open AgentGuard.L1.Runtime.Owner AgentGuard.L1.Runtime.Owner.Machine

structure Copies (α : Type) where
  a : List α
  b : List α
  selected : List α
  deriving DecidableEq

variable {α : Type}

def same (xs : List α) : Copies α := ⟨xs,xs,xs⟩

def inspect [DecidableEq α] (c : Copies α) : Option (List α) :=
  if c.a = c.selected ∧ c.b = c.selected then some c.selected else none

theorem exact [DecidableEq α] {c : Copies α} {xs} :
    inspect c = some xs ↔ c = same xs := by
  cases c with
  | mk a b z =>
    simp [inspect,same]
    by_cases h : a = z ∧ b = z
    · simp [h.1,h.2]
    · simp at h
      by_cases eq : a = z
      · simp [eq,h eq]
        grind
      · simp [eq]
        grind

inductive Cut where
  | before | afterA | afterB | lostAck | complete
  deriving DecidableEq

inductive Outcome where
  | refused | unknown | applied
  deriving DecidableEq

def write (xs : List α) (x : α) : Cut → Copies α × Outcome
  | .before => (same xs,.refused)
  | .afterA => (⟨xs ++ [x],xs,xs⟩,.unknown)
  | .afterB => (⟨xs ++ [x],xs ++ [x],xs⟩,.unknown)
  | .lostAck => (same (xs ++ [x]),.unknown)
  | .complete => (same (xs ++ [x]),.applied)

def attempt [DecidableEq α] (c : Copies α) (seen : List α) (x : α) (authorized : Bool)
    (cut : Cut) : Copies α × Outcome :=
  if inspect c = some seen ∧ authorized = true then write seen x cut else (c,.refused)

theorem split_freezes [DecidableEq α] {c : Copies α} (failed : inspect c = none)
    (seen x ok cut) : attempt c seen x ok cut = (c,.refused) := by
  simp [attempt,failed]

theorem stale [DecidableEq α] {c : Copies α} {xs} (valid : inspect c = some xs)
    {seen} (bad : xs ≠ seen) (x ok cut) : attempt c seen x ok cut = (c,.refused) := by
  simp [attempt,valid,bad]

theorem interrupted [DecidableEq α] (xs : List α) (x : α) :
    inspect (write xs x .afterA).1 = none ∧ inspect (write xs x .afterB).1 = none ∧
    inspect (write xs x .lostAck).1 = some (xs ++ [x]) ∧ (write xs x .lostAck).2 = .unknown := by
  have longer : xs ++ [x] ≠ xs := by
    intro eq
    have := congrArg List.length eq
    simp at this
  simp [write,inspect,same,longer]

theorem survives [DecidableEq α] {c : Copies α} {xs} (ok : inspect c = some xs)
    {seen x auth cut ys} (now : inspect (attempt c seen x auth cut).1 = some ys) :
    ys = xs ∨ (seen = xs ∧ auth = true ∧ ys = xs ++ [x] ∧ (cut = .lostAck ∨ cut = .complete)) := by
  unfold attempt at now
  split at now
  · rename_i h
    obtain ⟨rfl,rfl⟩ := And.intro (Option.some.inj (h.1.symm.trans ok)) h.2
    cases cut <;> simp [write,inspect,same] at now ⊢ <;> grind
  · exact .inl (Option.some.inj (now.symm.trans ok))

theorem denied [DecidableEq α] {c : Copies α} {seen x a cut}
    (no : (attempt c seen x a cut).2 = .refused) :
    (attempt c seen x a cut).1 = c := by
  unfold attempt at no ⊢
  split
  · rename_i h
    rw [ite_eq_left h] at no
    cases cut <;> simp [write] at no ⊢
    exact (exact.mp h.1).symm
  · rfl

theorem confirmed [DecidableEq α] {c : Copies α} {seen x a cut}
    (ok : (attempt c seen x a cut).2 = .applied) :
    a = true ∧ c = same seen ∧ cut = .complete ∧
      (attempt c seen x a cut).1 = same (seen ++ [x]) := by
  unfold attempt at ok ⊢
  split
  · rename_i h
    rw [ite_eq_left h] at ok
    cases cut <;> simp [write] at ok ⊢
    exact ⟨h.2,exact.mp h.1⟩
  · simp_all

theorem one_survivor [DecidableEq α] {c : Copies α} {xs ys}
    (fixed : c.a = xs ∨ c.b = xs ∨ c.selected = xs)
    (restored : inspect c = some ys) : ys = xs := by
  rw [exact.mp restored] at fixed
  simpa [same] using fixed

/-- All three rolled back together are indistinguishable from an earlier
valid run unless a retained lower bound or separate witness survives. -/
theorem whole_restore [DecidableEq α] (xs : List α) (x : α) :
    inspect (same xs) = some xs ∧ inspect (same (xs ++ [x])) = some (xs ++ [x]) ∧
    ¬ (xs ++ [x]).length ≤ xs.length := by
  simp [inspect,same]

theorem no_second [DecidableEq α] {c : Copies α} {seen x a cut}
    (ok : (attempt c seen x a cut).2 = .applied) (y b stop) :
    let d := (attempt c seen x a cut).1
    attempt d seen y b stop = (d,.refused) := by
  obtain ⟨_,_,_,done⟩ := confirmed ok
  simp only [done]
  apply stale (exact.mpr rfl)
  intro eq
  have := congrArg List.length eq
  simp at this

end AgentGuard.L1.Runtime.External.Journal
