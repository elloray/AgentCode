import AgentGuard.L1.Runtime.Service

/-! Compare the externally approved release to the observations of the
loader and live processes. The truth of observations, the binding of
digests to bytes, and the platform itself remain deployment assumptions. -/
namespace AgentGuard.L1.Runtime.Installation

def policy := "7fe8de6c58238bef5c704278147a9850d9453a836168ea563f8d3d6339531b7a"

structure Inventory where
  build : String
  kernel : String
  supervisor : String
  worker : String
  policy : String
  program : String
  proofs : String
  git : String
  curl : String
  python : String
  suite : String
  platform : String
  deriving DecidableEq, Repr

def Inventory.digests (i : Inventory) :=
  [i.build,i.kernel,i.supervisor,i.worker,i.policy,i.program,i.proofs,i.git,i.curl,i.python,i.suite]

def WellFormed (i : Inventory) : Prop :=
  i.policy = policy ∧ i.platform ≠ "" ∧ ∀ x ∈ i.digests,
    x.length = 64 ∧ ∀ c ∈ x.toList, c.isDigit = true ∨ ('a' ≤ c ∧ c ≤ 'f')

instance (i) : Decidable (WellFormed i) := by
  unfold WellFormed
  infer_instance

structure Evidence where
  approved : Inventory
  measured : Inventory

def accept (e : Evidence) := decide (e.measured = e.approved ∧ WellFormed e.approved)

theorem exact_installation (e) : accept e = true ↔
    e.measured = e.approved ∧ WellFormed e.approved := by simp [accept]

theorem canonical_measurements {e : Evidence} (ok : accept e = true)
    {x : String} (reported : x ∈ e.measured.digests) :
    x.length = 64 ∧ ∀ c ∈ x.toList, c.isDigit = true ∨ ('a' ≤ c ∧ c ≤ 'f') := by
  obtain ⟨eq,_,_,all⟩ := (exact_installation _).mp ok
  rw [eq] at reported
  exact all x reported

theorem changed_artifact {e} (select : Inventory → String)
    (changed : select e.measured ≠ select e.approved) : accept e = false := by
  cases h : accept e with
  | false => rfl
  | true => exact (changed (congrArg select ((exact_installation _).mp h).1)).elim

def install (b r seen e) := if accept e then startup b r seen else none

theorem accepted {b r seen e s} (ok : install b r seen e = some s) :
    e.measured = e.approved ∧ WellFormed e.approved ∧ startup b r seen = some s := by
  simp only [install,Option.ite_none_right_eq_some] at ok
  have pins := (exact_installation _).mp ok.1
  exact ⟨pins.1,pins.2,ok.2⟩

end AgentGuard.L1.Runtime.Installation
