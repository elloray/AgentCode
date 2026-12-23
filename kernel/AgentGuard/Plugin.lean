import AgentGuard.Semantics

namespace AgentGuard

/-!
# Layer 3: Expert Lean 4 Guard Plugin Interface

Allows domain teams (finance, infrastructure, compliance) to author custom
Lean 4 rule modules with domain-specific theorems and compose them cleanly
with the official `AgentGuard.step` kernel.

Because `stepWithPlugins` only executes plugins AFTER `step` allows an action
and plugins can ONLY return `some Violation` (veto) or `none` (abstain),
ALL official single-step and multi-step trace theorems remain 100% preserved!
-/

structure GuardPlugin where
  name : String
  theoremRef : String
  check : Policy → GuardState → AgentAction → Option Violation

def evalPlugins : List GuardPlugin → Policy → GuardState → AgentAction → Option Violation
  | [], _, _, _ => none
  | p :: rest, pol, s, a =>
    match p.check pol s a with
    | some v => some v
    | none => evalPlugins rest pol s a

def stepWithPlugins (plugins : List GuardPlugin) (pol : Policy) (s : GuardState) (a : AgentAction) : Decision :=
  match step pol s a with
  | .deny v => .deny v
  | .allow nextState =>
    match evalPlugins plugins pol s a with
    | some v => .deny v
    | none => .allow nextState

/-! ## Plugin Composition Meta-Theorems (Zero `sorry`) -/

/-- Meta-Theorem P1 (Plugin Monotonic Hardening):
    No list of Lean 4 plugins can EVER turn a denied action into an allowed action. -/
theorem plugins_monotonic_hardening (plugins : List GuardPlugin)
    (pol : Policy) (s : GuardState) (a : AgentAction)
    (hdeny : (step pol s a).isAllow = false) :
    (stepWithPlugins plugins pol s a).isAllow = false := by
  unfold stepWithPlugins
  cases h : step pol s a with
  | deny v => rfl
  | allow _ =>
    rw [h] at hdeny
    cases hdeny

/-- Meta-Theorem P2 (Plugin Safety Inheritance):
    If `stepWithPlugins` allows an action, the underlying official+custom `step` allowed
    the exact same transition — so ALL official trace invariants hold automatically! -/
theorem stepWithPlugins_allow_implies_step (plugins : List GuardPlugin)
    (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : stepWithPlugins plugins pol s a = .allow s') :
    step pol s a = .allow s' := by
  unfold stepWithPlugins at h
  cases hstep : step pol s a with
  | deny v =>
    rw [hstep] at h
    cases h
  | allow nextState =>
    rw [hstep] at h
    dsimp at h
    cases hpl : evalPlugins plugins pol s a with
    | some v =>
      rw [hpl] at h
      cases h
    | none =>
      rw [hpl] at h
      cases h
      rfl

theorem evalPlugins_veto_of_mem {plugins : List GuardPlugin} {p : GuardPlugin}
    {pol : Policy} {s : GuardState} {a : AgentAction} {v : Violation}
    (hmem : p ∈ plugins)
    (hcheck : p.check pol s a = some v) :
    ∃ v', evalPlugins plugins pol s a = some v' := by
  induction plugins with
  | nil => cases hmem
  | cons q rest ih =>
    unfold evalPlugins
    cases hmem with
    | head =>
      rw [hcheck]
      exact ⟨v, rfl⟩
    | tail _ htail =>
      cases hq : q.check pol s a with
      | some vq => exact ⟨vq, rfl⟩
      | none => exact ih htail

/-- Meta-Theorem P3 (Plugin Veto Completeness):
    If ANY registered plugin vetoes `(pol, s, a)`, `stepWithPlugins` MUST deny it. -/
theorem plugin_veto_always_enforced (plugins : List GuardPlugin) (p : GuardPlugin)
    (pol : Policy) (s : GuardState) (a : AgentAction) (v : Violation)
    (hmem : p ∈ plugins)
    (hcheck : p.check pol s a = some v) :
    (stepWithPlugins plugins pol s a).isAllow = false := by
  unfold stepWithPlugins
  cases step pol s a with
  | deny _ => rfl
  | allow _ =>
    obtain ⟨v', hv'⟩ := evalPlugins_veto_of_mem hmem hcheck
    rw [hv']
    rfl

end AgentGuard
