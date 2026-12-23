import AgentGuard.Plugin

namespace AgentGuard

/-!
# Zero-Opinion Verified Microkernel (`Microkernel.lean`)

This module contains **ZERO hardcoded domain rules or business axioms**.
It defines ONLY:
1. `PluginSlice`: disjoint, isolated state owned exclusively by a single atomic guard plugin.
2. `AtomicGuard`: an independent, self-contained law-carrying guard module.
3. `microStep` / `microHostEvent`: pure conjunctive (all-must-allow) slot composition.
4. **Master Composition Meta-Theorems (Zero `sorry`)**:
   - `microStep_veto_enforced`: ANY single plugin's veto blocks the composed microkernel.
   - `microStep_projects_slot`: EVERY allowed step advances each plugin strictly by its own `stepSlice` (zero cross-plugin interference).
   - `microTrace_projects_to_slot`: **Master Multi-Step Trace Lifting Theorem** — ANY finite execution trace `MicroTrace` over ANY combination of plugins `[P₁, ..., Pₖ]` projects cleanly to `GuardTrace Pᵢ` for every active slot `i`, lifting EVERY plugin's standalone multi-step safety theorem automatically with zero re-proving!
   - `composedTrace_lifts_slot_trace`: Lifting extends seamlessly when Layer-2 declarative `rules:` and Layer-3 `GuardPlugin`s run as read-only vetoes on top of `microStep`.
-/

/-- Isolated per-plugin state slice. Each active plugin slot owns ONLY its own slice
    and cannot read or overwrite any other plugin's slice. -/
inductive PluginSlice where
  | stateless
  | stepCounter (count : Nat)
  | taint (tainted : Bool) (sources : List CanonPath)
  | readHistory (readPaths : List CanonPath)
  | testGate (testsPassed : Bool)
  | approvals (tokens : List String)
  | phase (current : WorkflowPhase)
  | scopeLock (scopes : List CanonPath)
  | blastRadius (modified : List CanonPath) (extraCap : Nat)
  | writeLoop (lastPath : Option CanonPath) (streak : Nat)
  | actionQuotas (counts : List (String × Nat))
  | prerequisites (milestones : List String)
  deriving Repr, BEq

/-- Self-contained, zero-dependency atomic guard plugin carrying its own isolated state slice,
    transition function, trusted host-event handler, and catalog metadata. -/
structure AtomicGuard where
  id : String
  category : String
  summary : String
  theorems : List String
  initSlice : PluginSlice
  stepSlice : PluginSlice → AgentAction → Except Violation PluginSlice
  onHostSlice : PluginSlice → HostEvent → PluginSlice

/-- Runtime slot binding an active atomic plugin to its private state slice. -/
abbrev GuardSlot := AtomicGuard × PluginSlice

/-- Single-plugin multi-step execution trace over its private state slice. -/
inductive GuardTrace (g : AtomicGuard) : PluginSlice → List AgentAction → PluginSlice → Prop where
  | nil (sl : PluginSlice) : GuardTrace g sl [] sl
  | cons {sl sl' sl'' : PluginSlice} {a : AgentAction} {rest : List AgentAction} :
      g.stepSlice sl a = .ok sl' →
      GuardTrace g sl' rest sl'' →
      GuardTrace g sl (a :: rest) sl''

/-- Pure Zero-Opinion Microkernel step:
    evaluates every active plugin slot independently on its own slice.
    Atomic all-or-nothing: if ANY slot returns `.error v`, the entire step fails
    and NO slot state is mutated. -/
def microStep : List GuardSlot → AgentAction → Except Violation (List GuardSlot)
  | [], _ => .ok []
  | (g, sl) :: rest, a =>
    match g.stepSlice sl a with
    | .error v => .error v
    | .ok sl' =>
      match microStep rest a with
      | .error v => .error v
      | .ok rest' => .ok ((g, sl') :: rest')

/-- Broadcasts a trusted `HostEvent` to each plugin slot's own isolated handler. -/
def microHostEvent (slots : List GuardSlot) (ev : HostEvent) : List GuardSlot :=
  slots.map fun (g, sl) => (g, g.onHostSlice sl ev)

/-- Multi-step execution trace of the zero-opinion microkernel over ANY list of plugins. -/
inductive MicroTrace : List GuardSlot → List AgentAction → List GuardSlot → Prop where
  | nil (slots : List GuardSlot) : MicroTrace slots [] slots
  | cons {s s' s'' : List GuardSlot} {a : AgentAction} {rest : List AgentAction} :
      microStep s a = .ok s' →
      MicroTrace s' rest s'' →
      MicroTrace s (a :: rest) s''

/-! ## Master Microkernel Meta-Theorems (Zero `sorry`) -/

/-- Helper: `microStep` always preserves the number of active plugin slots. -/
theorem microStep_length (slots slots' : List GuardSlot) (a : AgentAction)
    (h : microStep slots a = .ok slots') :
    slots'.length = slots.length := by
  induction slots generalizing slots' with
  | nil =>
    cases h
    rfl
  | cons head rest ih =>
    rcases head with ⟨g, sl⟩
    unfold microStep at h
    cases hg : g.stepSlice sl a with
    | error v =>
      rw [hg] at h
      cases h
    | ok sl' =>
      rw [hg] at h
      cases hr : microStep rest a with
      | error v =>
        rw [hr] at h
        cases h
      | ok rest' =>
        rw [hr] at h
        cases h
        simp [ih rest' hr]

/-- Microkernel Meta-Theorem K1 (Veto Completeness):
    If ANY active plugin slot `(g, sl)` rejects action `a`, the entire composed
    microkernel is mathematically guaranteed to reject `a`. -/
theorem microStep_veto_enforced (slots : List GuardSlot)
    (g : AtomicGuard) (sl : PluginSlice) (a : AgentAction)
    (hmem : (g, sl) ∈ slots)
    (hdeny : (g.stepSlice sl a).isOk = false) :
    (microStep slots a).isOk = false := by
  induction slots with
  | nil => cases hmem
  | cons head rest ih =>
    rcases head with ⟨q, qsl⟩
    unfold microStep
    cases hmem with
    | head =>
      cases hq : g.stepSlice sl a with
      | error _ => rfl
      | ok _ =>
        rw [hq] at hdeny
        cases hdeny
    | tail _ htail =>
      cases hq : q.stepSlice qsl a with
      | error _ => rfl
      | ok qsl' =>
        have hrest := ih htail
        cases hr : microStep rest a with
        | error _ => rfl
        | ok _ =>
          rw [hr] at hrest
          cases hrest

/-- Microkernel Meta-Theorem K2 (Disjoint Slot Projection / Zero Cross-Plugin Interference):
    Whenever `microStep` succeeds, EVERY slot `i` retains its exact plugin `g` and
    advances strictly according to its own isolated `g.stepSlice`. -/
theorem microStep_projects_slot (slots slots' : List GuardSlot) (a : AgentAction)
    (i : Nat) (hi : i < slots.length)
    (h : microStep slots a = .ok slots') :
    ∃ hi' : i < slots'.length,
      (slots'[i]'hi').1 = (slots[i]'hi).1 ∧
      (slots[i]'hi).1.stepSlice (slots[i]'hi).2 a = .ok (slots'[i]'hi').2 := by
  induction slots generalizing slots' i with
  | nil => cases hi
  | cons head rest ih =>
    rcases head with ⟨g, sl⟩
    unfold microStep at h
    cases hg : g.stepSlice sl a with
    | error _ =>
      rw [hg] at h
      cases h
    | ok sl' =>
      rw [hg] at h
      cases hr : microStep rest a with
      | error _ =>
        rw [hr] at h
        cases h
      | ok rest' =>
        rw [hr] at h
        cases h
        cases i with
        | zero =>
          exact ⟨Nat.zero_lt_succ _, rfl, hg⟩
        | succ j =>
          have hj : j < rest.length := Nat.lt_of_succ_lt_succ hi
          obtain ⟨hj', hgid, hstep⟩ := ih rest' j hj hr
          exact ⟨Nat.succ_lt_succ hj', hgid, hstep⟩

/-- Microkernel Crown-Jewel Theorem K3 (Master Multi-Step Trace Lifting):
    For ANY combination of plugins `[P₁, ..., Pₖ]`, ANY slot `i`, and ANY finite
    execution trace `trace` allowed by `microStep`, slot `i` executes a valid
    standalone `GuardTrace` of `Pᵢ`!

    Consequence: Every plugin proves its multi-step safety theorem ONCE in isolation,
    and it AUTOMATICALLY holds in ANY composed system containing that plugin! -/
theorem microTrace_projects_to_slot
    (slots₀ slotsₙ : List GuardSlot) (trace : List AgentAction)
    (i : Nat) (hi : i < slots₀.length)
    (htrace : MicroTrace slots₀ trace slotsₙ) :
    ∃ hiₙ : i < slotsₙ.length,
      (slotsₙ[i]'hiₙ).1 = (slots₀[i]'hi).1 ∧
      GuardTrace (slots₀[i]'hi).1 (slots₀[i]'hi).2 trace (slotsₙ[i]'hiₙ).2 := by
  induction htrace with
  | nil s =>
    exact ⟨hi, rfl, .nil (s[i]'hi).2⟩
  | @cons s s' s'' a rest hstep _ ih =>
    obtain ⟨hi', hgid', hslotStep⟩ := microStep_projects_slot s s' a i hi hstep
    obtain ⟨hiₙ, hgidₙ, hrestTrace⟩ := ih hi'
    refine ⟨hiₙ, hgidₙ.trans hgid', ?_⟩
    rw [hgid'] at hrestTrace
    exact .cons hslotStep hrestTrace

/-!
## Full Composed Runtime: Microkernel Slots + Read-Only Declarative `rules:` + Layer-3 Plugins

Declarative `CustomRule`s and Layer-3 `GuardPlugin`s observe a read-only `GuardState` snapshot
projected from active plugin slices, and can ONLY veto or consume tokens from the separate
`extraApprovals` pool — they can NEVER mutate any atomic plugin's isolated `PluginSlice`!
-/

/-- Pure read-only `GuardState` snapshot projected from active plugin slices + extra approvals. -/
def snapshotFromSlices (slots : List GuardSlot) (extraApprovals : List String) : GuardState :=
  slots.foldl (fun acc (_, sl) =>
    match sl with
    | .stateless => acc
    | .stepCounter n => { acc with stepCount := n }
    | .taint t srcs => { acc with secretTainted := t, taintSources := srcs }
    | .readHistory rps => { acc with readPaths := rps }
    | .testGate tp => { acc with testsPassed := tp }
    | .approvals toks => { acc with approvals := acc.approvals ++ toks }
    | .phase ph => { acc with phase := ph }
    | .scopeLock scs => { acc with lockedScopes := scs }
    | .blastRadius mods _ => { acc with modifiedFiles := mods }
    | .writeLoop last streak =>
      { acc with lastWrittenPath := last, consecutiveSameFileWrites := streak }
    | .actionQuotas cts => { acc with actionQuotaCounts := cts }
    | .prerequisites ms => { acc with milestones := ms }
  ) { approvals := extraApprovals }

/-- Full runtime state of the composable microkernel daemon. -/
structure MicroRuntimeState where
  slots : List GuardSlot
  extraApprovals : List String := []

/-- Read-only custom rule veto pass operating exclusively on `extraApprovals`. -/
def evalCustomRulesReadOnly : List CustomRule → GuardState → AgentAction → List String → Except Violation (List String)
  | [], _, _, curApprovals => .ok curApprovals
  | r :: rest, snap, a, curApprovals =>
    if matchesRule r.condition snap a then
      match r.effect with
      | .deny =>
        .error {
          code := "customRuleDenied"
          theoremName := "custom_deny_rule_enforced"
          message := s!"[rule:{r.id}] {r.message}"
          repairHint := r.hint
        }
      | .requireApproval =>
        let tag := customApprovalTag r.id
        if !curApprovals.contains tag then
          .error {
            code := "customApprovalRequired"
            theoremName := "custom_approval_rule_enforced"
            message := s!"[rule:{r.id}] {r.message}"
            neededApproval := some tag
            repairHint := r.hint
          }
        else
          evalCustomRulesReadOnly rest snap a (consumeOne tag curApprovals)
    else
      evalCustomRulesReadOnly rest snap a curApprovals

/-- Full Composed Microkernel Step:
    1. Evaluates all active atomic plugin slots (`microStep`).
    2. Evaluates Layer-2 declarative `rules:` (read-only over pre-step snapshot; consumes only `extraApprovals`).
    3. Evaluates Layer-3 compiled `GuardPlugin`s (read-only veto over pre-step snapshot). -/
def composedStep (pol : Policy) (layer3 : List GuardPlugin)
    (rt : MicroRuntimeState) (a : AgentAction) : Except Violation MicroRuntimeState :=
  let snap := snapshotFromSlices rt.slots rt.extraApprovals
  match microStep rt.slots a with
  | .error v => .error v
  | .ok nextSlots =>
    match evalCustomRulesReadOnly pol.customRules snap a rt.extraApprovals with
    | .error v => .error v
    | .ok nextExtraApprovals =>
      match evalPlugins layer3 pol snap a with
      | some v => .error v
      | none => .ok { slots := nextSlots, extraApprovals := nextExtraApprovals }

def isReservedSlotTag (tag : String) : Bool :=
  tag.startsWith "fs:delete:" ||
  tag.startsWith "git:force-push:" ||
  tag.startsWith "sql:destructive:" ||
  tag.startsWith "mcp:privileged:"

def composedHostEvent (rt : MicroRuntimeState) (ev : HostEvent) : MicroRuntimeState :=
  let nextSlots := microHostEvent rt.slots ev
  let nextExtra := match ev with
    | .grantApproval tag =>
      if isReservedSlotTag tag then rt.extraApprovals else tag :: rt.extraApprovals
    | _ => rt.extraApprovals
  { slots := nextSlots, extraApprovals := nextExtra }

/-- Multi-step execution trace of the full composed microkernel runtime. -/
inductive ComposedTrace (pol : Policy) (layer3 : List GuardPlugin) :
    MicroRuntimeState → List AgentAction → MicroRuntimeState → Prop where
  | nil (rt : MicroRuntimeState) : ComposedTrace pol layer3 rt [] rt
  | cons {rt rt' rt'' : MicroRuntimeState} {a : AgentAction} {rest : List AgentAction} :
      composedStep pol layer3 rt a = .ok rt' →
      ComposedTrace pol layer3 rt' rest rt'' →
      ComposedTrace pol layer3 rt (a :: rest) rt''

/-- Microkernel Meta-Theorem K4 (Full Composed Soundness):
    Any allowed `composedStep` implies the exact underlying `microStep` succeeded on `slots`. -/
theorem composedStep_implies_microStep (pol : Policy) (layer3 : List GuardPlugin)
    (rt rt' : MicroRuntimeState) (a : AgentAction)
    (h : composedStep pol layer3 rt a = .ok rt') :
    microStep rt.slots a = .ok rt'.slots := by
  unfold composedStep at h
  dsimp at h
  cases hm : microStep rt.slots a with
  | error _ =>
    rw [hm] at h
    cases h
  | ok nextSlots =>
    rw [hm] at h
    cases hc : evalCustomRulesReadOnly pol.customRules (snapshotFromSlices rt.slots rt.extraApprovals) a rt.extraApprovals with
    | error _ =>
      rw [hc] at h
      cases h
    | ok nextApp =>
      rw [hc] at h
      cases hp : evalPlugins layer3 pol (snapshotFromSlices rt.slots rt.extraApprovals) a with
      | some _ =>
        rw [hp] at h
        cases h
      | none =>
        rw [hp] at h
        cases h
        rfl

theorem composedTrace_to_microTrace {pol : Policy} {layer3 : List GuardPlugin}
    {rt₀ rtₙ : MicroRuntimeState} {trace : List AgentAction}
    (htrace : ComposedTrace pol layer3 rt₀ trace rtₙ) :
    MicroTrace rt₀.slots trace rtₙ.slots := by
  induction htrace with
  | nil rt => exact .nil rt.slots
  | cons hstep _ ih => exact .cons (composedStep_implies_microStep pol layer3 _ _ _ hstep) ih

/-- Microkernel Meta-Theorem K5 (End-to-End Multi-Step Lifting):
    For ANY full `ComposedTrace` (microkernel slots + declarative rules + Layer-3 plugins),
    EVERY active atomic plugin slot `i` satisfies its standalone multi-step `GuardTrace`! -/
theorem composedTrace_lifts_slot_trace (pol : Policy) (layer3 : List GuardPlugin)
    (rt₀ rtₙ : MicroRuntimeState) (trace : List AgentAction)
    (i : Nat) (hi : i < rt₀.slots.length)
    (htrace : ComposedTrace pol layer3 rt₀ trace rtₙ) :
    ∃ hiₙ : i < rtₙ.slots.length,
      (rtₙ.slots[i]'hiₙ).1 = (rt₀.slots[i]'hi).1 ∧
      GuardTrace (rt₀.slots[i]'hi).1 (rt₀.slots[i]'hi).2 trace (rtₙ.slots[i]'hiₙ).2 :=
  microTrace_projects_to_slot rt₀.slots rtₙ.slots trace i hi (composedTrace_to_microTrace htrace)

private theorem evalCustomRulesReadOnly_deny_enforced
    (rules : List CustomRule) (r : CustomRule)
    (snap : GuardState) (a : AgentAction) (approvals : List String)
    (hmem : r ∈ rules)
    (heff : r.effect = .deny)
    (hmatch : matchesRule r.condition snap a = true) :
    (evalCustomRulesReadOnly rules snap a approvals).isOk = false := by
  induction rules generalizing approvals with
  | nil => cases hmem
  | cons q rest ih =>
    unfold evalCustomRulesReadOnly
    cases hmem with
    | head =>
      simp [hmatch, heff, Except.isOk, Except.toBool]
    | tail _ htail =>
      split
      · cases q.effect with
        | deny => rfl
        | requireApproval =>
          dsimp
          split
          · rfl
          · exact ih _ htail
      · exact ih approvals htail

/-- Microkernel Meta-Theorem K6 (Layer-2 Custom Deny Completeness on Executed `composedStep`):
    Any matching custom `deny` rule in `pol.customRules` unconditionally blocks `composedStep`. -/
theorem composedStep_custom_deny_enforced (pol : Policy) (layer3 : List GuardPlugin)
    (rt : MicroRuntimeState) (a : AgentAction) (r : CustomRule)
    (hmem : r ∈ pol.customRules)
    (heff : r.effect = .deny)
    (hmatch : matchesRule r.condition (snapshotFromSlices rt.slots rt.extraApprovals) a = true) :
    (composedStep pol layer3 rt a).isOk = false := by
  unfold composedStep
  dsimp
  cases microStep rt.slots a with
  | error _ => rfl
  | ok _ =>
    have hdeny := evalCustomRulesReadOnly_deny_enforced pol.customRules r
      (snapshotFromSlices rt.slots rt.extraApprovals) a rt.extraApprovals hmem heff hmatch
    cases hc : evalCustomRulesReadOnly pol.customRules (snapshotFromSlices rt.slots rt.extraApprovals) a rt.extraApprovals with
    | error _ => rfl
    | ok _ => rw [hc] at hdeny; cases hdeny

/-- Microkernel Meta-Theorem K7 (Layer-3 Plugin Veto Completeness on Executed `composedStep`):
    If ANY registered Layer-3 `GuardPlugin` vetoes the pre-step snapshot, `composedStep` denies `a`. -/
theorem composedStep_plugin_veto_enforced (pol : Policy) (layer3 : List GuardPlugin)
    (p : GuardPlugin) (rt : MicroRuntimeState) (a : AgentAction) (v : Violation)
    (hmem : p ∈ layer3)
    (hcheck : p.check pol (snapshotFromSlices rt.slots rt.extraApprovals) a = some v) :
    (composedStep pol layer3 rt a).isOk = false := by
  unfold composedStep
  dsimp
  cases microStep rt.slots a with
  | error _ => rfl
  | ok _ =>
    cases evalCustomRulesReadOnly pol.customRules (snapshotFromSlices rt.slots rt.extraApprovals) a rt.extraApprovals with
    | error _ => rfl
    | ok _ =>
      obtain ⟨v', hv'⟩ := evalPlugins_veto_of_mem hmem hcheck
      rw [hv']
      rfl

end AgentGuard
