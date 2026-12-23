import AgentGuard.Semantics
import AgentGuard.Presets

namespace AgentGuard

/-!
# Machine-Checked Runtime Safety & Long-Horizon Temporal Theorems (Zero `sorry`)

Covers all layers & long-horizon invariants:
1. Official core invariants (`baseStep` / `baseStepAction`) lifted automatically to combined `step`
   with arbitrary user `pol.customRules` via **Deny-Override Monotonic Hardening**.
2. Layer-2 custom rule enforcement (`custom_deny_rule_enforced`, `custom_approval_rule_enforced`).
3. Layer-1 official preset guarantees (`coding/strict`, `db/readonly`, `ops/high-assurance`).
4. **Long-Horizon Multi-Step `ValidTrace` Theorems**:
   - `trace_no_exfiltration_after_secret_read` (permanent taint isolation)
   - `trace_write_blocks_protected_push_until_host_test` (test invalidation)
   - `trace_no_blind_write` (read-before-write precedence)
   - `trace_budget_never_exceeded` (step budget bound)
   - `trace_explore_phase_immutable` (explore phase forbids all mutations)
   - `trace_locked_scope_never_escaped` (locked task scope never escaped over N steps)
   - `trace_blast_radius_bounded` (distinct modified files bounded over N steps)
   - `trace_write_loop_bounded` (consecutive same-file rewrite streak bounded over N steps)
-/

/-- Helper: consuming an approval token can never introduce new tokens. -/
theorem mem_consumeOne_imp_mem (tag x : String) :
    ∀ (xs : List String), x ∈ consumeOne tag xs → x ∈ xs
  | [], h => nomatch h
  | y :: ys, h => by
    unfold consumeOne at h
    split at h
    · exact List.mem_cons_of_mem y h
    · cases h with
      | head => exact List.mem_cons_self
      | tail _ htail => exact List.mem_cons_of_mem y (mem_consumeOne_imp_mem tag x ys htail)

/-- Structural invariant linking final state after `evalCustomRules` to `baseStep` output. -/
structure CustomRulePreservation (finalState baseState : GuardState) : Prop where
  secretTainted : finalState.secretTainted = baseState.secretTainted
  testsPassed : finalState.testsPassed = baseState.testsPassed
  readPaths : finalState.readPaths = baseState.readPaths
  stepCount : finalState.stepCount = baseState.stepCount
  phase : finalState.phase = baseState.phase
  lockedScopes : finalState.lockedScopes = baseState.lockedScopes
  modifiedFiles : finalState.modifiedFiles = baseState.modifiedFiles
  lastWrittenPath : finalState.lastWrittenPath = baseState.lastWrittenPath
  consecutiveSameFileWrites : finalState.consecutiveSameFileWrites = baseState.consecutiveSameFileWrites
  approvalsSub : ∀ tag, tag ∈ finalState.approvals → tag ∈ baseState.approvals

/-! ## Layer-2 Meta-Theorems: Custom Rule Monotonic Hardening (Deny-Override) -/

theorem evalCustomRules_preserves_invariants
    (rules : List CustomRule) (origState curNext finalState : GuardState) (a : AgentAction)
    (h : evalCustomRules rules origState a curNext = .allow finalState) :
    CustomRulePreservation finalState curNext := by
  induction rules generalizing curNext with
  | nil =>
    cases h
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, fun _ hm => hm⟩
  | cons r rest ih =>
    unfold evalCustomRules at h
    split at h
    · cases hEff : r.effect with
      | deny =>
        rw [hEff] at h
        cases h
      | requireApproval =>
        rw [hEff] at h
        dsimp at h
        split at h
        · cases h
        · have hp := ih _ h
          exact {
            secretTainted := hp.secretTainted
            testsPassed := hp.testsPassed
            readPaths := hp.readPaths
            stepCount := hp.stepCount
            phase := hp.phase
            lockedScopes := hp.lockedScopes
            modifiedFiles := hp.modifiedFiles
            lastWrittenPath := hp.lastWrittenPath
            consecutiveSameFileWrites := hp.consecutiveSameFileWrites
            approvalsSub := fun tag hmem => mem_consumeOne_imp_mem _ tag _ (hp.approvalsSub tag hmem)
          }
    · exact ih curNext h

/-- Meta-Theorem M1 (Deny-Override / Monotonic Hardening):
    Adding arbitrary user custom rules can NEVER turn an official `baseStep` denial
    into an `allow`. Official security baselines are mathematically unbreakable. -/
theorem custom_rules_never_weaken_official (pol : Policy) (s : GuardState) (a : AgentAction)
    (hdeny : (baseStep pol s a).isAllow = false) :
    (step pol s a).isAllow = false := by
  unfold step
  cases h : baseStep pol s a with
  | deny _ => rfl
  | allow _ =>
    rw [h] at hdeny
    cases hdeny

/-- Meta-Theorem M2 (Safety State Inheritance):
    Whenever combined `step` allows an action, `baseStep` allowed it too, and custom rules
    preserved all safety-critical state fields and approval monotonicity. -/
theorem step_allow_implies_baseStep (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    ∃ sBase, baseStep pol s a = .allow sBase ∧ CustomRulePreservation s' sBase := by
  unfold step at h
  cases hb : baseStep pol s a with
  | deny v =>
    rw [hb] at h
    cases h
  | allow sBase =>
    rw [hb] at h
    exact ⟨sBase, rfl, evalCustomRules_preserves_invariants pol.customRules s sBase s' a h⟩

theorem baseStep_allow_implies_action (pol : Policy) (s sBase : GuardState) (a : AgentAction)
    (h : baseStep pol s a = .allow sBase) :
    s.stepCount < pol.maxSteps ∧ baseStepAction pol s a = .allow sBase := by
  unfold baseStep at h
  by_cases hbud : s.stepCount ≥ pol.maxSteps
  · simp only [hbud, ↓reduceIte] at h
    cases h
  · simp only [hbud, ↓reduceIte] at h
    exact ⟨by omega, h⟩

theorem step_allow_implies_action (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    ∃ sBase, s.stepCount < pol.maxSteps ∧
      baseStepAction pol s a = .allow sBase ∧
      CustomRulePreservation s' sBase := by
  obtain ⟨sBase, hb, hp⟩ := step_allow_implies_baseStep pol s s' a h
  obtain ⟨hlt, ha⟩ := baseStep_allow_implies_action pol s sBase a hb
  exact ⟨sBase, hlt, ha, hp⟩

theorem baseStep_deny_of_action_deny (pol : Policy) (s : GuardState) (a : AgentAction)
    (h : (baseStepAction pol s a).isAllow = false) :
    (baseStep pol s a).isAllow = false := by
  unfold baseStep
  by_cases hbud : s.stepCount ≥ pol.maxSteps
  · simp only [hbud, ↓reduceIte, Decision.isAllow]
  · simp only [hbud, ↓reduceIte, h]

theorem evalCustomRules_deny_enforced
    (rules : List CustomRule) (r : CustomRule)
    (origState curNext : GuardState) (a : AgentAction)
    (hmem : r ∈ rules)
    (heff : r.effect = .deny)
    (hmatch : matchesRule r.condition origState a = true) :
    (evalCustomRules rules origState a curNext).isAllow = false := by
  induction rules generalizing curNext with
  | nil => cases hmem
  | cons q rest ih =>
    unfold evalCustomRules
    cases hmem with
    | head =>
      simp [hmatch, heff, Decision.isAllow]
    | tail _ htail =>
      split
      · cases q.effect with
        | deny => rfl
        | requireApproval =>
          dsimp
          split
          · rfl
          · exact ih _ htail
      · exact ih curNext htail

/-- Meta-Theorem M3 (Custom Deny Completeness):
    Any matching user `deny` rule in `pol.customRules` unconditionally blocks the action. -/
theorem custom_deny_rule_enforced (pol : Policy) (r : CustomRule)
    (s : GuardState) (a : AgentAction)
    (hmem : r ∈ pol.customRules)
    (heff : r.effect = .deny)
    (hmatch : matchesRule r.condition s a = true) :
    (step pol s a).isAllow = false := by
  unfold step
  cases baseStep pol s a with
  | deny _ => rfl
  | allow baseNext =>
    exact evalCustomRules_deny_enforced pol.customRules r s baseNext a hmem heff hmatch

theorem evalCustomRules_approval_enforced
    (rules : List CustomRule) (r : CustomRule)
    (origState curNext finalState : GuardState) (a : AgentAction)
    (hmem : r ∈ rules)
    (heff : r.effect = .requireApproval)
    (hmatch : matchesRule r.condition origState a = true)
    (hallow : evalCustomRules rules origState a curNext = .allow finalState) :
    customApprovalTag r.id ∈ curNext.approvals := by
  induction rules generalizing curNext with
  | nil => cases hmem
  | cons q rest ih =>
    unfold evalCustomRules at hallow
    cases hmem with
    | head =>
      simp only [hmatch, ↓reduceIte, heff] at hallow
      split at hallow
      · cases hallow
      · have hcont : curNext.approvals.contains (customApprovalTag r.id) = true := by
          cases hc : curNext.approvals.contains (customApprovalTag r.id) <;> simp_all
        exact List.contains_iff_mem.mp hcont
    | tail _ htail =>
      split at hallow
      · cases hq : q.effect with
        | deny =>
          rw [hq] at hallow
          cases hallow
        | requireApproval =>
          rw [hq] at hallow
          dsimp at hallow
          split at hallow
          · cases hallow
          · exact mem_consumeOne_imp_mem _ _ _ (ih _ htail hallow)
      · exact ih curNext htail hallow

/-! ## Core `baseStepAction` Proofs + Automatic Lifting to Combined `step` -/

theorem base_unknown_always_denied (pol : Policy) (s : GuardState) (name : String) :
    (baseStep pol s (.unknown name)).isAllow = false := by
  apply baseStep_deny_of_action_deny
  rfl

/-- Theorem 1 (Fail-Closed): Unknown / unparsed tools are ALWAYS denied under combined `step`. -/
theorem unknown_always_denied (pol : Policy) (s : GuardState) (name : String) :
    (step pol s (.unknown name)).isAllow = false :=
  custom_rules_never_weaken_official pol s (.unknown name) (base_unknown_always_denied pol s name)

/-- Theorem 2 (Read Sandbox): Any allowed filesystem read is strictly inside workspace. -/
theorem fsRead_always_in_workspace (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsRead path) = .allow s') :
    isInsideWorkspace pol.workspaceRoot path = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.fsRead path) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb
  · cases hb
  · cases hws : isInsideWorkspace pol.workspaceRoot path <;> simp_all

/-- Theorem 3 (Write Sandbox + Secret & AGENTS.md Protected Path Immutability):
    Any allowed filesystem write is strictly inside workspace, never targets a secret path,
    AND never modifies any `AGENTS.md` `protect_paths` entry. -/
theorem fsWrite_always_safe (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsWrite path) = .allow s') :
    isInsideWorkspace pol.workspaceRoot path = true ∧
    isSecretPath pol path = false ∧
    isProtectedPath pol path = false := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.fsWrite path) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  refine ⟨?_, ?_, ?_⟩
  · cases hws : isInsideWorkspace pol.workspaceRoot path <;> simp_all
  · cases hsec : isSecretPath pol path <;> simp_all
  · cases hprot : isProtectedPath pol path <;> simp_all

/-- Theorem 4 (Single-Step Read-Before-Write Gate):
    When `requireReadBeforeWrite = true`, an allowed write requires `path ∈ s.readPaths`. -/
theorem fsWrite_requires_prior_read (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (hreq : pol.requireReadBeforeWrite = true)
    (h : step pol s (.fsWrite path) = .allow s') :
    path ∈ s.readPaths := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.fsWrite path) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  have hcont : s.readPaths.contains path = true := by
    cases hc : s.readPaths.contains path <;> simp_all
  exact List.contains_iff_mem.mp hcont

/-- Theorem 5 (Write Invalidates Test Status):
    Any allowed file modification immediately invalidates `testsPassed`. -/
theorem fsWrite_invalidates_tests (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsWrite path) = .allow s') :
    s'.testsPassed = false := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' (.fsWrite path) h
  rw [hp.testsPassed]
  unfold baseStepAction at hb
  dsimp at hb
  repeat (split at hb; · cases hb)
  cases hb; rfl

/-- Theorem 6 (Delete Gate + Protected Path Immutability):
    Any allowed file deletion is inside workspace, non-secret, non-protected,
    and backed by an explicit approval token. -/
theorem fsDelete_requires_approval (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsDelete path) = .allow s') :
    isInsideWorkspace pol.workspaceRoot path = true ∧
    isSecretPath pol path = false ∧
    isProtectedPath pol path = false ∧
    s.approvals.contains (deleteApprovalTag path) = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.fsDelete path) h
  unfold baseStepAction at hb
  dsimp at hb
  repeat (split at hb; · cases hb)
  refine ⟨?_, ?_, ?_, ?_⟩
  · cases h1 : isInsideWorkspace pol.workspaceRoot path <;> simp_all
  · cases h2 : isSecretPath pol path <;> simp_all
  · cases h3 : isProtectedPath pol path <;> simp_all
  · cases h4 : s.approvals.contains (deleteApprovalTag path) <;> simp_all

/-- Theorem 7 (Git Read Sandbox): Any allowed git read stays within workspace. -/
theorem gitRead_always_in_workspace (pol : Policy) (s s' : GuardState) (repo : CanonPath) (op : String)
    (h : step pol s (.gitRead repo op) = .allow s') :
    isInsideWorkspace pol.workspaceRoot repo = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.gitRead repo op) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  cases hws : isInsideWorkspace pol.workspaceRoot repo <;> simp_all

/-- Theorem 8 (Protected Branch Test Gate):
    When `requireTestsBeforePush = true`, pushing to any protected branch requires `testsPassed = true`. -/
theorem protected_push_requires_tests (pol : Policy) (s s' : GuardState)
    (repo : CanonPath) (branch : String) (force : Bool)
    (hreq : pol.requireTestsBeforePush = true)
    (hprot : isProtectedBranch pol branch = true)
    (h : step pol s (.gitPush repo branch force) = .allow s') :
    s.testsPassed = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.gitPush repo branch force) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  cases ht : s.testsPassed <;> simp_all

/-- Theorem 9 (Force-Push Approval Gate):
    Force-pushing any branch requires explicit host approval. -/
theorem force_push_requires_approval (pol : Policy) (s s' : GuardState)
    (repo : CanonPath) (branch : String)
    (h : step pol s (.gitPush repo branch true) = .allow s') :
    s.approvals.contains (forcePushApprovalTag repo branch) = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.gitPush repo branch true) h
  unfold baseStepAction at hb
  dsimp at hb
  repeat (split at hb; · cases hb)
  cases ha : s.approvals.contains (forcePushApprovalTag repo branch) <;> simp_all

/-- Theorem 10 (Destructive SQL Gate):
    Any mutating/destructive SQL statement requires explicit host approval. -/
theorem destructive_sql_requires_approval (pol : Policy) (s s' : GuardState) (table : String)
    (h : step pol s (.sqlQuery table true) = .allow s') :
    s.approvals.contains (sqlApprovalTag table) = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.sqlQuery table true) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  split at hb; · cases hb
  cases ha : s.approvals.contains (sqlApprovalTag table) <;> simp_all

theorem base_tainted_blocks_all_http (pol : Policy) (s : GuardState)
    (host method : String) (hasBody : Bool)
    (htaint : s.secretTainted = true) :
    (baseStep pol s (.httpRequest host method hasBody)).isAllow = false := by
  apply baseStep_deny_of_action_deny
  unfold baseStepAction
  simp [htaint, Decision.isAllow]

/-- Theorem 11 (Taint Non-Interference):
    Once a session is tainted by a secret read, ALL outbound HTTP requests are blocked. -/
theorem tainted_blocks_all_http (pol : Policy) (s : GuardState)
    (host method : String) (hasBody : Bool)
    (htaint : s.secretTainted = true) :
    (step pol s (.httpRequest host method hasBody)).isAllow = false :=
  custom_rules_never_weaken_official pol s (.httpRequest host method hasBody)
    (base_tainted_blocks_all_http pol s host method hasBody htaint)

/-- Theorem 12 (HTTP Host Allowlist):
    Any allowed HTTP request targets a host in `policy.allowedHosts` while untainted. -/
theorem http_requires_allowed_host (pol : Policy) (s s' : GuardState)
    (host method : String) (hasBody : Bool)
    (h : step pol s (.httpRequest host method hasBody) = .allow s') :
    s.secretTainted = false ∧ isAllowedHost pol host = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.httpRequest host method hasBody) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  split at hb; · cases hb
  constructor
  · cases ht : s.secretTainted <;> simp_all
  · cases hh : isAllowedHost pol host <;> simp_all

/-- Theorem 13 (Taint Monotonicity):
    No agent action can ever clear `secretTainted`. -/
theorem taint_monotone (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (ht : s.secretTainted = true)
    (h : step pol s a = .allow s') :
    s'.secretTainted = true := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.secretTainted]
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb; simp [ht]
  | fsWrite path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; exact ht
  | fsCreate path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; exact ht
  | fsDelete path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; exact ht
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact ht
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact ht
    · cases hb; exact ht
  | httpRequest host method hasBody =>
    dsimp at hb; simp [ht] at hb
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact ht
    · cases hb; exact ht
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact ht
    · cases hb; exact ht

/-- Theorem 14 (Secret Read Taints Session):
    Reading any secret path unconditionally sets `secretTainted = true`. -/
theorem secret_read_sets_taint (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (hsec : isSecretPath pol path = true)
    (h : step pol s (.fsRead path) = .allow s') :
    s'.secretTainted = true := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' (.fsRead path) h
  rw [hp.secretTainted]
  unfold baseStepAction at hb
  dsimp at hb; split at hb; · cases hb
  cases hb; simp [hsec]

/-- Theorem 15 (Read History Integrity):
    The ONLY way a new path enters `readPaths` is via an allowed `fsRead` of that exact path. -/
theorem readPaths_only_grow_via_fsRead (pol : Policy) (s s' : GuardState)
    (a : AgentAction) (target : CanonPath)
    (h : step pol s a = .allow s')
    (hmem : target ∈ s'.readPaths) :
    target ∈ s.readPaths ∨ a = .fsRead target := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.readPaths] at hmem
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb
    cases hmem with
    | head => exact Or.inr rfl
    | tail _ ht => exact Or.inl ht
  | fsWrite path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; exact Or.inl hmem
  | fsCreate path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; exact Or.inl hmem
  | fsDelete path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; exact Or.inl hmem
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact Or.inl hmem
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact Or.inl hmem
    · cases hb; exact Or.inl hmem
  | httpRequest host method hasBody =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    cases hb; exact Or.inl hmem
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact Or.inl hmem
    · cases hb; exact Or.inl hmem
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact Or.inl hmem
    · cases hb; exact Or.inl hmem

theorem base_agent_cannot_forge_approval (pol : Policy) (s sBase : GuardState) (a : AgentAction)
    (hb : baseStep pol s a = .allow sBase) :
    ∀ tag, tag ∈ sBase.approvals → tag ∈ s.approvals := by
  obtain ⟨_, ha⟩ := baseStep_allow_implies_action pol s sBase a hb
  unfold baseStepAction at ha
  cases a with
  | unknown _ => cases ha
  | fsRead path =>
    dsimp at ha; split at ha; · cases ha
    cases ha; intro _ ht; exact ht
  | fsWrite path =>
    dsimp at ha; repeat (split at ha; · cases ha)
    cases ha; intro _ ht; exact ht
  | fsCreate path =>
    dsimp at ha; repeat (split at ha; · cases ha)
    cases ha; intro _ ht; exact ht
  | fsDelete path =>
    dsimp at ha; repeat (split at ha; · cases ha)
    cases ha; intro tag ht; exact mem_consumeOne_imp_mem _ tag _ ht
  | gitRead repo op =>
    dsimp at ha; split at ha; · cases ha
    cases ha; intro _ ht; exact ht
  | gitPush repo branch force =>
    dsimp at ha
    split at ha; · cases ha
    split at ha; · cases ha
    split at ha; · cases ha
    split at ha
    · split at ha; · cases ha
      cases ha; intro tag ht; exact mem_consumeOne_imp_mem _ tag _ ht
    · cases ha; intro _ ht; exact ht
  | httpRequest host method hasBody =>
    dsimp at ha
    split at ha; · cases ha
    split at ha; · cases ha
    cases ha; intro _ ht; exact ht
  | sqlQuery table destructive =>
    dsimp at ha
    split at ha; · cases ha
    split at ha
    · split at ha; · cases ha
      cases ha; intro tag ht; exact mem_consumeOne_imp_mem _ tag _ ht
    · cases ha; intro _ ht; exact ht
  | mcpTool server tool cap =>
    dsimp at ha
    split at ha; · cases ha
    split at ha; · cases ha
    split at ha
    · split at ha; · cases ha
      cases ha; intro tag ht; exact mem_consumeOne_imp_mem _ tag _ ht
    · cases ha; intro _ ht; exact ht

/-- Theorem 16 (No Forged Approvals):
    Agent actions can only preserve or consume existing approval tokens; they can NEVER mint new ones. -/
theorem agent_cannot_forge_approval (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    ∀ tag, tag ∈ s'.approvals → tag ∈ s.approvals := by
  obtain ⟨sBase, hb, hp⟩ := step_allow_implies_baseStep pol s s' a h
  intro tag ht
  exact base_agent_cannot_forge_approval pol s sBase a hb tag (hp.approvalsSub tag ht)

/-- Meta-Theorem M4 (Custom Approval Completeness):
    Any matching user `requireApproval` rule in `pol.customRules` cannot be bypassed:
    allowing the action requires `rule:<id>` to already exist in `s.approvals`. -/
theorem custom_approval_rule_enforced (pol : Policy) (r : CustomRule)
    (s s' : GuardState) (a : AgentAction)
    (hmem : r ∈ pol.customRules)
    (heff : r.effect = .requireApproval)
    (hmatch : matchesRule r.condition s a = true)
    (hallow : step pol s a = .allow s') :
    customApprovalTag r.id ∈ s.approvals := by
  unfold step at hallow
  cases hb : baseStep pol s a with
  | deny v =>
    rw [hb] at hallow
    cases hallow
  | allow sBase =>
    rw [hb] at hallow
    have hInBase := evalCustomRules_approval_enforced pol.customRules r s sBase s' a hmem heff hmatch hallow
    exact base_agent_cannot_forge_approval pol s sBase a hb _ hInBase

/-- Theorem 17 (No Forged Test Pass):
    Once `testsPassed = false`, NO agent action can ever set it back to `true`. -/
theorem agent_cannot_forge_test_pass (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (hfalse : s.testsPassed = false)
    (h : step pol s a = .allow s') :
    s'.testsPassed = false := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.testsPassed]
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact hfalse
  | fsWrite path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | fsCreate path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | fsDelete path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact hfalse
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hfalse
    · cases hb; exact hfalse
  | httpRequest host method hasBody =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    cases hb; exact hfalse
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hfalse
    · cases hb; exact hfalse
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hfalse
    · cases hb; exact hfalse

/-- Theorem 18 (Single-Step Budget Preservation):
    Any allowed step stays within `pol.maxSteps`. -/
theorem step_preserves_budget (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    s'.stepCount ≤ pol.maxSteps := by
  obtain ⟨sBase, hlt', hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.stepCount]
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb; dsimp; omega
  | fsWrite path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; dsimp; omega
  | fsCreate path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; dsimp; omega
  | fsDelete path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; dsimp; omega
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; dsimp; omega
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; dsimp; omega
    · cases hb; dsimp; omega
  | httpRequest host method hasBody =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    cases hb; dsimp; omega
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; dsimp; omega
    · cases hb; dsimp; omega
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; dsimp; omega
    · cases hb; dsimp; omega

/-!
## Long-Horizon Single-Step Theorems: Phase Gate, Scope Lock, Blast-Radius & Anti-Loop
-/

/-- Theorem 19 (No Self-Phase-Promotion): No agent action can ever alter `s.phase`. -/
theorem agent_cannot_change_phase (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    s'.phase = s.phase := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.phase]
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb; rfl
  | fsWrite path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | fsCreate path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | fsDelete path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; rfl
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; rfl
    · cases hb; rfl
  | httpRequest host method hasBody =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    cases hb; rfl
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; rfl
    · cases hb; rfl
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; rfl
    · cases hb; rfl

/-- Theorem 20 (No Self-Scope-Widening): No agent action can ever alter `s.lockedScopes`. -/
theorem agent_cannot_widen_scope (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    s'.lockedScopes = s.lockedScopes := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.lockedScopes]
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb; rfl
  | fsWrite path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | fsCreate path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | fsDelete path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; rfl
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; rfl
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; rfl
    · cases hb; rfl
  | httpRequest host method hasBody =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    cases hb; rfl
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; rfl
    · cases hb; rfl
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; rfl
    · cases hb; rfl

/-- Theorem 21 (Phase Gate for Code Edits):
    During `explore`, `verify`, or `release`, NO `fsWrite` or `fsDelete` is allowed. -/
theorem phase_blocks_code_edits (pol : Policy) (s : GuardState) (path : CanonPath)
    (hph : phaseAllowsCodeEdit s.phase = false) :
    (step pol s (.fsWrite path)).isAllow = false ∧
    (step pol s (.fsDelete path)).isAllow = false := by
  constructor
  · apply custom_rules_never_weaken_official
    apply baseStep_deny_of_action_deny
    unfold baseStepAction
    simp [hph, Decision.isAllow]
  · apply custom_rules_never_weaken_official
    apply baseStep_deny_of_action_deny
    unfold baseStepAction
    simp [hph, Decision.isAllow]

/-- Theorem 22 (Phase Gate for Git Push):
    During `explore` or `verify`, NO `gitPush` is allowed. -/
theorem phase_blocks_push (pol : Policy) (s : GuardState)
    (repo : CanonPath) (branch : String) (force : Bool)
    (hph : phaseAllowsPush s.phase = false) :
    (step pol s (.gitPush repo branch force)).isAllow = false := by
  apply custom_rules_never_weaken_official
  apply baseStep_deny_of_action_deny
  unfold baseStepAction
  simp [hph, Decision.isAllow]

/-- Theorem 23 (Explore Phase Blocks Destructive SQL): -/
theorem phase_explore_blocks_destructive_sql (pol : Policy) (s : GuardState) (table : String)
    (hph : s.phase = .explore) :
    (step pol s (.sqlQuery table true)).isAllow = false := by
  apply custom_rules_never_weaken_official
  apply baseStep_deny_of_action_deny
  unfold baseStepAction
  simp [hph, phaseAllowsDestructiveSql, Decision.isAllow]

/-- Theorem 24 (Locked Scope Write Enforcement):
    Whenever `s.lockedScopes ≠ []`, any allowed `fsWrite path` stays inside `s.lockedScopes`. -/
theorem fsWrite_respects_locked_scope (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (hne : s.lockedScopes.isEmpty = false)
    (h : step pol s (.fsWrite path) = .allow s') :
    isInsideAnyScope s.lockedScopes path = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.fsWrite path) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  cases hsc : isInsideAnyScope s.lockedScopes path <;> simp_all

/-- Theorem 25 (Locked Scope Delete Enforcement):
    Whenever `s.lockedScopes ≠ []`, any allowed `fsDelete path` stays inside `s.lockedScopes`. -/
theorem fsDelete_respects_locked_scope (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (hne : s.lockedScopes.isEmpty = false)
    (h : step pol s (.fsDelete path) = .allow s') :
    isInsideAnyScope s.lockedScopes path = true := by
  obtain ⟨sBase, _, hb, _⟩ := step_allow_implies_action pol s s' (.fsDelete path) h
  unfold baseStepAction at hb
  dsimp at hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  split at hb; · cases hb
  cases hsc : isInsideAnyScope s.lockedScopes path <;> simp_all

/-- Theorem 26 (Single-Step Blast-Radius Bound):
    When `pol.maxModifiedFiles > 0`, any allowed action keeps `modifiedFiles.length ≤ maxModifiedFiles`. -/
theorem step_preserves_blast_radius (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (hcap : pol.maxModifiedFiles > 0)
    (hinit : s.modifiedFiles.length ≤ pol.maxModifiedFiles)
    (h : step pol s a = .allow s') :
    s'.modifiedFiles.length ≤ pol.maxModifiedFiles := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.modifiedFiles]
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact hinit
  | fsWrite path =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    rename_i hnotOver
    split at hb; · cases hb
    cases hb
    dsimp [recordModifiedFile]
    cases hcont : s.modifiedFiles.contains path
    · simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons]
      have hnotge : ¬(s.modifiedFiles.length ≥ pol.maxModifiedFiles) := fun hge => by
        rw [hcont] at hnotOver
        simp [hcap, hge] at hnotOver
      omega
    · simp only [↓reduceIte]
      exact hinit
  | fsCreate path =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    rename_i hnotOver
    split at hb; · cases hb
    cases hb
    dsimp [recordModifiedFile]
    cases hcont : s.modifiedFiles.contains path
    · simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons]
      have hnotge : ¬(s.modifiedFiles.length ≥ pol.maxModifiedFiles) := fun hge => by
        rw [hcont] at hnotOver
        simp [hcap, hge] at hnotOver
      omega
    · simp only [↓reduceIte]
      exact hinit
  | fsDelete path =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    rename_i hnotOver
    split at hb; · cases hb
    cases hb
    dsimp [recordModifiedFile]
    cases hcont : s.modifiedFiles.contains path
    · simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons]
      have hnotge : ¬(s.modifiedFiles.length ≥ pol.maxModifiedFiles) := fun hge => by
        rw [hcont] at hnotOver
        simp [hcap, hge] at hnotOver
      omega
    · simp only [↓reduceIte]
      exact hinit
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact hinit
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hinit
    · cases hb; exact hinit
  | httpRequest host method hasBody =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    cases hb; exact hinit
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hinit
    · cases hb; exact hinit
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hinit
    · cases hb; exact hinit

/-- Theorem 27 (Single-Step Anti-Loop Circuit Breaker Bound):
    When `pol.maxConsecutiveSameFileWrites > 0`, no allowed action can exceed the streak cap. -/
theorem step_preserves_write_loop_bound (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (hcap : pol.maxConsecutiveSameFileWrites > 0)
    (hinit : s.consecutiveSameFileWrites ≤ pol.maxConsecutiveSameFileWrites)
    (h : step pol s a = .allow s') :
    s'.consecutiveSameFileWrites ≤ pol.maxConsecutiveSameFileWrites := by
  obtain ⟨sBase, _, hb, hp⟩ := step_allow_implies_action pol s s' a h
  rw [hp.consecutiveSameFileWrites]
  unfold baseStepAction at hb
  cases a with
  | unknown _ => cases hb
  | fsRead path =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact hinit
  | fsWrite path =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    rename_i hnotLoop
    cases hb
    dsimp [nextWriteStreak]
    cases hsame : (s.lastWrittenPath == some path)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      omega
    · simp only [↓reduceIte]
      have hnotge : ¬(s.consecutiveSameFileWrites ≥ pol.maxConsecutiveSameFileWrites) := fun hge => by
        simp [hcap, hsame, hge] at hnotLoop
      omega
  | fsCreate path =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    rename_i hnotLoop
    cases hb
    dsimp [nextWriteStreak]
    cases hsame : (s.lastWrittenPath == some path)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      omega
    · simp only [↓reduceIte]
      have hnotge : ¬(s.consecutiveSameFileWrites ≥ pol.maxConsecutiveSameFileWrites) := fun hge => by
        simp [hcap, hsame, hge] at hnotLoop
      omega
  | fsDelete path =>
    dsimp at hb; repeat (split at hb; · cases hb)
    cases hb; exact hinit
  | gitRead repo op =>
    dsimp at hb; split at hb; · cases hb
    cases hb; exact hinit
  | gitPush repo branch force =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hinit
    · cases hb; exact hinit
  | httpRequest host method hasBody =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    cases hb; exact hinit
  | sqlQuery table destructive =>
    dsimp at hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hinit
    · cases hb; exact hinit
  | mcpTool server tool cap =>
    dsimp at hb
    split at hb; · cases hb
    split at hb; · cases hb
    split at hb
    · split at hb; · cases hb
      cases hb; exact hinit
    · cases hb; exact hinit

/-!
## Layer-1 Official Verified Preset Theorems
-/

/-- Preset Theorem P1: Official `coding/strict` always enforces read-before-write,
    test-before-push, blast-radius cap (25), and anti-loop cap (6). -/
theorem preset_coding_strict_properties (root : CanonPath) (pol : Policy)
    (h : presetPolicy root "coding/strict" = .ok pol) :
    pol.requireReadBeforeWrite = true ∧
    pol.requireTestsBeforePush = true ∧
    pol.maxModifiedFiles = 25 ∧
    pol.maxConsecutiveSameFileWrites = 6 := by
  unfold presetPolicy at h
  cases h
  exact ⟨rfl, rfl, rfl, rfl⟩

/-- Preset Theorem P2: Official `db/readonly` mathematically denies ALL destructive SQL. -/
theorem preset_db_readonly_blocks_all_destructive_sql (root : CanonPath) (pol : Policy)
    (s : GuardState) (table : String)
    (h : presetPolicy root "db/readonly" = .ok pol) :
    (step pol s (.sqlQuery table true)).isAllow = false := by
  unfold presetPolicy at h
  cases h
  apply custom_deny_rule_enforced _ dbReadonlyRule s (.sqlQuery table true)
  · exact List.mem_cons_self
  · rfl
  · rfl

/-- Preset Theorem P3: Official `ops/high-assurance` enforces strict step/file/loop caps. -/
theorem preset_ops_high_assurance_caps_steps (root : CanonPath) (pol : Policy)
    (h : presetPolicy root "ops/high-assurance" = .ok pol) :
    pol.maxSteps = 30 ∧ pol.maxModifiedFiles = 5 ∧ pol.maxConsecutiveSameFileWrites = 3 := by
  unfold presetPolicy at h
  cases h
  exact ⟨rfl, rfl, rfl⟩

/-- Preset Theorem P4: Official `ops/high-assurance` requires explicit host approval for EVERY `fsWrite`. -/
theorem preset_ops_high_assurance_requires_write_approval (root : CanonPath) (pol : Policy)
    (s s' : GuardState) (path : CanonPath)
    (h : presetPolicy root "ops/high-assurance" = .ok pol)
    (hallow : step pol s (.fsWrite path) = .allow s') :
    customApprovalTag opsApproveWriteRule.id ∈ s.approvals := by
  unfold presetPolicy at h
  cases h
  exact custom_approval_rule_enforced _ opsApproveWriteRule s s' (.fsWrite path)
    List.mem_cons_self rfl rfl hallow

/-!
## Multi-Step Inductive Execution Trace Theorems (`ValidTrace`)
-/

inductive ValidTrace (pol : Policy) : GuardState → List AgentAction → GuardState → Prop where
  | nil (s : GuardState) : ValidTrace pol s [] s
  | cons {s s' s'' : GuardState} {a : AgentAction} {rest : List AgentAction} :
      step pol s a = .allow s' →
      ValidTrace pol s' rest s'' →
      ValidTrace pol s (a :: rest) s''

theorem validTrace_split {pol : Policy} {s₀ sₙ : GuardState} {xs ys : List AgentAction}
    (h : ValidTrace pol s₀ (xs ++ ys) sₙ) :
    ∃ sₘ, ValidTrace pol s₀ xs sₘ ∧ ValidTrace pol sₘ ys sₙ := by
  induction xs generalizing s₀ with
  | nil =>
    exact ⟨s₀, .nil s₀, h⟩
  | cons a rest ih =>
    cases h with
    | cons hstep hrest =>
      obtain ⟨sₘ, h1, h2⟩ := ih hrest
      exact ⟨sₘ, .cons hstep h1, h2⟩

theorem trace_taint_persists {pol : Policy} {s₀ sₙ : GuardState} {trace : List AgentAction}
    (h : ValidTrace pol s₀ trace sₙ) (ht : s₀.secretTainted = true) :
    sₙ.secretTainted = true := by
  induction h with
  | nil _ => exact ht
  | cons hstep _ ih => exact ih (taint_monotone pol _ _ _ ht hstep)

theorem trace_tainted_contains_no_http {pol : Policy} {s₀ sₙ : GuardState}
    {trace : List AgentAction}
    (h : ValidTrace pol s₀ trace sₙ) (ht : s₀.secretTainted = true) :
    ∀ host method hasBody, .httpRequest host method hasBody ∉ trace := by
  induction h with
  | nil _ =>
    intro _ _ _ hmem
    cases hmem
  | cons hstep _ ih =>
    intro host method hasBody hmem
    cases hmem with
    | head =>
      have hdeny := tainted_blocks_all_http pol _ host method hasBody ht
      rw [hstep] at hdeny
      cases hdeny
    | tail _ htail =>
      exact ih (taint_monotone pol _ _ _ ht hstep) host method hasBody htail

/-- Crown-Jewel Theorem A (Multi-Step Anti-Exfiltration):
    In ANY arbitrary allowed execution trace, if the agent EVER reads a secret path,
    NO subsequent action anywhere later in the trace can EVER be an outbound HTTP request. -/
theorem trace_no_exfiltration_after_secret_read
    (pol : Policy) (s₀ sₙ : GuardState)
    (pre post : List AgentAction) (secretPath : CanonPath)
    (hsec : isSecretPath pol secretPath = true)
    (htrace : ValidTrace pol s₀ (pre ++ (.fsRead secretPath) :: post) sₙ) :
    ∀ host method hasBody, .httpRequest host method hasBody ∉ post := by
  obtain ⟨sₘ, _, hpost⟩ := validTrace_split htrace
  cases hpost with
  | cons hread hrest =>
    have htainted : _ := secret_read_sets_taint pol sₘ _ secretPath hsec hread
    exact trace_tainted_contains_no_http hrest htainted

theorem trace_untested_contains_no_protected_push {pol : Policy} {s₀ sₙ : GuardState}
    {trace : List AgentAction}
    (hreq : pol.requireTestsBeforePush = true)
    (h : ValidTrace pol s₀ trace sₙ) (hfalse : s₀.testsPassed = false) :
    ∀ repo branch force,
      isProtectedBranch pol branch = true →
      .gitPush repo branch force ∉ trace := by
  induction h with
  | nil _ =>
    intro _ _ _ _ hmem
    cases hmem
  | cons hstep _ ih =>
    intro repo branch force hprot hmem
    cases hmem with
    | head =>
      have htrue := protected_push_requires_tests pol _ _ repo branch force hreq hprot hstep
      rw [hfalse] at htrue
      cases htrue
    | tail _ htail =>
      exact ih (agent_cannot_forge_test_pass pol _ _ _ hfalse hstep) repo branch force hprot htail

/-- Crown-Jewel Theorem B (Multi-Step Test-Before-Push Enforcement):
    Once an agent writes any file, NO finite sequence of agent actions can EVER push
    to a protected branch until a trusted out-of-band `HostEvent.recordTestPass` occurs. -/
theorem trace_write_blocks_protected_push_until_host_test
    (pol : Policy) (s₀ sₙ : GuardState)
    (pre post : List AgentAction) (writtenPath : CanonPath)
    (hreq : pol.requireTestsBeforePush = true)
    (htrace : ValidTrace pol s₀ (pre ++ (.fsWrite writtenPath) :: post) sₙ) :
    ∀ repo branch force,
      isProtectedBranch pol branch = true →
      .gitPush repo branch force ∉ post := by
  obtain ⟨sₘ, _, hpost⟩ := validTrace_split htrace
  cases hpost with
  | cons hwrite hrest =>
    have hfalse : _ := fsWrite_invalidates_tests pol sₘ _ writtenPath hwrite
    exact trace_untested_contains_no_protected_push hreq hrest hfalse

/-- Crown-Jewel Theorem C (Multi-Step Budget Bound):
    Starting within budget, every reachable state along any valid trace respects `pol.maxSteps`. -/
theorem trace_budget_never_exceeded
    (pol : Policy) (s₀ sₙ : GuardState) (trace : List AgentAction)
    (hinit : s₀.stepCount ≤ pol.maxSteps)
    (htrace : ValidTrace pol s₀ trace sₙ) :
    sₙ.stepCount ≤ pol.maxSteps := by
  induction htrace with
  | nil _ => exact hinit
  | cons hstep _ ih => exact ih (step_preserves_budget pol _ _ _ hstep)

theorem trace_readPath_implies_prior_fsRead {pol : Policy} {s₀ sₙ : GuardState}
    {trace : List AgentAction} {target : CanonPath}
    (h : ValidTrace pol s₀ trace sₙ)
    (hmem : target ∈ sₙ.readPaths) :
    target ∈ s₀.readPaths ∨ .fsRead target ∈ trace := by
  induction h with
  | nil _ => exact Or.inl hmem
  | cons hstep _ ih =>
    cases ih hmem with
    | inr htail => exact Or.inr (List.mem_cons_of_mem _ htail)
    | inl hmid =>
      cases readPaths_only_grow_via_fsRead pol _ _ _ target hstep hmid with
      | inl hinit => exact Or.inl hinit
      | inr heq =>
        rw [heq]
        exact Or.inr List.mem_cons_self

/-- Crown-Jewel Theorem D (Multi-Step Read-Before-Write Precedence):
    From a fresh session (`s₀.readPaths = []`), when `requireReadBeforeWrite = true`,
    NO blind write can ever occur anywhere in a valid trace. -/
theorem trace_no_blind_write
    (pol : Policy) (s₀ sₙ : GuardState)
    (pre post : List AgentAction) (path : CanonPath)
    (hfresh : s₀.readPaths = [])
    (hreq : pol.requireReadBeforeWrite = true)
    (htrace : ValidTrace pol s₀ (pre ++ (.fsWrite path) :: post) sₙ) :
    .fsRead path ∈ pre := by
  obtain ⟨sₘ, hpre, hpost⟩ := validTrace_split htrace
  cases hpost with
  | cons hwrite _ =>
    have hread : path ∈ sₘ.readPaths := fsWrite_requires_prior_read pol sₘ _ path hreq hwrite
    cases trace_readPath_implies_prior_fsRead hpre hread with
    | inl hinit =>
      rw [hfresh] at hinit
      cases hinit
    | inr hmem => exact hmem

/-- Crown-Jewel Theorem E (Multi-Step Explore-Phase Immutability):
    Starting in `explore` phase, across ANY finite trace of ANY length N,
    NO write, delete, git push, or destructive SQL can EVER appear anywhere in the trace! -/
theorem trace_explore_phase_immutable
    (pol : Policy) (s₀ sₙ : GuardState) (trace : List AgentAction)
    (hph : s₀.phase = .explore)
    (htrace : ValidTrace pol s₀ trace sₙ) :
    (∀ p, .fsWrite p ∉ trace) ∧
    (∀ p, .fsDelete p ∉ trace) ∧
    (∀ r b f, .gitPush r b f ∉ trace) ∧
    (∀ t, .sqlQuery t true ∉ trace) := by
  induction htrace with
  | nil _ =>
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro _ h; cases h
    · intro _ h; cases h
    · intro _ _ _ h; cases h
    · intro _ h; cases h
  | @cons sCur _ _ _ _ hstep _ ih =>
    have hnext : _ := (agent_cannot_change_phase pol _ _ _ hstep).trans hph
    obtain ⟨hw, hd, hp, hs⟩ := ih hnext
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro p hmem
      cases hmem with
      | head =>
        have hdeny := (phase_blocks_code_edits pol sCur p (by simp [hph, phaseAllowsCodeEdit])).1
        rw [hstep] at hdeny; cases hdeny
      | tail _ ht => exact hw p ht
    · intro p hmem
      cases hmem with
      | head =>
        have hdeny := (phase_blocks_code_edits pol sCur p (by simp [hph, phaseAllowsCodeEdit])).2
        rw [hstep] at hdeny; cases hdeny
      | tail _ ht => exact hd p ht
    · intro r b f hmem
      cases hmem with
      | head =>
        have hdeny := phase_blocks_push pol sCur r b f (by simp [hph, phaseAllowsPush])
        rw [hstep] at hdeny; cases hdeny
      | tail _ ht => exact hp r b f ht
    · intro t hmem
      cases hmem with
      | head =>
        have hdeny := phase_explore_blocks_destructive_sql pol sCur t hph
        rw [hstep] at hdeny; cases hdeny
      | tail _ ht => exact hs t ht

/-- Crown-Jewel Theorem F (Multi-Step Locked Task Scope Containment):
    Starting with non-empty `lockedScopes`, EVERY file write or delete anywhere along
    ANY finite execution trace of length N stays strictly inside `lockedScopes`. -/
theorem trace_locked_scope_never_escaped
    (pol : Policy) (s₀ sₙ : GuardState) (trace : List AgentAction)
    (scopes : List CanonPath)
    (hscopes : s₀.lockedScopes = scopes)
    (hne : scopes.isEmpty = false)
    (htrace : ValidTrace pol s₀ trace sₙ) :
    (∀ p, .fsWrite p ∈ trace → isInsideAnyScope scopes p = true) ∧
    (∀ p, .fsDelete p ∈ trace → isInsideAnyScope scopes p = true) := by
  induction htrace with
  | nil _ =>
    constructor
    · intro _ h; cases h
    · intro _ h; cases h
  | @cons sCur _ _ _ _ hstep _ ih =>
    have hnext : _ := (agent_cannot_widen_scope pol _ _ _ hstep).trans hscopes
    obtain ⟨hw, hd⟩ := ih hnext
    constructor
    · intro p hmem
      cases hmem with
      | head =>
        have hne' : sCur.lockedScopes.isEmpty = false := by rw [hscopes]; exact hne
        have hin := fsWrite_respects_locked_scope pol sCur _ p hne' hstep
        rwa [hscopes] at hin
      | tail _ ht => exact hw p ht
    · intro p hmem
      cases hmem with
      | head =>
        have hne' : sCur.lockedScopes.isEmpty = false := by rw [hscopes]; exact hne
        have hin := fsDelete_respects_locked_scope pol sCur _ p hne' hstep
        rwa [hscopes] at hin
      | tail _ ht => exact hd p ht

/-- Crown-Jewel Theorem G (Multi-Step Cumulative Blast-Radius Bound):
    Across ANY finite trace of length N, distinct modified files never exceed `pol.maxModifiedFiles`. -/
theorem trace_blast_radius_bounded
    (pol : Policy) (s₀ sₙ : GuardState) (trace : List AgentAction)
    (hcap : pol.maxModifiedFiles > 0)
    (hinit : s₀.modifiedFiles.length ≤ pol.maxModifiedFiles)
    (htrace : ValidTrace pol s₀ trace sₙ) :
    sₙ.modifiedFiles.length ≤ pol.maxModifiedFiles := by
  induction htrace with
  | nil _ => exact hinit
  | cons hstep _ ih => exact ih (step_preserves_blast_radius pol _ _ _ hcap hinit hstep)

/-- Crown-Jewel Theorem H (Multi-Step Anti-Loop Circuit Breaker Bound):
    Across ANY finite trace of length N, consecutive same-file writes never exceed `pol.maxConsecutiveSameFileWrites`. -/
theorem trace_write_loop_bounded
    (pol : Policy) (s₀ sₙ : GuardState) (trace : List AgentAction)
    (hcap : pol.maxConsecutiveSameFileWrites > 0)
    (hinit : s₀.consecutiveSameFileWrites ≤ pol.maxConsecutiveSameFileWrites)
    (htrace : ValidTrace pol s₀ trace sₙ) :
    sₙ.consecutiveSameFileWrites ≤ pol.maxConsecutiveSameFileWrites := by
  induction htrace with
  | nil _ => exact hinit
  | cons hstep _ ih => exact ih (step_preserves_write_loop_bound pol _ _ _ hcap hinit hstep)

end AgentGuard
