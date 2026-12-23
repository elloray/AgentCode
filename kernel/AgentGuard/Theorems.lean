import AgentGuard.Semantics

namespace AgentGuard

/-!
# Machine-Checked Runtime Safety Theorems

Every theorem below is verified by the Lean 4 kernel with zero `sorry`s directly
against the executable `step` function compiled into `agent-guard-kernel`.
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

/-- Theorem 1 (Fail-Closed): Unknown / unparsed tools are ALWAYS denied. -/
theorem unknown_always_denied (pol : Policy) (s : GuardState) (name : String) :
    (step pol s (.unknown name)).isAllow = false := by
  unfold step
  split <;> rfl

/-- Theorem 2 (Read Sandbox): Any allowed filesystem read is strictly inside workspace. -/
theorem fsRead_always_in_workspace (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsRead path) = .allow s') :
    isInsideWorkspace pol.workspaceRoot path = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · cases hws : isInsideWorkspace pol.workspaceRoot path
      · simp_all
      · rfl

/-- Theorem 3 (Write Sandbox + Secret & AGENTS.md Protected Path Immutability):
    Any allowed filesystem write is strictly inside workspace, never targets a secret path,
    AND never modifies any `AGENTS.md` `protect_paths` entry. -/
theorem fsWrite_always_safe (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsWrite path) = .allow s') :
    isInsideWorkspace pol.workspaceRoot path = true ∧
    isSecretPath pol path = false ∧
    isProtectedPath pol path = false := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · refine ⟨?_, ?_, ?_⟩
            · cases hws : isInsideWorkspace pol.workspaceRoot path <;> simp_all
            · cases hsec : isSecretPath pol path <;> simp_all
            · cases hprot : isProtectedPath pol path <;> simp_all

/-- Theorem 4 (Single-Step Read-Before-Write Gate):
    When `requireReadBeforeWrite = true`, an allowed write requires `path` to already be in `s.readPaths`. -/
theorem fsWrite_requires_prior_read (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (hreq : pol.requireReadBeforeWrite = true)
    (h : step pol s (.fsWrite path) = .allow s') :
    path ∈ s.readPaths := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · rename_i hnot
            have hcont : s.readPaths.contains path = true := by
              cases hc : s.readPaths.contains path
              · simp_all
              · rfl
            exact List.contains_iff_mem.mp hcont

/-- Theorem 5 (Write Invalidates Test Status):
    Any file modification immediately invalidates `testsPassed`. -/
theorem fsWrite_invalidates_tests (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsWrite path) = .allow s') :
    s'.testsPassed = false := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · cases h; rfl

/-- Theorem 6 (Delete Gate + Protected Path Immutability):
    Any allowed file deletion is inside workspace, non-secret, non-protected,
    and backed by an explicit approval token. -/
theorem fsDelete_requires_approval (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (h : step pol s (.fsDelete path) = .allow s') :
    isInsideWorkspace pol.workspaceRoot path = true ∧
    isSecretPath pol path = false ∧
    isProtectedPath pol path = false ∧
    s.approvals.contains (deleteApprovalTag path) = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · refine ⟨?_, ?_, ?_, ?_⟩
            · cases h1 : isInsideWorkspace pol.workspaceRoot path <;> simp_all
            · cases h2 : isSecretPath pol path <;> simp_all
            · cases h3 : isProtectedPath pol path <;> simp_all
            · cases h4 : s.approvals.contains (deleteApprovalTag path) <;> simp_all

/-- Theorem 7 (Git Read Sandbox): Any allowed git read stays within workspace. -/
theorem gitRead_always_in_workspace (pol : Policy) (s s' : GuardState) (repo : CanonPath) (op : String)
    (h : step pol s (.gitRead repo op) = .allow s') :
    isInsideWorkspace pol.workspaceRoot repo = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · cases hws : isInsideWorkspace pol.workspaceRoot repo <;> simp_all

/-- Theorem 8 (Protected Branch Test Gate):
    When `requireTestsBeforePush = true`, pushing to any protected branch requires `testsPassed = true`. -/
theorem protected_push_requires_tests (pol : Policy) (s s' : GuardState)
    (repo : CanonPath) (branch : String) (force : Bool)
    (hreq : pol.requireTestsBeforePush = true)
    (hprot : isProtectedBranch pol branch = true)
    (h : step pol s (.gitPush repo branch force) = .allow s') :
    s.testsPassed = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · split at h
      · cases h
      · cases ht : s.testsPassed
        · simp_all
        · rfl

/-- Theorem 9 (Force-Push Approval Gate):
    Force-pushing any branch requires explicit host approval. -/
theorem force_push_requires_approval (pol : Policy) (s s' : GuardState)
    (repo : CanonPath) (branch : String)
    (h : step pol s (.gitPush repo branch true) = .allow s') :
    s.approvals.contains (forcePushApprovalTag repo branch) = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · cases h
        · cases ha : s.approvals.contains (forcePushApprovalTag repo branch) <;> simp_all

/-- Theorem 10 (Destructive SQL Gate):
    Any mutating/destructive SQL statement requires explicit host approval. -/
theorem destructive_sql_requires_approval (pol : Policy) (s s' : GuardState) (table : String)
    (h : step pol s (.sqlQuery table true) = .allow s') :
    s.approvals.contains (sqlApprovalTag table) = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · cases ha : s.approvals.contains (sqlApprovalTag table) <;> simp_all

/-- Theorem 11 (Taint Non-Interference):
    Once a session is tainted by a secret read, ALL outbound HTTP requests are blocked. -/
theorem tainted_blocks_all_http (pol : Policy) (s : GuardState)
    (host method : String) (hasBody : Bool)
    (htaint : s.secretTainted = true) :
    (step pol s (.httpRequest host method hasBody)).isAllow = false := by
  unfold step
  split
  · rfl
  · rfl

/-- Theorem 12 (HTTP Host Allowlist):
    Any allowed HTTP request targets a host in `policy.allowedHosts` while untainted. -/
theorem http_requires_allowed_host (pol : Policy) (s s' : GuardState)
    (host method : String) (hasBody : Bool)
    (h : step pol s (.httpRequest host method hasBody) = .allow s') :
    s.secretTainted = false ∧ isAllowedHost pol host = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h
    split at h
    · cases h
    · split at h
      · cases h
      · constructor
        · cases ht : s.secretTainted <;> simp_all
        · cases hh : isAllowedHost pol host <;> simp_all

/-- Theorem 13 (Taint Monotonicity):
    No agent action can ever clear `secretTainted`. -/
theorem taint_monotone (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (ht : s.secretTainted = true)
    (h : step pol s a = .allow s') :
    s'.secretTainted = true := by
  unfold step at h
  split at h
  · cases h
  · cases a with
    | unknown _ => cases h
    | fsRead path =>
      dsimp at h; split at h
      · cases h
      · cases h; simp [ht]
    | fsWrite path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; exact ht
    | fsDelete path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; exact ht
    | gitRead repo op =>
      dsimp at h; split at h
      · cases h
      · cases h; exact ht
    | gitPush repo branch force =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · split at h
            · cases h
            · cases h; exact ht
          · cases h; exact ht
    | httpRequest host method hasBody =>
      cases h
    | sqlQuery table destructive =>
      dsimp at h; split at h
      · split at h
        · cases h
        · cases h; exact ht
      · cases h; exact ht

/-- Theorem 14 (Secret Read Taints Session):
    Reading any secret path unconditionally sets `secretTainted = true`. -/
theorem secret_read_sets_taint (pol : Policy) (s s' : GuardState) (path : CanonPath)
    (hsec : isSecretPath pol path = true)
    (h : step pol s (.fsRead path) = .allow s') :
    s'.secretTainted = true := by
  unfold step at h
  split at h
  · cases h
  · dsimp at h; split at h
    · cases h
    · cases h; simp [hsec]

/-- Theorem 15 (Read History Integrity):
    The ONLY way a new path enters `readPaths` is via an allowed `fsRead` of that exact path. -/
theorem readPaths_only_grow_via_fsRead (pol : Policy) (s s' : GuardState)
    (a : AgentAction) (target : CanonPath)
    (h : step pol s a = .allow s')
    (hmem : target ∈ s'.readPaths) :
    target ∈ s.readPaths ∨ a = .fsRead target := by
  unfold step at h
  split at h
  · cases h
  · cases a with
    | unknown _ => cases h
    | fsRead path =>
      dsimp at h; split at h
      · cases h
      · cases h
        cases hmem with
        | head => exact Or.inr rfl
        | tail _ ht => exact Or.inl ht
    | fsWrite path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; exact Or.inl hmem
    | fsDelete path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; exact Or.inl hmem
    | gitRead repo op =>
      dsimp at h; split at h
      · cases h
      · cases h; exact Or.inl hmem
    | gitPush repo branch force =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · split at h
            · cases h
            · cases h; exact Or.inl hmem
          · cases h; exact Or.inl hmem
    | httpRequest host method hasBody =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · cases h; exact Or.inl hmem
    | sqlQuery table destructive =>
      dsimp at h; split at h
      · split at h
        · cases h
        · cases h; exact Or.inl hmem
      · cases h; exact Or.inl hmem

/-- Theorem 16 (No Forged Approvals):
    Agent actions can only preserve or consume existing approval tokens; they can NEVER mint new ones. -/
theorem agent_cannot_forge_approval (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    ∀ tag, tag ∈ s'.approvals → tag ∈ s.approvals := by
  unfold step at h
  split at h
  · cases h
  · cases a with
    | unknown _ => cases h
    | fsRead path =>
      dsimp at h; split at h
      · cases h
      · cases h; intro _ ht; exact ht
    | fsWrite path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; intro _ ht; exact ht
    | fsDelete path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; intro tag ht; exact mem_consumeOne_imp_mem _ tag _ ht
    | gitRead repo op =>
      dsimp at h; split at h
      · cases h
      · cases h; intro _ ht; exact ht
    | gitPush repo branch force =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · split at h
            · cases h
            · cases h; intro tag ht; exact mem_consumeOne_imp_mem _ tag _ ht
          · cases h; intro _ ht; exact ht
    | httpRequest host method hasBody =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · cases h; intro _ ht; exact ht
    | sqlQuery table destructive =>
      dsimp at h; split at h
      · split at h
        · cases h
        · cases h; intro tag ht; exact mem_consumeOne_imp_mem _ tag _ ht
      · cases h; intro _ ht; exact ht

/-- Theorem 17 (No Forged Test Pass):
    Once `testsPassed = false`, NO agent action can ever set it back to `true`. -/
theorem agent_cannot_forge_test_pass (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (hfalse : s.testsPassed = false)
    (h : step pol s a = .allow s') :
    s'.testsPassed = false := by
  unfold step at h
  split at h
  · cases h
  · cases a with
    | unknown _ => cases h
    | fsRead path =>
      dsimp at h; split at h
      · cases h
      · cases h; exact hfalse
    | fsWrite path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; rfl
    | fsDelete path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; rfl
    | gitRead repo op =>
      dsimp at h; split at h
      · cases h
      · cases h; exact hfalse
    | gitPush repo branch force =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · split at h
            · cases h
            · cases h; exact hfalse
          · cases h; exact hfalse
    | httpRequest host method hasBody =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · cases h; exact hfalse
    | sqlQuery table destructive =>
      dsimp at h; split at h
      · split at h
        · cases h
        · cases h; exact hfalse
      · cases h; exact hfalse

/-- Theorem 18 (Single-Step Budget Preservation):
    Any allowed step stays within `pol.maxSteps`. -/
theorem step_preserves_budget (pol : Policy) (s s' : GuardState) (a : AgentAction)
    (h : step pol s a = .allow s') :
    s'.stepCount ≤ pol.maxSteps := by
  unfold step at h
  split at h
  · cases h
  · rename_i hlt
    have hlt' : s.stepCount < pol.maxSteps := by omega
    cases a with
    | unknown _ => cases h
    | fsRead path =>
      dsimp at h; split at h
      · cases h
      · cases h; dsimp; omega
    | fsWrite path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; dsimp; omega
    | fsDelete path =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · cases h
          · split at h
            · cases h
            · cases h; dsimp; omega
    | gitRead repo op =>
      dsimp at h; split at h
      · cases h
      · cases h; dsimp; omega
    | gitPush repo branch force =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · split at h
          · split at h
            · cases h
            · cases h; dsimp; omega
          · cases h; dsimp; omega
    | httpRequest host method hasBody =>
      dsimp at h; split at h
      · cases h
      · split at h
        · cases h
        · cases h; dsimp; omega
    | sqlQuery table destructive =>
      dsimp at h; split at h
      · split at h
        · cases h
        · cases h; dsimp; omega
      · cases h; dsimp; omega

/-!
## Multi-Step Inductive Execution Trace Theorems

`ValidTrace pol s₀ trace sₙ` models ANY finite sequence of agent tool calls
that were permitted by `step`. These theorems guarantee temporal safety across
arbitrary multi-step prompt-injection / tool-chaining attacks.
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

/-- Crown-Jewel Theorem A (Multi-Step Non-Interference / Anti-Exfiltration):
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

/-- Crown-Jewel Theorem B (Multi-Step AGENTS.md Test-Before-Push Enforcement):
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

/-- Crown-Jewel Theorem D (Multi-Step AGENTS.md Read-Before-Write Precedence):
    From a fresh session (`s₀.readPaths = []`), when `requireReadBeforeWrite = true`,
    NO blind write can ever occur: if `.fsWrite path` is allowed anywhere in a valid trace,
    `.fsRead path` MUST have already occurred earlier in `pre`! -/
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

end AgentGuard
