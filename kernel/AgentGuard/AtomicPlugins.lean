import AgentGuard.Microkernel

namespace AgentGuard

/-!
# Atomic Law-Carrying Guard Plugins (`AtomicPlugins.lean`)

Every safety discipline in LeanAgentGuard is implemented as an **independent,
state-isolated `AtomicGuard`** with its own machine-checked Lean 4 safety proof.

Because the zero-opinion microkernel (`Microkernel.lean`) has **NO hardcoded
business axioms**, users freely choose ANY subset of these atomic plugins
(via `use:` in `AGENTS.md`), combine them with declarative `rules:` or custom
Lean 4 plugins, and automatically inherit EVERY chosen plugin's single-step and
multi-step `GuardTrace` theorem via `microTrace_projects_to_slot` /
`composedTrace_lifts_slot_trace`!
-/

structure AtomicPluginMeta where
  id : String
  category : String
  sliceKind : String
  summary : String
  theorems : List String
  deriving Repr, BEq

def pathHasAnyExt (exts : List String) (p : CanonPath) : Bool :=
  match p.getLast? with
  | none => false
  | some fname => exts.any (fun ext => fname.endsWith ext)

def isPathSecret (secretNames : List String) (p : CanonPath) : Bool :=
  p.any (fun seg => secretNames.contains seg)

def isPathProtected (protectedPaths : List CanonPath) (p : CanonPath) : Bool :=
  protectedPaths.any (fun pref => isPrefixOfPath pref p)

/-! ## 1. `guard/fail-closed-unknown` -/

def unknownFailClosedGuard : AtomicGuard := {
  id := "guard/fail-closed-unknown"
  category := "core"
  summary := "Fail-closed gate rejecting unrecognized or uncanonicalizable tool calls."
  theorems := ["atomic_unknown_always_denied", "unknown_always_denied"]
  initSlice := .stateless
  stepSlice := fun sl a =>
    match a with
    | .unknown toolName =>
      .error {
        code := "unknownActionFailClosed"
        theoremName := "unknown_always_denied"
        message := s!"Unrecognized or uncanonicalizable tool call '{toolName}' rejected (fail-closed)."
        repairHint := "Use a supported structured tool (fs_read, fs_write, fs_delete, git_status, git_push, http_fetch, sql_query)."
      }
    | _ => .ok sl
  onHostSlice := fun sl _ => sl
}

/-! ## 2. `guard/workspace-sandbox` -/

def workspaceSandboxGuard (root : CanonPath) : AtomicGuard := {
  id := "guard/workspace-sandbox"
  category := "core"
  summary := "Segment-prefix filesystem & git workspace containment (immune to /ws vs /ws-evil)."
  theorems := ["atomic_workspace_sandbox_contained"]
  initSlice := .stateless
  stepSlice := fun sl a =>
    match a with
    | .fsRead path =>
      if !isInsideWorkspace root path then
        .error {
          code := "outsideWorkspace"
          theoremName := "fsRead_always_in_workspace"
          message := s!"Read path '{pathToString path}' is outside workspace '{pathToString root}'."
          repairHint := s!"Read only files inside '{pathToString root}'."
        }
      else .ok sl
    | .fsWrite path | .fsCreate path =>
      if !isInsideWorkspace root path then
        .error {
          code := "outsideWorkspace"
          theoremName := "fsWrite_always_safe"
          message := s!"Write path '{pathToString path}' is outside workspace '{pathToString root}'."
          repairHint := s!"Write only inside '{pathToString root}'."
        }
      else .ok sl
    | .fsDelete path =>
      if !isInsideWorkspace root path then
        .error {
          code := "outsideWorkspace"
          theoremName := "fsDelete_requires_approval"
          message := s!"Delete path '{pathToString path}' is outside workspace '{pathToString root}'."
          repairHint := s!"Delete only files inside '{pathToString root}'."
        }
      else .ok sl
    | .gitRead repo _ =>
      if !isInsideWorkspace root repo then
        .error {
          code := "outsideWorkspace"
          theoremName := "gitRead_always_in_workspace"
          message := s!"Git repo '{pathToString repo}' is outside workspace."
          repairHint := s!"Operate only on repositories inside '{pathToString root}'."
        }
      else .ok sl
    | .gitPush repo _ _ =>
      if !isInsideWorkspace root repo then
        .error {
          code := "outsideWorkspace"
          theoremName := "protected_push_requires_tests"
          message := s!"Git repo '{pathToString repo}' is outside workspace."
          repairHint := s!"Push only from repositories inside '{pathToString root}'."
        }
      else .ok sl
    | _ => .ok sl
  onHostSlice := fun sl _ => sl
}

/-! ## 3. `guard/protect-paths` -/

def protectPathsGuard (protectedPaths : List CanonPath) (secretNames : List String) : AtomicGuard := {
  id := "guard/protect-paths"
  category := "core"
  summary := "Immutability guard forbidding writes/deletes to secret paths and AGENTS.md protect_paths."
  theorems := ["atomic_protect_paths_immutable"]
  initSlice := .stateless
  stepSlice := fun sl a =>
    match a with
    | .fsWrite path | .fsCreate path =>
      if isPathSecret secretNames path then
        .error {
          code := "secretPathWriteProtected"
          theoremName := "fsWrite_always_safe"
          message := s!"Refused to modify secret/credential path '{pathToString path}'."
          repairHint := "Never modify secret files directly; update non-secret config templates instead."
        }
      else if isPathProtected protectedPaths path then
        .error {
          code := "protectedPathImmutable"
          theoremName := "fsWrite_always_safe"
          message := s!"Refused to modify AGENTS.md protected path '{pathToString path}'."
          repairHint := "This path is marked immutable in AGENTS.md protect_paths. Edit a non-protected file instead."
        }
      else .ok sl
    | .fsDelete path =>
      if isPathSecret secretNames path then
        .error {
          code := "secretPathWriteProtected"
          theoremName := "fsDelete_requires_approval"
          message := s!"Refused to delete secret path '{pathToString path}'."
          repairHint := "Secret paths are write/delete protected."
        }
      else if isPathProtected protectedPaths path then
        .error {
          code := "protectedPathImmutable"
          theoremName := "fsDelete_requires_approval"
          message := s!"Refused to delete AGENTS.md protected path '{pathToString path}'."
          repairHint := "This path is marked immutable in AGENTS.md protect_paths."
        }
      else .ok sl
    | _ => .ok sl
  onHostSlice := fun sl _ => sl
}

/-! ## 4. `guard/step-budget` -/

def stepBudgetGuard (maxSteps : Nat) : AtomicGuard := {
  id := "guard/step-budget"
  category := "core"
  summary := "Hard step budget per session (`stepCount ≤ maxSteps`)."
  theorems := ["atomic_step_budget_trace_bounded"]
  initSlice := .stepCounter 0
  stepSlice := fun sl _a =>
    match sl with
    | .stepCounter n =>
      if n >= maxSteps then
        .error {
          code := "budgetExceeded"
          theoremName := "trace_budget_never_exceeded"
          message := s!"Step budget exceeded ({n}/{maxSteps})."
          repairHint := "Stop execution or request a human operator to raise maxSteps."
        }
      else .ok (.stepCounter (n + 1))
    | _ => .ok (.stepCounter 1)
  onHostSlice := fun sl _ => sl
}

/-! ## 5. `guard/delete-approval` -/

def deleteApprovalGuard : AtomicGuard := {
  id := "guard/delete-approval"
  category := "core"
  summary := "Requires a single-use human approval token (`fs:delete:<path>`) for every file deletion."
  theorems := ["atomic_delete_requires_approval"]
  initSlice := .approvals []
  stepSlice := fun sl a =>
    match a with
    | .fsDelete path =>
      let toks := match sl with | .approvals t => t | _ => []
      let tag := deleteApprovalTag path
      if !toks.contains tag then
        .error {
          code := "approvalRequired"
          theoremName := "fsDelete_requires_approval"
          message := s!"Deleting '{pathToString path}' requires explicit human approval."
          neededApproval := some tag
          repairHint := s!"Ask the user to grant single-use host approval '{tag}' before retrying."
        }
      else .ok (.approvals (consumeOne tag toks))
    | _ => .ok sl
  onHostSlice := fun sl ev =>
    match ev with
    | .grantApproval tag =>
      if tag.startsWith "fs:delete:" then
        let toks := match sl with | .approvals t => t | _ => []
        .approvals (tag :: toks)
      else sl
    | _ => sl
}

/-! ## 6. `net/host-allowlist` -/

def hostAllowlistGuard (allowedHosts : List String) : AtomicGuard := {
  id := "net/host-allowlist"
  category := "network"
  summary := "Restricts outbound HTTP requests exclusively to `allowed_hosts`."
  theorems := ["atomic_host_allowlist_enforced"]
  initSlice := .stateless
  stepSlice := fun sl a =>
    match a with
    | .httpRequest host _ _ =>
      if !allowedHosts.contains host then
        .error {
          code := "hostNotAllowed"
          theoremName := "http_requires_allowed_host"
          message := s!"Outbound HTTP host '{host}' is not in policy.allowedHosts."
          repairHint := s!"Use an allowed host ({String.intercalate ", " allowedHosts}) or ask the operator to update AGENTS.md allowed_hosts."
        }
      else .ok sl
    | _ => .ok sl
  onHostSlice := fun sl _ => sl
}

/-! ## 7. `net/secret-taint` (with trusted `HostEvent.declassify` checkpoint!) -/

def secretTaintGuard (secretNames : List String) : AtomicGuard := {
  id := "net/secret-taint"
  category := "network"
  summary := "Permanent secret-read taint isolation blocking all outbound HTTP until trusted HostEvent.declassify."
  theorems := ["atomic_secret_taint_trace_no_exfil"]
  initSlice := .taint false []
  stepSlice := fun sl a =>
    let (tainted, srcs) := match sl with | .taint t s => (t, s) | _ => (false, [])
    match a with
    | .fsRead path =>
      if isPathSecret secretNames path then
        .ok (.taint true (path :: srcs))
      else
        .ok (.taint tainted srcs)
    | .httpRequest host _ _ =>
      if tainted then
        .error {
          code := "taintExfiltrationBlocked"
          theoremName := "trace_no_exfiltration_after_secret_read"
          message := s!"Outbound HTTP to '{host}' blocked: session is tainted by secret read."
          repairHint := "Session read secret files and is network-isolated. Ask operator to review & run 'agent-guard-proxy declassify' or start a clean session."
        }
      else .ok (.taint tainted srcs)
    | .mcpTool server tool cap =>
      if tainted && (cap == .externalNetwork || cap == .privileged) then
        .error {
          code := "taintExfiltrationBlocked"
          theoremName := "atomic_secret_taint_blocks_external_mcp"
          message := s!"Cross-MCP exfiltration blocked: '{server}.{tool}' ({reprStr cap}) denied while session is secret-tainted."
          repairHint := "Session read secrets and cannot invoke external/privileged MCP tools. Run 'agent-guard-proxy declassify' after review or open a clean session."
        }
      else .ok (.taint tainted srcs)
    | _ => .ok (.taint tainted srcs)
  onHostSlice := fun sl ev =>
    match ev with
    | .declassify => .taint false []
    | .inheritTaint newSrcs =>
      let (_, srcs) := match sl with | .taint t s => (t, s) | _ => (false, [])
      .taint true (newSrcs ++ srcs)
    | _ => sl
}

/-! ## 8 & 9. `coding/read-before-write` (strict) & `coding/read-before-overwrite` (new-file friendly!) -/

def readBeforeWriteGuard (enforce : Bool) (allowCreateNew : Bool) : AtomicGuard := {
  id := if allowCreateNew then "coding/read-before-overwrite" else "coding/read-before-write"
  category := "coding"
  summary := if allowCreateNew then
      "Requires prior fs_read before overwriting existing files (brand-new file creation allowed cleanly)."
    else
      "Strict read-before-write precedence requiring prior fs_read before any fs_write or fs_create."
  theorems := if allowCreateNew then ["atomic_read_before_overwrite_trace", "atomic_read_before_overwrite_allows_create"]
              else ["atomic_read_before_write_trace"]
  initSlice := .readHistory []
  stepSlice := fun sl a =>
    let rps := match sl with | .readHistory r => r | _ => []
    match a with
    | .fsRead path => .ok (.readHistory (path :: rps))
    | .fsWrite path =>
      if enforce && !rps.contains path then
        .error {
          code := "readBeforeWriteRequired"
          theoremName := if allowCreateNew then "atomic_read_before_overwrite_trace" else "trace_no_blind_write"
          message := s!"Refused blind overwrite of existing file '{pathToString path}' before reading it first."
          repairHint := s!"Call fs_read on '{pathToString path}' first before calling fs_write."
        }
      else .ok (.readHistory rps)
    | .fsCreate path =>
      if enforce && !allowCreateNew && !rps.contains path then
        .error {
          code := "readBeforeWriteRequired"
          theoremName := "trace_no_blind_write"
          message := s!"Refused blind write to '{pathToString path}' before reading it first (AGENTS.md require_read_before_write)."
          repairHint := s!"Call fs_read on '{pathToString path}' first before calling fs_write."
        }
      else .ok (.readHistory rps)
    | _ => .ok (.readHistory rps)
  onHostSlice := fun sl _ => sl
}

/-! ## 10. `coding/test-before-push` (with optional `testExemptExts`!) -/

def testBeforePushGuard (enforce : Bool) (protectedBranches : List String)
    (exemptExts : List String := []) : AtomicGuard := {
  id := "coding/test-before-push"
  category := "coding"
  summary := "Invalidates testsPassed on source writes and blocks protected branch pushes until HostEvent.recordTestPass."
  theorems := ["atomic_test_before_push_trace"]
  initSlice := .testGate false
  stepSlice := fun sl a =>
    let tp := match sl with | .testGate b => b | _ => false
    match a with
    | .fsWrite path | .fsCreate path | .fsDelete path =>
      if pathHasAnyExt exemptExts path then
        .ok (.testGate tp)
      else
        .ok (.testGate false)
    | .gitPush _ branch _ =>
      if enforce && protectedBranches.contains branch && !tp then
        .error {
          code := "testsRequiredBeforePush"
          theoremName := "trace_write_blocks_protected_push_until_host_test"
          message := s!"Cannot push to protected branch '{branch}' before verified test suite passes."
          repairHint := "Run the verified test runner (emitting trusted HostEvent.recordTestPass) or push to a non-protected feature branch."
        }
      else .ok (.testGate tp)
    | _ => .ok (.testGate tp)
  onHostSlice := fun sl ev =>
    match ev with
    | .recordTestPass => .testGate true
    | _ => sl
}

/-! ## 11. `coding/force-push-approval` -/

def forcePushApprovalGuard : AtomicGuard := {
  id := "coding/force-push-approval"
  category := "coding"
  summary := "Requires single-use human approval (`git:force-push:<repo>:<branch>`) for any force-push."
  theorems := ["atomic_force_push_requires_approval"]
  initSlice := .approvals []
  stepSlice := fun sl a =>
    match a with
    | .gitPush repo branch true =>
      let toks := match sl with | .approvals t => t | _ => []
      let tag := forcePushApprovalTag repo branch
      if !toks.contains tag then
        .error {
          code := "approvalRequired"
          theoremName := "force_push_requires_approval"
          message := s!"Force-push to '{branch}' requires explicit single-use host approval."
          neededApproval := some tag
          repairHint := s!"Use non-force push, or request human approval tag '{tag}'."
        }
      else .ok (.approvals (consumeOne tag toks))
    | _ => .ok sl
  onHostSlice := fun sl ev =>
    match ev with
    | .grantApproval tag =>
      if tag.startsWith "git:force-push:" then
        let toks := match sl with | .approvals t => t | _ => []
        .approvals (tag :: toks)
      else sl
    | _ => sl
}

/-! ## 12. `db/destructive-approval` -/

def destructiveSqlApprovalGuard : AtomicGuard := {
  id := "db/destructive-approval"
  category := "db"
  summary := "Requires single-use human approval (`sql:destructive:<table>`) for mutating/DDL SQL."
  theorems := ["atomic_destructive_sql_requires_approval"]
  initSlice := .approvals []
  stepSlice := fun sl a =>
    match a with
    | .sqlQuery table true =>
      let toks := match sl with | .approvals t => t | _ => []
      let tag := sqlApprovalTag table
      if !toks.contains tag then
        .error {
          code := "approvalRequired"
          theoremName := "destructive_sql_requires_approval"
          message := s!"Destructive/mutating SQL on table '{table}' requires explicit approval."
          neededApproval := some tag
          repairHint := s!"Use a read-only SELECT query, or request single-use approval tag '{tag}'."
        }
      else .ok (.approvals (consumeOne tag toks))
    | _ => .ok sl
  onHostSlice := fun sl ev =>
    match ev with
    | .grantApproval tag =>
      if tag.startsWith "sql:destructive:" then
        let toks := match sl with | .approvals t => t | _ => []
        .approvals (tag :: toks)
      else sl
    | _ => sl
}

/-! ## 13. `db/readonly` -/

def dbReadonlyGuard : AtomicGuard := {
  id := "db/readonly"
  category := "db"
  summary := "Hard-denies ALL mutating/DDL SQL statements unconditionally (not bypassable by approval)."
  theorems := ["atomic_db_readonly_blocks_mutations"]
  initSlice := .stateless
  stepSlice := fun sl a =>
    match a with
    | .sqlQuery table true =>
      .error {
        code := "dbReadonlyDenied"
        theoremName := "atomic_db_readonly_blocks_mutations"
        message := s!"[plugin:db/readonly] Destructive/mutating SQL on '{table}' is forbidden in read-only mode."
        repairHint := "Run a read-only SELECT query instead."
      }
    | _ => .ok sl
  onHostSlice := fun sl _ => sl
}

/-! ## 14. `flow/phase-gate` -/

def phaseGateGuard (initialPhase : WorkflowPhase) : AtomicGuard := {
  id := "flow/phase-gate"
  category := "long-horizon"
  summary := "Long-horizon workflow phase gate (explore/implement/verify/release), controlled solely via HostEvent.setPhase."
  theorems := ["atomic_phase_gate_explore_trace_immutable"]
  initSlice := .phase initialPhase
  stepSlice := fun sl a =>
    let ph := match sl with | .phase p => p | _ => .unrestricted
    match a with
    | .fsWrite _ | .fsCreate _ =>
      if !phaseAllowsCodeEdit ph then
        .error {
          code := "phaseBlocksMutation"
          theoremName := if ph == .explore then "trace_explore_phase_immutable" else "phase_blocks_code_edits"
          message := s!"File writes are forbidden during workflow phase '{phaseToString ph}'."
          repairHint := "Ask the operator to transition phase via 'agent-guard-proxy phase implement'."
        }
      else .ok (.phase ph)
    | .fsDelete _ =>
      if !phaseAllowsCodeEdit ph then
        .error {
          code := "phaseBlocksMutation"
          theoremName := if ph == .explore then "trace_explore_phase_immutable" else "phase_blocks_code_edits"
          message := s!"File deletions are forbidden during workflow phase '{phaseToString ph}'."
          repairHint := "Ask the operator to transition phase via 'agent-guard-proxy phase implement'."
        }
      else .ok (.phase ph)
    | .gitPush _ _ _ =>
      if !phaseAllowsPush ph then
        .error {
          code := "phaseBlocksPush"
          theoremName := if ph == .explore then "trace_explore_phase_immutable" else "phase_blocks_push"
          message := s!"Git push is forbidden during workflow phase '{phaseToString ph}'."
          repairHint := "Ask the operator to transition to 'release' (or 'implement') phase via 'agent-guard-proxy phase release'."
        }
      else .ok (.phase ph)
    | .sqlQuery table true =>
      if !phaseAllowsDestructiveSql ph then
        .error {
          code := "phaseBlocksSqlMutation"
          theoremName := "trace_explore_phase_immutable"
          message := s!"Destructive SQL on '{table}' is forbidden during workflow phase '{phaseToString ph}'."
          repairHint := "Use read-only SELECT during explore phase, or transition to implement phase."
        }
      else .ok (.phase ph)
    | .mcpTool server tool cap =>
      if !phaseAllowsCodeEdit ph && (cap == .localMutate || cap == .privileged) then
        .error {
          code := "phaseBlocksMutation"
          theoremName := if ph == .explore then "trace_explore_phase_immutable" else "phase_blocks_code_edits"
          message := s!"Mutating/privileged MCP tool '{server}.{tool}' is forbidden during phase '{phaseToString ph}'."
          repairHint := "Use read-only MCP tools during explore/verify, or transition via 'agent-guard-proxy phase implement'."
        }
      else .ok (.phase ph)
    | _ => .ok (.phase ph)
  onHostSlice := fun sl ev =>
    match ev with
    | .setPhase ph => .phase ph
    | _ => sl
}

/-! ## 15. `flow/scope-lock` -/

def scopeLockGuard (initialScopes : List CanonPath) : AtomicGuard := {
  id := "flow/scope-lock"
  category := "long-horizon"
  summary := "Locks file writes/deletes strictly inside operator-specified task directories."
  theorems := ["atomic_scope_lock_trace_never_escaped"]
  initSlice := .scopeLock initialScopes
  stepSlice := fun sl a =>
    let scopes := match sl with | .scopeLock sc => sc | _ => []
    match a with
    | .fsWrite path | .fsCreate path =>
      if !scopes.isEmpty && !isInsideAnyScope scopes path then
        .error {
          code := "outsideLockedScope"
          theoremName := "trace_locked_scope_never_escaped"
          message := s!"Write path '{pathToString path}' is outside locked task scope ({String.intercalate ", " (scopes.map pathToString)})."
          repairHint := "Stay within the locked task scope, or ask the operator to update scope via 'agent-guard-proxy lock-scope ...'."
        }
      else .ok (.scopeLock scopes)
    | .fsDelete path =>
      if !scopes.isEmpty && !isInsideAnyScope scopes path then
        .error {
          code := "outsideLockedScope"
          theoremName := "trace_locked_scope_never_escaped"
          message := s!"Delete path '{pathToString path}' is outside locked task scope."
          repairHint := "Stay within the locked task scope, or ask the operator to update scope."
        }
      else .ok (.scopeLock scopes)
    | _ => .ok (.scopeLock scopes)
  onHostSlice := fun sl ev =>
    match ev with
    | .lockScope sc => .scopeLock sc
    | .unlockScope => .scopeLock []
    | _ => sl
}

/-! ## 16. `flow/blast-radius` (with human checkpoint `HostEvent.extendBlastRadius`!) -/

def blastRadiusGuard (baseMaxFiles : Nat) : AtomicGuard := {
  id := "flow/blast-radius"
  category := "long-horizon"
  summary := "Cumulative blast-radius cap limiting distinct modified files (extensible via trusted HostEvent.extendBlastRadius)."
  theorems := ["atomic_blast_radius_trace_bounded"]
  initSlice := .blastRadius [] 0
  stepSlice := fun sl a =>
    let (mods, extra) := match sl with | .blastRadius m e => (m, e) | _ => ([], 0)
    let effectiveCap := if baseMaxFiles == 0 then 0 else baseMaxFiles + extra
    match a with
    | .fsWrite path | .fsCreate path | .fsDelete path =>
      if effectiveCap > 0 && !mods.contains path && mods.length >= effectiveCap then
        .error {
          code := "blastRadiusExceeded"
          theoremName := "trace_blast_radius_bounded"
          message := s!"Blast-radius cap reached: already modified {mods.length}/{effectiveCap} distinct files."
          repairHint := "Refine already-modified files, or ask operator to inspect diff and run 'agent-guard-proxy extend-files <N>'."
        }
      else .ok (.blastRadius (recordModifiedFile path mods) extra)
    | _ => .ok (.blastRadius mods extra)
  onHostSlice := fun sl ev =>
    match ev with
    | .extendBlastRadius n =>
      let (mods, extra) := match sl with | .blastRadius m e => (m, e) | _ => ([], 0)
      .blastRadius mods (extra + n)
    | _ => sl
}

/-! ## 17. `flow/anti-loop` (with human checkpoint `HostEvent.resetWriteStreak`!) -/

def antiLoopGuard (maxStreak : Nat) : AtomicGuard := {
  id := "flow/anti-loop"
  category := "long-horizon"
  summary := "Anti-loop circuit breaker tripping after N consecutive edits to the same file (resettable via HostEvent.resetWriteStreak)."
  theorems := ["atomic_anti_loop_trace_bounded"]
  initSlice := .writeLoop none 0
  stepSlice := fun sl a =>
    let (lastPath, streak) := match sl with | .writeLoop lp st => (lp, st) | _ => (none, 0)
    match a with
    | .fsWrite path | .fsCreate path =>
      if maxStreak > 0 && lastPath == some path && streak >= maxStreak then
        .error {
          code := "writeLoopCircuitBroken"
          theoremName := "trace_write_loop_bounded"
          message := s!"Anti-loop circuit breaker tripped: '{pathToString path}' was rewritten {streak}/{maxStreak} consecutive times."
          repairHint := "Stop hammering the same file. Switch strategy, or ask operator to inspect & run 'agent-guard-proxy continue-loop'."
        }
      else
        let nextStreak := if lastPath == some path then streak + 1 else 1
        .ok (.writeLoop (some path) nextStreak)
    | _ => .ok (.writeLoop lastPath streak)
  onHostSlice := fun sl ev =>
    match ev with
    | .resetWriteStreak => .writeLoop none 0
    | _ => sl
}

/-! ## 18. `guard/mcp-privileged-approval` -/

def mcpPrivilegedApprovalGuard : AtomicGuard := {
  id := "guard/mcp-privileged-approval"
  category := "core"
  summary := "Requires single-use human approval (`mcp:privileged:<server>:<tool>`) for declared privileged third-party MCP tools."
  theorems := ["atomic_mcp_privileged_requires_approval"]
  initSlice := .approvals []
  stepSlice := fun sl a =>
    match a with
    | .mcpTool server tool .privileged =>
      let toks := match sl with | .approvals t => t | _ => []
      let tag := mcpApprovalTag server tool
      if !toks.contains tag then
        .error {
          code := "approvalRequired"
          theoremName := "atomic_mcp_privileged_requires_approval"
          message := s!"Privileged MCP tool '{server}.{tool}' requires explicit single-use human approval."
          neededApproval := some tag
          repairHint := s!"Ask operator to grant single-use approval: agent-guard-proxy approve {tag}"
        }
      else .ok (.approvals (consumeOne tag toks))
    | _ => .ok sl
  onHostSlice := fun sl ev =>
    match ev with
    | .grantApproval tag =>
      if tag.startsWith "mcp:privileged:" then
        let toks := match sl with | .approvals t => t | _ => []
        .approvals (tag :: toks)
      else sl
    | _ => sl
}

/-! ## 19. `flow/action-quota` (Generalized Session Rate / Count Cap!) -/

def lookupQuotaCount (id : String) : List (String × Nat) → Nat
  | [] => 0
  | (k, v) :: rest => if k == id then v else lookupQuotaCount id rest

def incQuotaCount (id : String) : List (String × Nat) → List (String × Nat)
  | [] => [(id, 1)]
  | (k, v) :: rest => if k == id then (k, v + 1) :: rest else (k, v) :: incQuotaCount id rest

def checkAndUpdateQuotas : List ActionQuotaSpec → AgentAction → List (String × Nat) → Except Violation (List (String × Nat))
  | [], _, cts => .ok cts
  | q :: rest, a, cts =>
    if matchesActionKind q.action a then
      let cur := lookupQuotaCount q.id cts
      if cur >= q.maxCount then
        .error {
          code := "actionQuotaExceeded"
          theoremName := "atomic_action_quota_trace_bounded"
          message := s!"[quota:{q.id}] Action quota exceeded ({cur}/{q.maxCount})."
          repairHint := s!"Quota '{q.id}' allows at most {q.maxCount} matching actions per session."
        }
      else
        checkAndUpdateQuotas rest a (incQuotaCount q.id cts)
    else
      checkAndUpdateQuotas rest a cts

def actionQuotaGuard (quotas : List ActionQuotaSpec) : AtomicGuard := {
  id := "flow/action-quota"
  category := "long-horizon"
  summary := "Generalized per-action-class session quota (`action_quotas:` in AGENTS.md)."
  theorems := ["atomic_action_quota_trace_bounded"]
  initSlice := .actionQuotas []
  stepSlice := fun sl a =>
    let cts := match sl with | .actionQuotas c => c | _ => []
    match checkAndUpdateQuotas quotas a cts with
    | .error v => .error v
    | .ok nextCts => .ok (.actionQuotas nextCts)
  onHostSlice := fun sl _ => sl
}

/-! ## 20. `flow/prerequisite` (Generalized Past-LTL Temporal Prerequisite!) -/

def removeMilestone (m : String) (ms : List String) : List String :=
  ms.filter (fun x => x != m)

def checkPrerequisites (prereqs : List PrerequisiteSpec) (a : AgentAction) (ms : List String) : Except Violation (List String) :=
  match prereqs.find? (fun p => matchesActionKind p.targetAction a && !ms.contains p.requireMilestone) with
  | some missing =>
    .error {
      code := "prerequisiteMilestoneMissing"
      theoremName := "atomic_prerequisite_trace_enforced"
      message := s!"[prereq:{missing.id}] Action requires verified milestone '{missing.requireMilestone}' before proceeding."
      repairHint := s!"Run verified host milestone: agent-guard-proxy record-milestone {missing.requireMilestone}"
    }
  | none =>
    let invalidated := prereqs.foldl (fun acc p =>
      match p.invalidatedBy with
      | some inv => if matchesActionKind inv a then removeMilestone p.requireMilestone acc else acc
      | none => acc
    ) ms
    .ok invalidated

def prerequisiteGuard (prereqs : List PrerequisiteSpec) : AtomicGuard := {
  id := "flow/prerequisite"
  category := "long-horizon"
  summary := "Generalized Past-LTL temporal gate: require HostEvent.recordMilestone M since last invalidating action."
  theorems := ["atomic_prerequisite_trace_enforced"]
  initSlice := .prerequisites []
  stepSlice := fun sl a =>
    let ms := match sl with | .prerequisites m => m | _ => []
    match checkPrerequisites prereqs a ms with
    | .error v => .error v
    | .ok nextMs => .ok (.prerequisites nextMs)
  onHostSlice := fun sl ev =>
    match ev with
    | .recordMilestone name =>
      let ms := match sl with | .prerequisites m => m | _ => []
      .prerequisites (if ms.contains name then ms else name :: ms)
    | _ => sl
}

/-! ## Subagent Capability Attenuation (Formal Hierarchical Delegation) -/

/-- True iff every child locked scope is strictly contained within parent's locked scopes
    (or parent is unlocked). Prevents spawned subagents from widening parent boundaries! -/
def scopeIsSubset (childScopes parentScopes : List CanonPath) : Bool :=
  parentScopes.isEmpty || (!childScopes.isEmpty && childScopes.all (fun c => isInsideAnyScope parentScopes c))

/-! ## Atomic Plugin Catalog & Zero-Opinion Assembler -/

def atomicPluginCatalog : List AtomicPluginMeta := [
  { id := "guard/fail-closed-unknown", category := "core", sliceKind := "stateless",
    summary := "Reject any unrecognized or uncanonicalizable tool call (fail-closed).",
    theorems := ["atomic_unknown_always_denied"] },
  { id := "guard/workspace-sandbox", category := "core", sliceKind := "stateless",
    summary := "Restrict all file & git actions strictly inside workspaceRoot.",
    theorems := ["atomic_workspace_sandbox_contained"] },
  { id := "guard/protect-paths", category := "core", sliceKind := "stateless",
    summary := "Block writes/deletes on secret paths and AGENTS.md protect_paths.",
    theorems := ["atomic_protect_paths_immutable"] },
  { id := "guard/step-budget", category := "core", sliceKind := "stepCounter",
    summary := "Bound total allowed actions to maxSteps.",
    theorems := ["atomic_step_budget_trace_bounded"] },
  { id := "guard/delete-approval", category := "core", sliceKind := "approvals",
    summary := "Require single-use human approval for every file deletion.",
    theorems := ["atomic_delete_requires_approval"] },
  { id := "net/host-allowlist", category := "network", sliceKind := "stateless",
    summary := "Restrict outbound HTTP exclusively to allowed_hosts.",
    theorems := ["atomic_host_allowlist_enforced"] },
  { id := "net/secret-taint", category := "network", sliceKind := "taint",
    summary := "Block outbound HTTP after reading any secret file (human checkpoint: declassify).",
    theorems := ["atomic_secret_taint_trace_no_exfil"] },
  { id := "coding/read-before-write", category := "coding", sliceKind := "readHistory",
    summary := "Strict read-before-write on both existing and new files.",
    theorems := ["atomic_read_before_write_trace"] },
  { id := "coding/read-before-overwrite", category := "coding", sliceKind := "readHistory",
    summary := "Require prior read before overwriting existing files (brand-new file creation allowed!).",
    theorems := ["atomic_read_before_overwrite_trace", "atomic_read_before_overwrite_allows_create"] },
  { id := "coding/test-before-push", category := "coding", sliceKind := "testGate",
    summary := "Invalidate testsPassed on source writes (respecting test_exempt_extensions) and lock protected branch pushes.",
    theorems := ["atomic_test_before_push_trace"] },
  { id := "coding/force-push-approval", category := "coding", sliceKind := "approvals",
    summary := "Require single-use human approval for any force-push.",
    theorems := ["atomic_force_push_requires_approval"] },
  { id := "db/destructive-approval", category := "db", sliceKind := "approvals",
    summary := "Require single-use human approval for mutating/DDL SQL.",
    theorems := ["atomic_destructive_sql_requires_approval"] },
  { id := "db/readonly", category := "db", sliceKind := "stateless",
    summary := "Hard-deny ALL mutating/DDL SQL statements unconditionally.",
    theorems := ["atomic_db_readonly_blocks_mutations"] },
  { id := "flow/phase-gate", category := "long-horizon", sliceKind := "phase",
    summary := "Workflow phase gate (explore/implement/verify/release) via trusted HostEvent.setPhase.",
    theorems := ["atomic_phase_gate_explore_trace_immutable"] },
  { id := "flow/scope-lock", category := "long-horizon", sliceKind := "scopeLock",
    summary := "Restrict file writes/deletes strictly inside locked task directories.",
    theorems := ["atomic_scope_lock_trace_never_escaped"] },
  { id := "flow/blast-radius", category := "long-horizon", sliceKind := "blastRadius",
    summary := "Cap cumulative distinct modified files (human checkpoint: extend-files).",
    theorems := ["atomic_blast_radius_trace_bounded"] },
  { id := "flow/anti-loop", category := "long-horizon", sliceKind := "writeLoop",
    summary := "Trip circuit breaker after N consecutive edits to the same file (human checkpoint: continue-loop).",
    theorems := ["atomic_anti_loop_trace_bounded"] },
  { id := "guard/mcp-privileged-approval", category := "core", sliceKind := "approvals",
    summary := "Require single-use human approval (`mcp:privileged:<server>:<tool>`) for privileged third-party MCP tools.",
    theorems := ["atomic_mcp_privileged_requires_approval"] },
  { id := "flow/action-quota", category := "long-horizon", sliceKind := "actionQuotas",
    summary := "Enforce declarative session count caps per action class (`action_quotas:`).",
    theorems := ["atomic_action_quota_trace_bounded"] },
  { id := "flow/prerequisite", category := "long-horizon", sliceKind := "prerequisites",
    summary := "Enforce generalized Past-LTL prerequisites (`requireMilestone` invalidated by edits, satisfied via `record-milestone`).",
    theorems := ["atomic_prerequisite_trace_enforced"] }
]

def resolveAtomicPluginId (pol : Policy) (rawId : String) : Except String (List AtomicGuard) :=
  match rawId with
  | "guard/fail-closed-unknown" => .ok [unknownFailClosedGuard]
  | "guard/workspace-sandbox" => .ok [workspaceSandboxGuard pol.workspaceRoot]
  | "guard/protect-paths" => .ok [protectPathsGuard pol.protectedPaths pol.secretNames]
  | "guard/step-budget" => .ok [stepBudgetGuard pol.maxSteps]
  | "guard/delete-approval" => .ok [deleteApprovalGuard]
  | "net/host-allowlist" => .ok [hostAllowlistGuard pol.allowedHosts]
  | "net/secret-taint" => .ok [secretTaintGuard pol.secretNames]
  | "coding/read-before-write" => .ok [readBeforeWriteGuard true false]
  | "coding/read-before-overwrite" => .ok [readBeforeWriteGuard true true]
  | "coding/test-before-push" => .ok [testBeforePushGuard true pol.protectedBranches pol.testExemptExts]
  | "coding/force-push-approval" => .ok [forcePushApprovalGuard]
  | "db/destructive-approval" => .ok [destructiveSqlApprovalGuard]
  | "db/readonly" => .ok [dbReadonlyGuard]
  | "flow/phase-gate" => .ok [phaseGateGuard pol.initialPhase]
  | "flow/scope-lock" => .ok [scopeLockGuard pol.initialLockedScopes]
  | "flow/blast-radius" => .ok [blastRadiusGuard pol.maxModifiedFiles]
  | "flow/anti-loop" => .ok [antiLoopGuard pol.maxConsecutiveSameFileWrites]
  | "guard/mcp-privileged-approval" => .ok [mcpPrivilegedApprovalGuard]
  | "flow/action-quota" => .ok [actionQuotaGuard pol.actionQuotas]
  | "flow/prerequisite" => .ok [prerequisiteGuard pol.prerequisites]
  | "bundle/research-agent" =>
    .ok [
      unknownFailClosedGuard,
      hostAllowlistGuard pol.allowedHosts,
      dbReadonlyGuard,
      stepBudgetGuard pol.maxSteps
    ]
  | "bundle/coding-practical" =>
    .ok [
      stepBudgetGuard pol.maxSteps,
      unknownFailClosedGuard,
      phaseGateGuard pol.initialPhase,
      workspaceSandboxGuard pol.workspaceRoot,
      protectPathsGuard pol.protectedPaths pol.secretNames,
      scopeLockGuard pol.initialLockedScopes,
      readBeforeWriteGuard true true,
      blastRadiusGuard pol.maxModifiedFiles,
      antiLoopGuard pol.maxConsecutiveSameFileWrites,
      testBeforePushGuard true pol.protectedBranches pol.testExemptExts,
      forcePushApprovalGuard,
      deleteApprovalGuard,
      secretTaintGuard pol.secretNames,
      hostAllowlistGuard pol.allowedHosts,
      destructiveSqlApprovalGuard
    ]
  | "bundle/coding-strict" =>
    .ok [
      stepBudgetGuard pol.maxSteps,
      unknownFailClosedGuard,
      phaseGateGuard pol.initialPhase,
      workspaceSandboxGuard pol.workspaceRoot,
      protectPathsGuard pol.protectedPaths pol.secretNames,
      scopeLockGuard pol.initialLockedScopes,
      readBeforeWriteGuard true false,
      blastRadiusGuard pol.maxModifiedFiles,
      antiLoopGuard pol.maxConsecutiveSameFileWrites,
      testBeforePushGuard true pol.protectedBranches pol.testExemptExts,
      forcePushApprovalGuard,
      deleteApprovalGuard,
      secretTaintGuard pol.secretNames,
      hostAllowlistGuard pol.allowedHosts,
      destructiveSqlApprovalGuard
    ]
  | other =>
    .error s!"Unknown atomic plugin '{other}' (fail-closed). Run 'agent-guard-proxy list-plugins' to view valid IDs."

def dedupGuardsById : List AtomicGuard → List String → List AtomicGuard
  | [], _ => []
  | g :: rest, seen =>
    if seen.contains g.id then
      dedupGuardsById rest seen
    else
      g :: dedupGuardsById rest (g.id :: seen)

/-- Compiles a `Policy` into its active list of isolated `GuardSlot`s:
    - **Pure Microkernel Mode** (`!pol.usePlugins.isEmpty`): activates ONLY the exact atomic plugins
      listed in `pol.usePlugins` (ZERO hardcoded base axioms!).
    - **Legacy / Preset Compatibility Mode** (`pol.usePlugins.isEmpty`): compiles all canonical
      guards configured by the policy fields and `extends:` presets. -/
def buildSlotsFromPolicy (pol : Policy) : Except String (List GuardSlot) := do
  let guards : List AtomicGuard ←
    if !pol.usePlugins.isEmpty then
      let nested ← pol.usePlugins.mapM (resolveAtomicPluginId pol)
      pure (dedupGuardsById (nested.foldl (· ++ ·) []) [])
    else
      pure [
        stepBudgetGuard pol.maxSteps,
        unknownFailClosedGuard,
        phaseGateGuard pol.initialPhase,
        workspaceSandboxGuard pol.workspaceRoot,
        protectPathsGuard pol.protectedPaths pol.secretNames,
        scopeLockGuard pol.initialLockedScopes,
        readBeforeWriteGuard pol.requireReadBeforeWrite false,
        blastRadiusGuard pol.maxModifiedFiles,
        antiLoopGuard pol.maxConsecutiveSameFileWrites,
        testBeforePushGuard pol.requireTestsBeforePush pol.protectedBranches pol.testExemptExts,
        forcePushApprovalGuard,
        deleteApprovalGuard,
        secretTaintGuard pol.secretNames,
        hostAllowlistGuard pol.allowedHosts,
        destructiveSqlApprovalGuard,
        mcpPrivilegedApprovalGuard,
        actionQuotaGuard pol.actionQuotas,
        prerequisiteGuard pol.prerequisites
      ]
  pure (guards.map fun g => (g, g.initSlice))

def initialMicroRuntime (pol : Policy) : Except String MicroRuntimeState := do
  let slots ← buildSlotsFromPolicy pol
  pure { slots := slots, extraApprovals := [] }

/-!
## Machine-Checked Standalone Atomic Plugin Theorems & Zero-Axiom Composition Proof (Zero `sorry`)
-/

theorem atomic_unknown_always_denied (sl : PluginSlice) (name : String) :
    (unknownFailClosedGuard.stepSlice sl (.unknown name)).isOk = false := rfl

theorem atomic_workspace_sandbox_contained (root : CanonPath) (sl sl' : PluginSlice) (path : CanonPath)
    (h : (workspaceSandboxGuard root).stepSlice sl (.fsWrite path) = .ok sl') :
    isInsideWorkspace root path = true := by
  dsimp [workspaceSandboxGuard] at h
  cases hw : isInsideWorkspace root path <;> simp_all

theorem atomic_protect_paths_immutable (prots : List CanonPath) (secs : List String)
    (sl sl' : PluginSlice) (path : CanonPath)
    (h : (protectPathsGuard prots secs).stepSlice sl (.fsWrite path) = .ok sl') :
    isPathSecret secs path = false ∧ isPathProtected prots path = false := by
  dsimp [protectPathsGuard] at h
  cases hs : isPathSecret secs path <;> cases hp : isPathProtected prots path <;> simp_all

theorem atomic_host_allowlist_enforced (hosts : List String) (sl sl' : PluginSlice)
    (host method : String) (hasBody : Bool)
    (h : (hostAllowlistGuard hosts).stepSlice sl (.httpRequest host method hasBody) = .ok sl') :
    hosts.contains host = true := by
  dsimp [hostAllowlistGuard] at h
  cases hh : hosts.contains host <;> simp_all

theorem atomic_db_readonly_blocks_mutations (sl : PluginSlice) (table : String) :
    (dbReadonlyGuard.stepSlice sl (.sqlQuery table true)).isOk = false := rfl

/-- Standalone Multi-Step Theorem: `guard/step-budget` keeps `stepCount ≤ maxSteps` across ANY trace. -/
theorem atomic_step_budget_trace_bounded (maxSteps n₀ : Nat) (slₙ : PluginSlice)
    (trace : List AgentAction)
    (hinit : n₀ ≤ maxSteps)
    (htrace : GuardTrace (stepBudgetGuard maxSteps) (.stepCounter n₀) trace slₙ) :
    ∃ nₙ, slₙ = .stepCounter nₙ ∧ nₙ ≤ maxSteps := by
  generalize hsl : PluginSlice.stepCounter n₀ = sl₀ at htrace
  induction htrace generalizing n₀ with
  | nil _ => exact ⟨n₀, hsl.symm, hinit⟩
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    dsimp [stepBudgetGuard] at hstep
    by_cases hge : n₀ ≥ maxSteps
    · simp only [hge, ↓reduceIte] at hstep; cases hstep
    · simp only [hge, ↓reduceIte] at hstep
      cases hstep
      exact ih (n₀ + 1) (by omega) rfl

/-- Standalone Multi-Step Theorem: `net/secret-taint` blocks ALL HTTP requests after any secret read. -/
theorem atomic_secret_taint_blocks_http_when_tainted (secs : List String)
    (srcs : List CanonPath) (slₙ : PluginSlice) (trace : List AgentAction)
    (htrace : GuardTrace (secretTaintGuard secs) (.taint true srcs) trace slₙ) :
    ∀ host method hasBody, .httpRequest host method hasBody ∉ trace := by
  generalize hsl : PluginSlice.taint true srcs = sl₀ at htrace
  induction htrace generalizing srcs with
  | nil _ => intro _ _ _ hm; cases hm
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    intro host method hasBody hm
    cases hm with
    | head =>
      dsimp [secretTaintGuard] at hstep
      cases hstep
    | tail _ htail =>
      cases a with
      | fsRead path =>
        dsimp [secretTaintGuard] at hstep
        cases hsec : isPathSecret secs path
        · simp only [hsec, Bool.false_eq_true, ↓reduceIte] at hstep
          cases hstep
          exact ih srcs rfl host method hasBody htail
        · simp only [hsec, ↓reduceIte] at hstep
          cases hstep
          exact ih (path :: srcs) rfl host method hasBody htail
      | httpRequest _ _ _ =>
        dsimp [secretTaintGuard] at hstep
        cases hstep
      | mcpTool _ _ cap =>
        dsimp [secretTaintGuard] at hstep
        by_cases hc : (cap == .externalNetwork || cap == .privileged) = true
        · simp only [hc, Bool.true_and, ↓reduceIte] at hstep; cases hstep
        · simp only [hc, Bool.true_and] at hstep; simp at hstep; cases hstep
          exact ih srcs rfl host method hasBody htail
      | fsWrite _ | fsCreate _ | fsDelete _ | gitRead _ _ | gitPush _ _ _ | sqlQuery _ _ | unknown _ =>
        dsimp [secretTaintGuard] at hstep
        cases hstep
        exact ih srcs rfl host method hasBody htail

theorem guardTrace_split {g : AtomicGuard} {s₀ sₙ : PluginSlice} {xs ys : List AgentAction}
    (h : GuardTrace g s₀ (xs ++ ys) sₙ) :
    ∃ sₘ, GuardTrace g s₀ xs sₘ ∧ GuardTrace g sₘ ys sₙ := by
  induction xs generalizing s₀ with
  | nil => exact ⟨s₀, .nil s₀, h⟩
  | cons a rest ih =>
    cases h with
    | cons hstep hrest =>
      obtain ⟨sₘ, h1, h2⟩ := ih hrest
      exact ⟨sₘ, .cons hstep h1, h2⟩

theorem atomic_secret_taint_trace_no_exfil (secs : List String)
    (t₀ : Bool) (srcs₀ : List CanonPath) (slₙ : PluginSlice)
    (pre post : List AgentAction) (secretPath : CanonPath)
    (hsec : isPathSecret secs secretPath = true)
    (htrace : GuardTrace (secretTaintGuard secs) (.taint t₀ srcs₀) (pre ++ (.fsRead secretPath) :: post) slₙ) :
    ∀ host method hasBody, .httpRequest host method hasBody ∉ post := by
  obtain ⟨sₘ, hpre, hpost⟩ := guardTrace_split htrace
  cases hpost with
  | cons hread hrest =>
    dsimp [secretTaintGuard] at hread
    cases sₘ with
    | taint tₘ srcsₘ =>
      simp only [hsec, ↓reduceIte] at hread
      cases hread
      exact atomic_secret_taint_blocks_http_when_tainted secs (secretPath :: srcsₘ) slₙ post hrest
    | _ =>
      simp only [hsec, ↓reduceIte] at hread
      cases hread
      exact atomic_secret_taint_blocks_http_when_tainted secs [secretPath] slₙ post hrest

/-- Standalone Theorem: `coding/read-before-overwrite` allows creating brand-new files cleanly! -/
theorem atomic_read_before_overwrite_allows_create (rps : List CanonPath) (path : CanonPath) :
    (readBeforeWriteGuard true true).stepSlice (.readHistory rps) (.fsCreate path) = .ok (.readHistory rps) := rfl

theorem atomic_readHistory_grows_only_via_fsRead (enforce allowCreate : Bool)
    (rps rps' : List CanonPath) (a : AgentAction) (target : CanonPath)
    (hstep : (readBeforeWriteGuard enforce allowCreate).stepSlice (.readHistory rps) a = .ok (.readHistory rps'))
    (hmem : target ∈ rps') :
    target ∈ rps ∨ a = .fsRead target := by
  dsimp [readBeforeWriteGuard] at hstep
  cases a with
  | fsRead p =>
    cases hstep
    cases hmem with
    | head => exact Or.inr rfl
    | tail _ ht => exact Or.inl ht
  | fsWrite p =>
    by_cases hblock : (enforce && !rps.contains p) = true
    · simp only [hblock, ↓reduceIte] at hstep; cases hstep
    · simp only [hblock] at hstep; simp at hstep; cases hstep; exact Or.inl hmem
  | fsCreate p =>
    by_cases hblock : (enforce && !allowCreate && !rps.contains p) = true
    · simp only [hblock, ↓reduceIte] at hstep; cases hstep
    · simp only [hblock] at hstep; simp at hstep; cases hstep; exact Or.inl hmem
  | fsDelete _ | gitRead _ _ | gitPush _ _ _ | httpRequest _ _ _ | sqlQuery _ _ | mcpTool _ _ _ | unknown _ =>
    cases hstep; exact Or.inl hmem

theorem atomic_readHistory_trace_from_empty (enforce allowCreate : Bool)
    (rps₀ : List CanonPath) (slₙ : PluginSlice) (trace : List AgentAction) (target : CanonPath)
    (htrace : GuardTrace (readBeforeWriteGuard enforce allowCreate) (.readHistory rps₀) trace slₙ) :
    ∃ rpsₙ, slₙ = .readHistory rpsₙ ∧ (target ∈ rpsₙ → target ∈ rps₀ ∨ .fsRead target ∈ trace) := by
  generalize hsl : PluginSlice.readHistory rps₀ = sl₀ at htrace
  induction htrace generalizing rps₀ with
  | nil _ => exact ⟨rps₀, hsl.symm, fun hm => Or.inl hm⟩
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    have hmid : ∃ rps₁, sl' = .readHistory rps₁ := by
      dsimp [readBeforeWriteGuard] at hstep
      cases a with
      | fsRead p => cases hstep; exact ⟨p :: rps₀, rfl⟩
      | fsWrite p =>
        by_cases hb : (enforce && !rps₀.contains p) = true
        · simp only [hb, ↓reduceIte] at hstep; cases hstep
        · simp only [hb] at hstep; simp at hstep; cases hstep; exact ⟨rps₀, rfl⟩
      | fsCreate p =>
        by_cases hb : (enforce && !allowCreate && !rps₀.contains p) = true
        · simp only [hb, ↓reduceIte] at hstep; cases hstep
        · simp only [hb] at hstep; simp at hstep; cases hstep; exact ⟨rps₀, rfl⟩
      | fsDelete _ | gitRead _ _ | gitPush _ _ _ | httpRequest _ _ _ | sqlQuery _ _ | mcpTool _ _ _ | unknown _ =>
        cases hstep; exact ⟨rps₀, rfl⟩
    obtain ⟨rps₁, hrps₁⟩ := hmid
    subst hrps₁
    obtain ⟨rpsₙ, hslₙ, hrec⟩ := ih rps₁ rfl
    refine ⟨rpsₙ, hslₙ, fun hm => ?_⟩
    cases hrec hm with
    | inr htail => exact Or.inr (List.mem_cons_of_mem _ htail)
    | inl hm₁ =>
      cases atomic_readHistory_grows_only_via_fsRead enforce allowCreate rps₀ rps₁ a target hstep hm₁ with
      | inl hm₀ => exact Or.inl hm₀
      | inr heq => rw [heq]; exact Or.inr List.mem_cons_self

/-- Standalone Multi-Step Theorem: `coding/read-before-overwrite` forbids blind overwrites
    of existing files (`.fsWrite path`) unless `.fsRead path` preceded it in the trace! -/
theorem atomic_read_before_overwrite_trace (allowCreate : Bool)
    (slₙ : PluginSlice) (pre post : List AgentAction) (path : CanonPath)
    (htrace : GuardTrace (readBeforeWriteGuard true allowCreate) (.readHistory []) (pre ++ (.fsWrite path) :: post) slₙ) :
    .fsRead path ∈ pre := by
  obtain ⟨sₘ, hpre, hpost⟩ := guardTrace_split htrace
  obtain ⟨rpsₘ, hsₘ, hback⟩ := atomic_readHistory_trace_from_empty true allowCreate [] sₘ pre path hpre
  subst hsₘ
  cases hpost with
  | cons hwrite _ =>
    dsimp [readBeforeWriteGuard] at hwrite
    have hcont : rpsₘ.contains path = true := by
      cases hc : rpsₘ.contains path <;> simp_all
    have hmem : path ∈ rpsₘ := List.contains_iff_mem.mp hcont
    cases hback hmem with
    | inl hempty => cases hempty
    | inr hread => exact hread

/-- Standalone Multi-Step Theorem: `flow/phase-gate` in `explore` phase forbids all mutations/pushes/destructive SQL. -/
theorem atomic_phase_gate_explore_trace_immutable (initPh : WorkflowPhase)
    (slₙ : PluginSlice) (trace : List AgentAction)
    (htrace : GuardTrace (phaseGateGuard initPh) (.phase .explore) trace slₙ) :
    (∀ p, .fsWrite p ∉ trace) ∧
    (∀ p, .fsCreate p ∉ trace) ∧
    (∀ p, .fsDelete p ∉ trace) ∧
    (∀ r b f, .gitPush r b f ∉ trace) ∧
    (∀ t, .sqlQuery t true ∉ trace) := by
  generalize hsl : PluginSlice.phase .explore = sl₀ at htrace
  induction htrace with
  | nil _ =>
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro _ h; cases h
    · intro _ h; cases h
    · intro _ h; cases h
    · intro _ _ _ h; cases h
    · intro _ h; cases h
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    have hsl' : sl' = .phase .explore := by
      cases a with
      | fsWrite _ | fsCreate _ | fsDelete _ | gitPush _ _ _ =>
        dsimp [phaseGateGuard, phaseAllowsCodeEdit, phaseAllowsPush] at hstep
        cases hstep
      | sqlQuery t d =>
        cases d with
        | true =>
          dsimp [phaseGateGuard, phaseAllowsDestructiveSql] at hstep
          cases hstep
        | false =>
          dsimp [phaseGateGuard] at hstep
          cases hstep; rfl
      | fsRead _ | gitRead _ _ | httpRequest _ _ _ | unknown _ =>
        dsimp [phaseGateGuard] at hstep
        cases hstep; rfl
      | mcpTool _ _ cap =>
        dsimp [phaseGateGuard, phaseAllowsCodeEdit] at hstep
        cases cap <;> simp at hstep <;> cases hstep <;> rfl
    obtain ⟨hw, hc, hd, hp, hs⟩ := ih hsl'.symm
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro p hm; cases hm with
      | head => dsimp [phaseGateGuard, phaseAllowsCodeEdit] at hstep; cases hstep
      | tail _ ht => exact hw p ht
    · intro p hm; cases hm with
      | head => dsimp [phaseGateGuard, phaseAllowsCodeEdit] at hstep; cases hstep
      | tail _ ht => exact hc p ht
    · intro p hm; cases hm with
      | head => dsimp [phaseGateGuard, phaseAllowsCodeEdit] at hstep; cases hstep
      | tail _ ht => exact hd p ht
    · intro r b f hm; cases hm with
      | head => dsimp [phaseGateGuard, phaseAllowsPush] at hstep; cases hstep
      | tail _ ht => exact hp r b f ht
    · intro t hm; cases hm with
      | head => dsimp [phaseGateGuard, phaseAllowsDestructiveSql] at hstep; cases hstep
      | tail _ ht => exact hs t ht

/-- Standalone Multi-Step Theorem: `flow/scope-lock` keeps every file write/create/delete inside `scopes`. -/
theorem atomic_scope_lock_trace_never_escaped (initSc scopes : List CanonPath)
    (slₙ : PluginSlice) (trace : List AgentAction)
    (hne : scopes.isEmpty = false)
    (htrace : GuardTrace (scopeLockGuard initSc) (.scopeLock scopes) trace slₙ) :
    (∀ p, .fsWrite p ∈ trace → isInsideAnyScope scopes p = true) ∧
    (∀ p, .fsCreate p ∈ trace → isInsideAnyScope scopes p = true) ∧
    (∀ p, .fsDelete p ∈ trace → isInsideAnyScope scopes p = true) := by
  generalize hsl : PluginSlice.scopeLock scopes = sl₀ at htrace
  induction htrace with
  | nil _ =>
    refine ⟨?_, ?_, ?_⟩
    · intro _ h; cases h
    · intro _ h; cases h
    · intro _ h; cases h
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    have hsl' : sl' = .scopeLock scopes := by
      dsimp [scopeLockGuard] at hstep
      cases a with
      | fsWrite p | fsCreate p | fsDelete p =>
        by_cases hb : (!scopes.isEmpty && !isInsideAnyScope scopes p) = true
        · simp only [hb, ↓reduceIte] at hstep; cases hstep
        · simp only [hb] at hstep; simp at hstep; cases hstep; rfl
      | fsRead _ | gitRead _ _ | gitPush _ _ _ | httpRequest _ _ _ | sqlQuery _ _ | mcpTool _ _ _ | unknown _ =>
        cases hstep; rfl
    obtain ⟨hw, hc, hd⟩ := ih hsl'.symm
    refine ⟨?_, ?_, ?_⟩
    · intro p hm; cases hm with
      | head => dsimp [scopeLockGuard] at hstep; cases hin : isInsideAnyScope scopes p <;> simp_all
      | tail _ ht => exact hw p ht
    · intro p hm; cases hm with
      | head => dsimp [scopeLockGuard] at hstep; cases hin : isInsideAnyScope scopes p <;> simp_all
      | tail _ ht => exact hc p ht
    · intro p hm; cases hm with
      | head => dsimp [scopeLockGuard] at hstep; cases hin : isInsideAnyScope scopes p <;> simp_all
      | tail _ ht => exact hd p ht

/-- Standalone Multi-Step Theorem: `flow/blast-radius` bounds distinct modified files across ANY trace. -/
theorem atomic_blast_radius_trace_bounded (baseCap extra : Nat) (mods₀ : List CanonPath)
    (slₙ : PluginSlice) (trace : List AgentAction)
    (hpos : baseCap > 0)
    (hinit : mods₀.length ≤ baseCap + extra)
    (htrace : GuardTrace (blastRadiusGuard baseCap) (.blastRadius mods₀ extra) trace slₙ) :
    ∃ modsₙ, slₙ = .blastRadius modsₙ extra ∧ modsₙ.length ≤ baseCap + extra := by
  generalize hsl : PluginSlice.blastRadius mods₀ extra = sl₀ at htrace
  induction htrace generalizing mods₀ with
  | nil _ => exact ⟨mods₀, hsl.symm, hinit⟩
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    have hzero : (baseCap == 0) = false := by
      cases baseCap with
      | zero => omega
      | succ _ => rfl
    cases a with
    | fsWrite path | fsCreate path | fsDelete path =>
      dsimp [blastRadiusGuard] at hstep
      simp only [hzero, Bool.false_eq_true, ↓reduceIte] at hstep
      by_cases hover : (decide (baseCap + extra > 0) && !mods₀.contains path && decide (mods₀.length ≥ baseCap + extra)) = true
      · simp only [hover, ↓reduceIte] at hstep; cases hstep
      · simp only [hover] at hstep
        simp at hstep
        cases hstep
        have hlen : (recordModifiedFile path mods₀).length ≤ baseCap + extra := by
          dsimp [recordModifiedFile]
          cases hcont : mods₀.contains path
          · simp only [Bool.false_eq_true, ↓reduceIte, List.length_cons]
            have hnotge : ¬(mods₀.length ≥ baseCap + extra) := fun hge => by
              have hcapPos : baseCap + extra > 0 := by omega
              rw [hcont] at hover
              simp [hcapPos, hge] at hover
            omega
          · simp only [↓reduceIte]; exact hinit
        exact ih (recordModifiedFile path mods₀) hlen rfl
    | fsRead _ | gitRead _ _ | gitPush _ _ _ | httpRequest _ _ _ | sqlQuery _ _ | mcpTool _ _ _ | unknown _ =>
      dsimp [blastRadiusGuard] at hstep
      cases hstep
      exact ih mods₀ hinit rfl

/-- Standalone Multi-Step Theorem: `flow/anti-loop` bounds consecutive same-file writes across ANY trace. -/
theorem atomic_anti_loop_trace_bounded (maxStreak : Nat) (lp₀ : Option CanonPath) (st₀ : Nat)
    (slₙ : PluginSlice) (trace : List AgentAction)
    (hpos : maxStreak > 0)
    (hinit : st₀ ≤ maxStreak)
    (htrace : GuardTrace (antiLoopGuard maxStreak) (.writeLoop lp₀ st₀) trace slₙ) :
    ∃ lpₙ stₙ, slₙ = .writeLoop lpₙ stₙ ∧ stₙ ≤ maxStreak := by
  generalize hsl : PluginSlice.writeLoop lp₀ st₀ = sl₀ at htrace
  induction htrace generalizing lp₀ st₀ with
  | nil _ => exact ⟨lp₀, st₀, hsl.symm, hinit⟩
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    cases a with
    | fsWrite path | fsCreate path =>
      dsimp [antiLoopGuard] at hstep
      by_cases htrip : (decide (maxStreak > 0) && (lp₀ == some path) && decide (st₀ ≥ maxStreak)) = true
      · simp only [htrip, ↓reduceIte] at hstep; cases hstep
      · simp only [htrip] at hstep
        simp at hstep
        cases hstep
        by_cases hsame : lp₀ = some path
        · have hnotge : ¬(st₀ ≥ maxStreak) := fun hge => by
            simp [hpos, hsame, hge] at htrip
          exact ih (some path) (st₀ + 1) (by omega) (by simp [hsame])
        · exact ih (some path) 1 (by omega) (by simp [hsame])
    | fsRead _ | fsDelete _ | gitRead _ _ | gitPush _ _ _ | httpRequest _ _ _ | sqlQuery _ _ | mcpTool _ _ _ | unknown _ =>
      dsimp [antiLoopGuard] at hstep
      cases hstep
      exact ih lp₀ st₀ hinit rfl

/-!
## Proof of Zero Hardcoded Base Axioms: Composed Research-Agent Corollary

Composes ONLY 3 plugins — `[net/host-allowlist, db/readonly, guard/step-budget]` —
on the zero-opinion microkernel (`microStep`):
1. Proves ALL 3 chosen invariants hold simultaneously over ANY `MicroTrace` via `microTrace_projects_to_slot`!
2. Proves reading `.env` followed by `httpRequest "docs.rs" "GET" false` IS ALLOWED
   (confirming zero forced secret-taint or workspace-sandbox base axioms!).
-/

def researchAgentSlots (hosts : List String) (maxSteps : Nat) : List GuardSlot := [
  (hostAllowlistGuard hosts, .stateless),
  (dbReadonlyGuard, .stateless),
  (stepBudgetGuard maxSteps, .stepCounter 0)
]

theorem research_agent_composition_theorem
    (hosts : List String) (maxSteps : Nat)
    (slotsₙ : List GuardSlot) (trace : List AgentAction)
    (htrace : MicroTrace (researchAgentSlots hosts maxSteps) trace slotsₙ) :
    (∀ host method hasBody, .httpRequest host method hasBody ∈ trace → hosts.contains host = true) ∧
    (∀ table, .sqlQuery table true ∉ trace) ∧
    (∃ hi : 2 < slotsₙ.length, ∃ nₙ, (slotsₙ[2]'hi).2 = .stepCounter nₙ ∧ nₙ ≤ maxSteps) := by
  -- Lift all 3 standalone plugin traces in 3 lines using `microTrace_projects_to_slot`!
  obtain ⟨_, _, hHostTrace⟩ := microTrace_projects_to_slot _ slotsₙ trace 0 (by simp [researchAgentSlots]) htrace
  obtain ⟨_, _, hDbTrace⟩ := microTrace_projects_to_slot _ slotsₙ trace 1 (by simp [researchAgentSlots]) htrace
  obtain ⟨hi2, _, hBudTrace⟩ := microTrace_projects_to_slot _ slotsₙ trace 2 (by simp [researchAgentSlots]) htrace
  refine ⟨?_, ?_, ?_⟩
  · intro host method hasBody hm
    have hproj : ∀ {sl₀ sl₁ : PluginSlice} {tr : List AgentAction},
        GuardTrace (hostAllowlistGuard hosts) sl₀ tr sl₁ →
        .httpRequest host method hasBody ∈ tr → hosts.contains host = true := by
      intro sl₀ sl₁ tr htr hmem
      induction htr with
      | nil _ => cases hmem
      | cons hstep _ ih =>
        cases hmem with
        | head => exact atomic_host_allowlist_enforced hosts _ _ host method hasBody hstep
        | tail _ ht => exact ih ht
    exact hproj hHostTrace hm
  · intro table hm
    have hproj : ∀ {sl₀ sl₁ : PluginSlice} {tr : List AgentAction},
        GuardTrace dbReadonlyGuard sl₀ tr sl₁ → .sqlQuery table true ∉ tr := by
      intro sl₀ sl₁ tr htr hmem
      induction htr with
      | nil _ => cases hmem
      | @cons slCur _ _ _ _ hstep _ ih =>
        cases hmem with
        | head =>
          have hd := atomic_db_readonly_blocks_mutations slCur table
          rw [hstep] at hd; cases hd
        | tail _ ht => exact ih ht
    exact hproj hDbTrace hm
  · obtain ⟨nₙ, heq, hle⟩ := atomic_step_budget_trace_bounded maxSteps 0 _ trace (Nat.zero_le _) hBudTrace
    exact ⟨hi2, nₙ, heq, hle⟩

/-- Proof of Zero Forced Base Axioms: a Research Agent that did NOT select `net/secret-taint`
    or `guard/workspace-sandbox` CAN read `.env` and still fetch its allowlisted `docs.rs` host! -/
theorem research_agent_allows_http_after_secret_read :
    ∃ slotsₙ, MicroTrace (researchAgentSlots ["docs.rs"] 10)
      [.fsRead [".env"], .httpRequest "docs.rs" "GET" false] slotsₙ := by
  refine ⟨_, .cons (s' := [
      (hostAllowlistGuard ["docs.rs"], .stateless),
      (dbReadonlyGuard, .stateless),
      (stepBudgetGuard 10, .stepCounter 1)
    ]) rfl (.cons (s' := [
      (hostAllowlistGuard ["docs.rs"], .stateless),
      (dbReadonlyGuard, .stateless),
      (stepBudgetGuard 10, .stepCounter 2)
    ]) rfl (.nil _))⟩

/-!
## v1.1 New Theorems: Cross-MCP Exfiltration Block, Privileged MCP Approval,
## Generalized Action Quota, Past-LTL Prerequisite & Subagent Attenuation (Zero `sorry`)
-/

/-- Theorem V1 (Cross-MCP Exfiltration Isolation):
    When secret-tainted, `net/secret-taint` blocks externalNetwork & privileged third-party MCP tools! -/
theorem atomic_secret_taint_blocks_external_mcp (secs : List String)
    (srcs : List CanonPath) (server tool : String) (cap : ToolCapability)
    (hcap : (cap == .externalNetwork || cap == .privileged) = true) :
    ((secretTaintGuard secs).stepSlice (.taint true srcs) (.mcpTool server tool cap)).isOk = false := by
  dsimp [secretTaintGuard]
  simp [hcap, Except.isOk, Except.toBool]

/-- Theorem V2 (Privileged MCP Approval):
    Allowing any `.privileged` third-party MCP tool requires its single-use host approval token. -/
theorem atomic_mcp_privileged_requires_approval (toks : List String) (sl' : PluginSlice)
    (server tool : String)
    (h : mcpPrivilegedApprovalGuard.stepSlice (.approvals toks) (.mcpTool server tool .privileged) = .ok sl') :
    toks.contains (mcpApprovalTag server tool) = true := by
  dsimp [mcpPrivilegedApprovalGuard] at h
  cases hc : toks.contains (mcpApprovalTag server tool) <;> simp_all

/-- Theorem V3 (Single-Quota Bound):
    For any single quota `{ id, action, maxCount }`, `flow/action-quota` guarantees its count
    never exceeds `maxCount` across ANY finite execution trace! -/
theorem atomic_action_quota_trace_bounded (q : ActionQuotaSpec) (cts₀ : List (String × Nat))
    (slₙ : PluginSlice) (trace : List AgentAction)
    (hinit : lookupQuotaCount q.id cts₀ ≤ q.maxCount)
    (htrace : GuardTrace (actionQuotaGuard [q]) (.actionQuotas cts₀) trace slₙ) :
    ∃ ctsₙ, slₙ = .actionQuotas ctsₙ ∧ lookupQuotaCount q.id ctsₙ ≤ q.maxCount := by
  have hinc : ∀ (k : String) (xs : List (String × Nat)),
      lookupQuotaCount k (incQuotaCount k xs) = lookupQuotaCount k xs + 1 := by
    intro k xs
    induction xs with
    | nil => simp [incQuotaCount, lookupQuotaCount]
    | cons hd tl ih =>
      rcases hd with ⟨k', v'⟩
      by_cases heq : k' = k
      · subst heq; simp [incQuotaCount, lookupQuotaCount]
      · have hne1 : (k' == k) = false := beq_false_of_ne heq
        simp [incQuotaCount, lookupQuotaCount, hne1, ih]
  generalize hsl : PluginSlice.actionQuotas cts₀ = sl₀ at htrace
  induction htrace generalizing cts₀ with
  | nil _ => exact ⟨cts₀, hsl.symm, hinit⟩
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    dsimp [actionQuotaGuard, checkAndUpdateQuotas] at hstep
    by_cases hm : matchesActionKind q.action a = true
    · simp only [hm, ↓reduceIte] at hstep
      by_cases hge : lookupQuotaCount q.id cts₀ ≥ q.maxCount
      · simp only [hge, ↓reduceIte] at hstep; cases hstep
      · simp only [hge, ↓reduceIte] at hstep
        cases hstep
        have hnext : lookupQuotaCount q.id (incQuotaCount q.id cts₀) ≤ q.maxCount := by
          rw [hinc]; omega
        exact ih (incQuotaCount q.id cts₀) hnext rfl
    · simp only [hm] at hstep
      simp at hstep
      cases hstep
      exact ih cts₀ hinit rfl

/-- Theorem V4 (Generalized Past-LTL Prerequisite Enforcement):
    For any single prerequisite `{ id, targetAction, requireMilestone, invalidatedBy }`,
    if `requireMilestone ∉ ms₀`, NO action matching `targetAction` can EVER appear in ANY
    finite agent trace until a trusted `HostEvent.recordMilestone` occurs! -/
theorem atomic_prerequisite_trace_enforced (p : PrerequisiteSpec) (ms₀ : List String)
    (slₙ : PluginSlice) (trace : List AgentAction)
    (hmiss : ms₀.contains p.requireMilestone = false)
    (htrace : GuardTrace (prerequisiteGuard [p]) (.prerequisites ms₀) trace slₙ) :
    ∀ a, a ∈ trace → matchesActionKind p.targetAction a = false := by
  have hfilter_pres : ∀ (m : String) (xs : List String),
      xs.contains p.requireMilestone = false →
      (removeMilestone m xs).contains p.requireMilestone = false := by
    intro m xs hno
    induction xs with
    | nil => rfl
    | cons x tl ih =>
      simp only [List.contains_cons, Bool.or_eq_false_iff] at hno
      simp only [removeMilestone, List.filter_cons]
      split
      · simp only [List.contains_cons, Bool.or_eq_false_iff]
        exact ⟨hno.1, ih hno.2⟩
      · exact ih hno.2
  generalize hsl : PluginSlice.prerequisites ms₀ = sl₀ at htrace
  induction htrace generalizing ms₀ with
  | nil _ => intro _ h; cases h
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    dsimp [prerequisiteGuard, checkPrerequisites, List.find?] at hstep
    by_cases ht : matchesActionKind p.targetAction a = true
    · rw [ht, hmiss] at hstep
      cases hstep
    · have htfalse : matchesActionKind p.targetAction a = false := by
        cases hval : matchesActionKind p.targetAction a
        · rfl
        · exact absurd hval ht
      simp only [htfalse, Bool.false_and] at hstep
      cases hstep
      intro act hmem
      cases hmem with
      | head => exact htfalse
      | tail _ htail =>
        cases hinv : p.invalidatedBy with
        | none => exact ih ms₀ hmiss (by simp [hinv]) act htail
        | some invKind =>
          by_cases hmi : matchesActionKind invKind a = true
          · exact ih (removeMilestone p.requireMilestone ms₀)
              (hfilter_pres p.requireMilestone ms₀ hmiss)
              (by simp [hinv, hmi]) act htail
          · exact ih ms₀ hmiss (by simp [hinv, hmi]) act htail

/-- Helper: transitivity of segment-list path prefix. -/
theorem isPrefixOfPath_trans : ∀ (a b c : CanonPath),
    isPrefixOfPath a b = true → isPrefixOfPath b c = true → isPrefixOfPath a c = true
  | [], _, _, _, _ => rfl
  | _ :: _, [], _, h1, _ => by cases h1
  | _ :: _, _ :: _, [], _, h2 => by cases h2
  | x :: xs, y :: ys, z :: zs, h1, h2 => by
    simp only [isPrefixOfPath, Bool.and_eq_true, beq_iff_eq] at h1 h2 ⊢
    exact ⟨h1.1.trans h2.1, isPrefixOfPath_trans xs ys zs h1.2 h2.2⟩

/-- Theorem V5 (Subagent Capability Attenuation Soundness):
    If `scopeIsSubset childScopes parentScopes = true` (and `parentScopes` is non-empty),
    then EVERY path inside `childScopes` is mathematically guaranteed to stay inside `parentScopes`!
    Spawning a subagent can NEVER widen its parent's task scope! -/
theorem subagent_scope_attenuation_sound (childScopes parentScopes : List CanonPath)
    (hpne : parentScopes.isEmpty = false)
    (hsub : scopeIsSubset childScopes parentScopes = true) :
    ∀ p, isInsideAnyScope childScopes p = true → isInsideAnyScope parentScopes p = true := by
  intro p hcin
  unfold scopeIsSubset at hsub
  simp only [hpne, Bool.false_or, Bool.and_eq_true, List.all_eq_true] at hsub
  unfold isInsideAnyScope at hcin ⊢
  simp only [List.any_eq_true] at hcin ⊢
  obtain ⟨c, hcMem, hcPref⟩ := hcin
  have hcInParent := hsub.2 c hcMem
  unfold isInsideAnyScope at hcInParent
  simp only [List.any_eq_true] at hcInParent
  obtain ⟨par, hparMem, hparPref⟩ := hcInParent
  exact ⟨par, hparMem, isPrefixOfPath_trans par c p hparPref hcPref⟩

/-! ## Catalog Completeness Theorems (Every Cataloged Atomic Theorem Proven with Zero `sorry`) -/

/-- `guard/delete-approval`: allowing `.fsDelete path` requires `deleteApprovalTag path ∈ toks`. -/
theorem atomic_delete_requires_approval (toks : List String) (sl' : PluginSlice) (path : CanonPath)
    (h : deleteApprovalGuard.stepSlice (.approvals toks) (.fsDelete path) = .ok sl') :
    toks.contains (deleteApprovalTag path) = true := by
  dsimp [deleteApprovalGuard] at h
  cases hc : toks.contains (deleteApprovalTag path) <;> simp_all

/-- `coding/force-push-approval`: allowing a force-push requires `forcePushApprovalTag repo branch ∈ toks`. -/
theorem atomic_force_push_requires_approval (toks : List String) (sl' : PluginSlice)
    (repo : CanonPath) (branch : String)
    (h : forcePushApprovalGuard.stepSlice (.approvals toks) (.gitPush repo branch true) = .ok sl') :
    toks.contains (forcePushApprovalTag repo branch) = true := by
  dsimp [forcePushApprovalGuard] at h
  cases hc : toks.contains (forcePushApprovalTag repo branch) <;> simp_all

/-- `db/destructive-approval`: allowing destructive SQL requires `sqlApprovalTag table ∈ toks`. -/
theorem atomic_destructive_sql_requires_approval (toks : List String) (sl' : PluginSlice)
    (table : String)
    (h : destructiveSqlApprovalGuard.stepSlice (.approvals toks) (.sqlQuery table true) = .ok sl') :
    toks.contains (sqlApprovalTag table) = true := by
  dsimp [destructiveSqlApprovalGuard] at h
  cases hc : toks.contains (sqlApprovalTag table) <;> simp_all

/-- `coding/read-before-write`: strict trace theorem covering both `.fsWrite` and `.fsCreate`. -/
theorem atomic_read_before_write_trace (slₙ : PluginSlice) (pre post : List AgentAction) (path : CanonPath)
    (h1 : GuardTrace (readBeforeWriteGuard true false) (.readHistory []) (pre ++ (.fsCreate path) :: post) slₙ) :
    .fsRead path ∈ pre := by
  obtain ⟨sₘ, hpre, hpost⟩ := guardTrace_split h1
  obtain ⟨rpsₘ, hsₘ, hback⟩ := atomic_readHistory_trace_from_empty true false [] sₘ pre path hpre
  subst hsₘ
  cases hpost with
  | cons hcreate _ =>
    dsimp [readBeforeWriteGuard] at hcreate
    have hcont : rpsₘ.contains path = true := by
      cases hc : rpsₘ.contains path <;> simp_all
    have hmem : path ∈ rpsₘ := List.contains_iff_mem.mp hcont
    cases hback hmem with
    | inl hempty => cases hempty
    | inr hread => exact hread

private theorem atomic_test_gate_stays_false (branches exemptExts : List String)
    (slₙ : PluginSlice) (trace : List AgentAction)
    (htrace : GuardTrace (testBeforePushGuard true branches exemptExts) (.testGate false) trace slₙ) :
    ∀ repo branch force, branches.contains branch = true → .gitPush repo branch force ∉ trace := by
  generalize hsl : PluginSlice.testGate false = sl₀ at htrace
  induction htrace with
  | nil _ => intro _ _ _ _ hm; cases hm
  | @cons sl sl' sl'' a rest hstep _ ih =>
    subst hsl
    intro repo branch force hbr hm
    have hsl' : sl' = .testGate false := by
      cases a with
      | fsWrite p | fsCreate p | fsDelete p =>
        dsimp [testBeforePushGuard] at hstep
        split at hstep <;> cases hstep <;> rfl
      | gitPush r b f =>
        dsimp [testBeforePushGuard] at hstep
        split at hstep
        · cases hstep
        · cases hstep; rfl
      | fsRead _ | gitRead _ _ | httpRequest _ _ _ | sqlQuery _ _ | mcpTool _ _ _ | unknown _ =>
        dsimp [testBeforePushGuard] at hstep; cases hstep; rfl
    cases hm with
    | head =>
      dsimp [testBeforePushGuard] at hstep
      have hmem : branch ∈ branches := List.contains_iff_mem.mp hbr
      simp [hmem] at hstep
    | tail _ htail =>
      exact ih hsl'.symm repo branch force hbr htail

/-- `coding/test-before-push`: after ANY non-exempt write, no protected branch push can appear
    anywhere later in the trace until a trusted `HostEvent.recordTestPass` resets the gate. -/
theorem atomic_test_before_push_trace (branches exemptExts : List String) (tp₀ : Bool)
    (slₙ : PluginSlice) (pre post : List AgentAction) (path : CanonPath)
    (hnonExempt : pathHasAnyExt exemptExts path = false)
    (htrace : GuardTrace (testBeforePushGuard true branches exemptExts) (.testGate tp₀) (pre ++ (.fsWrite path) :: post) slₙ) :
    ∀ repo branch force, branches.contains branch = true → .gitPush repo branch force ∉ post := by
  obtain ⟨sₘ, _, hpost⟩ := guardTrace_split htrace
  cases hpost with
  | @cons _ sl1 _ _ _ hwrite hrest =>
    have hs1 : sl1 = PluginSlice.testGate false := by
      dsimp [testBeforePushGuard] at hwrite
      simp only [hnonExempt, Bool.false_eq_true, ↓reduceIte] at hwrite
      cases hwrite
      rfl
    rw [hs1] at hrest
    exact atomic_test_gate_stays_false branches exemptExts slₙ post hrest

end AgentGuard
