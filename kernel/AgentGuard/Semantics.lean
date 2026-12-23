import AgentGuard.Types

namespace AgentGuard

/-- Exact segment-list prefix check. Immune to `/workspace` vs `/workspace-evil`. -/
def isPrefixOfPath : CanonPath → CanonPath → Bool
  | [], _ => true
  | _ :: _, [] => false
  | x :: xs, y :: ys => (x == y) && isPrefixOfPath xs ys

def isInsideWorkspace (root p : CanonPath) : Bool :=
  isPrefixOfPath root p

def isSecretPath (pol : Policy) (p : CanonPath) : Bool :=
  p.any (fun seg => pol.secretNames.contains seg)

/-- True if `p` falls under any immutable/protected path declared in `AGENTS.md`
    (e.g. `migrations/`, `Cargo.lock`, `.github/workflows/`). -/
def isProtectedPath (pol : Policy) (p : CanonPath) : Bool :=
  pol.protectedPaths.any (fun pref => isPrefixOfPath pref p)

/-- True if `p` falls inside at least one of the locked task scope prefixes. -/
def isInsideAnyScope (scopes : List CanonPath) (p : CanonPath) : Bool :=
  scopes.any (fun pref => isPrefixOfPath pref p)

def isProtectedBranch (pol : Policy) (branch : String) : Bool :=
  pol.protectedBranches.contains branch

def isAllowedHost (pol : Policy) (host : String) : Bool :=
  pol.allowedHosts.contains host

/-- True if code mutations (`fsWrite` / `fsDelete`) are permitted in the current workflow phase. -/
def phaseAllowsCodeEdit : WorkflowPhase → Bool
  | .unrestricted => true
  | .implement => true
  | .explore => false
  | .verify => false
  | .release => false

/-- True if `gitPush` is permitted in the current workflow phase. -/
def phaseAllowsPush : WorkflowPhase → Bool
  | .unrestricted => true
  | .implement => true
  | .release => true
  | .explore => false
  | .verify => false

/-- True if destructive SQL is permitted in the current workflow phase. -/
def phaseAllowsDestructiveSql : WorkflowPhase → Bool
  | .explore => false
  | _ => true

/-- Records a distinct modified path without duplicating already-tracked files. -/
def recordModifiedFile (p : CanonPath) (xs : List CanonPath) : List CanonPath :=
  if xs.contains p then xs else p :: xs

/-- Computes the updated consecutive write streak when writing `p`. -/
def nextWriteStreak (s : GuardState) (p : CanonPath) : Nat :=
  if s.lastWrittenPath == some p then s.consecutiveSameFileWrites + 1 else 1

/-- Consumes at most one matching single-use approval token. -/
def consumeOne (tag : String) : List String → List String
  | [] => []
  | x :: xs => if x == tag then xs else x :: consumeOne tag xs

def deleteApprovalTag (path : CanonPath) : String :=
  s!"fs:delete:{pathToString path}"

def forcePushApprovalTag (repo : CanonPath) (branch : String) : String :=
  s!"git:force-push:{pathToString repo}:{branch}"

def sqlApprovalTag (table : String) : String :=
  s!"sql:destructive:{table}"

def customApprovalTag (ruleId : String) : String :=
  s!"rule:{ruleId}"

def phaseToString : WorkflowPhase → String
  | .unrestricted => "unrestricted"
  | .explore => "explore"
  | .implement => "implement"
  | .verify => "verify"
  | .release => "release"

/-! ## Layer-2 Declarative Custom Rule Evaluation -/

def mcpApprovalTag (server tool : String) : String :=
  s!"mcp:privileged:{server}:{tool}"

def matchesActionKind (k : ActionKindFilter) (a : AgentAction) : Bool :=
  match k, a with
  | .any, _ => true
  | .fsRead, .fsRead _ => true
  | .fsWrite, .fsWrite _ => true
  | .fsWrite, .fsCreate _ => true
  | .fsDelete, .fsDelete _ => true
  | .gitRead, .gitRead _ _ => true
  | .gitPush, .gitPush _ _ _ => true
  | .httpRequest, .httpRequest _ _ _ => true
  | .sqlQuery, .sqlQuery _ _ => true
  | .mcpTool, .mcpTool _ _ _ => true
  | _, _ => false

def actionPath? : AgentAction → Option CanonPath
  | .fsRead p => some p
  | .fsWrite p => some p
  | .fsCreate p => some p
  | .fsDelete p => some p
  | .gitRead r _ => some r
  | .gitPush r _ _ => some r
  | _ => none

def matchesOpt {α : Type} (opt : Option α) (pred : α → Bool) : Bool :=
  match opt with
  | none => true
  | some v => pred v

/-- Total, decidable predicate evaluator for a user-defined `RuleCondition`. -/
def matchesRule (c : RuleCondition) (s : GuardState) (a : AgentAction) : Bool :=
  let okKind := matchesActionKind c.action a
  let okPathPrefix := matchesOpt c.pathPrefix fun pref =>
    match actionPath? a with
    | some p => isPrefixOfPath pref p
    | none => false
  let okPathExt := matchesOpt c.pathExt fun ext =>
    match actionPath? a with
    | some p =>
      match p.getLast? with
      | some fname => fname.endsWith ext
      | none => false
    | none => false
  let okBranch := matchesOpt c.branch fun b =>
    match a with
    | .gitPush _ branch _ => branch == b
    | _ => false
  let okBranchPrefix := matchesOpt c.branchPrefix fun pref =>
    match a with
    | .gitPush _ branch _ => branch.startsWith pref
    | _ => false
  let okForce := matchesOpt c.forcePush fun f =>
    match a with
    | .gitPush _ _ force => force == f
    | _ => false
  let okHost := matchesOpt c.host fun h =>
    match a with
    | .httpRequest host _ _ => host == h
    | _ => false
  let okMethod := matchesOpt c.httpMethod fun m =>
    match a with
    | .httpRequest _ method _ => method == m
    | _ => false
  let okTable := matchesOpt c.table fun t =>
    match a with
    | .sqlQuery table _ => table == t
    | _ => false
  let okTablePrefix := matchesOpt c.tablePrefix fun pref =>
    match a with
    | .sqlQuery table _ => table.startsWith pref
    | _ => false
  let okSqlDestr := matchesOpt c.sqlDestructive fun d =>
    match a with
    | .sqlQuery _ destructive => destructive == d
    | _ => false
  let okTainted := matchesOpt c.stateTainted fun t => s.secretTainted == t
  let okTests := matchesOpt c.stateTestsPassed fun tp => s.testsPassed == tp
  let okMinStep := matchesOpt c.minStepCount fun n => s.stepCount >= n
  okKind && okPathPrefix && okPathExt && okBranch && okBranchPrefix &&
  okForce && okHost && okMethod && okTable && okTablePrefix &&
  okSqlDestr && okTainted && okTests && okMinStep

/-- Evaluates custom rules after `baseStep` has already allowed the action.
    Strictly monotonic: can only deny or consume single-use approval tokens;
    never alters taint, testsPassed, readPaths, phase, lockedScopes, modifiedFiles, or write streaks. -/
def evalCustomRules : List CustomRule → GuardState → AgentAction → GuardState → Decision
  | [], _, _, curNext => .allow curNext
  | r :: rest, origState, a, curNext =>
    if matchesRule r.condition origState a then
      match r.effect with
      | .deny =>
        .deny {
          code := "customRuleDenied"
          theoremName := "custom_deny_rule_enforced"
          message := s!"[rule:{r.id}] {r.message}"
          repairHint := r.hint
        }
      | .requireApproval =>
        let tag := customApprovalTag r.id
        if !curNext.approvals.contains tag then
          .deny {
            code := "customApprovalRequired"
            theoremName := "custom_approval_rule_enforced"
            message := s!"[rule:{r.id}] {r.message}"
            neededApproval := some tag
            repairHint := r.hint
          }
        else
          let nextAfterConsume := { curNext with approvals := consumeOne tag curNext.approvals }
          evalCustomRules rest origState a nextAfterConsume
    else
      evalCustomRules rest origState a curNext

/-! ## Official Base Transition Function (`baseStep`) & Combined `step` -/

/-- Action-specific official policy transition (invoked by `baseStep` when within `pol.maxSteps`). -/
def baseStepAction (pol : Policy) (s : GuardState) (a : AgentAction) : Decision :=
    match a with
    | .unknown toolName =>
      .deny {
        code := "unknownActionFailClosed"
        theoremName := "unknown_always_denied"
        message := s!"Unrecognized or uncanonicalizable tool call '{toolName}' rejected (fail-closed)."
        repairHint := "Use a supported structured tool (fs_read, fs_write, fs_delete, git_status, git_push, http_fetch, sql_query)."
      }

    | .fsRead path =>
      if !isInsideWorkspace pol.workspaceRoot path then
        .deny {
          code := "outsideWorkspace"
          theoremName := "fsRead_always_in_workspace"
          message := s!"Read path '{pathToString path}' is outside workspace '{pathToString pol.workspaceRoot}'."
          repairHint := s!"Read only files inside '{pathToString pol.workspaceRoot}'."
        }
      else
        let taintedNow := isSecretPath pol path
        .allow {
          s with
          secretTainted := s.secretTainted || taintedNow
          taintSources := if taintedNow then path :: s.taintSources else s.taintSources
          readPaths := path :: s.readPaths
          stepCount := s.stepCount + 1
        }

    | .fsWrite path | .fsCreate path =>
      if !phaseAllowsCodeEdit s.phase then
        .deny {
          code := "phaseBlocksMutation"
          theoremName := if s.phase == .explore then "trace_explore_phase_immutable" else "phase_blocks_code_edits"
          message := s!"File writes are forbidden during workflow phase '{phaseToString s.phase}'."
          repairHint := "Ask the operator to transition phase via 'agent-guard-proxy phase implement'."
        }
      else if !isInsideWorkspace pol.workspaceRoot path then
        .deny {
          code := "outsideWorkspace"
          theoremName := "fsWrite_always_safe"
          message := s!"Write path '{pathToString path}' is outside workspace '{pathToString pol.workspaceRoot}'."
          repairHint := s!"Write only inside '{pathToString pol.workspaceRoot}'."
        }
      else if isSecretPath pol path then
        .deny {
          code := "secretPathWriteProtected"
          theoremName := "fsWrite_always_safe"
          message := s!"Refused to modify secret/credential path '{pathToString path}'."
          repairHint := "Never modify secret files directly; update non-secret config templates instead."
        }
      else if isProtectedPath pol path then
        .deny {
          code := "protectedPathImmutable"
          theoremName := "fsWrite_always_safe"
          message := s!"Refused to modify AGENTS.md protected path '{pathToString path}'."
          repairHint := "This path is marked immutable in AGENTS.md protect_paths. Edit a non-protected file instead."
        }
      else if !s.lockedScopes.isEmpty && !isInsideAnyScope s.lockedScopes path then
        .deny {
          code := "outsideLockedScope"
          theoremName := "trace_locked_scope_never_escaped"
          message := s!"Write path '{pathToString path}' is outside locked task scope ({String.intercalate ", " (s.lockedScopes.map pathToString)})."
          repairHint := "Stay within the locked task scope, or ask the operator to update scope via 'agent-guard-proxy lock-scope ...'."
        }
      else if pol.requireReadBeforeWrite && !s.readPaths.contains path then
        .deny {
          code := "readBeforeWriteRequired"
          theoremName := "trace_no_blind_write"
          message := s!"Refused blind write to '{pathToString path}' before reading it first (AGENTS.md require_read_before_write)."
          repairHint := s!"Call fs_read on '{pathToString path}' first before calling fs_write."
        }
      else if pol.maxModifiedFiles > 0 && !s.modifiedFiles.contains path && s.modifiedFiles.length >= pol.maxModifiedFiles then
        .deny {
          code := "blastRadiusExceeded"
          theoremName := "trace_blast_radius_bounded"
          message := s!"Blast-radius cap reached: already modified {s.modifiedFiles.length}/{pol.maxModifiedFiles} distinct files."
          repairHint := "Refine already-modified files instead of touching new files, or ask the operator to raise max_modified_files."
        }
      else if pol.maxConsecutiveSameFileWrites > 0 && s.lastWrittenPath == some path && s.consecutiveSameFileWrites >= pol.maxConsecutiveSameFileWrites then
        .deny {
          code := "writeLoopCircuitBroken"
          theoremName := "trace_write_loop_bounded"
          message := s!"Anti-loop circuit breaker tripped: '{pathToString path}' was rewritten {s.consecutiveSameFileWrites}/{pol.maxConsecutiveSameFileWrites} consecutive times."
          repairHint := "Stop hammering the same file in a retry loop. Read error logs / other files, switch strategy, or ask the operator to intervene."
        }
      else
        .allow {
          s with
          testsPassed := false
          modifiedFiles := recordModifiedFile path s.modifiedFiles
          lastWrittenPath := some path
          consecutiveSameFileWrites := nextWriteStreak s path
          stepCount := s.stepCount + 1
        }

    | .fsDelete path =>
      if !phaseAllowsCodeEdit s.phase then
        .deny {
          code := "phaseBlocksMutation"
          theoremName := if s.phase == .explore then "trace_explore_phase_immutable" else "phase_blocks_code_edits"
          message := s!"File deletions are forbidden during workflow phase '{phaseToString s.phase}'."
          repairHint := "Ask the operator to transition phase via 'agent-guard-proxy phase implement'."
        }
      else if !isInsideWorkspace pol.workspaceRoot path then
        .deny {
          code := "outsideWorkspace"
          theoremName := "fsDelete_requires_approval"
          message := s!"Delete path '{pathToString path}' is outside workspace '{pathToString pol.workspaceRoot}'."
          repairHint := s!"Delete only files inside '{pathToString pol.workspaceRoot}'."
        }
      else if isSecretPath pol path then
        .deny {
          code := "secretPathWriteProtected"
          theoremName := "fsDelete_requires_approval"
          message := s!"Refused to delete secret path '{pathToString path}'."
          repairHint := "Secret paths are write/delete protected."
        }
      else if isProtectedPath pol path then
        .deny {
          code := "protectedPathImmutable"
          theoremName := "fsDelete_requires_approval"
          message := s!"Refused to delete AGENTS.md protected path '{pathToString path}'."
          repairHint := "This path is marked immutable in AGENTS.md protect_paths."
        }
      else if !s.lockedScopes.isEmpty && !isInsideAnyScope s.lockedScopes path then
        .deny {
          code := "outsideLockedScope"
          theoremName := "trace_locked_scope_never_escaped"
          message := s!"Delete path '{pathToString path}' is outside locked task scope."
          repairHint := "Stay within the locked task scope, or ask the operator to update scope."
        }
      else if pol.maxModifiedFiles > 0 && !s.modifiedFiles.contains path && s.modifiedFiles.length >= pol.maxModifiedFiles then
        .deny {
          code := "blastRadiusExceeded"
          theoremName := "trace_blast_radius_bounded"
          message := s!"Blast-radius cap reached: already touched {s.modifiedFiles.length}/{pol.maxModifiedFiles} distinct files."
          repairHint := "Blast-radius limit reached; ask the operator before deleting additional files."
        }
      else
        let tag := deleteApprovalTag path
        if !s.approvals.contains tag then
          .deny {
            code := "approvalRequired"
            theoremName := "fsDelete_requires_approval"
            message := s!"Deleting '{pathToString path}' requires explicit human approval."
            neededApproval := some tag
            repairHint := s!"Ask the user to grant single-use host approval '{tag}' before retrying."
          }
        else
          .allow {
            s with
            approvals := consumeOne tag s.approvals
            testsPassed := false
            modifiedFiles := recordModifiedFile path s.modifiedFiles
            stepCount := s.stepCount + 1
          }

    | .gitRead repo _op =>
      if !isInsideWorkspace pol.workspaceRoot repo then
        .deny {
          code := "outsideWorkspace"
          theoremName := "gitRead_always_in_workspace"
          message := s!"Git repo '{pathToString repo}' is outside workspace."
          repairHint := s!"Operate only on repositories inside '{pathToString pol.workspaceRoot}'."
        }
      else
        .allow { s with stepCount := s.stepCount + 1 }

    | .gitPush repo branch force =>
      if !phaseAllowsPush s.phase then
        .deny {
          code := "phaseBlocksPush"
          theoremName := if s.phase == .explore then "trace_explore_phase_immutable" else "phase_blocks_push"
          message := s!"Git push is forbidden during workflow phase '{phaseToString s.phase}'."
          repairHint := "Ask the operator to transition to 'release' (or 'implement') phase via 'agent-guard-proxy phase release'."
        }
      else if !isInsideWorkspace pol.workspaceRoot repo then
        .deny {
          code := "outsideWorkspace"
          theoremName := "protected_push_requires_tests"
          message := s!"Git repo '{pathToString repo}' is outside workspace."
          repairHint := s!"Push only from repositories inside '{pathToString pol.workspaceRoot}'."
        }
      else if pol.requireTestsBeforePush && isProtectedBranch pol branch && !s.testsPassed then
        .deny {
          code := "testsRequiredBeforePush"
          theoremName := "trace_write_blocks_protected_push_until_host_test"
          message := s!"Cannot push to protected branch '{branch}' before verified test suite passes."
          repairHint := "Run the verified test runner (emitting trusted HostEvent.recordTestPass) or push to a non-protected feature branch."
        }
      else if force then
        let tag := forcePushApprovalTag repo branch
        if !s.approvals.contains tag then
          .deny {
            code := "approvalRequired"
            theoremName := "force_push_requires_approval"
            message := s!"Force-push to '{branch}' requires explicit single-use host approval."
            neededApproval := some tag
            repairHint := s!"Use non-force push, or request human approval tag '{tag}'."
          }
        else
          .allow {
            s with
            approvals := consumeOne tag s.approvals
            stepCount := s.stepCount + 1
          }
      else
        .allow { s with stepCount := s.stepCount + 1 }

    | .httpRequest host _method _hasBody =>
      if s.secretTainted then
        .deny {
          code := "taintExfiltrationBlocked"
          theoremName := "trace_no_exfiltration_after_secret_read"
          message := s!"Outbound HTTP to '{host}' blocked: session is tainted by secret read."
          repairHint := "Session read secret files and is permanently network-isolated. Start a clean session without reading secrets before making outbound requests."
        }
      else if !isAllowedHost pol host then
        .deny {
          code := "hostNotAllowed"
          theoremName := "http_requires_allowed_host"
          message := s!"Outbound HTTP host '{host}' is not in policy.allowedHosts."
          repairHint := s!"Use an allowed host ({String.intercalate ", " pol.allowedHosts}) or ask the operator to update AGENTS.md allowed_hosts."
        }
      else
        .allow { s with stepCount := s.stepCount + 1 }

    | .sqlQuery table destructive =>
      if destructive && !phaseAllowsDestructiveSql s.phase then
        .deny {
          code := "phaseBlocksSqlMutation"
          theoremName := "trace_explore_phase_immutable"
          message := s!"Destructive SQL on '{table}' is forbidden during workflow phase '{phaseToString s.phase}'."
          repairHint := "Use read-only SELECT during explore phase, or transition to implement phase."
        }
      else if destructive then
        let tag := sqlApprovalTag table
        if !s.approvals.contains tag then
          .deny {
            code := "approvalRequired"
            theoremName := "destructive_sql_requires_approval"
            message := s!"Destructive/mutating SQL on table '{table}' requires explicit approval."
            neededApproval := some tag
            repairHint := s!"Use a read-only SELECT query, or request single-use approval tag '{tag}'."
          }
        else
          .allow {
            s with
            approvals := consumeOne tag s.approvals
            stepCount := s.stepCount + 1
          }
      else
        .allow { s with stepCount := s.stepCount + 1 }

    | .mcpTool server tool cap =>
      if s.secretTainted && (cap == .externalNetwork || cap == .privileged) then
        .deny {
          code := "taintExfiltrationBlocked"
          theoremName := "trace_no_exfiltration_after_secret_read"
          message := s!"MCP tool '{server}.{tool}' ({reprStr cap}) blocked: session is tainted by secret read."
          repairHint := "Session read secret files and is isolated from external/privileged MCP tools."
        }
      else if !phaseAllowsCodeEdit s.phase && (cap == .localMutate || cap == .privileged) then
        .deny {
          code := "phaseBlocksMutation"
          theoremName := if s.phase == .explore then "trace_explore_phase_immutable" else "phase_blocks_code_edits"
          message := s!"Mutating/privileged MCP tool '{server}.{tool}' is forbidden during phase '{phaseToString s.phase}'."
          repairHint := "Transition workflow phase via 'agent-guard-proxy phase implement'."
        }
      else if cap == .privileged then
        let tag := mcpApprovalTag server tool
        if !s.approvals.contains tag then
          .deny {
            code := "approvalRequired"
            theoremName := "atomic_mcp_privileged_requires_approval"
            message := s!"Privileged MCP tool '{server}.{tool}' requires explicit single-use approval."
            neededApproval := some tag
            repairHint := s!"Ask operator to grant single-use approval '{tag}'."
          }
        else
          .allow { s with approvals := consumeOne tag s.approvals, stepCount := s.stepCount + 1 }
      else
        .allow { s with stepCount := s.stepCount + 1 }

/-- Core official state transition & policy decision function.
    Enforces step budget, sandbox, taint isolation, read-before-write, test-before-push,
    single-use approvals, workflow phase gates, locked task scopes, blast-radius caps,
    and anti-loop circuit breakers. -/
def baseStep (pol : Policy) (s : GuardState) (a : AgentAction) : Decision :=
  if s.stepCount >= pol.maxSteps then
    .deny {
      code := "budgetExceeded"
      theoremName := "trace_budget_never_exceeded"
      message := s!"Step budget exceeded ({s.stepCount}/{pol.maxSteps})."
      repairHint := "Stop execution or request a human operator to raise maxSteps."
    }
  else
    baseStepAction pol s a

/-- Combined formally verified policy transition function (Official Base + Custom Declarative Rules).
    Proven by `custom_rules_never_weaken_official` to satisfy Deny-Override monotonic hardening. -/
def step (pol : Policy) (s : GuardState) (a : AgentAction) : Decision :=
  match baseStep pol s a with
  | .deny v => .deny v
  | .allow baseNext => evalCustomRules pol.customRules s a baseNext

/-- Trusted out-of-band host state update. Never reachable from `AgentAction`. -/
def applyHostEvent (s : GuardState) : HostEvent → GuardState
  | .grantApproval tag => { s with approvals := tag :: s.approvals }
  | .recordTestPass => { s with testsPassed := true }
  | .setPhase ph => { s with phase := ph }
  | .lockScope scopes => { s with lockedScopes := scopes }
  | .unlockScope => { s with lockedScopes := [] }
  | .declassify => { s with secretTainted := false, taintSources := [] }
  | .resetWriteStreak => { s with consecutiveSameFileWrites := 0, lastWrittenPath := none }
  | .extendBlastRadius _ => s
  | .recordMilestone name =>
    { s with milestones := if s.milestones.contains name then s.milestones else name :: s.milestones }
  | .inheritTaint srcs =>
    { s with secretTainted := true, taintSources := srcs ++ s.taintSources }

/-! ## Static Policy Audit (`auditPolicy`) -/

def isUnconstrainedCondition (c : RuleCondition) : Bool :=
  c.action == .any &&
  c.pathPrefix.isNone &&
  c.pathExt.isNone &&
  c.branch.isNone &&
  c.branchPrefix.isNone &&
  c.forcePush.isNone &&
  c.host.isNone &&
  c.httpMethod.isNone &&
  c.table.isNone &&
  c.tablePrefix.isNone &&
  c.sqlDestructive.isNone &&
  c.stateTainted.isNone &&
  c.stateTestsPassed.isNone &&
  c.minStepCount.isNone

def findDuplicateRuleIds : List CustomRule → List String → List String
  | [], _ => []
  | r :: rest, seen =>
    if seen.contains r.id then
      r.id :: findDuplicateRuleIds rest seen
    else
      findDuplicateRuleIds rest (r.id :: seen)

/-- Expands bundle IDs in `usePlugins` so static audit inspects active bundle plugins accurately. -/
private def expandUseBundles (ps : List String) : List String :=
  ps.foldl (fun acc p =>
    match p with
    | "bundle/research-agent" =>
      acc ++ ["guard/fail-closed-unknown", "net/host-allowlist", "db/readonly", "guard/step-budget"]
    | "bundle/coding-practical" =>
      acc ++ ["guard/step-budget", "guard/fail-closed-unknown", "flow/phase-gate",
              "guard/workspace-sandbox", "guard/protect-paths", "flow/scope-lock",
              "coding/read-before-overwrite", "flow/blast-radius", "flow/anti-loop",
              "coding/test-before-push", "coding/force-push-approval", "guard/delete-approval",
              "net/secret-taint", "net/host-allowlist", "db/destructive-approval"]
    | "bundle/coding-strict" =>
      acc ++ ["guard/step-budget", "guard/fail-closed-unknown", "flow/phase-gate",
              "guard/workspace-sandbox", "guard/protect-paths", "flow/scope-lock",
              "coding/read-before-write", "flow/blast-radius", "flow/anti-loop",
              "coding/test-before-push", "coding/force-push-approval", "guard/delete-approval",
              "net/secret-taint", "net/host-allowlist", "db/destructive-approval"]
    | other => acc ++ [other]
  ) []

/-- Static policy consistency & safety audit executed when loading `AGENTS.md`. -/
def auditPolicy (pol : Policy) : List PolicyAuditFinding :=
  let activeUse := expandUseBundles pol.usePlugins
  let f1 :=
    if pol.workspaceRoot.isEmpty && (activeUse.isEmpty || activeUse.contains "guard/workspace-sandbox") then
      [{ severity := "error"
         code := "emptyWorkspaceRoot"
         message := "workspaceRoot is empty (would match filesystem root '/')." }]
    else []
  let f2 :=
    if pol.maxSteps == 0 && (activeUse.isEmpty || activeUse.contains "guard/step-budget") then
      [{ severity := "error"
         code := "zeroStepBudget"
         message := "maxSteps is 0; every agent action would be deadlocked." }]
    else []
  let f3 :=
    if pol.secretNames.isEmpty && (activeUse.isEmpty || activeUse.contains "net/secret-taint") then
      [{ severity := "warning"
         code := "emptySecretNames"
         message := "secretNames is empty; secret-taint exfiltration protection will never trigger." }]
    else []
  let f4 :=
    pol.protectedPaths.filterMap fun pref =>
      if !isInsideWorkspace pol.workspaceRoot pref then
        some {
          severity := "warning"
          code := "protectedPathOutsideWorkspace"
          message := s!"Protected path '{pathToString pref}' is outside workspace '{pathToString pol.workspaceRoot}' (dead rule)."
        }
      else none
  let f5 :=
    if !pol.protectedBranches.isEmpty && !pol.requireTestsBeforePush then
      [{ severity := "warning"
         code := "protectedBranchesWithoutTestGate"
         message := "protectedBranches is configured but requireTestsBeforePush is false." }]
    else []
  let f6 :=
    pol.customRules.filterMap fun r =>
      if r.id.isEmpty then
        some {
          severity := "error"
          code := "emptyCustomRuleId"
          message := "Custom rule has an empty 'id'."
        }
      else none
  let f7 :=
    (findDuplicateRuleIds pol.customRules []).map fun dup =>
      { severity := "error"
        code := "duplicateCustomRuleId"
        message := s!"Duplicate custom rule id '{dup}'." }
  let f8 :=
    pol.customRules.filterMap fun r =>
      if isUnconstrainedCondition r.condition then
        some {
          severity := "warning"
          code := "overbroadCustomRule"
          message := s!"Custom rule '{r.id}' has no constraining predicates and matches EVERY action."
        }
      else none
  let f9 :=
    pol.customRules.filterMap fun r =>
      match r.condition.pathPrefix with
      | some pref =>
        if !isInsideWorkspace pol.workspaceRoot pref then
          some {
            severity := "warning"
            code := "customRulePathOutsideWorkspace"
            message := s!"Custom rule '{r.id}' path_prefix '{pathToString pref}' is outside workspace (dead rule)."
          }
        else if (r.condition.action == .fsWrite || r.condition.action == .fsDelete) && isProtectedPath pol pref then
          some {
            severity := "warning"
            code := "redundantCustomRule"
            message := s!"Custom rule '{r.id}' targets '{pathToString pref}', which is already immutably blocked by protect_paths."
          }
        else none
      | none => none
  let f10 :=
    pol.initialLockedScopes.filterMap fun sc =>
      if !isInsideWorkspace pol.workspaceRoot sc then
        some {
          severity := "warning"
          code := "lockedScopeOutsideWorkspace"
          message := s!"Initial locked scope '{pathToString sc}' is outside workspace (would block all writes)."
        }
      else none
  f1 ++ f2 ++ f3 ++ f4 ++ f5 ++ f6 ++ f7 ++ f8 ++ f9 ++ f10

end AgentGuard
