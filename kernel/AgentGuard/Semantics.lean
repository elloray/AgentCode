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

def isProtectedBranch (pol : Policy) (branch : String) : Bool :=
  pol.protectedBranches.contains branch

def isAllowedHost (pol : Policy) (host : String) : Bool :=
  pol.allowedHosts.contains host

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

/-- Static policy consistency & safety audit executed when loading `AGENTS.md`. -/
def auditPolicy (pol : Policy) : List PolicyAuditFinding :=
  let f1 :=
    if pol.workspaceRoot.isEmpty then
      [{ severity := "error"
         code := "emptyWorkspaceRoot"
         message := "workspaceRoot is empty (would match filesystem root '/')." }]
    else []
  let f2 :=
    if pol.maxSteps == 0 then
      [{ severity := "error"
         code := "zeroStepBudget"
         message := "maxSteps is 0; every agent action would be deadlocked." }]
    else []
  let f3 :=
    if pol.secretNames.isEmpty then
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
  f1 ++ f2 ++ f3 ++ f4 ++ f5

/-- Core formally verified state transition & policy decision function.
    This exact function is both proven safe in `AgentGuard.Theorems` and compiled
    into the native `agent-guard-kernel` binary executed at runtime. -/
def step (pol : Policy) (s : GuardState) (a : AgentAction) : Decision :=
  if s.stepCount >= pol.maxSteps then
    .deny {
      code := "budgetExceeded"
      theoremName := "trace_budget_never_exceeded"
      message := s!"Step budget exceeded ({s.stepCount}/{pol.maxSteps})."
      repairHint := "Stop execution or request a human operator to raise maxSteps."
    }
  else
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

    | .fsWrite path =>
      if !isInsideWorkspace pol.workspaceRoot path then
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
      else if pol.requireReadBeforeWrite && !s.readPaths.contains path then
        .deny {
          code := "readBeforeWriteRequired"
          theoremName := "trace_no_blind_write"
          message := s!"Refused blind write to '{pathToString path}' before reading it first (AGENTS.md require_read_before_write)."
          repairHint := s!"Call fs_read on '{pathToString path}' first before calling fs_write."
        }
      else
        .allow {
          s with
          testsPassed := false
          stepCount := s.stepCount + 1
        }

    | .fsDelete path =>
      if !isInsideWorkspace pol.workspaceRoot path then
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
      if !isInsideWorkspace pol.workspaceRoot repo then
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
      if destructive then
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

/-- Trusted out-of-band host state update. Never reachable from `AgentAction`. -/
def applyHostEvent (s : GuardState) : HostEvent → GuardState
  | .grantApproval tag => { s with approvals := tag :: s.approvals }
  | .recordTestPass => { s with testsPassed := true }

end AgentGuard
