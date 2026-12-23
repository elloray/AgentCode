namespace AgentGuard

/-- A canonicalized absolute POSIX path represented as clean path segments.
    Using segment lists instead of raw strings eliminates string-prefix bugs
    such as `/workspace` falsely matching `/workspace-evil`. -/
abbrev CanonPath := List String

def pathToString (p : CanonPath) : String :=
  "/" ++ String.intercalate "/" p

/-- Workflow phase for long-horizon multi-stage agent execution.
    Only trusted `HostEvent.setPhase` (never `AgentAction`) can change the active phase. -/
inductive WorkflowPhase where
  | unrestricted
  | explore
  | implement
  | verify
  | release
  deriving Repr, BEq, DecidableEq

/-- Capability classification for declared third-party MCP tools (`tool_capabilities:`). -/
inductive ToolCapability where
  | readOnly
  | localMutate
  | externalNetwork
  | privileged
  deriving Repr, BEq, DecidableEq

/-- Actions proposed by an untrusted AI agent (via MCP tool calls).
    Note that privileged host events (`grantApproval`, `recordTestPass`, `setPhase`, `lockScope`)
    are deliberately excluded from this inductive type so agents cannot forge them. -/
inductive AgentAction where
  | fsRead (path : CanonPath)
  | fsWrite (path : CanonPath)
  | fsCreate (path : CanonPath)
  | fsDelete (path : CanonPath)
  | gitRead (repo : CanonPath) (op : String)
  | gitPush (repo : CanonPath) (branch : String) (force : Bool)
  | httpRequest (host : String) (method : String) (hasBody : Bool)
  | sqlQuery (table : String) (destructive : Bool)
  | mcpTool (server : String) (tool : String) (cap : ToolCapability)
  | unknown (toolName : String)
  deriving Repr, BEq, DecidableEq

/-- Trusted out-of-band events produced only by the host runtime or human approval UI. -/
inductive HostEvent where
  | grantApproval (tag : String)
  | recordTestPass
  | setPhase (phase : WorkflowPhase)
  | lockScope (scopes : List CanonPath)
  | unlockScope
  | declassify
  | resetWriteStreak
  | extendBlastRadius (extra : Nat)
  | recordMilestone (name : String)
  | inheritTaint (sources : List CanonPath)
  deriving Repr, BEq, DecidableEq

/-- Action kind matcher for Layer-2 declarative custom rules & generalized temporal plugins. -/
inductive ActionKindFilter where
  | any
  | fsRead
  | fsWrite
  | fsDelete
  | gitRead
  | gitPush
  | httpRequest
  | sqlQuery
  | mcpTool
  deriving Repr, BEq, DecidableEq

/-- Declarative per-action quota enforced by `flow/action-quota`. -/
structure ActionQuotaSpec where
  id : String
  action : ActionKindFilter := .any
  maxCount : Nat
  deriving Repr, BEq

/-- Declarative Past-LTL prerequisite enforced by `flow/prerequisite`:
    `targetAction` requires trusted `HostEvent.recordMilestone requireMilestone`
    since the last `invalidatedBy` action. -/
structure PrerequisiteSpec where
  id : String
  targetAction : ActionKindFilter
  requireMilestone : String
  invalidatedBy : Option ActionKindFilter := none
  deriving Repr, BEq

/-- Decidable conjunction of predicates for Layer-2 declarative custom rules. -/
structure RuleCondition where
  action : ActionKindFilter := .any
  pathPrefix : Option CanonPath := none
  pathExt : Option String := none
  branch : Option String := none
  branchPrefix : Option String := none
  forcePush : Option Bool := none
  host : Option String := none
  httpMethod : Option String := none
  table : Option String := none
  tablePrefix : Option String := none
  sqlDestructive : Option Bool := none
  stateTainted : Option Bool := none
  stateTestsPassed : Option Bool := none
  minStepCount : Option Nat := none
  deriving Repr, BEq

/-- Layer-2 custom rule effect: strictly monotonic hardening (`deny` or `requireApproval`).
    Custom rules can NEVER override an official `deny` into an `allow`. -/
inductive RuleEffect where
  | deny
  | requireApproval
  deriving Repr, BEq, DecidableEq

/-- User-authored declarative rule compiled from `AGENTS.md` `rules:` blocks. -/
structure CustomRule where
  id : String
  condition : RuleCondition
  effect : RuleEffect
  message : String
  hint : String
  deriving Repr, BEq

/-- Metadata describing an official verified rule preset (`extends:`). -/
structure PresetMeta where
  id : String
  version : String
  summary : String
  theorems : List String
  deriving Repr, BEq

/-- Declarative policy configuration compiled from official presets + `AGENTS.md` overrides
    + user custom rules, enforced by the Lean 4 kernel. -/
structure Policy where
  workspaceRoot : CanonPath
  secretNames : List String
  protectedPaths : List CanonPath := []
  protectedBranches : List String
  allowedHosts : List String
  requireTestsBeforePush : Bool
  requireReadBeforeWrite : Bool := false
  maxSteps : Nat
  /-- Long-horizon blast-radius cap: max distinct files written/deleted (`0` = unlimited). -/
  maxModifiedFiles : Nat := 0
  /-- Anti-loop circuit breaker: max consecutive writes to the identical file (`0` = unlimited). -/
  maxConsecutiveSameFileWrites : Nat := 0
  /-- Initial workflow phase for the session (`unrestricted` by default). -/
  initialPhase : WorkflowPhase := .unrestricted
  /-- Initial locked scope prefixes (empty = entire workspace allowed). -/
  initialLockedScopes : List CanonPath := []
  /-- Pure Microkernel Mode: explicit list of atomic plugin IDs to compose (ZERO hardcoded base axioms!).
      When empty, legacy/preset fields are compiled into their canonical atomic plugin set. -/
  usePlugins : List String := []
  /-- Optional filename extensions (e.g. `[".md", ".txt"]`) whose writes do NOT invalidate `testsPassed`. -/
  testExemptExts : List String := []
  /-- Declarative per-action quotas enforced by `flow/action-quota`. -/
  actionQuotas : List ActionQuotaSpec := []
  /-- Declarative Past-LTL prerequisites enforced by `flow/prerequisite`. -/
  prerequisites : List PrerequisiteSpec := []
  customRules : List CustomRule := []
  deriving Repr, BEq

/-- Trusted execution state maintained exclusively inside the policy kernel. -/
structure GuardState where
  secretTainted : Bool := false
  taintSources : List CanonPath := []
  readPaths : List CanonPath := []
  approvals : List String := []
  testsPassed : Bool := false
  stepCount : Nat := 0
  phase : WorkflowPhase := .unrestricted
  lockedScopes : List CanonPath := []
  modifiedFiles : List CanonPath := []
  lastWrittenPath : Option CanonPath := none
  consecutiveSameFileWrites : Nat := 0
  milestones : List String := []
  actionQuotaCounts : List (String × Nat) := []
  deriving Repr, BEq

def initialGuardState (pol : Policy) : GuardState := {
  phase := pol.initialPhase
  lockedScopes := pol.initialLockedScopes
}

/-- Structured denial explanation fed back to the agent for proof-guided repair. -/
structure Violation where
  code : String
  theoremName : String
  message : String
  neededApproval : Option String := none
  repairHint : String
  deriving Repr, BEq

/-- Static policy audit finding reported when loading `AGENTS.md`. -/
structure PolicyAuditFinding where
  severity : String
  code : String
  message : String
  deriving Repr, BEq

/-- Total, deterministic runtime decision. -/
inductive Decision where
  | allow (nextState : GuardState)
  | deny (violation : Violation)
  deriving Repr, BEq

def Decision.isAllow : Decision → Bool
  | .allow _ => true
  | .deny _ => false

end AgentGuard
