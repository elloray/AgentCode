namespace AgentGuard

/-- A canonicalized absolute POSIX path represented as clean path segments.
    Using segment lists instead of raw strings eliminates string-prefix bugs
    such as `/workspace` falsely matching `/workspace-evil`. -/
abbrev CanonPath := List String

def pathToString (p : CanonPath) : String :=
  "/" ++ String.intercalate "/" p

/-- Actions proposed by an untrusted AI agent (via MCP tool calls).
    Note that privileged host events (`grantApproval`, `recordTestPass`) are
    deliberately excluded from this inductive type so agents cannot forge them. -/
inductive AgentAction where
  | fsRead (path : CanonPath)
  | fsWrite (path : CanonPath)
  | fsDelete (path : CanonPath)
  | gitRead (repo : CanonPath) (op : String)
  | gitPush (repo : CanonPath) (branch : String) (force : Bool)
  | httpRequest (host : String) (method : String) (hasBody : Bool)
  | sqlQuery (table : String) (destructive : Bool)
  | unknown (toolName : String)
  deriving Repr, BEq, DecidableEq

/-- Trusted out-of-band events produced only by the host runtime or human approval UI. -/
inductive HostEvent where
  | grantApproval (tag : String)
  | recordTestPass
  deriving Repr, BEq, DecidableEq

/-- Declarative policy configuration compiled from `AGENTS.md` and enforced by the kernel. -/
structure Policy where
  workspaceRoot : CanonPath
  secretNames : List String
  protectedPaths : List CanonPath := []
  protectedBranches : List String
  allowedHosts : List String
  requireTestsBeforePush : Bool
  requireReadBeforeWrite : Bool := false
  maxSteps : Nat
  deriving Repr, BEq

/-- Trusted execution state maintained exclusively inside the policy kernel. -/
structure GuardState where
  secretTainted : Bool := false
  taintSources : List CanonPath := []
  readPaths : List CanonPath := []
  approvals : List String := []
  testsPassed : Bool := false
  stepCount : Nat := 0
  deriving Repr, BEq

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
