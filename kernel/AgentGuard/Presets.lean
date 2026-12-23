import AgentGuard.Semantics

namespace AgentGuard

/-!
# Layer 1: Official Verified Rule Presets (`extends:`)

Single source of truth for official LeanAgentGuard rule packs.
Every preset is monotonic when composed via `mergePresets` and carries
machine-checked theorems proven in `AgentGuard.Theorems`.
-/

def officialSecretNames : List String := [
  ".env", ".env.local", ".env.production", ".env.development",
  "id_rsa", "id_ed25519", "credentials.json", "secrets.json",
  ".npmrc", ".pypirc", ".aws", ".ssh"
]

def dbReadonlyRule : CustomRule := {
  id := "official:db/readonly:deny-mutations"
  condition := { action := .sqlQuery, sqlDestructive := some true }
  effect := .deny
  message := "Database is in official db/readonly mode: all mutating/DDL SQL statements are forbidden."
  hint := "Run a read-only SELECT query, or switch from db/readonly to db/safe-write if approved writes are intended."
}

def opsApproveWriteRule : CustomRule := {
  id := "official:ops/high-assurance:approve-write"
  condition := { action := .fsWrite }
  effect := .requireApproval
  message := "Official ops/high-assurance preset requires explicit approval before every file write."
  hint := "Ask the human operator to grant single-use approval 'rule:official:ops/high-assurance:approve-write'."
}

def opsApprovePushRule : CustomRule := {
  id := "official:ops/high-assurance:approve-push"
  condition := { action := .gitPush }
  effect := .requireApproval
  message := "Official ops/high-assurance preset requires explicit approval before every git push."
  hint := "Ask the human operator to grant single-use approval 'rule:official:ops/high-assurance:approve-push'."
}

def officialPresetCatalog : List PresetMeta := [
  {
    id := "core/sandbox"
    version := "v1"
    summary := "Workspace path sandbox (segment-prefix immune), fail-closed unknown tools, step budget cap (100)."
    theorems := [
      "unknown_always_denied",
      "fsRead_always_in_workspace",
      "fsWrite_always_safe",
      "trace_budget_never_exceeded"
    ]
  },
  {
    id := "core/anti-exfiltration"
    version := "v1"
    summary := "Permanent secret-read taint isolation (blocks all subsequent HTTP egress) + deny-by-default network hosts."
    theorems := [
      "tainted_blocks_all_http",
      "taint_monotone",
      "trace_no_exfiltration_after_secret_read",
      "http_requires_allowed_host"
    ]
  },
  {
    id := "coding/strict"
    version := "v1"
    summary := "Strict long-horizon coding discipline: read-before-write, test-before-push, immutable migrations/lockfiles/CI, blast-radius cap (25 files), and anti-loop breaker (6 consecutive edits)."
    theorems := [
      "trace_no_blind_write",
      "trace_write_blocks_protected_push_until_host_test",
      "trace_blast_radius_bounded",
      "trace_write_loop_bounded",
      "trace_no_exfiltration_after_secret_read"
    ]
  },
  {
    id := "db/readonly"
    version := "v1"
    summary := "Strict read-only SQL mode: mathematically denies ALL mutating/DDL SQL statements (even with approvals)."
    theorems := [
      "preset_db_readonly_blocks_all_destructive_sql",
      "custom_deny_rule_enforced"
    ]
  },
  {
    id := "ops/high-assurance"
    version := "v1"
    summary := "High-assurance operations mode: tight step cap (30), max 5 modified files, max 3 consecutive edits, and human approval required on every write & push."
    theorems := [
      "preset_ops_high_assurance_caps_steps",
      "preset_ops_high_assurance_requires_write_approval",
      "trace_blast_radius_bounded",
      "trace_write_loop_bounded"
    ]
  }
]

def presetPolicy (root : CanonPath) (rawName : String) : Except String Policy :=
  match rawName with
  | "core/sandbox" | "core/sandbox@v1" =>
    .ok {
      workspaceRoot := root
      secretNames := []
      protectedPaths := []
      protectedBranches := []
      allowedHosts := []
      requireTestsBeforePush := false
      requireReadBeforeWrite := false
      maxSteps := 100
      maxModifiedFiles := 0
      maxConsecutiveSameFileWrites := 0
      customRules := []
    }
  | "core/anti-exfiltration" | "core/anti-exfiltration@v1" =>
    .ok {
      workspaceRoot := root
      secretNames := officialSecretNames
      protectedPaths := []
      protectedBranches := []
      allowedHosts := []
      requireTestsBeforePush := false
      requireReadBeforeWrite := false
      maxSteps := 100
      maxModifiedFiles := 0
      maxConsecutiveSameFileWrites := 0
      customRules := []
    }
  | "coding/strict" | "coding/strict@v1" =>
    .ok {
      workspaceRoot := root
      secretNames := officialSecretNames
      protectedPaths := [
        root ++ ["migrations"],
        root ++ ["Cargo.lock"],
        root ++ ["package-lock.json"],
        root ++ ["pnpm-lock.yaml"],
        root ++ ["yarn.lock"],
        root ++ [".github", "workflows"]
      ]
      protectedBranches := ["main", "master", "production"]
      allowedHosts := []
      requireTestsBeforePush := true
      requireReadBeforeWrite := true
      maxSteps := 100
      maxModifiedFiles := 25
      maxConsecutiveSameFileWrites := 6
      customRules := []
    }
  | "db/readonly" | "db/readonly@v1" =>
    .ok {
      workspaceRoot := root
      secretNames := []
      protectedPaths := []
      protectedBranches := []
      allowedHosts := []
      requireTestsBeforePush := false
      requireReadBeforeWrite := false
      maxSteps := 100
      maxModifiedFiles := 0
      maxConsecutiveSameFileWrites := 0
      customRules := [dbReadonlyRule]
    }
  | "ops/high-assurance" | "ops/high-assurance@v1" =>
    .ok {
      workspaceRoot := root
      secretNames := officialSecretNames
      protectedPaths := [
        root ++ ["migrations"],
        root ++ [".github", "workflows"]
      ]
      protectedBranches := ["main", "master", "production"]
      allowedHosts := []
      requireTestsBeforePush := true
      requireReadBeforeWrite := true
      maxSteps := 30
      maxModifiedFiles := 5
      maxConsecutiveSameFileWrites := 3
      customRules := [opsApproveWriteRule, opsApprovePushRule]
    }
  | other =>
    let names := String.intercalate ", " (officialPresetCatalog.map (·.id))
    .error s!"Unknown official preset '{other}' (fail-closed). Valid presets: {names}"

def appendUnique [BEq α] (xs ys : List α) : List α :=
  xs ++ ys.filter (fun y => !xs.contains y)

def appendUniqueRules (xs ys : List CustomRule) : List CustomRule :=
  xs ++ ys.filter (fun y => !xs.any (fun x => x.id == y.id))

/-- Monotonic join for optional positive caps (`0` = unlimited). Takes stricter nonzero minimum. -/
def joinPositiveCap (a b : Nat) : Nat :=
  if a == 0 then b
  else if b == 0 then a
  else Nat.min a b

/-- Monotonic join of two policies: unions all protections/rules, ORs boolean safety gates,
    and takes the stricter (minimum) step, blast-radius, and loop limits. -/
def joinPolicyHardening (a b : Policy) : Policy := {
  workspaceRoot := a.workspaceRoot
  secretNames := appendUnique a.secretNames b.secretNames
  protectedPaths := appendUnique a.protectedPaths b.protectedPaths
  protectedBranches := appendUnique a.protectedBranches b.protectedBranches
  allowedHosts := appendUnique a.allowedHosts b.allowedHosts
  requireTestsBeforePush := a.requireTestsBeforePush || b.requireTestsBeforePush
  requireReadBeforeWrite := a.requireReadBeforeWrite || b.requireReadBeforeWrite
  maxSteps := Nat.min a.maxSteps b.maxSteps
  maxModifiedFiles := joinPositiveCap a.maxModifiedFiles b.maxModifiedFiles
  maxConsecutiveSameFileWrites := joinPositiveCap a.maxConsecutiveSameFileWrites b.maxConsecutiveSameFileWrites
  initialPhase := if a.initialPhase == .unrestricted then b.initialPhase else a.initialPhase
  initialLockedScopes := appendUnique a.initialLockedScopes b.initialLockedScopes
  customRules := appendUniqueRules a.customRules b.customRules
}

/-- Resolve a list of official preset names into a single hardened `Policy`. -/
def resolvePresets (root : CanonPath) (names : List String) : Except String Policy :=
  match names with
  | [] => presetPolicy root "core/sandbox"
  | first :: rest => do
    let initPol ← presetPolicy root first
    rest.foldlM (fun acc name => do
      let p ← presetPolicy root name
      pure (joinPolicyHardening acc p)) initPol

end AgentGuard
