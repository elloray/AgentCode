import AgentGuard.MiniJson
import AgentGuard.Types
import AgentGuard.Presets
import AgentGuard.AtomicPlugins

namespace AgentGuard

def parseWorkflowPhase (s : String) : Except String WorkflowPhase :=
  match s with
  | "unrestricted" => pure .unrestricted
  | "explore" => pure .explore
  | "implement" => pure .implement
  | "verify" => pure .verify
  | "release" => pure .release
  | other => throw s!"unknown workflow phase '{other}' (expected unrestricted, explore, implement, verify, release)"

def toolCapabilityToString : ToolCapability → String
  | .readOnly => "readOnly"
  | .localMutate => "localMutate"
  | .externalNetwork => "externalNetwork"
  | .privileged => "privileged"

def parseToolCapability (s : String) : Except String ToolCapability :=
  match s with
  | "readOnly" | "read_only" => pure .readOnly
  | "localMutate" | "local_mutate" => pure .localMutate
  | "externalNetwork" | "external_network" => pure .externalNetwork
  | "privileged" => pure .privileged
  | other => throw s!"unknown tool capability '{other}'"

def actionKindToString : ActionKindFilter → String
  | .any => "any"
  | .fsRead => "fsRead"
  | .fsWrite => "fsWrite"
  | .fsDelete => "fsDelete"
  | .gitRead => "gitRead"
  | .gitPush => "gitPush"
  | .httpRequest => "httpRequest"
  | .sqlQuery => "sqlQuery"
  | .mcpTool => "mcpTool"

def parseActionKindFilter (s : String) : Except String ActionKindFilter :=
  match s with
  | "any" | "*" => pure .any
  | "fsRead" | "fs_read" => pure .fsRead
  | "fsWrite" | "fs_write" => pure .fsWrite
  | "fsDelete" | "fs_delete" => pure .fsDelete
  | "gitRead" | "git_read" => pure .gitRead
  | "gitPush" | "git_push" => pure .gitPush
  | "httpRequest" | "http_request" | "http_fetch" => pure .httpRequest
  | "sqlQuery" | "sql_query" => pure .sqlQuery
  | "mcpTool" | "mcp_tool" => pure .mcpTool
  | other => throw s!"unknown action filter '{other}'"

def ruleEffectToString : RuleEffect → String
  | .deny => "deny"
  | .requireApproval => "requireApproval"

def parseRuleEffect (s : String) : Except String RuleEffect :=
  match s with
  | "deny" => pure .deny
  | "requireApproval" | "require_approval" => pure .requireApproval
  | other => throw s!"unknown rule effect '{other}' (expected 'deny' or 'requireApproval')"

def optToJson {α : Type} [ToJson α] : Option α → Json
  | some v => toJson v
  | none => Json.null

def ruleConditionToJson (c : RuleCondition) : Json :=
  Json.mkObj [
    ("action", toJson (actionKindToString c.action)),
    ("pathPrefix", optToJson c.pathPrefix),
    ("pathExt", optToJson c.pathExt),
    ("branch", optToJson c.branch),
    ("branchPrefix", optToJson c.branchPrefix),
    ("forcePush", optToJson c.forcePush),
    ("host", optToJson c.host),
    ("httpMethod", optToJson c.httpMethod),
    ("table", optToJson c.table),
    ("tablePrefix", optToJson c.tablePrefix),
    ("sqlDestructive", optToJson c.sqlDestructive),
    ("stateTainted", optToJson c.stateTainted),
    ("stateTestsPassed", optToJson c.stateTestsPassed),
    ("minStepCount", optToJson c.minStepCount)
  ]

def customRuleToJson (r : CustomRule) : Json :=
  Json.mkObj [
    ("id", toJson r.id),
    ("condition", ruleConditionToJson r.condition),
    ("effect", toJson (ruleEffectToString r.effect)),
    ("message", toJson r.message),
    ("hint", toJson r.hint)
  ]

def actionQuotaToJson (q : ActionQuotaSpec) : Json :=
  Json.mkObj [
    ("id", toJson q.id),
    ("action", toJson (actionKindToString q.action)),
    ("maxCount", toJson q.maxCount)
  ]

def prerequisiteToJson (p : PrerequisiteSpec) : Json :=
  Json.mkObj [
    ("id", toJson p.id),
    ("targetAction", toJson (actionKindToString p.targetAction)),
    ("requireMilestone", toJson p.requireMilestone),
    ("invalidatedBy", optToJson (p.invalidatedBy.map actionKindToString))
  ]

def policyToJson (p : Policy) : Json :=
  Json.mkObj [
    ("workspaceRoot", toJson p.workspaceRoot),
    ("secretNames", toJson p.secretNames),
    ("protectedPaths", toJson p.protectedPaths),
    ("protectedBranches", toJson p.protectedBranches),
    ("allowedHosts", toJson p.allowedHosts),
    ("requireTestsBeforePush", toJson p.requireTestsBeforePush),
    ("requireReadBeforeWrite", toJson p.requireReadBeforeWrite),
    ("maxSteps", toJson p.maxSteps),
    ("maxModifiedFiles", toJson p.maxModifiedFiles),
    ("maxConsecutiveSameFileWrites", toJson p.maxConsecutiveSameFileWrites),
    ("initialPhase", toJson (phaseToString p.initialPhase)),
    ("initialLockedScopes", toJson p.initialLockedScopes),
    ("usePlugins", toJson p.usePlugins),
    ("testExemptExts", toJson p.testExemptExts),
    ("actionQuotas", Json.arr (p.actionQuotas.map actionQuotaToJson).toArray),
    ("prerequisites", Json.arr (p.prerequisites.map prerequisiteToJson).toArray),
    ("customRules", Json.arr (p.customRules.map customRuleToJson).toArray)
  ]

def atomicPluginMetaToJson (m : AtomicPluginMeta) : Json :=
  Json.mkObj [
    ("id", toJson m.id),
    ("category", toJson m.category),
    ("sliceKind", toJson m.sliceKind),
    ("summary", toJson m.summary),
    ("theorems", toJson m.theorems)
  ]

def presetMetaToJson (m : PresetMeta) : Json :=
  Json.mkObj [
    ("id", toJson m.id),
    ("version", toJson m.version),
    ("summary", toJson m.summary),
    ("theorems", toJson m.theorems)
  ]

def stateToJson (s : GuardState) : Json :=
  Json.mkObj [
    ("secretTainted", toJson s.secretTainted),
    ("taintSources", toJson s.taintSources),
    ("readPaths", toJson s.readPaths),
    ("approvals", toJson s.approvals),
    ("testsPassed", toJson s.testsPassed),
    ("stepCount", toJson s.stepCount),
    ("phase", toJson (phaseToString s.phase)),
    ("lockedScopes", toJson s.lockedScopes),
    ("modifiedFiles", toJson s.modifiedFiles),
    ("lastWrittenPath", optToJson s.lastWrittenPath),
    ("consecutiveSameFileWrites", toJson s.consecutiveSameFileWrites),
    ("milestones", toJson s.milestones),
    ("actionQuotaCounts", Json.mkObj (s.actionQuotaCounts.map fun (k, v) => (k, toJson v)))
  ]

def violationToJson (v : Violation) : Json :=
  Json.mkObj [
    ("code", toJson v.code),
    ("theorem", toJson v.theoremName),
    ("message", toJson v.message),
    ("neededApproval", optToJson v.neededApproval),
    ("repairHint", toJson v.repairHint)
  ]

def findingToJson (f : PolicyAuditFinding) : Json :=
  Json.mkObj [
    ("severity", toJson f.severity),
    ("code", toJson f.code),
    ("message", toJson f.message)
  ]

def parseStringList (j : Json) (field : String) : Except String (List String) := do
  let v ← j.getObjVal? field
  fromJson? v

def parseStringListOpt (j : Json) (field : String) : Except String (List String) :=
  match j.getObjVal? field with
  | .error _ => pure []
  | .ok Json.null => pure []
  | .ok v => fromJson? v

def parsePathListOpt (j : Json) (field : String) : Except String (List CanonPath) :=
  match j.getObjVal? field with
  | .error _ => pure []
  | .ok Json.null => pure []
  | .ok v => fromJson? v

def parseOptStr (j : Json) (field : String) : Except String (Option String) :=
  match j.getObjVal? field with
  | .error _ => pure none
  | .ok Json.null => pure none
  | .ok v => some <$> v.getStr?

def parseOptBool (j : Json) (field : String) : Except String (Option Bool) :=
  match j.getObjVal? field with
  | .error _ => pure none
  | .ok Json.null => pure none
  | .ok v => some <$> v.getBool?

def parseOptNat (j : Json) (field : String) : Except String (Option Nat) :=
  match j.getObjVal? field with
  | .error _ => pure none
  | .ok Json.null => pure none
  | .ok v => some <$> v.getNat?

def parseOptPath (j : Json) (field : String) : Except String (Option CanonPath) :=
  match j.getObjVal? field with
  | .error _ => pure none
  | .ok Json.null => pure none
  | .ok v => some <$> (fromJson? v)

def parseRuleCondition (j : Json) : Except String RuleCondition := do
  let actionStr ← parseOptStr j "action"
  let action ← match actionStr with
    | none => pure ActionKindFilter.any
    | some s => parseActionKindFilter s
  let pathPrefix ← parseOptPath j "pathPrefix"
  let pathExt ← parseOptStr j "pathExt"
  let branch ← parseOptStr j "branch"
  let branchPrefix ← parseOptStr j "branchPrefix"
  let forcePush ← parseOptBool j "forcePush"
  let host ← parseOptStr j "host"
  let httpMethod ← parseOptStr j "httpMethod"
  let table ← parseOptStr j "table"
  let tablePrefix ← parseOptStr j "tablePrefix"
  let sqlDestructive ← parseOptBool j "sqlDestructive"
  let stateTainted ← parseOptBool j "stateTainted"
  let stateTestsPassed ← parseOptBool j "stateTestsPassed"
  let minStepCount ← parseOptNat j "minStepCount"
  pure {
    action
    pathPrefix
    pathExt
    branch
    branchPrefix
    forcePush
    host
    httpMethod
    table
    tablePrefix
    sqlDestructive
    stateTainted
    stateTestsPassed
    minStepCount
  }

def parseCustomRule (j : Json) : Except String CustomRule := do
  let id ← (← j.getObjVal? "id").getStr?
  let condJson ← j.getObjVal? "condition"
  let condition ← parseRuleCondition condJson
  let effectStr ← (← j.getObjVal? "effect").getStr?
  let effect ← parseRuleEffect effectStr
  let message ← (← j.getObjVal? "message").getStr?
  let hint ← (← j.getObjVal? "hint").getStr?
  pure { id, condition, effect, message, hint }

def parseActionQuota (j : Json) : Except String ActionQuotaSpec := do
  let id ← (← j.getObjVal? "id").getStr?
  let actionStr ← parseOptStr j "action"
  let action ← match actionStr with
    | none => pure ActionKindFilter.any
    | some s => parseActionKindFilter s
  let maxCount ← (← j.getObjVal? "maxCount").getNat?
  pure { id, action, maxCount }

def parseActionQuotasOpt (j : Json) (field : String) : Except String (List ActionQuotaSpec) :=
  match j.getObjVal? field with
  | .error _ => pure []
  | .ok Json.null => pure []
  | .ok v => do
    let arr ← v.getArr?
    arr.toList.mapM parseActionQuota

def parsePrerequisite (j : Json) : Except String PrerequisiteSpec := do
  let id ← (← j.getObjVal? "id").getStr?
  let targetStr ← (← j.getObjVal? "targetAction").getStr?
  let targetAction ← parseActionKindFilter targetStr
  let requireMilestone ← (← j.getObjVal? "requireMilestone").getStr?
  let invStr ← parseOptStr j "invalidatedBy"
  let invalidatedBy ← match invStr with
    | none => pure none
    | some s => some <$> parseActionKindFilter s
  pure { id, targetAction, requireMilestone, invalidatedBy }

def parsePrerequisitesOpt (j : Json) (field : String) : Except String (List PrerequisiteSpec) :=
  match j.getObjVal? field with
  | .error _ => pure []
  | .ok Json.null => pure []
  | .ok v => do
    let arr ← v.getArr?
    arr.toList.mapM parsePrerequisite

def parseCustomRulesOpt (j : Json) (field : String) : Except String (List CustomRule) :=
  match j.getObjVal? field with
  | .error _ => pure []
  | .ok Json.null => pure []
  | .ok v => do
    let arr ← v.getArr?
    arr.toList.mapM parseCustomRule

/-- Enforce monotonic hardening on positive caps (`0` = unlimited): if a preset sets a positive
    cap `baseCap > 0`, a user override cannot disable (`0`) or raise it above `baseCap`. -/
def hardenPositiveCap (fieldName : String) (baseCap : Nat) (userOpt : Option Nat) : Except String Nat :=
  match userOpt with
  | none => pure baseCap
  | some n =>
    if baseCap > 0 && (n == 0 || n > baseCap) then
      throw s!"cannot weaken official preset cap '{fieldName}' (preset={baseCap}, requested={n}) (monotonic hardening)"
    else pure n

/-- Parses either a direct `Policy` JSON or a policy spec with `extends: [...]` official presets.
    Enforces strict monotonic hardening when extending official presets. -/
def parseAndResolvePolicy (j : Json) : Except String Policy := do
  let workspaceRoot ← parseStringListOpt j "workspaceRoot"
  let extendsList ← parseStringListOpt j "extends"
  let usePlugins ← parseStringListOpt j "usePlugins"
  let testExemptExts ← parseStringListOpt j "testExemptExts"
  let actionQuotas ← parseActionQuotasOpt j "actionQuotas"
  let prerequisites ← parsePrerequisitesOpt j "prerequisites"
  let customRules ← parseCustomRulesOpt j "customRules"
  let initPhaseOpt ← parseOptStr j "initialPhase"
  let initialPhase ← match initPhaseOpt with
    | none => pure WorkflowPhase.unrestricted
    | some s => parseWorkflowPhase s
  let initialLockedScopes ← parsePathListOpt j "initialLockedScopes"

  if extendsList.isEmpty then
    let secretNames ← parseStringListOpt j "secretNames"
    let protectedPaths ← parsePathListOpt j "protectedPaths"
    let protectedBranches ← parseStringListOpt j "protectedBranches"
    let allowedHosts ← parseStringListOpt j "allowedHosts"
    let requireTestsBeforePush := (← parseOptBool j "requireTestsBeforePush").getD false
    let requireReadBeforeWrite := (← parseOptBool j "requireReadBeforeWrite").getD false
    let maxSteps := (← parseOptNat j "maxSteps").getD 100
    let maxModifiedFiles := (← parseOptNat j "maxModifiedFiles").getD 0
    let maxConsecutiveSameFileWrites := (← parseOptNat j "maxConsecutiveSameFileWrites").getD 0
    pure {
      workspaceRoot
      secretNames
      protectedPaths
      protectedBranches
      allowedHosts
      requireTestsBeforePush
      requireReadBeforeWrite
      maxSteps
      maxModifiedFiles
      maxConsecutiveSameFileWrites
      initialPhase
      initialLockedScopes
      usePlugins
      testExemptExts
      actionQuotas
      prerequisites
      customRules
    }
  else
    let base ← resolvePresets workspaceRoot extendsList
    let extraSecrets ← parseStringListOpt j "secretNames"
    let extraProtPaths ← parsePathListOpt j "protectedPaths"
    let extraBranches ← parseStringListOpt j "protectedBranches"
    let extraHosts ← parseStringListOpt j "allowedHosts"
    let reqTestsOpt ← parseOptBool j "requireTestsBeforePush"
    let reqReadOpt ← parseOptBool j "requireReadBeforeWrite"
    let maxStepsOpt ← parseOptNat j "maxSteps"
    let maxModOpt ← parseOptNat j "maxModifiedFiles"
    let maxLoopOpt ← parseOptNat j "maxConsecutiveSameFileWrites"

    let requireTestsBeforePush ← match reqTestsOpt with
      | none => pure base.requireTestsBeforePush
      | some false =>
        if base.requireTestsBeforePush then
          throw "cannot weaken official preset guarantee 'requireTestsBeforePush=true' to false (monotonic hardening)"
        else pure false
      | some true => pure true

    let requireReadBeforeWrite ← match reqReadOpt with
      | none => pure base.requireReadBeforeWrite
      | some false =>
        if base.requireReadBeforeWrite then
          throw "cannot weaken official preset guarantee 'requireReadBeforeWrite=true' to false (monotonic hardening)"
        else pure false
      | some true => pure true

    let maxSteps ← match maxStepsOpt with
      | none => pure base.maxSteps
      | some n =>
        if n > base.maxSteps then
          throw s!"cannot raise maxSteps ({n}) above official preset cap ({base.maxSteps}) (monotonic hardening)"
        else pure n

    let maxModifiedFiles ← hardenPositiveCap "maxModifiedFiles" base.maxModifiedFiles maxModOpt
    let maxConsecutiveSameFileWrites ←
      hardenPositiveCap "maxConsecutiveSameFileWrites" base.maxConsecutiveSameFileWrites maxLoopOpt

    pure {
      workspaceRoot
      secretNames := appendUnique base.secretNames extraSecrets
      protectedPaths := appendUnique base.protectedPaths extraProtPaths
      protectedBranches := appendUnique base.protectedBranches extraBranches
      allowedHosts := appendUnique base.allowedHosts extraHosts
      requireTestsBeforePush
      requireReadBeforeWrite
      maxSteps
      maxModifiedFiles
      maxConsecutiveSameFileWrites
      initialPhase := if initPhaseOpt.isSome then initialPhase else base.initialPhase
      initialLockedScopes := appendUnique base.initialLockedScopes initialLockedScopes
      usePlugins
      testExemptExts
      actionQuotas
      prerequisites
      customRules := base.customRules ++ customRules
    }

def parseAgentAction (j : Json) : Except String AgentAction := do
  let kind ← (← j.getObjVal? "kind").getStr?
  match kind with
  | "fsRead" =>
    let path ← parseStringList j "path"
    pure (.fsRead path)
  | "fsWrite" =>
    let path ← parseStringList j "path"
    pure (.fsWrite path)
  | "fsCreate" =>
    let path ← parseStringList j "path"
    pure (.fsCreate path)
  | "fsDelete" =>
    let path ← parseStringList j "path"
    pure (.fsDelete path)
  | "gitRead" =>
    let repo ← parseStringList j "repo"
    let op ← (← j.getObjVal? "op").getStr?
    pure (.gitRead repo op)
  | "gitPush" =>
    let repo ← parseStringList j "repo"
    let branch ← (← j.getObjVal? "branch").getStr?
    let force ← (← j.getObjVal? "force").getBool?
    pure (.gitPush repo branch force)
  | "httpRequest" =>
    let host ← (← j.getObjVal? "host").getStr?
    let method ← (← j.getObjVal? "method").getStr?
    let hasBody ← (← j.getObjVal? "hasBody").getBool?
    pure (.httpRequest host method hasBody)
  | "sqlQuery" =>
    let table ← (← j.getObjVal? "table").getStr?
    let destructive ← (← j.getObjVal? "destructive").getBool?
    pure (.sqlQuery table destructive)
  | "mcpTool" =>
    let server ← (← j.getObjVal? "server").getStr?
    let tool ← (← j.getObjVal? "tool").getStr?
    let capStr ← (← j.getObjVal? "capability").getStr?
    let cap ← parseToolCapability capStr
    pure (.mcpTool server tool cap)
  | "unknown" =>
    let toolName ← (← j.getObjVal? "toolName").getStr?
    pure (.unknown toolName)
  | other =>
    pure (.unknown s!"unrecognized_kind:{other}")

def parseHostEvent (j : Json) : Except String HostEvent := do
  let kind ← (← j.getObjVal? "kind").getStr?
  match kind with
  | "grantApproval" =>
    let tag ← (← j.getObjVal? "tag").getStr?
    pure (.grantApproval tag)
  | "recordTestPass" =>
    pure .recordTestPass
  | "setPhase" =>
    let phStr ← (← j.getObjVal? "phase").getStr?
    let ph ← parseWorkflowPhase phStr
    pure (.setPhase ph)
  | "lockScope" =>
    let scopes ← parsePathListOpt j "scopes"
    pure (.lockScope scopes)
  | "unlockScope" =>
    pure .unlockScope
  | "declassify" =>
    pure .declassify
  | "resetWriteStreak" =>
    pure .resetWriteStreak
  | "extendBlastRadius" =>
    let extra ← (← j.getObjVal? "extra").getNat?
    pure (.extendBlastRadius extra)
  | "recordMilestone" =>
    let name ← (← j.getObjVal? "name").getStr?
    pure (.recordMilestone name)
  | "inheritTaint" =>
    let srcs ← parsePathListOpt j "sources"
    pure (.inheritTaint srcs)
  | other =>
    throw s!"unknown hostEvent kind: {other}"

/-! ## Lossless `MicroRuntimeState` Snapshot Codec (Zero-Daemon O(1) State Restore) -/

def sliceKindTag : PluginSlice → String
  | .stateless => "stateless"
  | .stepCounter _ => "stepCounter"
  | .taint _ _ => "taint"
  | .readHistory _ => "readHistory"
  | .testGate _ => "testGate"
  | .approvals _ => "approvals"
  | .phase _ => "phase"
  | .scopeLock _ => "scopeLock"
  | .blastRadius _ _ => "blastRadius"
  | .writeLoop _ _ => "writeLoop"
  | .actionQuotas _ => "actionQuotas"
  | .prerequisites _ => "prerequisites"

def pluginSliceToJson : PluginSlice → Json
  | .stateless =>
    Json.mkObj [("kind", toJson "stateless")]
  | .stepCounter n =>
    Json.mkObj [("kind", toJson "stepCounter"), ("count", toJson n)]
  | .taint t srcs =>
    Json.mkObj [("kind", toJson "taint"), ("tainted", toJson t), ("sources", toJson srcs)]
  | .readHistory rps =>
    Json.mkObj [("kind", toJson "readHistory"), ("readPaths", toJson rps)]
  | .testGate tp =>
    Json.mkObj [("kind", toJson "testGate"), ("testsPassed", toJson tp)]
  | .approvals toks =>
    Json.mkObj [("kind", toJson "approvals"), ("tokens", toJson toks)]
  | .phase ph =>
    Json.mkObj [("kind", toJson "phase"), ("current", toJson (phaseToString ph))]
  | .scopeLock scs =>
    Json.mkObj [("kind", toJson "scopeLock"), ("scopes", toJson scs)]
  | .blastRadius mods extraCap =>
    Json.mkObj [("kind", toJson "blastRadius"), ("modified", toJson mods), ("extraCap", toJson extraCap)]
  | .writeLoop last streak =>
    Json.mkObj [("kind", toJson "writeLoop"), ("lastPath", optToJson last), ("streak", toJson streak)]
  | .actionQuotas cts =>
    Json.mkObj [
      ("kind", toJson "actionQuotas"),
      ("counts", Json.mkObj (cts.map fun (k, v) => (k, toJson v)))
    ]
  | .prerequisites ms =>
    Json.mkObj [("kind", toJson "prerequisites"), ("milestones", toJson ms)]

def parsePluginSlice (j : Json) : Except String PluginSlice := do
  let kind ← (← j.getObjVal? "kind").getStr?
  match kind with
  | "stateless" => pure .stateless
  | "stepCounter" =>
    let n ← (← j.getObjVal? "count").getNat?
    pure (.stepCounter n)
  | "taint" =>
    let t ← (← j.getObjVal? "tainted").getBool?
    let srcs ← parsePathListOpt j "sources"
    pure (.taint t srcs)
  | "readHistory" =>
    let rps ← parsePathListOpt j "readPaths"
    pure (.readHistory rps)
  | "testGate" =>
    let tp ← (← j.getObjVal? "testsPassed").getBool?
    pure (.testGate tp)
  | "approvals" =>
    let toks ← parseStringListOpt j "tokens"
    pure (.approvals toks)
  | "phase" =>
    let phStr ← (← j.getObjVal? "current").getStr?
    let ph ← parseWorkflowPhase phStr
    pure (.phase ph)
  | "scopeLock" =>
    let scs ← parsePathListOpt j "scopes"
    pure (.scopeLock scs)
  | "blastRadius" =>
    let mods ← parsePathListOpt j "modified"
    let extraCap ← (← j.getObjVal? "extraCap").getNat?
    pure (.blastRadius mods extraCap)
  | "writeLoop" =>
    let last ← parseOptPath j "lastPath"
    let streak ← (← j.getObjVal? "streak").getNat?
    pure (.writeLoop last streak)
  | "actionQuotas" =>
    let countsObj ← (← j.getObjVal? "counts").getObj?
    let cts ← countsObj.mapM fun (k, v) => do
      let n ← v.getNat?
      pure (k, n)
    pure (.actionQuotas cts)
  | "prerequisites" =>
    let ms ← parseStringListOpt j "milestones"
    pure (.prerequisites ms)
  | other =>
    throw s!"unknown PluginSlice kind '{other}'"

def microRuntimeToJson (rt : MicroRuntimeState) (auditCounter : Nat) : Json :=
  let slotObjs := rt.slots.map fun (g, sl) =>
    Json.mkObj [
      ("id", toJson g.id),
      ("slice", pluginSliceToJson sl)
    ]
  Json.mkObj [
    ("slots", Json.arr slotObjs.toArray),
    ("extraApprovals", toJson rt.extraApprovals),
    ("auditCounter", toJson auditCounter)
  ]

private def restoreSlotsLoop :
    List GuardSlot → List Json → Except String (List GuardSlot)
  | [], [] => .ok []
  | (g, initSl) :: restFresh, sj :: restSaved => do
    let sid ← (← sj.getObjVal? "id").getStr?
    if sid != g.id then
      throw s!"runtime snapshot plugin mismatch: expected '{g.id}', got '{sid}'"
    let slJson ← sj.getObjVal? "slice"
    let sl ← parsePluginSlice slJson
    if sliceKindTag sl != sliceKindTag initSl then
      throw s!"runtime snapshot slice kind mismatch for '{g.id}': expected '{sliceKindTag initSl}', got '{sliceKindTag sl}'"
    let restRestored ← restoreSlotsLoop restFresh restSaved
    pure ((g, sl) :: restRestored)
  | _, _ =>
    .error "runtime snapshot slot count does not match compiled policy"

/-- Restores saved plugin slices onto a freshly compiled `MicroRuntimeState`.
    Executable `AtomicGuard` closures always originate from compiled Lean 4 code;
    every plugin ID and slice tag is strictly checked (fail-closed on mismatch). -/
def restoreMicroRuntime (fresh : MicroRuntimeState) (j : Json) :
    Except String (MicroRuntimeState × Nat) := do
  let savedSlotsArr ← (← j.getObjVal? "slots").getArr?
  let restoredSlots ← restoreSlotsLoop fresh.slots savedSlotsArr.toList
  let extraApprovals ← parseStringListOpt j "extraApprovals"
  let auditCounter := (← parseOptNat j "auditCounter").getD 0
  pure ({ slots := restoredSlots, extraApprovals }, auditCounter)

end AgentGuard
