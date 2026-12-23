import Lean.Data.Json
import AgentGuard.Types

namespace AgentGuard

open Lean

def stateToJson (s : GuardState) : Json :=
  Json.mkObj [
    ("secretTainted", toJson s.secretTainted),
    ("taintSources", toJson s.taintSources),
    ("readPaths", toJson s.readPaths),
    ("approvals", toJson s.approvals),
    ("testsPassed", toJson s.testsPassed),
    ("stepCount", toJson s.stepCount)
  ]

def violationToJson (v : Violation) : Json :=
  Json.mkObj [
    ("code", toJson v.code),
    ("theorem", toJson v.theoremName),
    ("message", toJson v.message),
    ("neededApproval", match v.neededApproval with
      | some t => toJson t
      | none => Json.null),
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

def parsePathListOpt (j : Json) (field : String) : Except String (List CanonPath) :=
  match j.getObjVal? field with
  | .error _ => pure []
  | .ok v => fromJson? v

def parseBoolOpt (j : Json) (field : String) (defaultVal : Bool) : Except String Bool :=
  match j.getObjVal? field with
  | .error _ => pure defaultVal
  | .ok v => v.getBool?

def parsePolicy (j : Json) : Except String Policy := do
  let workspaceRoot ← parseStringList j "workspaceRoot"
  let secretNames ← parseStringList j "secretNames"
  let protectedPaths ← parsePathListOpt j "protectedPaths"
  let protectedBranches ← parseStringList j "protectedBranches"
  let allowedHosts ← parseStringList j "allowedHosts"
  let requireTestsBeforePush ← (← j.getObjVal? "requireTestsBeforePush").getBool?
  let requireReadBeforeWrite ← parseBoolOpt j "requireReadBeforeWrite" false
  let maxSteps ← (← j.getObjVal? "maxSteps").getNat?
  pure {
    workspaceRoot
    secretNames
    protectedPaths
    protectedBranches
    allowedHosts
    requireTestsBeforePush
    requireReadBeforeWrite
    maxSteps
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
  | other =>
    throw s!"unknown hostEvent kind: {other}"

end AgentGuard
