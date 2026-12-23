import AgentGuard

open Lean AgentGuard

structure DaemonState where
  policy : Policy
  guard : GuardState
  auditCounter : Nat := 0

def defaultPolicy : Policy := {
  workspaceRoot := []
  secretNames := [".env", "id_rsa", "credentials.json"]
  protectedPaths := []
  protectedBranches := ["main", "master", "production"]
  allowedHosts := []
  requireTestsBeforePush := true
  requireReadBeforeWrite := false
  maxSteps := 100
}

def errResp (msg : String) : Json :=
  Json.mkObj [("ok", toJson false), ("error", toJson msg)]

def handleRequest (st : DaemonState) (req : Json) : DaemonState × Json :=
  match (req.getObjVal? "cmd").bind Json.getStr? with
  | .error e => (st, errResp s!"missing cmd: {e}")
  | .ok "init" =>
    match (req.getObjVal? "policy").bind parsePolicy with
    | .error e => (st, errResp s!"invalid policy: {e}")
    | .ok pol =>
      let findings := auditPolicy pol
      let hasErrors := findings.any (fun f => f.severity == "error")
      if hasErrors then
        let resp := Json.mkObj [
          ("ok", toJson false),
          ("cmd", toJson "init"),
          ("error", toJson "Policy failed Lean static audit (fail-closed)."),
          ("findings", Json.arr (findings.map findingToJson).toArray)
        ]
        (st, resp)
      else
        let freshGuard : GuardState := {}
        let st' : DaemonState := { policy := pol, guard := freshGuard, auditCounter := 0 }
        let resp := Json.mkObj [
          ("ok", toJson true),
          ("cmd", toJson "init"),
          ("state", stateToJson freshGuard),
          ("findings", Json.arr (findings.map findingToJson).toArray)
        ]
        (st', resp)

  | .ok "auditPolicy" =>
    match (req.getObjVal? "policy").bind parsePolicy with
    | .error e => (st, errResp s!"invalid policy: {e}")
    | .ok pol =>
      let findings := auditPolicy pol
      let hasErrors := findings.any (fun f => f.severity == "error")
      let resp := Json.mkObj [
        ("ok", toJson (!hasErrors)),
        ("cmd", toJson "auditPolicy"),
        ("findings", Json.arr (findings.map findingToJson).toArray)
      ]
      (st, resp)

  | .ok "eval" =>
    match (req.getObjVal? "action").bind parseAgentAction with
    | .error e =>
      let v : Violation := {
        code := "malformedActionFailClosed"
        theoremName := "unknown_always_denied"
        message := s!"Malformed action JSON rejected (fail-closed): {e}"
        repairHint := "Provide a valid canonical action payload."
      }
      let resp := Json.mkObj [
        ("ok", toJson true),
        ("decision", toJson "deny"),
        ("violation", violationToJson v),
        ("state", stateToJson st.guard),
        ("auditId", Json.null)
      ]
      (st, resp)
    | .ok act =>
      match step st.policy st.guard act with
      | .allow nextGuard =>
        let aid := st.auditCounter + 1
        let st' := { st with guard := nextGuard, auditCounter := aid }
        let resp := Json.mkObj [
          ("ok", toJson true),
          ("decision", toJson "allow"),
          ("violation", Json.null),
          ("state", stateToJson nextGuard),
          ("auditId", toJson aid)
        ]
        (st', resp)
      | .deny viol =>
        let resp := Json.mkObj [
          ("ok", toJson true),
          ("decision", toJson "deny"),
          ("violation", violationToJson viol),
          ("state", stateToJson st.guard),
          ("auditId", Json.null)
        ]
        (st, resp)

  | .ok "hostEvent" =>
    match (req.getObjVal? "event").bind parseHostEvent with
    | .error e => (st, errResp s!"invalid hostEvent: {e}")
    | .ok ev =>
      let nextGuard := applyHostEvent st.guard ev
      let st' := { st with guard := nextGuard }
      let resp := Json.mkObj [
        ("ok", toJson true),
        ("cmd", toJson "hostEvent"),
        ("state", stateToJson nextGuard)
      ]
      (st', resp)

  | .ok "status" =>
    let resp := Json.mkObj [
      ("ok", toJson true),
      ("cmd", toJson "status"),
      ("state", stateToJson st.guard),
      ("auditCount", toJson st.auditCounter)
    ]
    (st, resp)

  | .ok "reset" =>
    let freshGuard : GuardState := {}
    let st' := { st with guard := freshGuard, auditCounter := 0 }
    let resp := Json.mkObj [
      ("ok", toJson true),
      ("cmd", toJson "reset"),
      ("state", stateToJson freshGuard)
    ]
    (st', resp)

  | .ok other =>
    (st, errResp s!"unknown cmd: {other}")

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) (st : DaemonState) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then
    return ()
  let trimmed := line.trimAscii.toString
  if trimmed.isEmpty then
    loop stdin stdout st
  else
    let (st', resp) :=
      match Json.parse trimmed with
      | .error e => (st, errResp s!"json parse error: {e}")
      | .ok j => handleRequest st j
    stdout.putStrLn resp.compress
    stdout.flush
    loop stdin stdout st'

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  loop stdin stdout { policy := defaultPolicy, guard := {} }
