import AgentGuard

open AgentGuard

structure DaemonState where
  policy : Policy
  plugins : List GuardPlugin := []
  runtime : MicroRuntimeState
  auditCounter : Nat := 0

def defaultPolicy : Policy := {
  workspaceRoot := []
  secretNames := officialSecretNames
  protectedPaths := []
  protectedBranches := ["main", "master", "production"]
  allowedHosts := []
  requireTestsBeforePush := true
  requireReadBeforeWrite := false
  maxSteps := 100
  customRules := []
}

def resolvePlugins (names : List String) : Except String (List GuardPlugin) :=
  names.mapM fun name =>
    match name with
    | "finance" => .ok AgentGuard.Examples.financeLedgerPlugin
    | other => .error s!"Unknown Lean 4 plugin '{other}' (fail-closed). Available plugins: finance"

def errResp (msg : String) : Json :=
  Json.mkObj [("ok", toJson false), ("error", toJson msg)]

def currentSnapshot (st : DaemonState) : GuardState :=
  snapshotFromSlices st.runtime.slots st.runtime.extraApprovals

def activeAtomicIds (rt : MicroRuntimeState) : List String :=
  rt.slots.map (fun s => s.1.id)

def wantRuntimeField (req : Json) : Bool :=
  match (req.getObjVal? "includeRuntime").bind Json.getBool? with
  | .ok true => true
  | _ => false

def withOptRuntime (want : Bool) (st : DaemonState) (fields : List (String × Json)) : Json :=
  if want then
    Json.mkObj (fields ++ [("runtime", microRuntimeToJson st.runtime st.auditCounter)])
  else
    Json.mkObj fields

def handleRequest (st : DaemonState) (req : Json) : DaemonState × Json :=
  let wantRt := wantRuntimeField req
  match (req.getObjVal? "cmd").bind Json.getStr? with
  | .error e => (st, errResp s!"missing cmd: {e}")

  | .ok "listPresets" =>
    let resp := Json.mkObj [
      ("ok", toJson true),
      ("cmd", toJson "listPresets"),
      ("presets", Json.arr (officialPresetCatalog.map presetMetaToJson).toArray),
      ("plugins", Json.arr #[
        Json.mkObj [
          ("name", toJson "finance"),
          ("theoremRef", toJson "finance_plugin_protects_ledger"),
          ("summary", toJson "Example Layer-3 compiled Lean 4 plugin: dual-control ledger protection & HTTP mutation step cap.")
        ]
      ])
    ]
    (st, resp)

  | .ok "listPlugins" =>
    let resp := Json.mkObj [
      ("ok", toJson true),
      ("cmd", toJson "listPlugins"),
      ("atomicPlugins", Json.arr (atomicPluginCatalog.map atomicPluginMetaToJson).toArray),
      ("bundles", Json.arr #[
        Json.mkObj [
          ("id", toJson "bundle/research-agent"),
          ("summary", toJson "Zero-coding-bias research/data agent: guard/fail-closed-unknown + net/host-allowlist + db/readonly + guard/step-budget.")
        ],
        Json.mkObj [
          ("id", toJson "bundle/coding-practical"),
          ("summary", toJson "Practical coding agent bundle using coding/read-before-overwrite (allows brand-new files) + long-horizon phase/scope/blast/loop guards.")
        ],
        Json.mkObj [
          ("id", toJson "bundle/coding-strict"),
          ("summary", toJson "Strict coding agent bundle using coding/read-before-write + all long-horizon & taint guards.")
        ]
      ]),
      ("domainPlugins", Json.arr #[
        Json.mkObj [
          ("name", toJson "finance"),
          ("theoremRef", toJson "finance_plugin_protects_ledger"),
          ("summary", toJson "Compiled Lean 4 domain plugin: dual-control ledger protection & HTTP mutation step cap.")
        ]
      ])
    ]
    (st, resp)

  | .ok "init" =>
    match (req.getObjVal? "policy").bind parseAndResolvePolicy with
    | .error e => (st, errResp s!"invalid policy: {e}")
    | .ok pol =>
      let pluginNamesRes := parseStringListOpt req "plugins"
      match pluginNamesRes.bind resolvePlugins with
      | .error e => (st, errResp e)
      | .ok activePlugins =>
        match initialMicroRuntime pol with
        | .error e => (st, errResp e)
        | .ok freshRt =>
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
            let resumeRes : Except String (MicroRuntimeState × Nat) :=
              match req.getObjVal? "resume" with
              | .error _ | .ok Json.null => .ok (freshRt, 0)
              | .ok resumeJson => restoreMicroRuntime freshRt resumeJson
            match resumeRes with
            | .error e => (st, errResp s!"invalid runtime snapshot: {e}")
            | .ok (activeRt, counter) =>
              let st' : DaemonState := {
                policy := pol
                plugins := activePlugins
                runtime := activeRt
                auditCounter := counter
              }
              let snap := snapshotFromSlices activeRt.slots activeRt.extraApprovals
              let resp := withOptRuntime wantRt st' [
                ("ok", toJson true),
                ("cmd", toJson "init"),
                ("policy", policyToJson pol),
                ("activePlugins", toJson (activePlugins.map (·.name))),
                ("activeAtomicPlugins", toJson (activeAtomicIds activeRt)),
                ("state", stateToJson snap),
                ("findings", Json.arr (findings.map findingToJson).toArray)
              ]
              (st', resp)

  | .ok "restoreRuntime" =>
    match req.getObjVal? "runtime" with
    | .error e => (st, errResp s!"missing runtime snapshot: {e}")
    | .ok rtJson =>
      match initialMicroRuntime st.policy with
      | .error e => (st, errResp e)
      | .ok freshRt =>
        match restoreMicroRuntime freshRt rtJson with
        | .error e => (st, errResp s!"invalid runtime snapshot: {e}")
        | .ok (activeRt, counter) =>
          let st' := { st with runtime := activeRt, auditCounter := counter }
          let snap := snapshotFromSlices activeRt.slots activeRt.extraApprovals
          let resp := withOptRuntime wantRt st' [
            ("ok", toJson true),
            ("cmd", toJson "restoreRuntime"),
            ("activeAtomicPlugins", toJson (activeAtomicIds activeRt)),
            ("state", stateToJson snap)
          ]
          (st', resp)

  | .ok "compilePolicy" | .ok "auditPolicy" =>
    match (req.getObjVal? "policy").bind parseAndResolvePolicy with
    | .error e => (st, errResp s!"invalid policy: {e}")
    | .ok pol =>
      match initialMicroRuntime pol with
      | .error e => (st, errResp e)
      | .ok freshRt =>
        let findings := auditPolicy pol
        let hasErrors := findings.any (fun f => f.severity == "error")
        let resp := Json.mkObj [
          ("ok", toJson (!hasErrors)),
          ("cmd", toJson "compilePolicy"),
          ("policy", policyToJson pol),
          ("activeAtomicPlugins", toJson (activeAtomicIds freshRt)),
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
      let resp := withOptRuntime wantRt st [
        ("ok", toJson true),
        ("decision", toJson "deny"),
        ("violation", violationToJson v),
        ("state", stateToJson (currentSnapshot st)),
        ("auditId", Json.null)
      ]
      (st, resp)
    | .ok act =>
      match composedStep st.policy st.plugins st.runtime act with
      | .ok nextRt =>
        let aid := st.auditCounter + 1
        let st' := { st with runtime := nextRt, auditCounter := aid }
        let snap := snapshotFromSlices nextRt.slots nextRt.extraApprovals
        let resp := withOptRuntime wantRt st' [
          ("ok", toJson true),
          ("decision", toJson "allow"),
          ("violation", Json.null),
          ("state", stateToJson snap),
          ("auditId", toJson aid)
        ]
        (st', resp)
      | .error viol =>
        let resp := withOptRuntime wantRt st [
          ("ok", toJson true),
          ("decision", toJson "deny"),
          ("violation", violationToJson viol),
          ("state", stateToJson (currentSnapshot st)),
          ("auditId", Json.null)
        ]
        (st, resp)

  | .ok "hostEvent" =>
    match (req.getObjVal? "event").bind parseHostEvent with
    | .error e => (st, errResp s!"invalid hostEvent: {e}")
    | .ok ev =>
      let nextRt := composedHostEvent st.runtime ev
      let st' := { st with runtime := nextRt }
      let snap := snapshotFromSlices nextRt.slots nextRt.extraApprovals
      let resp := withOptRuntime wantRt st' [
        ("ok", toJson true),
        ("cmd", toJson "hostEvent"),
        ("state", stateToJson snap)
      ]
      (st', resp)

  | .ok "status" =>
    let resp := withOptRuntime wantRt st [
      ("ok", toJson true),
      ("cmd", toJson "status"),
      ("activePlugins", toJson (st.plugins.map (·.name))),
      ("activeAtomicPlugins", toJson (activeAtomicIds st.runtime)),
      ("state", stateToJson (currentSnapshot st)),
      ("auditCount", toJson st.auditCounter)
    ]
    (st, resp)

  | .ok "reset" =>
    let freshRt := (initialMicroRuntime st.policy).toOption.getD { slots := [], extraApprovals := [] }
    let st' := { st with runtime := freshRt, auditCounter := 0 }
    let snap := snapshotFromSlices freshRt.slots freshRt.extraApprovals
    let resp := withOptRuntime wantRt st' [
      ("ok", toJson true),
      ("cmd", toJson "reset"),
      ("activeAtomicPlugins", toJson (activeAtomicIds freshRt)),
      ("state", stateToJson snap)
    ]
    (st', resp)

  | .ok "protocolCheck" =>
    (st, Protocol.handleProtocolCheck req)

  | .ok "protocolAudit" =>
    (st, Protocol.handleProtocolAudit req)

  | .ok "protocolInitFast" =>
    (st, Protocol.handleProtocolInitFast req)

  | .ok "protocolEvalFast" =>
    (st, Protocol.handleProtocolEvalFast req)

  | .ok "protocolCommitFast" =>
    (st, Protocol.handleProtocolCommitFast req)

  | .ok "protocolPresets" =>
    (st, Protocol.handleProtocolPresets)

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
  let initRt := (initialMicroRuntime defaultPolicy).toOption.getD { slots := [], extraApprovals := [] }
  loop stdin stdout { policy := defaultPolicy, runtime := initRt }
