import AgentGuard

open AgentGuard

def errResp (msg : String) : Json :=
  Json.mkObj [("ok", toJson false), ("error", toJson msg)]

def handleRequest (req : Json) : Json :=
  match (req.getObjVal? "cmd").bind Json.getStr? with
  | .error e => errResp s!"missing cmd: {e}"
  | .ok "protocolCheck" => Protocol.handleProtocolCheck req
  | .ok "protocolAudit" => Protocol.handleProtocolAudit req
  | .ok "protocolInitFast" => Protocol.handleProtocolInitFast req
  | .ok "protocolEvalFast" => Protocol.handleProtocolEvalFast req
  | .ok "protocolCommitFast" => Protocol.handleProtocolCommitFast req
  | .ok "protocolPresets" => Protocol.handleProtocolPresets
  | .ok other => errResp s!"unknown cmd: {other}"

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then
    return ()
  let trimmed := line.trimAscii.toString
  if !trimmed.isEmpty then
    let resp :=
      match Json.parse trimmed with
      | .error e => errResp s!"json parse error: {e}"
      | .ok j => handleRequest j
    stdout.putStrLn resp.compress
    stdout.flush
  loop stdin stdout

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  loop stdin stdout
