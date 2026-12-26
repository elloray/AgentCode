import AgentGuard.L1.External.SessionPort

/-! No caller-selected file, network endpoint, or application command. -/
def main (args : List String) : IO Unit := do
  let [mode] := args | throw (IO.userError "expected one operation")
  let input ← IO.getStdin
  if mode = "session" then
    let out ← IO.getStdout
    out.putStrLn "A"
    out.flush
    for _ in [:4096] do
      let line ← input.getLine
      if line.isEmpty then return
      unless line.endsWith "\n" && 2 ≤ line.utf8ByteSize && line.utf8ByteSize ≤ 8388609 do
        throw (IO.userError "bad request")
      let tag := (line.take 1).toString
      let raw := ((line.drop 1).dropEnd 1).toString
      out.putStrLn (AgentGuard.L1.Runtime.External.SessionPort.query tag raw)
      out.flush
    return
  let line ← input.getLine
  unless line.endsWith "\n" && line.utf8ByteSize ≤ 8388608 &&
      (← input.getLine).isEmpty do
    throw (IO.userError "expected one bounded frame")
  let raw := (line.dropEnd 1).toString
  IO.println (AgentGuard.L1.Runtime.External.Router.evaluate mode raw)
