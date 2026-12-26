import AgentGuard.L1.External.SessionPort

def main (args : List String) : IO Unit := do
  match args with
  | [] => IO.print AgentGuard.L1.Runtime.External.Permit.assembly
  | ["--program"] => IO.print AgentGuard.L1.Runtime.External.Program.source
  | ["--routes"] => IO.print AgentGuard.L1.Runtime.External.SessionPort.table
  | _ => throw (IO.userError "unexpected emitter")
