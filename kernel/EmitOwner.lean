import AgentGuard.L1.Runtime.OwnerProgram
import AgentGuard.L1.Runtime.OwnerTools

open AgentGuard.L1.Runtime.Owner

def main (args : List String) : IO Unit := do
  if args == ["--tools"] then
    IO.print Tools.rust
  else if args.isEmpty then
    IO.print (Program.rust Program.code)
  else
    throw (IO.userError "unexpected emitter argument")
