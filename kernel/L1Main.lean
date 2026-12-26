import AgentGuard.L1.Runtime.Wire
import AgentGuard.L1.Runtime.Client
import AgentGuard.L1.Runtime.Managed
import AgentGuard.L1.Runtime.OwnerSettlement

/-! No compatibility commands in the measured service. IO and byte
rendering end at the pure boot/route boundary that the proofs import. -/
open AgentGuard

private def complete (line : String) : IO String := do
  unless line.endsWith "\n" && line.utf8ByteSize ≤ 8 * 1024 * 1024 do
    throw (IO.userError "L1 truncated or oversized frame")
  return line

/-- A supervisor invocation can replay 1024 records, issue at most 256
guest attempts and make its final inspections. Each record uses two
messages. The channel ceiling is independent of the 100-action budget. -/
def supervised (stdin stdout : IO.FS.Stream) (b : L1.Runtime.Setup) :
    Nat → L1.Runtime.Runner → IO Unit
  | 0, _ => throw (IO.userError "L1 supervisor channel exhausted")
  | remaining+1, s => do
    let raw ← stdin.getLine
    if raw.isEmpty then return ()
    let line ← complete raw
    let answer := if line.startsWith "client " then
      L1.Runtime.Client.transmit b s (line.drop 7).toString
    else L1.Runtime.Wire.transmit b s line
    let some (next,out) := answer |
      throw (IO.userError "L1 reply validation failed")
    stdout.putStrLn out
    stdout.flush
    supervised stdin stdout b remaining next

def main (args : List String) : IO Unit := do
  if args == ["--l1-owner"] then
    let line ← complete (← (← IO.getStdin).getLine)
    (← IO.getStdout).putStrLn (L1.Runtime.Owner.Wire.evaluate line)
    return ()
  if args == ["--l1-owner-reconcile"] then
    let line ← complete (← (← IO.getStdin).getLine)
    let valid := (L1.Runtime.Text.parse line).toOption.any L1.Runtime.Owner.Settlement.inspect
    (← IO.getStdout).putStrLn (if valid then "true" else "null")
    return ()
  if args == ["--l1-owner-handles"] then
    let line ← complete (← (← IO.getStdin).getLine)
    let valid := (L1.Runtime.Text.parse line).toOption.any L1.Runtime.Owner.Handles.accept
    (← IO.getStdout).putStrLn (if valid then "true" else "null")
    return ()
  if args == ["--l1-owner-inventory"] then
    let line ← complete (← (← IO.getStdin).getLine)
    let valid := (L1.Runtime.Text.parse line).toOption.any L1.Runtime.Owner.Wire.inventory
    (← IO.getStdout).putStrLn (if valid then "true" else "null")
    return ()
  if args == ["--l1-managed"] then
    let line ← complete (← (← IO.getStdin).getLine)
    (← IO.getStdout).putStrLn (L1.Runtime.Managed.evaluate line)
    return ()
  unless args == ["--l1-runtime"] do
    throw (IO.userError "the measured kernel requires --l1-runtime")
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let some (b,s) := L1.Runtime.Wire.boot (← complete (← stdin.getLine)) |
    throw (IO.userError "L1 bootstrap rejected")
  let some out := L1.Runtime.Wire.emit b s .checked |
    throw (IO.userError "L1 startup reply validation failed")
  stdout.putStrLn out
  stdout.flush
  supervised stdin stdout b 4096 s
