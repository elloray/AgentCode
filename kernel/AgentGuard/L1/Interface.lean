import AgentGuard.L1.Driver

/-! A one-way extension interface. No command, tool handle, raw arguments,
results or mutable state are exported. No extension is imported or invoked. -/
namespace AgentGuard.L1.Interface
open AgentGuard.Protocol Monitor

structure Version where
  policy : String
  engine : String
  session : String
  head : String
  deriving DecidableEq

structure Snapshot where
  schema : Nat := 1
  version : Version
  serial : Nat
  phase : String
  rules : List String
  deriving DecidableEq

def phaseName : Phase → String
  | .free => "free"
  | .held _ => "held"
  | .sent _ => "sent"
  | .unknown _ => "unknown"
  | .stopped _ => "stopped"

def snapshot (v : Version) (rs : List Rule) (s : State) : Snapshot :=
  {version := v, serial := s.serial, phase := phaseName s.phase, rules := rs.map (·.id)}

def inspect (v : Version) (rs : List Rule) (s : State) := (s, snapshot v rs s)

theorem read_only (v : Version) (rs : List Rule) (s : State) (op : Op) :
    advance rs (inspect v rs s).1 op = advance rs s op := rfl

theorem no_payload (v : Version) (rs : List Rule) (a b : State)
    (serial : a.serial = b.serial) (phase : phaseName a.phase = phaseName b.phase) :
    snapshot v rs a = snapshot v rs b := by simp [snapshot,serial,phase]

end AgentGuard.L1.Interface
