import AgentGuard.L1.Codec
import AgentGuard.L1.Ledger

/-! A direct observation of the original rows. This projection reads no
reservation state. For a dispatch it consults only that row. For history
it reads the original committed events and facts, in order. -/
namespace AgentGuard.L1.Trail
open AgentGuard.Protocol Monitor

inductive Item where
  | issue (t : Ticket)
  | event (e : Event)
  deriving DecidableEq

def event : Item → Option Event
  | .event e => some e
  | _ => none

def principal (j : Json) : Except String String := do
  match ← parseOptStrP j "agent" with
  | none => return "anonymous"
  | some a => return "agent:" ++ a

def issuedTicket (e : Json) : Except String Ticket := do
  let marker ← e.getObjVal? "l1"
  let id ← (← marker.getObjVal? "ticket").getNat?
  let raw ← (← marker.getObjVal? "binding").getStr?
  let channel ← (← e.getObjVal? "channel").getStr?
  let c ← Codec.call (← e.getObjVal? "call")
  return ⟨id,← principal e,channel,raw,c⟩

def row (e : Json) : Option Item := do
  match ← ((e.getObjVal? "kind").bind Json.getStr?).toOption with
  | "check" => return .issue (← (issuedTicket e).toOption)
  | "commit" | "signal" => return .event (← ((e.getObjVal? "event").bind parseEvent).toOption)
  | _ => none

def rows (j : Json) : Option (List Json) := do
  let xs ← ((j.getObjVal? "records").bind Json.getArr?).toOption
  return xs.toList.reverse

def ofLog (j : Json) := (rows j).map (List.filterMap row)

def visible : Op → Option Item
  | .dispatch t now => some (.issue (t.fresh now))
  | .fact e => some (.event e)
  | .receipt t r | .reconcile t r => some (.event (.result t r : Record).event)
  | _ => none

def ticket : Item → Option Ticket
  | .issue t => some t
  | _ => none

theorem tickets_eq (ops : Driver.Journal) :
    (ops.filterMap visible).filterMap ticket = ops.filterMap Ledger.sent := by
  induction ops with
  | nil => rfl
  | cons op _ ih =>
    cases op <;> simp only [List.filterMap_cons,visible,ticket,Ledger.sent,ih]

/-- Project the actual user calls from the mixed history of host facts and
results, without relying on the ticket/provenance tags of the driver. -/
theorem calls_eq (rs : List Record) (time : Ledger.Timeline rs) :
    ((events rs).filter fun e => userCall e.call).map Event.call =
    (rs.filterMap Ledger.result).map fun t => t.req.call := by
  induction rs with
  | nil => rfl
  | cons r older ih =>
    obtain ⟨origin,_,_,timeline⟩ := time
    specialize ih timeline
    cases r with
    | fact e =>
      have host : e.call.tool.startsWith "$host:" = true := origin
      simpa [events,Record.event,List.filterMap_cons,Ledger.result,userCall,host] using ih
    | result t x =>
      have agent : userCall t.req.call = true := origin
      simp only [events] at ih
      simp [events,Record.event,Ledger.result,agent,ih]

theorem events_eq (ops : Driver.Journal) :
    (ops.filterMap visible).filterMap event = events (ops.filterMap Ledger.saved) := by
  induction ops with
  | nil => rfl
  | cons op _ ih =>
    simp only [events] at ih
    cases op <;> simp only [List.filterMap_cons,visible,event,Ledger.saved,ih,events,List.map_cons,Record.event]

/-- A proof about a cut of the observed record, even when invisible
operations precede, separate or follow its visible actions. -/
theorem permitted {rs j s} (ok : Driver.recover rs j = some s)
    (later earlier : List Item) (t : Ticket)
    (cut : j.filterMap visible = later ++ .issue t :: earlier) :
    Spec.Permitted rs (earlier.filterMap event) t.req.call := by
  obtain ⟨left,right,splitAt,_,head⟩ := List.filterMap_eq_append_iff.mp cut
  obtain ⟨invisible,op,older,rest,_,issue,rfl⟩ := List.filterMap_eq_cons_iff.mp head
  rw [splitAt,rest,← List.append_assoc] at ok
  cases op <;> simp [visible] at issue
  case dispatch u now =>
    obtain ⟨prior,path,_,yes⟩ := Driver.every_dispatch (left ++ invisible) older u now ok
    rw [events_eq,← (Ledger.balance path).records,← issue]
    exact yes

end AgentGuard.L1.Trail
