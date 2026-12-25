import AgentGuard.ProtocolCodec
import AgentGuard.L1.Policy
import AgentGuard.L1.Interface

/-! Host-only NDJSON command. The proxy supplies the durable stream, never an
agent-supplied state. A replay returns no grant. A dispatch must be the fresh
last operation and binds the entire ticket and current timestamp. -/
namespace AgentGuard.L1.Codec
open AgentGuard.Protocol Monitor

private def str (j : Json) (k : String) := (j.getObjVal? k).bind Json.getStr?
private def nat (j : Json) (k : String) := (j.getObjVal? k).bind Json.getNat?
private def boolean (j : Json) (k : String) := (j.getObjVal? k).bind Json.getBool?
private def items (j : Json) (k : String) := (j.getObjVal? k).bind Json.getArr?

/-- Parse the ordered source items independently from the standard expansion.
The ordinary loader remains responsible for contracts, clauses and meta checks. -/
def program (j : Json) : Except String Policy.Program := do
  let presets ← (← parseStrListOptP j "presets").mapM presetRules
  let individual ← (← items j "rules").toList.filterMapM fun r => do
    match ← str r "kind" with
    | "meta" | "clause" | "tool" => return none
    | _ => return some (← parseRule r)
  return ⟨presets,individual⟩

private def fields (j : Json) : Except String Fields := do
  let xs ← j.getObj?
  if (xs.map Prod.fst).eraseDups.length != xs.length then throw "duplicate field"
  parseFields j

def call (j : Json) : Except String Call := do
  return ⟨← str j "tool", ← fields (← j.getObjVal? "args"), ← nat j "ts"⟩

private def request (j : Json) : Except String Request := do
  let raw ← str j "binding"
  let channel ← str j "channel"
  if raw.isEmpty || channel.isEmpty then throw "empty request identity"
  return ⟨← str j "principal",channel,raw,← call (← j.getObjVal? "call")⟩

private def ticket (j : Json) : Except String Ticket := do
  return ⟨← nat j "ticket",← request j⟩

def receipt (j : Json) : Except String Receipt := do
  return ⟨← boolean j "ok",← fields (← j.getObjVal? "out"),← nat j "ts"⟩

def operation (j : Json) : Except String Op := do
  match ← str j "op" with
  | "reserve" => return .reserve (← request j)
  | "dispatch" => return .dispatch (← ticket j) (← nat j "now")
  | "release" => return .release (← ticket j)
  | "ambiguous" => return .ambiguous (← ticket j)
  | "receipt" => return .receipt (← ticket j) (← receipt j)
  | "reconcile" => return .reconcile (← ticket j) (← receipt j)
  | "fact" =>
    let r ← receipt j
    return .fact ⟨← call (← j.getObjVal? "call"),r.ok,r.out,r.ts⟩
  | "stop" => return .stop (← nat j "now")
  | _ => throw "unknown L1 operation"

structure Input where
  source : Policy.Program
  reference : Policy.Reference
  loaded : List Rule
  wire : List Rule
  journal : Driver.Journal
  next : Option Op

def reference (j : Json) : Except String Policy.Reference := do
  match ← str j "reference" with
  | "typed" => pure .typed
  | "workspace" => pure .workspace
  | "review" => pure .review
  | _ => throw "unknown L1 reference"

def parse (j : Json) : Except String Input := do
  let source ← j.getObjVal? "source"
  let p ← program source
  let loaded ← parseRulesAndPresets source
  if (auditRules loaded).any (·.severity == "error") then throw "L1 policy audit failed"
  let wire ← (← items j "expanded").toList.mapM parseRule
  let ref ← reference j
  let journal ← (← items j "history").toList.mapM operation
  let next ← match ← j.getObjVal? "next" with
    | .null => pure none
    | v => some <$> operation v
  return ⟨p,ref,loaded,wire,journal.reverse,next⟩

/-- This total function is used by the compiled gate. Recovery cannot produce
a grant, even when the last input was a successful dispatch. -/
def execute (i : Input) : Option (State × Option Request) :=
  (Policy.install i.source i.reference i.loaded i.wire).bind fun rs =>
    match i.next with
    | none => (Driver.recover rs i.journal).map (·,none)
    | some op => Driver.submit rs i.journal op

theorem issued {i s req} (ok : execute i = some (s,some req)) :
    ∃ rs op prior, Policy.install i.source i.reference i.loaded i.wire = some rs ∧
      i.next = some op ∧ Driver.recover rs i.journal = some prior ∧
      emitted op = some req ∧ Policy.Means i.source (events prior.journal) req.call := by
  unfold execute at ok
  rw [Option.bind_eq_some_iff] at ok
  obtain ⟨rs,cert,sent⟩ := ok
  cases n : i.next with
  | none => simp [n] at sent
  | some op =>
    rw [n] at sent
    obtain ⟨prior,path,yes⟩ := Policy.policy_dispatch cert sent
    obtain ⟨_,_,_,out⟩ := (Driver.submit_iff ..).mp sent
    exact ⟨rs,op,prior,cert,rfl,path,out,yes⟩

theorem restore_no_emission (i : Input) (audit : i.next = none) (s : State) (req : Request) :
    execute i ≠ some (s,some req) := by
  intro ok
  obtain ⟨_,_,_,_,bad,_⟩ := issued ok
  simp [audit] at bad

def response (s : State) (out : Option Request) : Json :=
  Json.mkObj [("ok",.bool true),("schema",.num 1),("serial",toJson s.serial),
    ("phase",.str (Interface.phaseName s.phase)),("fastState",fastStateToJson s.fast),
    ("issued",.bool out.isSome),("binding",match out with | some req => .str req.raw | none => .null)]

def handle (j : Json) : Json :=
  match parse j with
  | .error msg => Json.mkObj [("ok",.bool false),("error",.str msg)]
  | .ok i =>
    match execute i with
    | none => Json.mkObj [("ok",.bool false),("error",.str "invalid L1 policy, transcript or transition")]
    | some (s,out) => response s out

/-- No success flag from malformed input, replay or a non-dispatch operation. -/
theorem wire_issued (j : Json) (sent : (handle j).getObjVal? "issued" = .ok (.bool true)) :
    ∃ i s req prior rs, parse j = .ok i ∧ execute i = some (s,some req) ∧
      Policy.install i.source i.reference i.loaded i.wire = some rs ∧
      Driver.recover rs i.journal = some prior ∧
      Policy.Means i.source (events prior.journal) req.call ∧
      (handle j).getObjVal? "binding" = .ok (.str req.raw) := by
  unfold handle at sent ⊢
  cases eq : parse j with
  | error => rw [eq] at sent; contradiction
  | ok i =>
    simp only [eq] at sent
    cases ex : execute i with
    | none => rw [ex] at sent; contradiction
    | some x =>
      obtain ⟨s,o⟩ := x
      cases o with
      | none =>
        rw [ex] at sent
        change (Except.ok (Json.bool false) : Except String Json) = .ok (.bool true) at sent
        cases sent
      | some req =>
        obtain ⟨rs,_,prior,pol,_,path,_,yes⟩ := issued ex
        refine ⟨i,s,req,prior,rs,rfl,ex,pol,path,yes,?_⟩
        simp only [ex]
        rfl

end AgentGuard.L1.Codec
