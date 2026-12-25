import AgentGuard.L1.View
import AgentGuard.L1.Trail

/-!
Independent translation of the host's chronological records. The signer,
the authenticity of the header and the delivery of *all* rows are host
obligations. No state summary, counter, phase or action list from the host
is used to reconstruct the operation sequence here.
-/
namespace AgentGuard.L1.Audit
open AgentGuard.Protocol Monitor

private def str (j : Json) (k : String) := (j.getObjVal? k).bind Json.getStr?
private def nat (j : Json) (k : String) := (j.getObjVal? k).bind Json.getNat?
private def flag (j : Json) (k : String) : Except String Bool :=
  return (← parseOptBoolP j k).getD false

private def checkMode (e : Json) : Except String Unit := do
  if (← flag e "observed") || (← flag e "observeMode") || (← flag e "simulation") ||
      (e.getObjVal? "inheritedFrom").isOk || (← parseOptStrP e "source") == some "host_hook" then
    throw "External history cannot serve as L1 evidence"

structure Pending where
  seq : Nat
  ticket : Ticket
  toolId : Option String
  digest : String
  dispatched : Bool
  uncertain : Bool := false

structure Cursor where
  serial : Nat := 0
  journal : Driver.Journal := []
  pending : Option Pending := none
  seq : Nat := 1

structure Header where
  scope : String
  policy : String
  fixed : Bool
  count : Nat

private def reservation (e : Json) (call : Call) (c : Cursor) : Except String Cursor := do
  if c.pending.isSome then throw "Overlapping L1 operations"
  let channel ← str e "channel"
  let digest ← str e "requestHash"
  let tid ← parseOptStrP e "toolUseId"
  let id := c.serial + 1
  let marker := (e.getObjVal? "l1").toOption
  let binding ← match marker with
    | none => pure digest
    | some m => do
      if (← nat m "schema") != 1 || (← nat m "ticket") != id ||
          !["sdk","mcp","hook","patch","exec"].contains channel then throw "Invalid L1 issue"
      str m "binding"
  if channel.isEmpty || binding.isEmpty || digest.isEmpty then throw "Missing L1 identity"
  let t : Ticket := ⟨id,← Trail.principal e,channel,binding,call⟩
  let p : Pending := { seq := c.seq, ticket := t, toolId := tid, digest, dispatched := marker.isSome }
  let reserved := Op.reserve t.req :: c.journal
  let journal := if marker.isSome then Op.dispatch t call.ts :: reserved else reserved
  return {c with journal, serial := id, pending := some p}

private def finish (e : Json) (kind : String) (c : Cursor) : Except String Cursor := do
  let some p := c.pending | throw "No L1 operation for receipt"
  let t := p.ticket
  if (← nat e "checkSeq") != p.seq || (← str e "requestHash") != p.digest ||
      (← Trail.principal e) != t.req.principal || (← parseOptStrP e "toolUseId") != p.toolId then
    throw "Receipt does not identify the original operation"
  if kind == "inconclusive" then
    if !p.dispatched then throw "Unsent operation has no receipt"
    if p.uncertain then return c
    return {c with pending := some {p with uncertain := true}, journal := .ambiguous t :: c.journal}
  if (← str e "channel") != t.req.channel then throw "Wrong receipt channel"
  if kind == "release" then
    if p.dispatched then throw "Cannot cancel an issued operation"
    return {c with pending := none, journal := .release t :: c.journal}
  let ev ← e.getObjVal? "event"
  let call ← Codec.call (← ev.getObjVal? "call")
  if !p.dispatched || call != t.req.call then throw "Changed or unsent action"
  let r ← Codec.receipt ev
  let op := if p.uncertain then Op.reconcile t r else Op.receipt t r
  return {c with pending := none, journal := op :: c.journal}

def step (h : Header) (previous : Cursor) (e : Json) : Except String Cursor := do
  let c := {previous with seq := previous.seq + 1}
  if (← nat e "seq") != c.seq || (← str e "traceScope") != h.scope then
    throw "Record gap or different scope"
  checkMode e
  let kind ← str e "kind"
  match kind with
  | "check" | "rejection" =>
    if !(← (← e.getObjVal? "allow").getBool?) then
      if (e.getObjVal? "l1").isOk then throw "Denial with dispatch"
      return c
    if kind != "check" || (← str e "policyHash") != h.policy then throw "Unbound action"
    let call ← Codec.call (← e.getObjVal? "call")
    if call.tool == "$lifecycle:stop" then
      if c.pending.isSome || !(← flag e "l1Stop") || (e.getObjVal? "l1").isOk then
        throw "Stop without authorization"
      if h.fixed && (c.seq != h.count || !(← flag e "l1Sealed")) then
        throw "Nonterminal Stop in a pinned session"
      if c.seq == h.count then return {c with journal := .stop call.ts :: c.journal}
      return c
    reservation e call c
  | "commit" | "inconclusive" | "release" => finish e kind c
  | "signal" =>
    if c.pending.isSome || (← str e "policyHash") != h.policy then throw "Misplaced fact"
    let ev ← e.getObjVal? "event"
    let r ← Codec.receipt ev
    if !r.ok then throw "Unconfirmed fact"
    let call ← Codec.call (← ev.getObjVal? "call")
    return {c with journal := .fact ⟨call,true,r.out,r.ts⟩ :: c.journal}
  | _ => throw "Unknown record or changed policy"

structure Log where
  source : Policy.Program
  rules : List Rule
  journal : Driver.Journal
  policy : String
  head : Option String
  pin : Option Policy.Reference

/-- Read the first signed policy record rather than a second copy of the
loader result. The host can present a final unsigned candidate under lock for
a passive transition. An audited snapshot always checks the final head. -/
def read (j : Json) : Except String Log := do
  let rows := (← (← j.getObjVal? "records").getArr?).toList
  let first :: tail := rows | throw "Missing policy record"
  if (← str first "kind") != "policy" || (← nat first "seq") != 1 then throw "Missing policy"
  checkMode first
  let pin ← match first.getObjVal? "l1Pin" with
    | .ok .null | .error _ => pure none
    | .ok p => do
      if (← str first "documentSha256") != (← str p "document") then
        throw "Different pinned policy document"
      pure (some (← Codec.reference p))
  let h : Header := ⟨← str first "traceScope",← str first "policyHash",pin.isSome,rows.length⟩
  let source ← Codec.program (Json.mkObj [("rules",← first.getObjVal? "definitions"),
    ("presets",← first.getObjVal? "presets")])
  let rules ← (← (← first.getObjVal? "rules").getArr?).toList.mapM parseRule
  let c ← tail.foldlM (step h) {}
  return ⟨source,rules,c.journal,h.policy,← parseOptStrP (tail.getLast?.getD first) "hash",pin⟩

/-- A new dispatch uses exactly one tentative reservation. Every other
transition starts directly at the end of the underlying log. -/
def before (d : Log) : Option Op → Driver.Journal
  | some (.dispatch t _) => .reserve t.req :: d.journal
  | _ => d.journal

def Agrees (j : Json) (d : Log) (i : Codec.Input) : Prop :=
  i.source = d.source ∧ i.wire = d.rules ∧ i.journal = before d i.next ∧
  Trail.ofLog j = some (d.journal.filterMap Trail.visible)

instance (j : Json) (d : Log) (i : Codec.Input) : Decidable (Agrees j d i) := by
  unfold Agrees
  infer_instance

def checked (j : Json) : Option (Log × Codec.Input) := do
  let d ← (read j).toOption
  let i ← (Codec.parse j).toOption
  guard (Agrees j d i)
  return (d,i)

def submit (j : Json) : Json :=
  match checked j with
  | some (d,i) => if d.pin = some i.reference then Codec.handle j else View.refused
  | none => View.refused

def inspect (j : Json) : Json :=
  match checked j,View.version j with
  | some (d,_),.ok v =>
    if d.head = some v.head ∧ d.policy = v.policy then View.handle j else View.refused
  | _,_ => View.refused

theorem agrees {j d i} (ok : checked j = some (d,i)) :
    read j = .ok d ∧ Codec.parse j = .ok i ∧ Agrees j d i := by
  cases a : read j <;> cases b : Codec.parse j <;> simp [checked,a,b,Except.toOption] at ok
  rename_i x y
  by_cases h : Agrees j x y
  · simp [guard,h] at ok
    obtain ⟨rfl,rfl⟩ := ok
    exact ⟨rfl,rfl,h⟩
  · simp [guard,h] at ok
    cases ok

theorem issued {j} (ok : (submit j).getObjVal? "issued" = .ok (.bool true)) :
    ∃ d i, read j = .ok d ∧ Codec.parse j = .ok i ∧ Agrees j d i ∧
      d.pin = some i.reference ∧ submit j = Codec.handle j := by
  unfold submit at ok ⊢
  cases h : checked j with
  | none => rw [h] at ok; contradiction
  | some pair =>
    obtain ⟨d,i⟩ := pair
    obtain ⟨a,b,c⟩ := agrees h
    simp only [h] at ok
    split at ok
    · rename_i pinned
      exact ⟨d,i,a,b,c,pinned,by simp [pinned]⟩
    · contradiction

theorem verified {j} (ok : (inspect j).getObjVal? "ok" = .ok (.bool true)) :
    ∃ d i v, read j = .ok d ∧ Codec.parse j = .ok i ∧ Agrees j d i ∧ View.version j = .ok v ∧
      d.head = some v.head ∧ d.policy = v.policy ∧ inspect j = View.handle j := by
  unfold inspect at ok ⊢
  split at ok
  · rename_i d i v pair ver
    split at ok
    · rename_i info
      obtain ⟨a,b,c⟩ := agrees pair
      refine ⟨d,i,v,a,b,c,ver,info.1,info.2,?_⟩
      simp only [ite_eq_left info]
    · change (Except.ok (Json.bool false) : Except String Json) = .ok (.bool true) at ok
      cases ok
  · change (Except.ok (Json.bool false) : Except String Json) = .ok (.bool true) at ok
    cases ok

theorem no_authority (j : Json) : (inspect j).getObjVal? "issued" ≠ .ok (.bool true) := by
  unfold inspect
  split
  · split
    · exact View.no_authority j
    · intro bad; contradiction
  · intro bad; contradiction

end AgentGuard.L1.Audit
