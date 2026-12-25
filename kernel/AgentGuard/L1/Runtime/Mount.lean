import AgentGuard.L1.Runtime.ProjectRun
import AgentGuard.L1.Runtime.Topology

/-! Private preflight interface for the resource owner. Nothing decoded
from a client's raw packet can specify the trusted port, tape, observed
objects, test plan, report, or approval. -/
namespace AgentGuard.L1.Runtime.Mount
open Mediation Mediation.Gateway Host Workspace

inductive Op where
  | read (key : String)
  | changes (items : List Change)
  | test
  | stop
  deriving DecidableEq, Repr

structure Packet where
  id : Nat
  revision : Nat
  action : Op
  deriving DecidableEq, Repr

structure Context where
  setup : Setup
  tape : List Frame
  port : Nat
  minId : Nat
  raw : String
  actual : List Object
  evidence : Option (ProjectRun.Challenge × ProjectRun.Receipt)
  deriving DecidableEq, Repr

structure Answer where
  id : Nat
  frames : List Frame
  objects : List Object
  deriving DecidableEq, Repr

def exactFields (j : Json) (keys : List String) : Except String Unit := do
  let fields := (← j.getObj?).map Prod.fst
  unless fields.length == keys.length && keys.all fields.contains do throw "unexpected field"

def str (j : Json) (k : String) := (j.getObjVal? k).bind Json.getStr?
def nat (j : Json) (k : String) := (j.getObjVal? k).bind Json.getNat?

def change (j : Json) : Except String Change := do
  let k ← str j "key"
  let n ← nat j "version"
  match ← str j "op" with
  | "create" =>
    exactFields j ["op","key","version","text"]
    return .create k n (← str j "text")
  | "edit" =>
    exactFields j ["op","key","version","text"]
    return .edit k n (← str j "text")
  | "delete" =>
    exactFields j ["op","key","version"]
    return .delete k n
  | "rename" =>
    exactFields j ["op","key","version","to","targetVersion"]
    return .rename k n (← str j "to") (← nat j "targetVersion")
  | _ => throw "unknown mutation"

def operation (j : Json) : Except String Op := do
  match ← str j "op" with
  | "read" => exactFields j ["op","key"]; return .read (← str j "key")
  | "test" => exactFields j ["op"]; return .test
  | "stop" => exactFields j ["op"]; return .stop
  | "batch" =>
    exactFields j ["op","changes"]
    let xs ← (← j.getObjVal? "changes").getArr?
    return .changes (← xs.toList.mapM change)
  | _ => return .changes [← change j]

def parsePacket (j : Json) : Except String Packet := do
  exactFields j ["id","revision","action"]
  return ⟨← nat j "id",← nat j "revision",← operation (← j.getObjVal? "action")⟩

def packet (raw : String) : Option Packet :=
  ((Text.parse raw).bind parsePacket).toOption

def objects (j : Json) : Except String (List Object) := do
  (← j.getArr?).toList.mapM Wire.object

def challenge (j : Json) : Except String ProjectRun.Challenge := do
  match (← j.getArr?).toList with
  | [.str e,.str policy,.str build,.str suite,.str tool,.str deps,.str run,n,files] =>
    return ⟨e,policy,build,suite,tool,deps,run,← n.getNat?,← objects files⟩
  | _ => throw "invalid challenge"

def receipt (j : Json) : Except String ProjectRun.Receipt := do
  match (← j.getArr?).toList with
  | [ticket,indices,code] =>
    return ⟨← challenge ticket,← (← indices.getArr?).toList.mapM Json.getNat?,← code.getNat?⟩
  | _ => throw "invalid receipt"

def evidence (j : Json) : Except String (Option (ProjectRun.Challenge × ProjectRun.Receipt)) := do
  match j with
  | .null => return none
  | .arr xs =>
    match xs.toList with
    | [a,b] => return some (← challenge a,← receipt b)
    | _ => throw "invalid evidence"
  | _ => throw "invalid evidence"

def chunk (j : Json) : Except String (List Frame) := do
  (← j.getArr?).toList.mapM Wire.frame

def parseContext (j : Json) : Except String Context := do
  match (← j.getArr?).toList with
  | [b,history,port,minId,.str raw,obs,tests] =>
    let blocks ← (← history.getArr?).toList.mapM chunk
    return ⟨← Wire.setup b,blocks.flatten,← port.getNat?,← minId.getNat?,raw,← objects obs,← evidence tests⟩
  | _ => throw "invalid context"

def tested (x : Context) : Bool :=
  match x.evidence with
  | none => false
  | some (ticket,report) => ProjectRun.valid x.setup.epoch x.actual ticket report

def actions (v : Volume) : Op → Option (List Action)
  | .read k => some [.read k]
  | .changes xs => (xs.mapM (expand v)).map List.flatten
  | .test => some [.test]
  | .stop => some [.stop]

def basic (x : Context) (s : Live) (a : Packet) : Prop :=
  x.setup.valid = true ∧ x.setup.branches = [] ∧ x.setup.hosts = [] ∧
  x.actual = snapshot x.setup s ∧ 0 < x.minId ∧ x.minId ≤ a.id ∧
  a.id ≤ 9007199254740991 ∧ a.revision = s.serial

instance (x s a) : Decidable (basic x s a) := by unfold basic; infer_instance

/-- Dispatch to the isolated test runner requires an independently checked
original packet. A request to compute a result carries no pass evidence. -/
def permitTest (x : Context) : Bool :=
  match packet x.raw, replay x.setup x.tape with
  | some a, some s =>
    decide (basic x s a ∧ a.action = .test ∧ x.evidence = none ∧
      ProjectRun.current x.tape = false ∧
      (validate x.setup s x.port (mark x.setup.epoch x.port s.serial [.test])).isSome)
  | _, _ => false

def requestTest (j : Json) : Bool :=
  match (parseContext j).toOption with
  | some x => permitTest x
  | none => false

theorem before_test {x} (ok : permitTest x = true) :
    ∃ a s t, packet x.raw = some a ∧ replay x.setup x.tape = some s ∧
      basic x s a ∧ a.action = .test ∧ x.evidence = none ∧
      ProjectRun.current x.tape = false ∧
      validate x.setup s x.port (mark x.setup.epoch x.port s.serial [.test]) = some t := by
  unfold permitTest at ok
  split at ok
  · rename_i a s raw path
    obtain ⟨entry,act,absent,fresh,grant⟩ := of_decide_eq_true ok
    obtain ⟨t,approved⟩ := Option.isSome_iff_exists.mp grant
    exact ⟨a,s,t,raw,path,entry,act,absent,fresh,approved⟩
  · contradiction

def allowed (x : Context) (s : Live) (a : Packet) : Prop :=
  basic x s a ∧ (a.action = .test → ProjectRun.current x.tape = false) ∧
  ((a.action = .test ∨ a.action = .stop) → tested x = true) ∧
  (a.action = .stop → ProjectRun.current x.tape = true)

instance (x s a) : Decidable (allowed x s a) := by unfold allowed; infer_instance

def compute (x : Context) : Option Answer := do
  let a ← packet x.raw
  let s ← replay x.setup x.tape
  if allowed x s a then
    let ops ← actions s.gate.items.files a.action
    let fs := mark x.setup.epoch x.port s.serial ops
    let t ← validate x.setup s x.port fs
    return ⟨a.id,fs,snapshot x.setup t⟩
  else none

def encode (a : Answer) : Json :=
  .arr #[toJson a.id,.arr (a.frames.map Wire.encodeFrame).toArray,
    .arr (a.objects.map Wire.encodeObject).toArray]

def decode (j : Json) : Except String Answer := do
  match (← j.getArr?).toList with
  | [identity,fs,after] => return ⟨← identity.getNat?,← chunk fs,← objects after⟩
  | _ => throw "invalid answer"

def readback (line : String) : Option Answer :=
  if line.toList.contains '\n' || line.toList.contains '\r' then none
  else ((Text.parse line).bind decode).toOption

def transmit (j : Json) : Option String := do
  let x ← (parseContext j).toOption
  let ans ← compute x
  let out ← Text.write (encode ans)
  if readback out = some ans then some out else none

theorem computed {x ans} (ok : compute x = some ans) :
    ∃ a s ops t, packet x.raw = some a ∧ replay x.setup x.tape = some s ∧
      allowed x s a ∧ actions s.gate.items.files a.action = some ops ∧
      ans.id = a.id ∧ ans.frames = mark x.setup.epoch x.port s.serial ops ∧
      validate x.setup s x.port ans.frames = some t ∧ ans.objects = snapshot x.setup t := by
  simp only [compute,bind,Option.bind_eq_some_iff,pure] at ok
  obtain ⟨a,parsed,s,path,h⟩ := ok
  split at h
  · rename_i good
    simp only [Option.bind_eq_some_iff,Option.some.injEq] at h
    obtain ⟨ops,planned,t,approved,rfl⟩ := h
    exact ⟨a,s,ops,t,parsed,path,good,planned,rfl,rfl,approved,rfl⟩
  · contradiction

theorem serialized {j line} (ok : transmit j = some line) :
    ∃ x ans, (parseContext j).toOption = some x ∧ compute x = some ans ∧
      readback line = some ans := by
  simp only [transmit,bind,Option.bind_eq_some_iff,Option.ite_none_right_eq_some,Option.some.injEq] at ok
  obtain ⟨x,raw,a,accept,_,_,back,rfl⟩ := ok
  exact ⟨x,a,raw,accept,back⟩

theorem client_authority {x ans} (ok : compute x = some ans) :
    ∃ s t, replay x.setup x.tape = some s ∧ x.actual = snapshot x.setup s ∧
      replay x.setup (x.tape ++ ans.frames) = some t ∧ ans.objects = snapshot x.setup t ∧
      validate x.setup s x.port ans.frames = some t ∧
      count t.gate.items ≤ 100 ∧ x.minId ≤ ans.id ∧
      (∀ f ∈ ans.frames, f.port = x.port ∧ Client.Limited f) ∧
      (∀ k, t.gate.items.files k ≠ s.gate.items.files k →
        (ans.frames.filterMap target).count k = 1 ∧ Names.reserved k = false ∧
        ⟨x.port+1,k,s.gate.items.files k⟩ ∈ s.gate.items.disclosed ∧
        (t.gate.items.files k).version = (s.gate.items.files k).version + 1) := by
  obtain ⟨a,s,ops,t,_,path,allowed',_,id,_,valid,after⟩ := computed ok
  obtain ⟨_,_,_,obs,_,fresh,_⟩ := allowed'.1
  have endPath := extends_history path valid
  refine ⟨s,t,path,obs,endPath,after,valid,budget (replay_exact endPath).1,
    by rw [id]; exact fresh,?_,?_⟩
  · intro f mem
    obtain ⟨l,r,cut⟩ := List.mem_iff_append.mp mem
    obtain ⟨_,_,_,_,port,scope,_⟩ := each_effect path valid cut
    exact ⟨port,scope⟩
  · intro k diff
    obtain ⟨unique,immutable,read,_⟩ := batch_change_explained path valid diff
    exact ⟨unique,immutable,read,(single_visibility path valid diff).1⟩

theorem test_or_stop {x ans a} (ok : compute x = some ans) (p : packet x.raw = some a)
    (requires : a.action = .test ∨ a.action = .stop) :
    (a.action = .stop → ProjectRun.current x.tape = true) ∧
    ∃ want r, x.evidence = some (want,r) ∧
      ProjectRun.valid x.setup.epoch x.actual want r = true ∧
      r.indices ≠ [] ∧ r.ticket.objects = x.actual ∧ r.status = 0 := by
  obtain ⟨a',_,_,_,q,_,allowed',_⟩ := computed ok
  obtain rfl := Option.some.inj (p.symm.trans q)
  obtain ⟨_,_,test,stop⟩ := allowed'
  refine ⟨stop,?_⟩
  have check := test requires
  unfold tested at check
  split at check
  · contradiction
  · rename_i want r h
    obtain ⟨_,actual,status,_,_,nonempty,_⟩ := ProjectRun.complete check
    exact ⟨want,r,h,check,nonempty,actual,status⟩

theorem test_was_permitted {x ans a} (ok : compute x = some ans)
    (raw : packet x.raw = some a) (test : a.action = .test) :
    permitTest {x with evidence := none} = true := by
  obtain ⟨a',s,ops,t,parsed,path,h,doit,_,same,good,_⟩ := computed ok
  obtain rfl := Option.some.inj (raw.symm.trans parsed)
  rw [test] at doit
  have eq : ops = [.test] := by simpa [actions] using doit.symm
  rw [same,eq] at good
  unfold permitTest
  dsimp only
  rw [raw,path]
  apply decide_eq_true
  exact ⟨h.1,test,rfl,h.2.1 test,Option.isSome_iff_exists.mpr ⟨t,good⟩⟩

end AgentGuard.L1.Runtime.Mount
