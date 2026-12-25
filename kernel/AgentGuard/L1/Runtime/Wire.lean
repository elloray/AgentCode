import AgentGuard.L1.Runtime.Backend
import AgentGuard.L1.Runtime.Installation
import AgentGuard.L1.Runtime.Text

/-! The exact router used by --l1-runtime. Only the supervisor owns
this pipe. The guest protocol has no bootstrap or console message. -/
namespace AgentGuard.L1.Runtime.Wire
open Mediation.Gateway

private def fields (j : Json) (keys : List String) : Except String Unit := do
  let actual := (← j.getObj?).map Prod.fst
  unless actual.length == keys.length && keys.all actual.contains do throw "unexpected fields"

private def str (j : Json) (k : String) := (j.getObjVal? k).bind Json.getStr?
private def flag (j : Json) (k : String) := (j.getObjVal? k).bind Json.getBool?
private def nat (j : Json) (k : String) := (j.getObjVal? k).bind Json.getNat?
private def items (j : Json) (k : String) := (j.getObjVal? k).bind Json.getArr?

def object (j : Json) : Except String Object := do
  fields j ["key","version","text"]
  return ⟨← str j "key",← nat j "version",← str j "text"⟩

def checkItem (j : Json) : Except String Check := do
  fields j ["key","expected"]
  return ⟨← str j "key",← str j "expected"⟩

def setup (j : Json) : Except String Setup := do
  fields j ["epoch","files","checks","artifact","branches","hosts"]
  return ⟨← str j "epoch",← (← items j "files").toList.mapM object,
    ← (← items j "checks").toList.mapM checkItem,← str j "artifact",
    ← (← items j "branches").toList.mapM Json.getStr?,
    ← (← items j "hosts").toList.mapM Json.getStr?⟩

def isolation (j : Json) : Except String Isolation := do
  fields j ["files","network","git","control","inherited","process","anchor"]
  return ⟨← flag j "files",← flag j "network",← flag j "git",← flag j "control",
      ← flag j "inherited",← flag j "process",← flag j "anchor"⟩

def inventory (j : Json) : Except String Installation.Inventory := do
  fields j ["build","kernel","supervisor","worker","policy","program","proofs","git","curl",
    "python","suite","platform"]
  return ⟨← str j "build",← str j "kernel",← str j "supervisor",← str j "worker",
    ← str j "policy",← str j "program",← str j "proofs",← str j "git",← str j "curl",
    ← str j "python",← str j "suite",← str j "platform"⟩

def parseBoot (j : Json) : Except String (Setup × Isolation × List Object × Installation.Evidence) := do
  fields j ["setup","isolation","observed","approved","measured"]
  return (← setup (← j.getObjVal? "setup"),← isolation (← j.getObjVal? "isolation"),
    ← (← items j "observed").toList.mapM object,
    ⟨← inventory (← j.getObjVal? "approved"),← inventory (← j.getObjVal? "measured")⟩)

def boot (line : String) : Option (Setup × Runner) := do
  let (b,r,seen,e) ← ((Text.parse line).bind parseBoot).toOption
  let s ← Installation.install b r seen e
  return (b,s)

def action (j : Json) : Except String Action := do
  match ← str j "op" with
  | "read" =>
    fields j ["op","key"]
    return .read (← str j "key")
  | "edit" =>
    fields j ["op","key","version","text"]
    return .edit (← str j "key") (← nat j "version") (← str j "text")
  | "fetch" =>
    fields j ["op","host"]
    return .fetch (← str j "host")
  | "push" =>
    fields j ["op","branch","force"]
    return .push (← str j "branch") (← flag j "force")
  | "test" => fields j ["op"]; return .test
  | "stop" => fields j ["op"]; return .stop
  | _ => throw "unknown action"

def source (j : Json) : Except String Source := do
  match ← j.getObj? with
  | [("agent",k)] => return .guest (← action k)
  | [("approval",.str br)] => return .approval br
  | _ => throw "unknown source"

def frame (j : Json) : Except String Frame := do
  fields j ["epoch","base","port","source"]
  return ⟨← str j "epoch",← nat j "base",← nat j "port",← source (← j.getObjVal? "source")⟩

structure Suite where
  exitCode : Nat
  executed : Nat
  tested : List Object

def suite (j : Json) : Except String Suite := do
  fields j ["exit","executed","tested"]
  return ⟨← nat j "exit",← nat j "executed",← (← items j "tested").toList.mapM object⟩

def parseEnvelope (j : Json) : Except String (Request × Option Suite) := do
  let seen ← (← items j "observed").toList.mapM object
  match ← str j "cmd" with
  | "prepare" =>
    fields j ["cmd","frame","observed"]
    return (.prepare (← frame (← j.getObjVal? "frame")) seen,none)
  | "confirm" =>
    let f ← frame (← j.getObjVal? "frame")
    if f.source = .guest .test then
      fields j ["cmd","frame","observed","tests"]
      return (.confirm f seen,some (← suite (← j.getObjVal? "tests")))
    fields j ["cmd","frame","observed"]
    return (.confirm f seen,none)
  | "inspect" => fields j ["cmd","observed"]; return (.inspect seen,none)
  | _ => throw "unknown command"

def acceptReceipt (request : Request) (e : Option Suite) : Bool :=
  match request with
  | .confirm f seen =>
    if f.source = .guest .test then
      match e with
      | some x => decide (x.exitCode = 0 ∧ x.executed > 0 ∧ x.tested = seen)
      | none => false
    else e.isNone
  | _ => e.isNone

def envelope (line : String) := ((Text.parse line).bind parseEnvelope).toOption

def decode (line : String) : Request :=
  match envelope line with
  | some (r,e) => if acceptReceipt r e then r else .invalid
  | none => .invalid

theorem nonempty_tests {line f seen} (ok : decode line = .confirm f seen)
    (test : f.source = .guest .test) :
    ∃ x, envelope line = some (.confirm f seen,some x) ∧ x.exitCode = 0 ∧
      x.executed > 0 ∧ x.tested = seen := by
  unfold decode at ok
  split at ok
  · rename_i r e parsed
    split at ok
    · rename_i valid
      subst r
      cases e <;> simp [acceptReceipt,test] at valid
      exact ⟨_,parsed,valid⟩
    · contradiction
  · contradiction

def encodeAction : Action → Json
  | .read k => .obj [("op",.str "read"),("key",.str k)]
  | .edit k v x => .obj [("op",.str "edit"),("key",.str k),("version",toJson v),("text",.str x)]
  | .fetch host => .obj [("op",.str "fetch"),("host",.str host)]
  | .push br f => .obj [("op",.str "push"),("branch",.str br),("force",.bool f)]
  | .test => .obj [("op",.str "test")]
  | .stop => .obj [("op",.str "stop")]

def encodeSource : Source → Json
  | .guest a => .obj [("agent",encodeAction a)]
  | .approval br => .obj [("approval",.str br)]

def encodeFrame (f : Frame) : Json :=
  .obj [("epoch",.str f.epoch),("base",toJson f.base),("port",toJson f.port),
    ("source",encodeSource f.source)]

def encodeObject (o : Object) : Json :=
  .obj [("key",.str o.key),("version",toJson o.version),("text",.str o.text)]

def stopped (s : Runner) : Bool :=
  match s.live.gate.monitor.phase with
  | .stopped _ => true
  | _ => false

def binding (s : Runner) : Json :=
  match s.lock with
  | .pending f => encodeFrame f
  | _ => .null

def report (b : Setup) (s : Runner) (label : String) : Json :=
  .obj [("status",.str label),("serial",toJson s.live.serial),
    ("spent",toJson (count s.live.gate.items)),("stopped",.bool (stopped s)),
    ("files",toJson ((snapshot b s.live).map encodeObject)),("frame",binding s)]

def render (b : Setup) (s : Runner) : Status → Json
  | .issued => report b s "issued"
  | .confirmed => report b s "confirmed"
  | .checked => report b s "checked"
  | .denied => .obj [("status",.str "denied")]
  | .fault => .obj [("status",.str "fault")]

def route (b : Setup) (s : Runner) (line : String) : Runner × Json :=
  let (t,tag) := tick b s (decode line)
  (t,render b t tag)

theorem measured_boot {line b s} (ok : boot line = some (b,s)) :
    ∃ r seen e, ((Text.parse line).bind parseBoot).toOption = some (b,r,seen,e) ∧
      e.measured = e.approved ∧ Installation.WellFormed e.approved ∧
      r.valid = true ∧
      (∀ k, Mediation.Confined (r.layout k) ∧ r.closed k = true) ∧ b.valid = true ∧
      seen = snapshot b (origin b) ∧ s = initial b := by
  simp only [boot,bind,Option.bind_eq_some_iff,pure,Option.some.injEq] at ok
  obtain ⟨⟨b',r,seen,e⟩,parsed,t,check,same⟩ := ok
  obtain ⟨rfl,rfl⟩ := Prod.mk.inj same
  obtain ⟨eq,valid,started⟩ := Installation.accepted check
  have cut := started
  simp only [startup,Option.ite_none_right_eq_some,Bool.and_eq_true] at cut
  exact ⟨r,seen,e,parsed,eq,valid,cut.1.1.1,boot_verified started⟩

theorem raw_step (b s line) : (system b).step s (decode line) (route b s line).1 := rfl

theorem issued {b h s line} (path : Physical.Runs (system b) h s)
    (ok : (route b s line).2.getObjVal? "status" = .ok (.str "issued")) :
    ∃ f, Dispatch b s (route b s line).1 (decode line) f ∧
      (route b s line).2.getObjVal? "frame" = .ok (encodeFrame f) ∧
      (route b s line).2.getObjVal? "files" =
        .ok (toJson ((backend (snapshot b s.live) f.source).map encodeObject)) := by
  unfold route at ok ⊢
  cases eq : tick b s (decode line) with
  | mk t tag =>
    rw [eq] at ok
    cases tag with
    | issued =>
      obtain ⟨f,proof⟩ := authorized path eq
      refine ⟨f,proof,?_,?_⟩
      · change Except.ok (binding t) = _
        rw [binding,proof.locked.2]
      · rw [← proof.materialized]
        rfl
    | _ => simp [render,report,Json.getObjVal?] at ok

theorem test_confirmed {b s line f} (waiting : s.lock = .pending f)
    (test : f.source = .guest .test)
    (ok : (route b s line).2.getObjVal? "status" = .ok (.str "confirmed")) :
    ∃ x, envelope line = some (.confirm f (snapshot b s.live),some x) ∧
      x.exitCode = 0 ∧ x.executed > 0 ∧ x.tested = snapshot b s.live := by
  unfold route at ok
  cases eq : tick b s (decode line) with
  | mk t tag =>
    rw [eq] at ok
    cases tag with
    | confirmed =>
      obtain ⟨_,lock,binding,_⟩ := acknowledged eq
      obtain rfl := Lock.pending.inj (waiting.symm.trans lock)
      exact nonempty_tests binding test
    | _ => simp [render,report,Json.getObjVal?] at ok

theorem malformed {b s line} (bad : envelope line = none) :
    (route b s line).1.live = s.live ∧ (route b s line).2 = .obj [("status",.str "fault")] := by
  simp [route,decode,bad,tick,freeze,render]

/-!
Validate the actual serialized string, including counters, file contents
and the complete pending frame. A serializer which drops, truncates or
inserts a field cannot be used to mint a grant on this channel.
-/
inductive Answer where
  | full (tag : Status) (serial spent : Nat) (halted : Bool)
      (files : List Object) (pending : Option Frame)
  | denied
  | fault
  deriving DecidableEq, Repr

def parseAnswer (j : Json) : Except String Answer := do
  let label ← str j "status"
  if label == "fault" then
    fields j ["status"]
    return .fault
  if label == "denied" then
    fields j ["status"]
    return .denied
  fields j ["status","serial","spent","stopped","files","frame"]
  let tag ← match label with
    | "issued" => pure Status.issued
    | "confirmed" => pure Status.confirmed
    | "checked" => pure Status.checked
    | _ => throw "unknown outcome"
  let pending ← match ← j.getObjVal? "frame" with
    | .null => pure none
    | value => pure (some (← frame value))
  return .full tag (← nat j "serial") (← nat j "spent") (← flag j "stopped")
    (← (← items j "files").toList.mapM object) pending

def readLine (text : String) : Option Answer :=
  if text.toList.contains '\n' || text.toList.contains '\r' then none
  else ((Text.parse text).bind parseAnswer).toOption

def pendingFrame (s : Runner) : Option Frame :=
  match s.lock with
  | .pending f => some f
  | _ => none

def expected (b : Setup) (s : Runner) : Status → Answer
  | .fault => .fault
  | .denied => .denied
  | tag => .full tag s.live.serial (count s.live.gate.items) (stopped s)
      (snapshot b s.live) (pendingFrame s)

def validateLine (want : Answer) (text : String) : Option String :=
  if readLine text = some want then some text else none

def emit (b s tag) := (Text.write (render b s tag)).bind (validateLine (expected b s tag))

def transmit (b : Setup) (s : Runner) (line : String) : Option (Runner × String) := do
  let (t,tag) := tick b s (decode line)
  let text ← emit b t tag
  return (t,text)

theorem validated {want input out} (ok : validateLine want input = some out) :
    input = out ∧ readLine out = some want ∧
    out.toList.contains '\n' = false ∧ out.toList.contains '\r' = false := by
  simp only [validateLine,Option.ite_none_right_eq_some,Option.some.injEq] at ok
  obtain ⟨eq,rfl⟩ := ok
  refine ⟨rfl,eq,?_⟩
  rw [readLine] at eq
  split at eq
  · contradiction
  · rename_i one
    simpa using one

theorem single_reply {b s line t text} (sent : transmit b s line = some (t,text)) :
    (route b s line).1 = t ∧ Text.write (route b s line).2 = some text ∧
    readLine text = some (expected b t (tick b s (decode line)).2) := by
  unfold transmit route at *
  cases action : tick b s (decode line) with
  | mk u tag =>
    rw [action] at sent
    simp only [bind,Option.bind_eq_some_iff,pure,Option.some.injEq,Prod.mk.injEq] at sent
    obtain ⟨_,checked,rfl,rfl⟩ := sent
    obtain ⟨_,written,verified⟩ := Option.bind_eq_some_iff.mp checked
    have result := validated verified
    exact ⟨rfl,by rw [← result.1]; exact written,result.2.1⟩

/-- A grant in the bytes sent to the Rust host determines the exact
authorized request, pre-state, post-state, revision and metered cost. -/
theorem serialized_dispatch {b h s line t text serial spent halted files pending}
    (path : Physical.Runs (system b) h s) (sent : transmit b s line = some (t,text))
    (seen : readLine text = some (.full .issued serial spent halted files pending)) :
    ∃ f, pending = some f ∧ Dispatch b s t (decode line) f ∧ serial = f.base + 1 ∧
      spent = count t.live.gate.items ∧ spent ≤ 100 ∧ halted = stopped t ∧
      files = backend (snapshot b s.live) f.source := by
  obtain ⟨routeEq,_,eq⟩ := single_reply sent
  rw [seen,Option.some.injEq] at eq
  unfold route at routeEq
  cases action : tick b s (decode line) with
  | mk u tag =>
    rw [action] at routeEq eq
    change u = t at routeEq
    subst u
    cases tag <;> simp only [expected,Answer.full.injEq,reduceCtorEq] at eq
    all_goals try contradiction
    all_goals try simp at eq
    obtain ⟨f,dispatch⟩ := authorized path action
    obtain ⟨rfl,rfl,rfl,rfl,rfl⟩ := eq
    exact ⟨f,by rw [pendingFrame,dispatch.locked.2],dispatch,dispatch.advanced,rfl,
      dispatch.counted,rfl,dispatch.materialized⟩

theorem serialized_receipt {b s line t text serial spent halted files pending f}
    (locked : s.lock = .pending f) (sent : transmit b s line = some (t,text))
    (seen : readLine text = some (.full .confirmed serial spent halted files pending)) :
    decode line = .confirm f (snapshot b s.live) ∧ t = ⟨s.live,.ready⟩ ∧ pending = none ∧
    files = snapshot b s.live ∧ serial = s.live.serial ∧ spent = count s.live.gate.items ∧
    halted = stopped t ∧
    (f.source = .guest .test →
      ∃ x, envelope line = some (.confirm f (snapshot b s.live),some x) ∧
        x.exitCode = 0 ∧ x.executed > 0 ∧ x.tested = snapshot b s.live) := by
  obtain ⟨routeEq,_,eq⟩ := single_reply sent
  rw [seen,Option.some.injEq] at eq
  unfold route at routeEq
  cases action : tick b s (decode line) with
  | mk u tag =>
    rw [action] at routeEq eq
    change u = t at routeEq
    subst u
    cases tag <;> simp [expected] at eq
    obtain ⟨_,lock,request,after⟩ := acknowledged action
    obtain rfl := Lock.pending.inj (locked.symm.trans lock)
    obtain ⟨rfl,rfl,rfl,rfl,rfl⟩ := eq
    subst t
    exact ⟨request,rfl,rfl,rfl,rfl,rfl,rfl,nonempty_tests request⟩

end AgentGuard.L1.Runtime.Wire
