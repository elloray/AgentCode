import AgentGuard.L1.Runtime.OwnerTests

/-!
The complete instruction returned over a private pipe. Embedding the
sealed bytes makes the digest a locator, never a substitute for equality.
No path, arbitrary executable, free-form URL or force flag is executable.
-/
namespace AgentGuard.L1.Runtime.Owner.Code
open Mediation Mediation.Gateway Host Workspace

inductive Instruction where
  | select (previous : String) (index : Nat) (next page reply : String)
  | deny (reply : String)
  | run (challenge cases : String)
  | publish (candidate : String)
  | announce (raw : String)
  deriving DecidableEq, Repr

def encode : Instruction → Json
  | .select p i n page r => .arr #[.str "select",.str p,toJson i,.str n,.str page,.str r]
  | .deny r => .arr #[.str "deny",.str r]
  | .run t cs => .arr #[.str "run",.str t,.str cs]
  | .publish c => .arr #[.str "publish",.str c]
  | .announce r => .arr #[.str "announce",.str r]

def decode (j : Json) : Option Instruction := do
  match (← j.getArr?.toOption).toList with
  | [.str "select",.str p,i,.str n,.str page,.str r] =>
    return .select p (← i.getNat?.toOption) n page r
  | [.str "deny",.str r] => return .deny r
  | [.str "run",.str t,.str cs] => return .run t cs
  | [.str "publish",.str c] => return .publish c
  | [.str "announce",.str r] => return .announce r
  | _ => none

theorem structured_roundtrip (cmd) : decode (encode cmd) = some cmd := by
  cases cmd <;> rfl

def readback (raw : String) : Option Instruction := do
  let c ← decode (← (Text.parse raw).toOption)
  if Text.write (encode c) = some raw ∧ raw.utf8ByteSize < 8388608 ∧
      raw.toList.contains '\n' = false ∧ raw.toList.contains '\r' = false then
    some c
  else none

def emit (cmd : Instruction) : Option String := do
  let raw ← Text.write (encode cmd)
  if readback raw = some cmd then some raw else none

theorem roundtrip {cmd raw} (ok : emit cmd = some raw) :
    Text.write (encode cmd) = some raw ∧ readback raw = some cmd := by
  simp only [emit,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨s,w,e⟩ := ok
  split at e
  · obtain rfl := Option.some.inj e
    exact ⟨w,by assumption⟩
  · contradiction

theorem deterministic_bytes {cmd raw} (ok : readback raw = some cmd) :
    Text.write (encode cmd) = some raw ∧ raw.utf8ByteSize < 8388608 ∧
      raw.toList.contains '\n' = false ∧ raw.toList.contains '\r' = false := by
  simp only [readback,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨_,_,_,_,h⟩ := ok
  split at h
  · obtain rfl := Option.some.inj h
    assumption
  · contradiction

theorem unique_bytes {a b raw} (x : emit a = some raw) (y : emit b = some raw) : a = b :=
  Option.some.inj ((roundtrip x).2.symm.trans (roundtrip y).2)

theorem no_alias {cmd a b} (x : readback a = some cmd) (y : readback b = some cmd) : a = b :=
  Option.some.inj ((deterministic_bytes x).1.symm.trans (deterministic_bytes y).1)

def payload : Delivery.Payload → Json
  | .empty => .null
  | .tests n => .obj [("executed",toJson n)]
  | .file k v text =>
    .obj [("key",.str k),("version",toJson v),("text",text.map Json.str |>.getD .null)]

def reply (r : Delivery.Reply) : Json :=
  .obj [("id",toJson r.id),("ok",.bool r.ok),("revision",toJson r.revision),
    ("stopped",.bool r.stopped),("result",payload r.result)]

def render (r : Delivery.Reply) : Option String := do
  let raw ← Text.write (reply r)
  if Delivery.parse raw = some r ∧ raw.utf8ByteSize < 262144 ∧
      raw.toList.contains '\n' = false ∧ raw.toList.contains '\r' = false then
    some raw
  else none

theorem exact_reply {r raw} (ok : render r = some raw) :
    Text.write (reply r) = some raw ∧ Delivery.parse raw = some r ∧
    raw.utf8ByteSize < 262144 ∧ raw.toList.contains '\n' = false ∧
    raw.toList.contains '\r' = false := by
  simp only [render,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨s,w,e⟩ := ok
  split at e
  · obtain rfl := Option.some.inj e
    exact ⟨w,by assumption⟩
  · contradiction

theorem public_projection {a b raw other}
    (x : render a = some raw) (y : render b = some other)
    (id : a.id = b.id) (ok : a.ok = b.ok) (rev : a.revision = b.revision)
    (stop : a.stopped = b.stopped) (data : a.result = b.result) : raw = other := by
  have eq : a = b := by cases a; cases b; simp_all
  exact Option.some.inj ((eq ▸ x : render b = some raw).symm.trans y)

def response (o : Pointer.Observation) : Option Delivery.Reply := do
  let p ← Mount.packet o.context.raw
  let data ← match p.action with
    | .read k => do
      let file ← o.context.actual.find? (·.key == k)
      pure (Delivery.Payload.file k file.version (if file.text = vacant then none else some file.text))
    | .test => do
      let pair ← o.context.evidence
      pure (.tests pair.1.total)
    | _ => pure .empty
  return ⟨p.id,true,o.context.tape.length + o.suffix.length,decide (p.action = .stop),data⟩

def release (o : Pointer.Observation) : Option String := do
  let r ← response o
  if Delivery.check o r then render r else none

theorem release_only {o raw} (ok : release o = some raw) :
    ∃ r, response o = some r ∧ Delivery.check o r = true ∧ render r = some raw ∧
      Delivery.parse raw = some r := by
  simp only [release,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨r,view,answer⟩ := ok
  split at answer
  · exact ⟨r,view,by assumption,answer,(exact_reply answer).2.1⟩
  · contradiction

def deny (i n : Nat) : Option Instruction :=
  if i ≤ 9007199254740991 ∧ n ≤ 1024 then
    (render (Delivery.denied i n)).map Instruction.deny
  else none

theorem refusal {i n cmd} (ok : deny i n = some cmd) :
    ∃ raw, cmd = .deny raw ∧ Delivery.parse raw = some ⟨i,false,n,false,.empty⟩ := by
  unfold deny at ok
  split at ok
  · obtain ⟨raw,r,rfl⟩ := Option.map_eq_some_iff.mp ok
    exact ⟨raw,rfl,(exact_reply r).2.1⟩
  · contradiction

end AgentGuard.L1.Runtime.Owner.Code
