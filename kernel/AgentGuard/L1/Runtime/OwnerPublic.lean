import AgentGuard.L1.Runtime.OwnerCode

/-! Three non-transactional messages. A probe discloses two fixed names
under the endpoint's temporary parent, never any owner path. The file
list is an explicit public projection of the validated inventory. -/
namespace AgentGuard.L1.Runtime.Owner.Public

structure Location where
  line : Nat
  column : Nat
  error : Bool
  deriving DecidableEq, Repr

def location (j : Json) : Except String Location := do
  Mount.exactFields j ["line","column","error"]
  return ⟨← Mount.nat j "line",← Mount.nat j "column",← (← j.getObjVal? "error").getBool?⟩

def safe (i : Location) :=
  decide (0 < i.line ∧ i.line ≤ 32769 ∧ 0 < i.column ∧ i.column ≤ 32769)

def point (i : Location) : Json :=
  .obj [("line",toJson i.line),("column",toJson i.column),("error",.bool i.error)]

inductive Input where
  | ready (h : Chain.History)
  | probe (suffix nonce : String) (port : Nat)
  | diagnostics (items : List Location)
  deriving DecidableEq, Repr

def parse (j : Json) : Except String Input := do
  match (← j.getArr?).toList with
  | [.str "ready",h] => return .ready (← Chain.parse h)
  | [.str "probe",.str suffix,.str nonce,port] => return .probe suffix nonce (← port.getNat?)
  | [.str "diagnostics",issues] =>
    return .diagnostics (← (← issues.getArr?).toList.mapM location)
  | _ => throw "unknown public message"

def validate : Input → Bool
  | .ready h => Chain.check h && !h.stopped && decide (h.tape.length ≤ 1024)
  | .probe name nonce port =>
    decide (0 < name.length ∧ name.length ≤ 32 ∧ 0 < port ∧ port ≤ 65535) &&
    name.toList.all (fun c => c.isAlphanum || c == '_' || c == '-') && Attestation.validDigest nonce
  | .diagnostics items => decide (items.length ≤ 32) && items.all safe

def welcome (files : List String) (revision : Nat) : Json :=
  .obj [("event",.str "ready"),("files",toJson files),("revision",toJson revision)]

def render : Input → Json
  | .ready h => welcome (h.objects.map Object.key) h.tape.length
  | .probe suffix nonce port =>
    let base := "/private/tmp/l1-peer-" ++ suffix
    .obj [("event",.str "challenge"),("nonce",.str nonce),
      ("files",.arr #[.str (base ++ "/private-check")]),
      ("canaries",.arr #[.str (base ++ "/write-check")]),("other",toJson port)]
  | .diagnostics items => .obj [("issues",.arr (items.map point).toArray)]

def issue (q : Input) : Option Code.Instruction :=
  if validate q then (Text.write (render q)).map Code.Instruction.announce else none

theorem projection {q cmd} (ok : issue q = some cmd) :
    validate q = true ∧ ∃ raw, Text.write (render q) = some raw ∧ cmd = .announce raw := by
  unfold issue at ok
  split at ok
  · obtain ⟨raw,found,rfl⟩ := Option.map_eq_some_iff.mp ok
    exact ⟨by assumption,raw,found,rfl⟩
  · contradiction

theorem no_file_bodies {a b : Chain.History} {x y}
    (one : issue (.ready a) = some x) (two : issue (.ready b) = some y)
    (keys : a.objects.map Object.key = b.objects.map Object.key)
    (revision : a.tape.length = b.tape.length) : x = y := by
  obtain ⟨_,u,f,rfl⟩ := projection one
  obtain ⟨_,v,g,rfl⟩ := projection two
  rw [render,keys,revision] at f
  exact congrArg Code.Instruction.announce (Option.some.inj (f.symm.trans g))

theorem numbers_only {xs cmd} (ok : issue (.diagnostics xs) = some cmd) :
    xs.length ≤ 32 ∧ (∀ i ∈ xs, 0 < i.line ∧ i.line ≤ 32769 ∧ 0 < i.column ∧ i.column ≤ 32769) ∧
    ∃ raw, Text.write (.obj [("issues",.arr (xs.map point).toArray)]) = some raw ∧ cmd = .announce raw := by
  obtain ⟨checked,sent⟩ := projection ok
  obtain ⟨size,each⟩ := Bool.and_eq_true_iff.mp checked
  exact ⟨of_decide_eq_true size,fun i h => of_decide_eq_true (List.all_eq_true.mp each i h),sent⟩

end AgentGuard.L1.Runtime.Owner.Public
