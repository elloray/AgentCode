import AgentGuard.L1.Codec

/-! The only L1 output intended for independent future extensions.
Both the success and the failure response omit all authorizing material. -/
namespace AgentGuard.L1.View
open AgentGuard.Protocol Monitor Interface

private def field (j : Json) (name : String) := (j.getObjVal? name).bind Json.getStr?

def version (j : Json) : Except String Version := do
  let v ← j.getObjVal? "version"
  return ⟨← field v "policy",← field v "engine",← field v "session",← field v "head"⟩

def render (x : Snapshot) : Json :=
  Json.mkObj [("ok",.bool true),("schema",toJson x.schema),
    ("version",Json.mkObj [("policy",.str x.version.policy),("engine",.str x.version.engine),
      ("session",.str x.version.session),("head",.str x.version.head)]),
    ("phase",.str x.phase),("rules",.arr (x.rules.map Json.str).toArray),("serial",toJson x.serial)]

def query (v : Version) (i : Codec.Input) : Option Snapshot :=
  match i.next with
  | some _ => none
  | none =>
    (Policy.install i.source i.reference i.loaded i.wire).bind fun rs =>
      (Driver.recover rs i.journal).map (fun s => (inspect v rs s).2)

def refused := Json.mkObj [("ok",.bool false),("error",.str "Invalid L1 snapshot")]

def handle (j : Json) : Json :=
  match version j,Codec.parse j with
  | .ok v,.ok i => ((query v i).map render).getD refused
  | _,_ => refused

theorem read_only {v i x} (ok : query v i = some x) :
    i.next = none ∧ ∃ rs s, Policy.install i.source i.reference i.loaded i.wire = some rs ∧
      Driver.recover rs i.journal = some s ∧ x = snapshot v rs s ∧ Codec.execute i = some (s,none) := by
  cases h : i.next with
  | some => simp [query,h] at ok
  | none =>
    simp only [query,h,Option.bind_eq_some_iff,Option.map_eq_some_iff] at ok
    obtain ⟨rs,cert,s,prior,rfl⟩ := ok
    exact ⟨rfl,rs,s,cert,prior,rfl,by simp [Codec.execute,cert,h,prior]⟩

theorem no_authority (j : Json) : (handle j).getObjVal? "issued" ≠ .ok (.bool true) := by
  unfold handle
  split
  · rename_i v i _ _
    cases query v i <;> intro ok <;> contradiction
  · intro ok; contradiction

theorem no_payload (v : Version) (rs : List Rule) (a b : State)
    (serial : a.serial = b.serial) (phase : phaseName a.phase = phaseName b.phase) :
    render (snapshot v rs a) = render (snapshot v rs b) :=
  congrArg render (Interface.no_payload v rs a b serial phase)

theorem wire_verified (j : Json) (ok : (handle j).getObjVal? "ok" = .ok (.bool true)) :
    ∃ v i rs s, version j = .ok v ∧ Codec.parse j = .ok i ∧ i.next = none ∧
      Policy.install i.source i.reference i.loaded i.wire = some rs ∧
      Driver.recover rs i.journal = some s ∧ handle j = render (snapshot v rs s) := by
  unfold handle at ok ⊢
  cases a : version j <;> cases b : Codec.parse j <;> simp only [a,b] at ok
  all_goals try
    change (Except.ok (Json.bool false) : Except String Json) = .ok (.bool true) at ok
    cases ok
  rename_i v i
  cases out : query v i with
  | none =>
    rw [out] at ok
    change (Except.ok (Json.bool false) : Except String Json) = .ok (.bool true) at ok
    cases ok
  | some x =>
    obtain ⟨n,rs,s,cert,path,rfl,_⟩ := read_only out
    refine ⟨v,i,rs,s,rfl,rfl,n,cert,path,?_⟩
    simp [out]

end AgentGuard.L1.View
