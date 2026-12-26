import AgentGuard.L1.Runtime.Ingress

/-!
Test decisions at the owner. The guest packet contains no field for a run.
A text case requires no external observation. A process observation must
come through a separate measured channel. Its origin is a deployment premise.
-/
namespace AgentGuard.L1.Runtime.Owner.Trial
open Mediation Mediation.Gateway Host Workspace

inductive Case where
  | text (key : String) (expected : Option String)
  | python (key fn args expected : String)
  | clangd (key : String)
  deriving DecidableEq, Repr

def parseCase (j : Json) : Except String Case := do
  match (← j.getArr?).toList with
  | [.str "text",.str k,.null] => return .text k none
  | [.str "text",.str k,.str v] =>
    if v = vacant then throw "reserved vacancy"
    return .text k (some v)
  | [.str "python",.str k,.str fn,.str a,.str v] => return .python k fn a v
  | [.str "clangd",.str k] => return .clangd k
  | _ => throw "unknown case"

def casesOf (raw : String) : Except String (List Case) := do
  (← (← Text.parse raw).getArr?).toList.mapM parseCase

structure Reading where
  runId : String
  index : Nat
  value : String
  deriving DecidableEq, Repr

structure RunData where
  ticket : ProjectRun.Challenge
  values : List (Option Reading)
  deriving DecidableEq, Repr

def parseData (j : Json) : Except String (Option RunData) := do
  match j with
  | .null => return none
  | .arr #[challenge,values] =>
    let rows ← (← values.getArr?).toList.mapM fun v => do
      match v with
      | .null => return none
      | .arr #[.str id,i,.str s] => return some (Reading.mk id (← i.getNat?) s)
      | _ => throw "invalid test output"
    return some ⟨← Mount.challenge challenge,rows⟩
  | _ => throw "invalid execution"

def point (objects : List Object) (id : String) (i : Nat) :
    Case → Option Reading → Prop
  | .text k expected, v =>
    v = none ∧ (objects.find? (·.key == k)).map (·.text) = some (expected.getD vacant)
  | .python k _ _ expected, v =>
    v = some ⟨id,i,expected⟩ ∧ objects.any (fun o => o.key == k && o.text != vacant) = true
  | .clangd k, v =>
    v = some ⟨id,i,"clean"⟩ ∧ objects.any (fun o => o.key == k && o.text != vacant) = true

instance (os id i c v) : Decidable (point os id i c v) := by
  cases c <;> unfold point <;> infer_instance

def compare (os : List Object) (id : String) :
    Nat → List Case → List (Option Reading) → Bool
  | _, [], [] => true
  | i, c::cs, v::vs => decide (point os id i c v) && compare os id (i+1) cs vs
  | _, _, _ => false

theorem at_index {os id n cs vs} (ok : compare os id n cs vs = true) :
    cs.length = vs.length ∧
    ∀ i c, cs[i]? = some c → ∃ v, vs[i]? = some v ∧ point os id (n+i) c v := by
  induction cs generalizing n vs with
  | nil =>
    cases vs <;> simp [compare] at ok ⊢
  | cons c cs ih =>
    cases vs with
    | nil => contradiction
    | cons v vs =>
      obtain ⟨here,rest⟩ := Bool.and_eq_true_iff.mp ok
      obtain ⟨same,all⟩ := ih rest
      refine ⟨by simp [same],?_⟩
      intro i item found
      cases i with
      | zero =>
        obtain rfl : c = item := Option.some.inj found
        exact ⟨v,rfl,of_decide_eq_true here⟩
      | succ i =>
        rw [show n + (i+1) = n+1+i by omega]
        exact all i item found

def result (h : Chain.History) (id : String) : Chain.Report :=
  ⟨id,List.range h.scope.cases,0⟩

def fresh (h : Chain.History) (id : String) : Bool :=
  Attestation.validDigest id && h.entries.all (fun e => e.receipt.map (·.runId) != some id)

def check (h : Chain.History) (cs : List Case) (id : String) (r : RunData) : Bool :=
  fresh h id && decide (0 < cs.length ∧ cs.length ≤ 64 ∧ cs.length = h.scope.cases ∧
    r.ticket = Chain.ticket h.scope h.objects (result h id) ∧
    (casesOf h.scope.suite).toOption = some cs) &&
    compare h.objects id 0 cs r.values

theorem exact_result {h cs id r} (ok : check h cs id r = true) :
    fresh h id = true ∧ 0 < cs.length ∧ cs.length ≤ 64 ∧ cs.length = h.scope.cases ∧
    r.ticket = Chain.ticket h.scope h.objects (result h id) ∧
    cs.length = r.values.length ∧
    ∀ i c, cs[i]? = some c → ∃ v, r.values[i]? = some v ∧ point h.objects id i c v := by
  obtain ⟨a,b⟩ := Bool.and_eq_true_iff.mp ok
  obtain ⟨f,eq⟩ := Bool.and_eq_true_iff.mp a
  obtain ⟨lo,hi,num,ticket,_⟩ := of_decide_eq_true eq
  obtain ⟨len,all⟩ := at_index b
  exact ⟨f,lo,hi,num,ticket,len,by simpa using all⟩

theorem fixed_cases {h cs id r} (ok : check h cs id r = true) :
    (casesOf h.scope.suite).toOption = some cs ∧ r.ticket.suite = h.scope.suite := by
  obtain ⟨_,bound⟩ := Bool.and_eq_true_iff.mp (Bool.and_eq_true_iff.mp ok).1
  obtain ⟨_,_,_,ticket,same⟩ := of_decide_eq_true bound
  exact ⟨same,by rw [ticket]; rfl⟩

theorem no_substitution {h cs id r cs' id' r'} (ok : check h cs id r = true)
    (other : check h cs' id' r' = true) : cs = cs' :=
  Option.some.inj ((fixed_cases ok).1.symm.trans (fixed_cases other).1)

theorem text_decided {h : Chain.History} {cs : List Case} {id : String} {r : RunData} {i : Nat} {k want} (ok : check h cs id r = true)
    (item : cs[i]? = some (.text k want)) :
    r.values[i]? = some none ∧
    (h.objects.find? (·.key == k)).map (·.text) = some (want.getD vacant) := by
  obtain ⟨v,seen,required⟩ := (exact_result ok).2.2.2.2.2.2 i _ item
  exact ⟨seen.trans (congrArg some required.1),required.2⟩

theorem external_bound {h : Chain.History} {cs : List Case} {id : String} {r : RunData} {i : Nat} {k fn args want} (ok : check h cs id r = true)
    (item : cs[i]? = some (.python k fn args want)) :
    r.values[i]? = some (some ⟨id,i,want⟩) := by
  obtain ⟨v,seen,required⟩ := (exact_result ok).2.2.2.2.2.2 i _ item
  exact seen.trans (congrArg some required.1)

theorem diagnostics_bound {h : Chain.History} {cs : List Case} {id : String} {r : RunData} {i : Nat} {k} (ok : check h cs id r = true)
    (item : cs[i]? = some (.clangd k)) :
    r.values[i]? = some (some ⟨id,i,"clean"⟩) := by
  obtain ⟨v,seen,required⟩ := (exact_result ok).2.2.2.2.2.2 i _ item
  exact seen.trans (congrArg some required.1)

theorem refuses_old {h cs id r e} (prior : e ∈ h.entries)
    (used : e.receipt.map (·.runId) = some id) : check h cs id r = false := by
  cases ok : check h cs id r with
  | false => rfl
  | true =>
    have no := List.all_eq_true.mp (Bool.and_eq_true_iff.mp (exact_result ok).1).2 e prior
    simp [used] at no

end AgentGuard.L1.Runtime.Owner.Trial
