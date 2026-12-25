import AgentGuard.L1.Runtime.Mount

/-!
Seven cross-phase authority graphs and independent startup measurements.
Clients are never among the trusted subjects. Coverage of the real host
by the graph is a separately stated physical premise.
-/
namespace AgentGuard.L1.Runtime.Attestation
open Mediation Mediation.Gateway Host Topology

def graph (j : Json) : Except String Layout := do
  Mount.exactFields j ["roots","transfers","trusted"]
  let roots ← (← (← j.getObjVal? "roots").getArr?).toList.mapM Json.getNat?
  let trusted ← (← (← j.getObjVal? "trusted").getArr?).toList.mapM Json.getNat?
  let pairs ← (← (← j.getObjVal? "transfers").getArr?).toList.mapM fun pair => do
    match (← pair.getArr?).toList with
    | [a,b] => return (← a.getNat?, ← b.getNat?)
    | _ => throw "invalid edge"
  unless !roots.isEmpty && trusted.length ≤ 12 && trusted.all (· < 16) do
    throw "invalid trust set"
  return ⟨roots,pairs,trusted⟩

def graphs (j : Json) : Except String Plan := do
  Mount.exactFields j ["files","network","git","control","inherited","process","anchor"]
  let files ← graph (← j.getObjVal? "files")
  let network ← graph (← j.getObjVal? "network")
  let git ← graph (← j.getObjVal? "git")
  let control ← graph (← j.getObjVal? "control")
  let inherited ← graph (← j.getObjVal? "inherited")
  let process ← graph (← j.getObjVal? "process")
  let anchor ← graph (← j.getObjVal? "anchor")
  return fun
    | .files => files
    | .network => network
    | .git => git
    | .control => control
    | .inherited => inherited
    | .process => process
    | .anchor => anchor

def validDigest (s : String) : Bool :=
  s.length == 64 && s.toList.all (fun c => c.isDigit || ('a' ≤ c && c ≤ 'f'))

/-- Ordered pins for policy, build, host, supervisor, kernel, editor,
language service, model, model server, profiles, suite driver, permissions,
toolchain, platform and offline egress policy. -/
def check (expected seen : List String) (p : Plan) : Bool :=
  decide (expected = seen ∧ expected.length = 15 ∧ expected.head? = some Installation.policy) &&
    expected.all validDigest && (report p).valid

def parse (j : Json) : Except String (List String × List String × Plan) := do
  match (← j.getArr?).toList with
  | [expected,seen,manifest] =>
    return (← (← expected.getArr?).toList.mapM Json.getStr?,
            ← (← seen.getArr?).toList.mapM Json.getStr?,← graphs manifest)
  | _ => throw "invalid installation evidence"

def accept (j : Json) : Bool :=
  match (parse j).toOption with
  | some (expected,seen,p) => check expected seen p
  | none => false

theorem approved {j} (ok : accept j = true) :
    ∃ expected seen p, (parse j).toOption = some (expected,seen,p) ∧
      expected = seen ∧ expected.length = 15 ∧ expected.head? = some Installation.policy ∧
      (∀ d ∈ seen, validDigest d = true) ∧ (report p).valid = true ∧
      (∀ k, Confined (p k)) := by
  unfold accept at ok
  split at ok
  · rename_i expected seen p eq
    simp only [check,Bool.and_eq_true,decide_eq_true_eq] at ok
    obtain ⟨⟨⟨rfl,n,policy⟩,pins⟩,good⟩ := ok
    exact ⟨_,_,p,eq,rfl,n,policy,List.all_eq_true.mp pins,good,(Topology.exact p).mp good⟩
  · contradiction

theorem mismatch {expected seen p} (diff : expected ≠ seen) :
    check expected seen p = false := by simp [check,diff]

theorem uncovered_transfer {expected seen p k a} (power : CanHold (p k) a)
    (guest : a ∉ (p k).trusted) :
    check expected seen p = false := by
  cases h : check expected seen p with
  | false => rfl
  | true =>
    have ok := (Bool.and_eq_true_iff.mp h).2
    exact (guest ((Topology.exact p).mp ok k a power)).elim

/-- Composition at the raw packet boundary. The first conjunct rules out
direct power even for time-varying clients and deputies. The second applies
to every accepted plan, independently of the client's implementation. -/
theorem mounted {α : Type} {m : Dynamics α} {p expected seen}
    (inventory : check expected seen p = true) (cover : Covers m p) :
    (∀ k n a, m.client n a → ¬Holds m k n a) ∧
    ∀ x ans, Mount.compute x = some ans →
      ∃ s t, replay x.setup x.tape = some s ∧ x.actual = snapshot x.setup s ∧
        replay x.setup (x.tape ++ ans.frames) = some t ∧ ans.objects = snapshot x.setup t ∧
        count t.gate.items ≤ 100 ∧
        (∀ k, t.gate.items.files k ≠ s.gate.items.files k →
          (ans.frames.filterMap Workspace.target).count k = 1 ∧ Names.reserved k = false ∧
          ⟨x.port+1,k,s.gate.items.files k⟩ ∈ s.gate.items.disclosed ∧
          (t.gate.items.files k).version = (s.gate.items.files k).version + 1) := by
  refine ⟨arbitrary_clients cover (Bool.and_eq_true_iff.mp inventory).2,?_⟩
  intro x ans ok
  obtain ⟨s,t,path,actual,after,obs,_,budget,_,_,effects⟩ := Mount.client_authority ok
  exact ⟨s,t,path,actual,after,obs,budget,effects⟩

end AgentGuard.L1.Runtime.Attestation
