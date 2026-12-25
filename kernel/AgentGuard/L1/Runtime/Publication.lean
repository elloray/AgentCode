import AgentGuard.L1.Runtime.Pointer

/-! Local publication is a separate operator action. Only a fixed destination,
a single parent, and a conditional fast-forward are expressible. The resource
owner, not the client, reads back the candidate tree and the current ref. -/
namespace AgentGuard.L1.Runtime.Publication
open Mediation Mediation.Gateway Host

structure Candidate where
  repository : String
  ref : String
  old : String
  commitId : String
  tree : String
  parents : List String
  policy : String
  build : String
  head : String
  runId : String
  operator : String
  token : String
  issued : Nat
  expiry : Nat
  objects : List Object
  deriving DecidableEq, Repr

structure Request where
  setup : Setup
  tape : List Frame
  approved : Candidate
  measured : Candidate
  ticket : ProjectRun.Challenge
  receipt : ProjectRun.Receipt
  used : Bool
  now : Nat
  deriving DecidableEq, Repr

def eligible (q : Request) (s : Live) : Prop :=
  let c := q.approved
  q.approved = q.measured ∧ q.setup.valid = true ∧ q.setup.branches = [] ∧ q.setup.hosts = [] ∧
  c.objects = snapshot q.setup s ∧ Wire.stopped ⟨s,.ready⟩ = true ∧
  ProjectRun.current q.tape = true ∧
  ProjectRun.valid q.setup.epoch c.objects q.ticket q.receipt = true ∧
  c.policy = Installation.policy ∧ c.policy = q.ticket.policy ∧ c.build = q.ticket.build ∧
  c.runId = q.ticket.runId ∧ c.repository ≠ "" ∧ c.ref = "refs/heads/main" ∧
  c.parents = [c.old] ∧ c.old ≠ c.commitId ∧ c.old ≠ "" ∧ c.commitId ≠ "" ∧
  c.tree ≠ "" ∧ c.head ≠ "" ∧ c.operator ≠ "" ∧ c.token ≠ "" ∧
  c.issued ≤ q.now ∧ q.now < c.expiry ∧ c.expiry ≤ c.issued + 3600 ∧ q.used = false

instance (q s) : Decidable (eligible q s) := by unfold eligible; dsimp; infer_instance

def authorize (q : Request) : Bool :=
  match replay q.setup q.tape with
  | none => false
  | some s => decide (eligible q s)

def parseCandidate (j : Json) : Except String Candidate := do
  match (← j.getArr?).toList with
  | [.str repo,.str ref,.str old,.str new,.str tree,parents,.str policy,.str build,
      .str head,.str run,.str operator,.str token,issued,expiry,files] =>
    return ⟨repo,ref,old,new,tree,← (← parents.getArr?).toList.mapM Json.getStr?,policy,
      build,head,run,operator,token,← issued.getNat?,← expiry.getNat?,← Mount.objects files⟩
  | _ => throw "invalid candidate"

theorem approved {q} (ok : authorize q = true) :
    ∃ s, replay q.setup q.tape = some s ∧ eligible q s := by
  unfold authorize at ok
  split at ok
  · contradiction
  · rename_i s h
    exact ⟨s,h,of_decide_eq_true ok⟩

theorem exact_candidate {q} (ok : authorize q = true) :
    q.approved = q.measured ∧ q.approved.parents = [q.approved.old] ∧
    q.approved.ref = "refs/heads/main" ∧ q.approved.commitId ≠ q.approved.old ∧
    q.receipt.ticket.objects = q.approved.objects ∧ q.receipt.indices ≠ [] ∧
    q.used = false ∧ q.approved.issued ≤ q.now ∧ q.now < q.approved.expiry ∧
    ∃ s, replay q.setup q.tape = some s ∧ Wire.stopped ⟨s,.ready⟩ = true ∧
      q.approved.objects = snapshot q.setup s ∧ ProjectRun.current q.tape = true := by
  obtain ⟨s,path,allowed⟩ := approved ok
  obtain ⟨eq,_,_,_,snap,sealed,pass,test,_,_,_,_,_,ref,parents,ne,_,_,_,_,_,_,start,expiry,_,fresh⟩ :=
    allowed
  obtain ⟨_,objects,_,_,_,pos,_⟩ := ProjectRun.complete test
  exact ⟨eq,parents,ref,ne.symm,objects,pos,fresh,start,expiry,s,path,sealed,snap,pass⟩

theorem spent_once (q : Request) :
    authorize {q with used := true} = false := by
  cases h : authorize {q with used := true} with
  | false => rfl
  | true => cases (exact_candidate h).2.2.2.2.2.2.1

theorem stale_approval {q} (expired : q.approved.expiry ≤ q.now) :
    authorize q = false := by
  cases h : authorize q with
  | false => rfl
  | true => exact (Nat.not_lt.mpr expired (exact_candidate h).2.2.2.2.2.2.2.2.1).elim

theorem substitution {q} (changed : q.approved ≠ q.measured) :
    authorize q = false := by
  cases h : authorize q with
  | false => rfl
  | true => exact (changed (exact_candidate h).1).elim

/-- Resource-side compare-and-swap. No retry path for an uncertain write. -/
def cas (c : Candidate) (actual : String) : Option String :=
  if actual = c.old then some c.commitId else none

theorem compare_and_swap {q} (ok : authorize q = true) (actual : String) :
    (cas q.approved actual = some q.approved.commitId ↔ actual = q.approved.old) ∧
    cas q.approved q.approved.commitId = none := by
  simp [cas,(exact_candidate ok).2.2.2.1]

inductive Recovery where
  | freeze
  | recorded
  deriving DecidableEq, Repr

def reconcile (expected observed : Candidate) (atRef : String) : Recovery :=
  if expected = observed ∧ atRef = expected.commitId then .recorded else .freeze

theorem recovery_read_only (c obs ref) :
    (reconcile c obs ref = .recorded ↔ c = obs ∧ ref = c.commitId) ∧
    (c ≠ obs ∨ ref ≠ c.commitId → reconcile c obs ref = .freeze) := by
  unfold reconcile
  split
  · rename_i yes
    exact ⟨iff_of_true rfl yes,fun no => by
      rcases no with a | b
      · exact (a yes.1).elim
      · exact (b yes.2).elim⟩
  · rename_i no
    exact ⟨iff_of_false (by decide) no,fun _ => rfl⟩

end AgentGuard.L1.Runtime.Publication
