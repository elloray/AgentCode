import AgentGuard.L1.Mediation.Deployment

/-!
Second, separate L1 model. One authority controls four typed object
operations. Each successful dispatch, concrete effect and receipt form a
single atomic transaction. This is a specification of a closed gateway,
not an assertion that arbitrary remote systems can implement atomic RPC.

A web effect is a message at a canonical typed destination. A Git effect
publishes the current work object to a named branch in a separate sink.
There is no physical DNS, socket, shell, actual secret or network traffic.
-/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway

inductive Command where
  | read (key : Key)
  | edit (key : Key) (version : Nat) (text : String)
  | send (destination body : String)
  | push (branch : String) (force : Bool)
  deriving Repr, DecidableEq

/-- Only the operator inlet supplies authorizations. Agent commands
cannot take an issuer flag or propose a positive test result. -/
inductive Input where
  | client (id : Subject) (cmd : Command)
  | operator (branch : String)
  | test
  | stop
  deriving Repr, DecidableEq

structure Exposure where
  client : Subject
  object : Key
  value : Cell
  deriving Repr, DecidableEq

structure Packet where
  destination : String
  body : String
  deriving Repr, DecidableEq

structure Publication where
  branch : String
  force : Bool
  content : Cell
  deriving Repr, DecidableEq

/-- A host-owned, nonempty test suite of exact UTF-8 comparisons.
No program supplied by a client is executed as a test. -/
structure Check where
  key : Key
  expected : String
  deriving DecidableEq, Repr

structure Volume where
  atKey : Disk
  checks : List Check
  artifact : Key

instance : CoeFun Volume (fun _ => Disk) := ⟨Volume.atKey⟩

def updateVolume (v : Volume) (k : Key) (x : String) : Volume :=
  {v with atKey := put v.atKey k x}

def passed (v : Volume) : Prop :=
  v.checks ≠ [] ∧ ∀ c ∈ v.checks, (v c.key).data = c.expected

instance (v : Volume) : Decidable (passed v) := by
  unfold passed
  infer_instance

structure Assets where
  files : Volume
  seen : Subject → Key → Option Cell
  disclosed : List Exposure := []
  edits : Nat := 0
  packets : List Packet := []
  pushes : List Publication := []
  approvals : List String := []

def empty (b : Volume) : Assets := {files := b, seen := fun _ _ => none}

def inputOK (s : Assets) : Input → Bool
  | .client p (.edit o v _) =>
    decide (s.seen p o = some (s.files o) ∧ (s.files o).version = v)
  | .test => decide (passed s.files)
  | _ => true

/-- Actual effects, specified independently of the policy predicates. -/
def applyIO (s : Assets) : Input → Assets
  | .client p (.read o) =>
    {s with disclosed := ⟨p,o,s.files o⟩ :: s.disclosed
            seen := fun q k => if q = p ∧ k = o then some (s.files k) else s.seen q k}
  | .client _ (.edit o _ x) =>
    {s with files := updateVolume s.files o x, edits := s.edits + 1
            seen := fun p k => if k = o then none else s.seen p k}
  | .client _ (.send to body) => {s with packets := ⟨to,body⟩ :: s.packets}
  | .client _ (.push name force) =>
    {s with pushes := ⟨name,force,s.files s.files.artifact⟩ :: s.pushes}
  | .operator b => {s with approvals := b :: s.approvals}
  | .test | .stop => s

def describe (ts : Nat) : Input → Call
  | .client p (.read o) => (request ⟨p,o,.read⟩ ts).call
  | .client p (.edit o v x) => (request ⟨p,o,.write v x⟩ ts).call
  | .client p (.send site body) =>
    ⟨"WebFetch",[("host",.str site),("body",.str body),("actor",.num p)],ts⟩
  | .client p (.push branch forced) =>
    ⟨"git_push",[("branch",.str branch),("force",.bool forced),("actor",.num p)],ts⟩
  | .operator branch => ⟨"$host:approve",[("branch",.str branch)],ts⟩
  | .test => ⟨"$host:test_pass",[],ts⟩
  | .stop => stopCall ts

def success (ts : Nat) (a : Input) : Event := ⟨describe ts a,true,[],ts⟩

def issue (p : Subject) (cmd : Command) (ts : Nat) : Request :=
  ⟨toString p,"gateway","typed",describe ts (.client p cmd)⟩

def transact (m : State) (p : Subject) (c : Command) (ts : Nat) : Option State := do
  let r := issue p c ts
  let t : Ticket := ⟨m.serial+1,r⟩
  let h ← advance Project.workspace m (.reserve r)
  let d ← advance Project.workspace h (.dispatch t ts)
  advance Project.workspace d (.receipt t ⟨true,[],ts⟩)

def move (m : State) (ts : Nat) : Input → Option State
  | .client p c => transact m p c ts
  | .operator b => advance Project.workspace m (.fact (success ts (.operator b)))
  | .test => advance Project.workspace m (.fact (success ts .test))
  | .stop => advance Project.workspace m (.stop ts)

structure Box where
  items : Assets
  monitor : State

def start (b : Volume) : Box := ⟨empty b,initial Project.workspace⟩

def commit (s : Box) (a : Input) (ts : Nat) : Option Box :=
  if inputOK s.items a then (move s.monitor ts a).map fun m => ⟨applyIO s.items a,m⟩
  else none

inductive Possible (b : Volume) : Box → Prop where
  | start : Possible b (Gateway.start b)
  | next {s t a ts} : Possible b s → commit s a ts = some t → Possible b t

def attempt (s : Box) (a : Input) (ts : Nat) : Box := (commit s a ts).getD s

theorem attempted {b s} (r : Possible b s) (a ts) : Possible b (attempt s a ts) := by
  cases eq : commit s a ts with
  | none => simpa [attempt,eq] using r
  | some t => simpa [attempt,eq] using Possible.next r eq

theorem committed {s a ts t} (ok : commit s a ts = some t) :
    inputOK s.items a = true ∧ move s.monitor ts a = some t.monitor ∧
    t.items = applyIO s.items a := by
  simp only [commit,Option.ite_none_right_eq_some,Option.map_eq_some_iff] at ok
  obtain ⟨enabled,m,go,rfl⟩ := ok
  exact ⟨enabled,go,rfl⟩

end Gateway

namespace Gateway
def history (m : State) := events m.journal

def extend (h : List Event) (ts : Nat) (a : Input) : List Event :=
  match a with
  | .stop => h
  | _ => success ts a :: h

theorem retimed (p c ts n) : Ticket.fresh ⟨n,issue p c ts⟩ ts = ⟨n,issue p c ts⟩ := by
  cases c <;> rfl

theorem client_ok {m p c ts u} (live : Reach Project.workspace m)
    (ok : transact m p c ts = some u) :
    Reach Project.workspace u ∧ history u = success ts (.client p c) :: history m ∧
    Project.Intent.Permitted (history m) (describe ts (.client p c)) := by
  simp only [transact,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨r,hold,v,sent,answer⟩ := ok
  have reached := Reach.tick _ live hold
  have proof := ProjectProof.nine_at_dispatch reached sent
  have next := Reach.tick _ reached sent
  have final := Reach.tick _ next answer
  have same : r.journal = m.journal := by
    cases ph : m.phase <;>
      simp only [advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at hold
    all_goals try contradiction
    exact hold.2 ▸ rfl
  obtain ⟨_,_,_,_,_,phase⟩ := dispatch_evidence reached sent
  rw [retimed] at phase proof
  refine ⟨final,?_,?_⟩
  · rw [phase] at answer
    simp only [advance,Option.ite_none_right_eq_some,Option.some.injEq] at answer
    rw [← answer.2]
    simp only [history,append,same]
    rfl
  · rw [same] at proof
    exact proof

theorem transition {m a ts u} (live : Reach Project.workspace m) (ok : move m ts a = some u) :
    Reach Project.workspace u ∧ history u = extend (history m) ts a ∧
      Project.Intent.Permitted (history m) (describe ts a) := by
  cases a with
  | client => exact client_ok live ok
  | test | operator =>
    refine ⟨Reach.tick _ live ok,?_,ProjectProof.host_permitted _ _ ?_⟩
    case refine_2 => simp only [describe]; decide +kernel
    cases phase : m.phase <;>
      simp only [move,advance,phase,Option.ite_none_right_eq_some,Option.some.injEq] at ok
    all_goals try contradiction
    all_goals rw [← ok.2]; rfl
  | stop =>
    have new := Reach.tick _ live ok
    cases phase : m.phase <;>
      simp only [move,advance,phase,Option.ite_none_right_eq_some,Option.some.injEq] at ok
    all_goals try contradiction
    obtain ⟨_,rfl⟩ := ok
    have stop := stopped_allowed (now := ts) new rfl
    exact ⟨new,rfl,(Project.workspace_iff ..).mp stop⟩

theorem reachable {b s} (r : Possible b s) : Reach Project.workspace s.monitor := by
  induction r with
  | start => exact .start
  | next _ ok ih => exact (transition ih (committed ok).2.1).1

theorem permitted {b s t a ts} (r : Possible b s) (ok : commit s a ts = some t) :
    Project.Intent.Permitted (history s.monitor) (describe ts a) :=
  (transition (reachable r) (committed ok).2.1).2.2

end Gateway

end Mediation
