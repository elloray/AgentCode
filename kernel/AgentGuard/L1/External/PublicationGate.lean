import AgentGuard.L1.External.Approval
import AgentGuard.L1.External.Protocol

/-! Binding of the receiver's current selection, the operator's separately
reserved proposal, and the destination measurement. The receiver gets
the clock and old ref at the issue point. Git itself does not read a clock.
-/
namespace AgentGuard.L1.Runtime.External.PublicationGate
open AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.Owner.Machine

structure Request where
  domain : String
  generation : Nat
  position : Nat
  selected : Image
  current : Gate.Page
  repository : String
  operator : String
  actual : String
  now : Nat
  observed : Publication.Candidate
  approved : Publication.Candidate
  raw : String
  ticketDomain : String
  ticketGeneration : Nat
  ticketPosition : Nat
  ticketHead : String

def parse (raw : String) : Option Request := do
  let fields ← (← (Text.parse raw).toOption).getArr?.toOption
  let [.str "publish-1",.str d,g,n,.str pin,.str page,.str repo,.str op,.str actual,t,
       measured,approval] := fields.toList | none
  let [.str reg,v,i,.str head,.str literal] := (← approval.getArr?.toOption).toList | none
  let q ← (Gate.parsePage page).toOption
  let a ← ((Text.parse literal).bind Publication.parseCandidate).toOption
  return ⟨d,← g.getNat?.toOption,← n.getNat?.toOption,⟨pin,page⟩,q,repo,op,actual,
    ← t.getNat?.toOption,← (Publication.parseCandidate measured).toOption,a,literal,
    reg,← v.getNat?.toOption,← i.getNat?.toOption,head⟩

def release (q : Request) : Chain.Release :=
  ⟨q.current.history,q.approved,q.observed,false,q.now⟩

def binding (q : Request) : Prop :=
  load q.selected = some q.current ∧ q.domain = q.current.history.scope.setup.epoch ∧
  q.position = q.current.history.entries.length ∧ q.generation < 2^64 ∧
  q.ticketDomain = q.domain ∧ q.ticketGeneration = q.generation ∧
  q.ticketPosition = q.position ∧ q.ticketHead = q.selected.pin ∧
  q.approved.head = q.selected.pin ∧ q.approved.repository = q.repository ∧
  q.approved.operator = q.operator ∧ q.approved.old = q.actual

instance (q) : Decidable (binding q) := by unfold binding; infer_instance

def approved (q : Request) : Bool :=
  decide (binding q ∧ Owner.Wire.publication (release q) q.raw = some (.publish q.raw))

def issue (raw : String) : Bool := (parse raw).any approved

theorem issued {raw} (ok : issue raw = true) :
    ∃ q, parse raw = some q ∧ binding q ∧
    q.approved = q.observed ∧ q.approved.ref = "refs/heads/main" ∧
    q.approved.issued ≤ q.now ∧ q.now < q.approved.expiry ∧
    q.current.history.stopped = true ∧ q.approved.objects = q.current.history.objects ∧
    (∃ r, q.current.history.passed = some r ∧ r.status = 0 ∧
        r.indices = List.range q.current.history.scope.cases ∧ r.indices ≠ []) ∧
    Settlement.step (Settlement.State.claimed (release q) q.raw)
      (.update q.actual q.now) = (.consumed,some q.approved.commitId) := by
  unfold issue at ok
  cases h : parse raw with
  | none => simp [h] at ok
  | some q =>
    have yes : approved q = true := by simpa [h] using ok
    obtain ⟨bound,auth⟩ := of_decide_eq_true yes
    obtain ⟨_,permit,eq,_,ref,_,endTime⟩ := Owner.Wire.local_only auth
    obtain ⟨_,stopped,r,_,_,_,s,_,pass,eligible,_,_,_,_,_,_,obj,actual,all,nonempty,status⟩ :=
      Chain.publication_provenance permit
    have start := (Publication.exact_candidate eligible).2.2.2.2.2.2.2.1
    have current : q.actual = q.approved.old := bound.2.2.2.2.2.2.2.2.2.2.2.symm
    have valid : q.now < q.approved.expiry := endTime
    refine ⟨q,rfl,bound,eq,ref,start,valid,stopped,actual.symm.trans obj,
      ⟨r,pass,status,all,nonempty⟩,?_⟩
    simp [Settlement.step,release,Publication.cas,current,valid]

theorem stale_domain {q} (changed : q.ticketDomain ≠ q.domain ∨
    q.ticketGeneration ≠ q.generation ∨ q.ticketPosition ≠ q.position ∨
    q.ticketHead ≠ q.selected.pin) : approved q = false := by
  apply Bool.eq_false_iff.mpr
  intro ok
  obtain ⟨⟨_,_,_,_,a,b,c,d,_⟩,_⟩ := of_decide_eq_true ok
  rcases changed with bad|bad|bad|bad <;> contradiction

end AgentGuard.L1.Runtime.External.PublicationGate
