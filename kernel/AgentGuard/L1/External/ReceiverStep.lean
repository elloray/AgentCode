import AgentGuard.L1.External.Program
import AgentGuard.L1.External.PublicationGate

/-!
One independently authenticated review slot. The controller supplies an
immutable ticket and a live receiver measurement. The last clock read and
Git's comparison of the actual old ref occur after consuming the slot.
-/
namespace AgentGuard.L1.Runtime.External.ReceiverStep
open AgentGuard.L1.Runtime.Owner
open AgentGuard.L1.Runtime.External.PublicationGate

structure Ticket where
  domain : String
  generation : Nat
  position : Nat
  head : String
  candidate : String
  deriving DecidableEq

def ticket (q : PublicationGate.Request) : Ticket :=
  ⟨q.ticketDomain,q.ticketGeneration,q.ticketPosition,q.ticketHead,q.raw⟩

def exactVote (frame : String) : Option String :=
  if PublicationGate.issue frame then some frame else none

def answer (frame : String) : String :=
  if PublicationGate.issue frame then "A " ++ frame else "deny"

theorem exact_answer {frame raw} (vote : answer frame = "A " ++ raw) :
    frame = raw ∧ exactVote raw = some raw := by
  unfold answer at vote
  split at vote
  · rename_i ok
    have eq : frame = raw := by simpa using vote
    subst raw
    exact ⟨rfl,by simp [exactVote,ok]⟩
  · have eq := congrArg (fun s => s.toList.head?) vote
    simp at eq

def admitPair (frame : String) (a b : Option String) : Bool :=
  decide (a = some frame ∧ b = some frame)

theorem one_lane {frame a b}
    (correct : a = exactVote frame ∨ b = exactVote frame)
    (both : admitPair frame a b = true) : PublicationGate.issue frame = true := by
  obtain ⟨rfl,rfl⟩ := of_decide_eq_true both
  by_cases ok : PublicationGate.issue frame = true
  · exact ok
  · simp [exactVote,ok] at correct

def reserve (signed : Option Ticket) (q : PublicationGate.Request) : Settlement.State :=
  if signed = some (ticket q) then
    (Settlement.step .fresh (.reserve (PublicationGate.release q) q.raw)).1
  else .fresh

def send (signed : Option Ticket) (q : PublicationGate.Request) (actual : String) (atIssue : Nat) :=
  Settlement.step (reserve signed q) (.update actual atIssue)

theorem separate (q head time) : send none q head time = (.fresh,none) := by
  simp [send,reserve,Settlement.step]

theorem stale_approval {signed q} (stale : signed ≠ some (ticket q)) (head time) :
    send signed q head time = (.fresh,none) := by
  simp [send,reserve,stale,Settlement.step]

theorem refines {q : PublicationGate.Request} (ok : approved q = true) (head time) :
    send (some (ticket q)) q head time =
    (.consumed, if q.now ≤ time ∧ time < q.approved.expiry ∧ head = q.approved.old
                then some q.approved.commitId else none) := by
  obtain ⟨_,checked⟩ := of_decide_eq_true ok
  have state : reserve (some (ticket q)) q = .claimed (PublicationGate.release q) q.raw := by
    simp [reserve,Settlement.step,checked]
  rw [send,state]
  by_cases t : q.now ≤ time <;> by_cases endTime : time < q.approved.expiry <;>
    simp [Settlement.step,PublicationGate.release,Publication.cas,t,endTime]
  by_cases same : head = q.approved.old <;> simp [same]

theorem consumed {q : PublicationGate.Request} (ok : approved q = true) (head time rest) :
    Settlement.trace (send (some (ticket q)) q head time).1 rest = [] := by
  rw [refines ok]
  exact Settlement.dead _

theorem issued {frame a b signed q head time id path}
    (prefixOf : path <+: Program.publish)
    (claim : Program.Op.issue ∈ path)
    (correct : a = exactVote frame ∨ b = exactVote frame)
    (both : admitPair frame a b = true)
    (seen : PublicationGate.parse frame = some q)
    (emitted : (send signed q head time).2 = some id) :
    signed = some (ticket q) ∧ binding q ∧
    q.approved = q.observed ∧ q.approved.ref = "refs/heads/main" ∧
    head = q.approved.old ∧ id = q.approved.commitId ∧ q.approved.issued ≤ q.now ∧
    q.now ≤ time ∧ time < q.approved.expiry ∧
    q.current.history.stopped = true ∧ q.approved.objects = q.current.history.objects ∧
    (∃ r, q.current.history.passed = some r ∧ r.status = 0 ∧
        r.indices = List.range q.current.history.scope.cases ∧ r.indices ≠ []) ∧
    (∃ rest, path = .authorize :: .consume :: .issue :: rest) ∧
    (∀ later, Settlement.trace (send signed q head time).1 later = []) := by
  have yes := one_lane correct both
  have good : approved q = true := by simpa [PublicationGate.issue,seen] using yes
  by_cases sign : signed = some (ticket q)
  · subst signed
    rw [refines good] at emitted
    obtain ⟨req,parsed,bound,matchDest,ref,first,_,closed,files,tests,_⟩ := PublicationGate.issued yes
    cases Option.some.inj (parsed.symm.trans seen)
    split at emitted
    · rename_i can
      obtain ⟨t,expires,actual⟩ := can
      exact ⟨rfl,bound,matchDest,ref,actual,(Option.some.inj emitted).symm,first,t,expires,closed,
        files,tests,(Program.consume_before_issue prefixOf).2.1 claim,consumed good _ _⟩
    · contradiction
  · rw [stale_approval sign] at emitted
    contradiction

end AgentGuard.L1.Runtime.External.ReceiverStep
