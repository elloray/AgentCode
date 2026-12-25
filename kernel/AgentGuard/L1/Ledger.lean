import AgentGuard.L1.Driver

/-!
The accounting identity connects the operation log (including dispatches
without a reply) to the event history used by the policy. Equality is on the
*entire* Ticket, so neither the principal, channel, original request binding,
fresh call, nor the serial may be changed between the two histories.
-/
namespace AgentGuard.L1.Ledger
open AgentGuard.Protocol Monitor Driver
set_option maxHeartbeats 1500000

def sent : Op → Option Ticket
  | .dispatch t now => some (t.fresh now)
  | _ => none

def saved : Op → Option Record
  | .receipt t r | .reconcile t r => some (.result t r)
  | .fact e => some (.fact e)
  | _ => none

def result : Record → Option Ticket
  | .result t _ => some t
  | .fact _ => none

def unconfirmed : Phase → List Ticket
  | .sent t | .unknown t => [t]
  | _ => []

structure Balance (j : Journal) (s : State) : Prop where
  records : s.journal = j.filterMap saved
  correspondence : j.filterMap sent = unconfirmed s.phase ++ s.journal.filterMap result

theorem balance_step {rs j s s' op} (old : Balance j s) (step : advance rs s op = some s') :
    Balance (op :: j) s' := by
  have sent_eq := old.correspondence
  cases ph : s.phase <;> cases op <;> simp [advance,ph] at step
  all_goals
    simp [ph,unconfirmed] at sent_eq
    try obtain ⟨_,rfl⟩ := step
    try subst s'
    try subst_vars
    constructor <;> simp_all [List.filterMap_cons,append,sent,saved,result,unconfirmed,old.records]

theorem balance {rs j s} (ok : recover rs j = some s) : Balance j s := by
  induction j generalizing s with
  | nil =>
    simp [recover] at ok
    subst s
    exact ⟨rfl,rfl⟩
  | cons op rest ih =>
    rw [recover, Option.bind_eq_some_iff] at ok
    obtain ⟨_,path,step⟩ := ok
    exact balance_step (ih path) step

/-- Pairwise order excludes duplicate dispatches even for nonadjacent operations. -/
theorem ordered {rs j s} (ok : recover rs j = some s) :
    (j.filterMap sent).Pairwise (fun a b => b.id < a.id) := by
  induction j generalizing s with
  | nil => exact .nil
  | cons op rest ih =>
    obtain ⟨_,path,_⟩ := suffix_valid [op] rest ok
    have tail := ih path
    cases op <;> simp only [List.filterMap_cons,sent,List.pairwise_cons] <;> try exact tail
    case dispatch u q =>
      refine ⟨?_,tail⟩
      intro x member
      obtain ⟨other,inside,same⟩ := List.mem_filterMap.mp member
      obtain ⟨middle,older,rfl⟩ := List.append_of_mem inside
      cases other <;> simp [sent] at same
      case dispatch t p =>
        subst x
        exact unique_dispatch [] middle older t u p q ok

/-- In a closed session there is exactly one matching result per dispatch
in the same order. No cancellation, fact or rebuild can invent a receipt. -/
theorem settled {rs j s now} (ok : recover rs j = some s) (stop : s.phase = .stopped now) :
    j.filterMap sent = s.journal.filterMap result ∧
    (s.journal.filterMap result).Pairwise (fun a b => b.id < a.id) := by
  have eq := (balance ok).correspondence
  simp [stop,unconfirmed] at eq
  exact ⟨eq,eq ▸ ordered ok⟩

/-- Agent actions and trusted facts have disjoint origins. Every result
timestamp is at least the dispatch time, which is at least the previous
record timestamp. The same lower bound applies before the next receipt. -/
def origin : Record → Prop
  | .fact e => e.call.tool.startsWith "$host:" = true
  | .result t _ => userCall t.req.call = true

def Timeline : List Record → Prop
  | [] => True
  | e :: older =>
    origin e ∧ (older.head?.map fun r => r.event.ts).getD 0 ≤ e.event.call.ts ∧
      e.event.call.ts ≤ e.event.ts ∧ Timeline older

def After (last : Nat) : Phase → Prop
  | .held t | .sent t | .unknown t => last ≤ t.req.call.ts
  | .stopped now => last ≤ now
  | .free => True

theorem chronological {rs s} (ok : Reach rs s) : Timeline s.journal ∧ After s.latest s.phase := by
  induction ok with
  | start => exact ⟨True.intro,True.intro⟩
  | @tick a b op run step ih =>
    obtain ⟨past,clock⟩ := ih
    have live := (invariant run).live
    cases ph : a.phase <;> rw [ph] at clock live <;> cases op <;>
      simp only [advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at step
    all_goals try contradiction
    all_goals try
      subst b
      exact ⟨past,clock⟩
    all_goals obtain ⟨pass, rfl⟩ := step
    case free.reserve => exact ⟨past,pass.2.1⟩
    case free.fact => exact ⟨⟨pass.1,pass.2.1,pass.2.2,past⟩,True.intro⟩
    case free.stop => exact ⟨past,pass.1⟩
    case held.dispatch =>
      rcases pass with ⟨rfl,time,_⟩
      exact ⟨past,Nat.le_trans clock time⟩
    case held.release => exact ⟨past,True.intro⟩
    case sent.ambiguous =>
      subst_vars
      exact ⟨past,clock⟩
    case sent.receipt | unknown.reconcile =>
      rcases pass with ⟨rfl,time⟩
      exact ⟨⟨live.2.1,clock,time,past⟩,True.intro⟩

end AgentGuard.L1.Ledger
