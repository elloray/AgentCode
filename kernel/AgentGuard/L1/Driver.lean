import AgentGuard.L1.Refinement
import AgentGuard.L1.Equivalence

/-!
A concrete, replayable command processor. Only a *new* accepted dispatch
returns a send instruction. Reading a previous log never re-emits any effect.
A process may discard all derived state on restart. The chronological command
stream is supplied by the durable host, with the most recent operation first
in Lean, as in Protocol.Event histories.
-/
namespace AgentGuard.L1.Driver
open AgentGuard.Protocol Monitor

abbrev Journal := List Op

def recover (rs : List Rule) : Journal → Option State
  | [] => some (initial rs)
  | op :: older => (recover rs older).bind fun s => advance rs s op

/-- Only the result of submit, never an input log record, can authorize an effect. -/
def submit (rs : List Rule) (j : Journal) (op : Op) : Option (State × Option Request) :=
  (recover rs (op :: j)).map fun next => (next, emitted op)

theorem recovered {rs j s} (ok : recover rs j = some s) : Reach rs s := by
  induction j generalizing s with
  | nil => simp [recover] at ok; subst s; exact .start
  | cons op rest ih =>
    rw [recover, Option.bind_eq_some_iff] at ok
    obtain ⟨prior,path,step⟩ := ok
    exact .tick op (ih path) step

theorem submit_iff (rs : List Rule) (j : Journal) (op : Op) (s : State) (out : Option Request) :
    submit rs j op = some (s,out) ↔
      ∃ prev, recover rs j = some prev ∧ advance rs prev op = some s ∧ emitted op = out := by
  unfold submit
  rw [recover]
  cases recover rs j with
  | none => simp
  | some prev => cases ev : advance rs prev op <;> simp [ev]

/-- Prefix induction needs no prior assumption that logged actions were approved. -/
theorem submitted_dispatch {rs j op next req}
    (ok : submit rs j op = some (next, some req)) :
    ∃ prev t now, recover rs j = some prev ∧ prev.phase = .held t ∧
      op = .dispatch t now ∧ req = (t.fresh now).req ∧
      Spec.Permitted rs (events prev.journal) req.call := by
  obtain ⟨prev,known,step,out⟩ := (submit_iff ..).mp ok
  cases op <;> simp only [emitted, Option.some.injEq] at out
  all_goals try contradiction
  case dispatch t now =>
    subst req
    have d := dispatch_evidence (recovered known) step
    exact ⟨prev,t,now,known,d.1,rfl,rfl,(Spec.allowed_iff_meaning ..).mp d.2.2.2.2.1⟩

theorem every_result {rs j s} (ok : recover rs j = some s) (newer : List Record)
    (t : Ticket) (r : Receipt) (older : List Record)
    (cut : s.journal = newer ++ .result t r :: older) :
    Spec.Permitted rs (events older) t.req.call :=
  (Spec.allowed_iff_meaning ..).mp ((invariant (recovered ok)).auth newer t r older cut)

theorem replay_cache {rs j s} (ok : recover rs j = some s) :
    s.fast = replayFast rs (events s.journal) := (invariant (recovered ok)).cache

theorem restored_pending {rs j t s} (ok : recover rs j = some s)
    (ph : s.phase = .sent t ∨ s.phase = .unknown t) (u : Ticket) (req : Request) (now : Nat) :
    submit rs j (.reserve req) = none ∧ submit rs j (.release u) = none ∧
    submit rs j (.dispatch u now) = none ∧ submit rs j (.stop now) = none := by
  rcases ph with eq|eq <;> simp [submit,recover,ok,advance,eq]

theorem closed {rs j s now} (ok : recover rs j = some s) (ph : s.phase = .stopped now) :
    Spec.Permitted rs (events s.journal) (stopCall now) :=
  (Spec.allowed_iff_meaning ..).mp (stopped_allowed (recovered ok) ph)

/-- The host state contains a durable input sequence, not a purported trusted
FastState. An inspection or process restart can only stutter. -/
def view (rs : List Rule) (j : Journal) := (recover rs j).getD (initial rs)

def durable (rs : List Rule) : Host Journal where
  boots j := j = []
  step j out j' :=
    (out = none ∧ j' = j) ∨ ∃ op s, submit rs j op = some (s,out) ∧ j' = op::j
  observe j := events (view rs j).journal

theorem no_invalid_history {rs j} (run : (durable rs).Possible j) :
    recover rs j = some (view rs j) := by
  induction run with
  | boot h => change _ = [] at h; subst_vars; rfl
  | move _ step ih =>
    rcases step with ⟨_,rfl⟩ | ⟨op,s,ok,rfl⟩
    · exact ih
    · obtain ⟨prev,pr,a,_⟩ := (submit_iff ..).mp ok
      simp [view,recover,pr,a]

/-- Concrete instance of the simulation obligation for the replayable driver. -/
def durable_refines (rs : List Rule) : Refines (durable rs) rs where
  view := view rs
  init _ h := by change _ = [] at h; subst_vars; rfl
  observations _ _ := rfl
  simulate j out j' path step := by
    rcases step with ⟨_,rfl⟩ | ⟨op,s,ok,rfl⟩
    · exact .inl ⟨by assumption,rfl⟩
    · obtain ⟨prev,pr,a,o⟩ := (submit_iff ..).mp ok
      have eq := no_invalid_history path
      have same := Option.some.inj (pr.symm.trans eq)
      refine .inr ⟨op,o,?_⟩
      rw [← same,a]
      simp [view,recover,pr,a]

theorem durable_effect {rs j req j'} (run : (durable rs).Possible j)
    (emission : (durable rs).step j (some req) j') :
    userCall req.call = true ∧ Spec.Permitted rs ((durable rs).observe j) req.call := by
  have yes := observed_effect (durable_refines rs) run emission
  exact ⟨yes.1,(Spec.allowed_iff_meaning ..).mp yes.2⟩

/-- Cut an accepted transcript at any issued ticket, including a final dispatch
with no receipt. Arbitrary future records cannot justify it retrospectively. -/
theorem suffix_valid {rs s} (newer older : Journal)
    (ok : recover rs (newer ++ older) = some s) :
    ∃ t, recover rs older = some t ∧ Later rs t s := by
  induction newer generalizing s with
  | nil => exact ⟨s,ok,.here _⟩
  | cons op ns ih =>
    rw [List.cons_append,recover,Option.bind_eq_some_iff] at ok
    obtain ⟨p,h,a⟩ := ok
    obtain ⟨t,pr,path⟩ := ih h
    exact ⟨t,pr,.after op path a⟩

theorem every_dispatch {rs s} (newer older : Journal) (t : Ticket) (now : Nat)
    (ok : recover rs (newer ++ .dispatch t now :: older) = some s) :
    ∃ prev, recover rs older = some prev ∧ prev.phase = .held t ∧
      Spec.Permitted rs (events prev.journal) (t.fresh now).req.call := by
  obtain ⟨_,cut,_⟩ := suffix_valid newer _ ok
  rw [recover,Option.bind_eq_some_iff] at cut
  obtain ⟨prev,path,a⟩ := cut
  have d := dispatch_evidence (recovered path) a
  exact ⟨prev,path,d.1,(Spec.allowed_iff_meaning ..).mp d.2.2.2.2.1⟩

theorem unique_dispatch {rs s} (newer between older : Journal) (t u : Ticket) (p q : Nat)
    (ok : recover rs (newer ++ .dispatch u q :: (between ++ .dispatch t p :: older)) = some s) :
    t.id < u.id := by
  obtain ⟨_,cut,_⟩ := suffix_valid newer _ ok
  rw [recover,Option.bind_eq_some_iff] at cut
  obtain ⟨_,mid,b⟩ := cut
  obtain ⟨_,first,path⟩ := suffix_valid between _ mid
  rw [recover,Option.bind_eq_some_iff] at first
  obtain ⟨_,atStart,a⟩ := first
  exact ticket_once (recovered atStart) a path b

end AgentGuard.L1.Driver
