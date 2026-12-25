import AgentGuard.Protocol

namespace AgentGuard.L1

/-!
Serial execution profile for one immutable policy epoch. A ticket is scoped to the epoch.
A caller can request a reserve, but only a successful dispatch transition is a send.
The adapter supplies authenticated host facts, a trusted clock, a canonical request and
truthful receipts. It must not act on any other transition. Restoration rebuilds only
the derived index from an authoritative journal and slot. It does not repair rollback.
-/
open AgentGuard.Protocol
namespace Monitor
set_option maxHeartbeats 1500000

structure Request where
  principal : String
  channel : String
  raw : String
  call : Call
  deriving DecidableEq, Repr

structure Ticket where
  id : Nat
  req : Request
  deriving DecidableEq, Repr

def Ticket.fresh (t : Ticket) (now : Nat) : Ticket :=
  { t with req := { t.req with call := { t.req.call with ts := now } } }

structure Receipt where
  ok : Bool
  out : Fields
  ts : Nat
  deriving DecidableEq, Repr

inductive Record where
  | fact (e : Event)
  | result (t : Ticket) (r : Receipt)
  deriving DecidableEq, Repr

def Record.event : Record → Event
  | .fact e => e
  | .result t r => {call := t.req.call, ok := r.ok, out := r.out, ts := r.ts}

def events (l : List Record) : List Event := l.map Record.event

inductive Phase where
  | free
  | held (t : Ticket)
  | sent (t : Ticket)
  | unknown (t : Ticket)
  | stopped (now : Nat)
  deriving DecidableEq, Repr

structure State where
  journal : List Record
  fast : FastState
  phase : Phase
  serial : Nat

def initial (rs : List Rule) : State := ⟨[],initFast rs,.free,0⟩
def stopCall (time : Nat) : Call := ⟨"$lifecycle:stop", [], time⟩
def State.latest (s : State) : Nat := (s.journal.head?.map fun r => r.event.ts).getD 0

inductive Op where
  | reserve (req : Request)
  | dispatch (ticket : Ticket) (now : Nat)
  | release (ticket : Ticket)
  | ambiguous (ticket : Ticket)
  | receipt (ticket : Ticket) (r : Receipt)
  | reconcile (ticket : Ticket) (r : Receipt)
  | fact (e : Event)
  | rebuild
  | stop (now : Nat)
  deriving DecidableEq, Repr

def userCall (c : Call) : Bool :=
  !c.tool.isEmpty && !c.tool.startsWith "$host:" && !c.tool.startsWith "$lifecycle:"

def append (rs : List Rule) (s : State) (r : Record) : State :=
  ⟨r::s.journal, stepFast rs s.fast r.event, .free, s.serial⟩

/-- None is a refusal. No denial changes the authoritative state or emits a send. -/
def advance (rs : List Rule) (s : State) (op : Op) : Option State :=
  match s.phase,op with
  | _, .rebuild => some {s with fast := replayFast rs (events s.journal)}
  | .free, .reserve req =>
    if userCall req.call ∧ s.latest ≤ req.call.ts ∧ checkFast rs s.fast req.call then
      some {s with serial := s.serial+1, phase := .held ⟨s.serial+1,req⟩}
    else none
  | .held a, .dispatch t now =>
    if t = a ∧ t.req.call.ts ≤ now ∧ checkFast rs s.fast (t.fresh now).req.call then
      some {s with phase := .sent (t.fresh now)}
    else none
  | .held a, .release t =>
    if t = a then some {s with phase := .free} else none
  | .sent a, .ambiguous t =>
    if t = a then some {s with phase := .unknown t} else none
  | .sent a, .receipt t r | .unknown a, .reconcile t r =>
    if t = a ∧ t.req.call.ts ≤ r.ts then some (append rs s (.result t r)) else none
  | .free, .fact e =>
    if e.call.tool.startsWith "$host:" ∧ s.latest ≤ e.call.ts ∧ e.call.ts ≤ e.ts
    then some (append rs s (.fact e)) else none
  | .free, .stop now =>
    if s.latest ≤ now ∧ checkFast rs s.fast (stopCall now) then
      some {s with phase := .stopped now}
    else none
  | _,_ => none

inductive Reach (rs : List Rule) : State → Prop where
  | start : Reach rs (initial rs)
  | tick {a b : State} (op : Op) : Reach rs a → advance rs a op = some b → Reach rs b

/-- Only agent requests are subject to the action policy. Host records affect the history.
The predicate examines every cut, not only the head or only the successfully returned calls. -/
def Authorized (rs : List Rule) (j : List Record) : Prop :=
  ∀ l t r h, j = l ++ .result t r :: h → allowed rs (events h) t.req.call = true

def Live (rs : List Rule) (j : List Record) (n : Nat) : Phase → Prop
  | .free => True
  | .held t | .sent t | .unknown t =>
    t.id = n ∧ userCall t.req.call = true ∧ allowed rs (events j) t.req.call = true
  | .stopped now => allowed rs (events j) (stopCall now) = true

structure Valid (rs : List Rule) (s : State) : Prop where
  cache : s.fast = replayFast rs (events s.journal)
  auth : Authorized rs s.journal
  live : Live rs s.journal s.serial s.phase

theorem fact_auth {rs j} (ev : Event) (old : Authorized rs j) :
    Authorized rs (.fact ev :: j) := by
  intro l t r h cut
  cases l with
  | nil => simp at cut
  | cons _ l => exact old l t r h (List.cons.inj cut).2

theorem result_auth {rs j t} (r : Receipt) (old : Authorized rs j)
    (yes : allowed rs (events j) t.req.call = true) :
    Authorized rs (.result t r :: j) := by
  intro l t' r' h cut
  cases l with
  | nil =>
    simp at cut
    obtain ⟨⟨rfl, rfl⟩, rfl⟩ := cut
    exact yes
  | cons _ l => exact old l t' r' h (List.cons.inj cut).2

theorem cache_equiv {rs s} (ok : Valid rs s) (c : Call) :
    checkFast rs s.fast c = allowed rs (events s.journal) c := by
  rw [ok.cache,checkFast_eq_allowed]

theorem valid_initial (rs : List Rule) : Valid rs (initial rs) :=
  ⟨rfl,by intro l t r h cut; simp [initial] at cut,True.intro⟩

theorem preserve {rs s op s'} (ok : Valid rs s) (step : advance rs s op = some s') :
    Valid rs s' := by
  have live := ok.live
  cases phase : s.phase <;> rw [phase] at live <;> cases op <;>
    simp only [advance,phase,Option.ite_none_right_eq_some,Option.some.injEq,cache_equiv ok] at step
  all_goals try contradiction
  all_goals try
    subst s'
    exact ⟨rfl,ok.auth,live⟩
  all_goals obtain ⟨pass, rfl⟩ := step
  all_goals simp only [Live] at live
  case free.reserve => exact ⟨ok.cache,ok.auth,rfl,pass.1,pass.2.2⟩
  case free.fact =>
    refine ⟨?_,fact_auth _ ok.auth,True.intro⟩
    simp [append,events,ok.cache,replayFast]
  case free.stop => exact ⟨ok.cache,ok.auth,pass.2⟩
  case held.dispatch =>
    rcases pass with ⟨rfl,_,fine⟩
    exact ⟨ok.cache,ok.auth,live.1,live.2.1,fine⟩
  case held.release => exact ⟨ok.cache,ok.auth,True.intro⟩
  case sent.ambiguous =>
    subst_vars
    exact ⟨ok.cache,ok.auth,live⟩
  case sent.receipt | unknown.reconcile =>
    rcases pass with ⟨rfl,_⟩
    exact ⟨by simp [append,events,ok.cache,replayFast],result_auth _ ok.auth live.2.2,True.intro⟩

theorem invariant {rs s} (run : Reach rs s) : Valid rs s := by
  induction run with
  | start => exact valid_initial _
  | tick _ _ step ih => exact preserve ih step

/-- This conclusion refers to the decision immediately before a send, even if no reply follows. -/
theorem dispatch_evidence {rs s t now s'} (run : Reach rs s)
    (send : advance rs s (.dispatch t now) = some s') :
    s.phase = .held t ∧ t.id = s.serial ∧ t.req.call.ts ≤ now ∧
    userCall t.req.call = true ∧ allowed rs (events s.journal) (t.fresh now).req.call = true ∧
    s' = {s with phase := .sent (t.fresh now)} := by
  have ok := invariant run
  have live := ok.live
  cases phase : s.phase <;>
    simp [advance,phase,cache_equiv ok] at send
  obtain ⟨⟨rfl,time,good⟩,rfl⟩ := send
  rw [phase] at live
  exact ⟨rfl,live.1,time,live.2.1,good,rfl⟩

theorem dispatch_sound {rs s t now s'} (run : Reach rs s)
    (send : advance rs s (.dispatch t now) = some s') :
    ∀ r ∈ rs, Satisfies r (events s.journal) (t.fresh now).req.call :=
  (allowed_iff _ _ _).mp (dispatch_evidence run send).2.2.2.2.1

theorem stopped_allowed {rs s now} (run : Reach rs s) (done : s.phase = .stopped now) :
    allowed rs (events s.journal) (stopCall now) = true := by
  have live := (invariant run).live
  rw [done] at live
  exact live

theorem unknown_blocks {rs : List Rule} {s : State} {t : Ticket} (p : s.phase = .unknown t)
    (ticket : Ticket) (req : Request) (now : Nat) :
    advance rs s (.reserve req) = none ∧ advance rs s (.release ticket) = none ∧
    advance rs s (.dispatch ticket now) = none ∧ advance rs s (.stop now) = none := by
  simp [advance,p]

theorem recovery_bound {rs s t r s'} (take : advance rs s (.reconcile t r) = some s') :
    s.phase = .unknown t ∧ t.req.call.ts ≤ r.ts ∧
    s'.journal = .result t r :: s.journal ∧ s'.phase = .free := by
  cases phase : s.phase <;> simp [advance,phase] at take
  obtain ⟨⟨rfl,time⟩,rfl⟩ := take
  exact ⟨rfl,time,rfl,rfl⟩

theorem release_only_before_send {rs s t s'} (release : advance rs s (.release t) = some s') :
    s.phase = .held t ∧ s'.journal = s.journal := by
  cases phase : s.phase <;> simp [advance,phase] at release
  obtain ⟨rfl,rfl⟩ := release
  exact ⟨rfl,rfl⟩

theorem rebuild_identity {rs s} (run : Reach rs s) :
    advance rs s .rebuild = some s := by
  have cache := (invariant run).cache
  cases phase : s.phase <;> simp [advance,phase,← cache] <;> rw [← phase]

/-- Durable monotonically increasing rank. Only a held ticket has an even rank. -/
def position (s : State) : Nat :=
  2 * s.serial + match s.phase with | .held _ => 0 | _ => 1

theorem no_rewind {rs s op s'} (step : advance rs s op = some s') :
    position s ≤ position s' := by
  cases ph : s.phase <;> cases op <;>
    simp only [advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at step
  all_goals try contradiction
  all_goals first | subst s' | obtain ⟨_,rfl⟩ := step
  all_goals simp [position,append,ph] <;> omega

inductive Later (rs : List Rule) : State → State → Prop where
  | here (a : State) : Later rs a a
  | after {a b c} (op : Op) : Later rs a b → advance rs b op = some c → Later rs a c

theorem later_no_rewind {rs a b} (trace : Later rs a b) : position a ≤ position b := by
  induction trace with
  | here => exact Nat.le_refl _
  | after _ _ step ih => exact Nat.le_trans ih (no_rewind step)

theorem later_reachable {rs a b} (reached : Reach rs a) (trace : Later rs a b) : Reach rs b := by
  induction trace with
  | here => exact reached
  | after op _ step ih => exact .tick op ih step

/-- Two delivered send instructions in one epoch have strictly increasing ticket numbers. -/
theorem ticket_once {rs a b c d t u p q} (reached : Reach rs a)
    (first : advance rs a (.dispatch t p) = some b)
    (path : Later rs b c) (second : advance rs c (.dispatch u q) = some d) :
    t.id < u.id := by
  obtain ⟨_,na,_,_,_,hb⟩ := dispatch_evidence reached first
  obtain ⟨hc,nc,_⟩ := dispatch_evidence (later_reachable (.tick _ reached first) path) second
  have le := later_no_rewind path
  simp [hb,position,hc] at le
  omega

end Monitor

end AgentGuard.L1
