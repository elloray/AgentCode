import AgentGuard.L1.Codec

/-!
The live gate rechecks a single in-flight action against the actual committed
events. This also supports sessions with externally observed events. A past
observation is never treated as proof that the action which produced it was
authorized. Only the closed-world Driver starting with an empty log can attest
the entire session.
-/
namespace AgentGuard.L1.Boundary
open AgentGuard.Protocol Monitor

structure Prefix where
  past : List Event
  serial : Nat

def seed (rs : List Rule) (p : Prefix) : State :=
  ⟨p.past.map .fact, replayFast rs p.past, .free, p.serial⟩

theorem projection (rs : List Rule) (p : Prefix) :
    events (seed rs p).journal = p.past := by
  simp [seed,events,List.map_map,Function.comp_def,Record.event]

theorem seed_valid (rs : List Rule) (p : Prefix) : Valid rs (seed rs p) := by
  refine ⟨by rw [projection]; rfl,?_,True.intro⟩
  change Authorized rs (p.past.map .fact)
  induction p.past with
  | nil => exact (valid_initial rs).auth
  | cons e _ ih => exact fact_auth e ih

/-- Only the current transaction is supplied as operations. Older evidence is
replayed from events, never from a client-supplied authorization or cache. -/
def restore (rs : List Rule) (p : Prefix) : Driver.Journal → Option State
  | [] => some (seed rs p)
  | op :: older => (restore rs p older).bind fun s => advance rs s op

theorem restore_valid {rs p j s} (ok : restore rs p j = some s) : Valid rs s := by
  induction j generalizing s with
  | nil => simp [restore] at ok; subst s; exact seed_valid rs p
  | cons op _ ih =>
    rw [restore,Option.bind_eq_some_iff] at ok
    obtain ⟨prev,prior,step⟩ := ok
    exact preserve (ih prior) step

theorem restore_from_genesis (rs : List Rule) (j : Driver.Journal) :
    restore rs ⟨[],0⟩ j = Driver.recover rs j := by
  induction j with
  | nil => rfl
  | cons op _ ih => rw [restore,Driver.recover,ih]

/-- Cached compilation/state, a true allow bit or an old dispatch cannot be
offered in place of a new dispatch instruction. -/
def execute (p : Prefix) (i : Codec.Input) : Option (State × Option Request) :=
  (Policy.install i.source i.reference i.loaded i.wire).bind fun rs =>
    match i.next with
    | none => (restore rs p i.journal).map (·,none)
    | some op => (restore rs p (op :: i.journal)).map (·,emitted op)

theorem agrees (i : Codec.Input) : execute ⟨[],0⟩ i = Codec.execute i := by
  simp only [execute,Codec.execute,Driver.submit,restore_from_genesis]
  cases i; rename_i next; cases next <;> rfl

theorem dispatch {p i s req} (ok : execute p i = some (s,some req)) :
    ∃ rs prior t now, Policy.install i.source i.reference i.loaded i.wire = some rs ∧
      restore rs p i.journal = some prior ∧ i.next = some (.dispatch t now) ∧
      prior.phase = .held t ∧ req = (t.fresh now).req ∧ t.req.call.ts ≤ now ∧
      Policy.Means i.source (events prior.journal) req.call ∧
      s.phase = .sent (t.fresh now) ∧ s.fast = replayFast rs (events prior.journal) := by
  unfold execute at ok
  rw [Option.bind_eq_some_iff] at ok
  obtain ⟨rs,cert,sent⟩ := ok
  cases n : i.next with
  | none => simp [n] at sent
  | some op =>
    simp only [n,Option.map_eq_some_iff,Prod.mk.injEq] at sent
    obtain ⟨_,success,rfl,out⟩ := sent
    rw [restore,Option.bind_eq_some_iff] at success
    obtain ⟨prior,path,step⟩ := success
    cases op <;> simp only [emitted,Option.some.injEq] at out
    all_goals try contradiction
    case dispatch t now =>
      subst req
      have valid := restore_valid path
      cases ph : prior.phase <;> simp [advance,ph] at step
      obtain ⟨⟨rfl,time,allowed⟩,rfl⟩ := step
      rw [valid.cache] at allowed
      exact ⟨rs,prior,t,now,cert,path,rfl,ph,rfl,time,
        (Policy.validated_iff cert ..).mp allowed,rfl,valid.cache⟩

theorem reserved {rs s req next} (free : s.phase = .free)
    (step : advance rs s (.reserve req) = some next) :
    next = { s with serial := s.serial + 1, phase := .held ⟨s.serial + 1,req⟩ } := by
  simp only [advance,free,Option.ite_none_right_eq_some,Option.some.injEq] at step
  exact step.2.symm

/-- The gate used by the proxy is exactly one reservation followed by one
dispatch. Its conclusion refers to the committed prefix, even when the
transport crashes immediately and there will never be a receipt. -/
theorem live_issue {p i s req original}
    (shape : i.journal = [.reserve original])
    (ok : execute p i = some (s,some req)) :
    ∃ now, i.next = some (.dispatch ⟨p.serial + 1, original⟩ now) ∧
      req = { original with call := { original.call with ts := now } } ∧
      original.call.ts ≤ now ∧ Policy.Means i.source p.past req.call := by
  obtain ⟨rs,prior,t,now,_,path,next,phase,same,time,yes,_⟩ := dispatch ok
  simp only [shape,restore,Option.bind_some] at path
  have eq := reserved rfl path
  subst prior
  simp at phase
  subst t
  change Policy.Means _ (events (seed rs p).journal) _ at yes
  rw [projection] at yes
  exact ⟨now,next,same,time,yes⟩

def parse (j : Json) : Except String (Prefix × Codec.Input) := do
  let past ← (← (← j.getObjVal? "past").getArr?).toList.mapM parseEvent
  let serial ← (← j.getObjVal? "serial").getNat?
  return (⟨past.reverse,serial⟩, ← Codec.parse j)

def handle (j : Json) : Json :=
  match parse j with
  | .error msg => Json.mkObj [("ok",.bool false),("error",.str msg)]
  | .ok (p,i) =>
    match execute p i with
    | none => Json.mkObj [("ok",.bool false),("error",.str "invalid L1 live transition")]
    | some (s,out) => Codec.response s out

theorem wire_dispatch (j : Json) (sent : (handle j).getObjVal? "issued" = .ok (.bool true)) :
    ∃ p i s req, parse j = .ok (p,i) ∧ execute p i = some (s,some req) ∧
      (handle j).getObjVal? "binding" = .ok (.str req.raw) := by
  unfold handle at sent ⊢
  cases eq : parse j with
  | error => rw [eq] at sent; contradiction
  | ok pair =>
    obtain ⟨p,i⟩ := pair
    simp only [eq] at sent
    cases ex : execute p i with
    | none => rw [ex] at sent; contradiction
    | some x =>
      obtain ⟨s,o⟩ := x
      cases o with
      | none =>
        rw [ex] at sent
        change (Except.ok (Json.bool false) : Except String Json) = .ok (.bool true) at sent
        cases sent
      | some req =>
        refine ⟨p,i,s,req,rfl,ex,?_⟩
        simp only [ex]
        rfl

end AgentGuard.L1.Boundary
