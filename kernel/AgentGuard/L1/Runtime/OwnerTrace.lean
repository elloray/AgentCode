import AgentGuard.L1.Runtime.OwnerMachine

/-!
Derive the trusted-slot trace from the byte-page machine, for *arbitrary*
operation sequences, including incorrect commands, private stages and
reconnections. The untrusted scheduler is never assumed to make progress.
-/
namespace AgentGuard.L1.Runtime.Owner.Machine
open Mediation hiding Disk
open Mediation.Gateway hiding move start
open Host Slot

inductive Event where
  | openPeer (connection : String)
  | close
  | prepare (image : Image)
  | commit (request : Gate.Request) (command : String)
  | deliver (connection : String)
  | wait

def revision (s : Media) : Nat :=
  ((load (current s)).map (fun p => p.history.tape.length)).getD 0

def step (s : Media) : Event → Media
  | .openPeer peer => connect s peer (revision s)
  | .close => crash s
  | .prepare x => staged s x
  | .commit q cmd => (cas s q cmd).getD s
  | .deliver peer => ((drain s peer).map Prod.fst).getD s
  | .wait => s

def abstractOp (s : Media) : Event → Slot.Op
  | .openPeer _ => .openPort
  | .close => .crash
  | .prepare x => .stage (objects x)
  | .commit q cmd =>
    match cas s q cmd, (Gate.parsePage q.bytes).toOption with
    | some _, some page => .flip q.port q.wire q.offer (Gate.report q page)
    | _,_ => .pause
  | _ => .pause

theorem drain_rep {s d conn t raw} (rep : Rep s d) (ok : drain s conn = some (t,raw)) :
    Rep t d := by
  simp only [drain,bind,Option.bind_eq_some_iff] at ok
  obtain ⟨⟨a,b⟩,_,h⟩ := ok
  dsimp only at h
  split at h
  · cases h; exact ⟨rep.number,rep.channel,rep.contents,rep.selected,rep.linked,rep.accepted⟩
  · contradiction

theorem simulates {s d} (rep : Rep s d) (e : Event) :
    Rep (step s e) (move d (abstractOp s e)) := by
  cases e with
  | openPeer conn =>
    have exactRevision : revision s = d.control.head.tape.length := by
      obtain ⟨page,got,eq⟩ := rep.selected
      simp [revision,got,eq]
    rw [step,exactRevision]
    exact reconnect rep conn
  | close => exact crash_rep rep
  | prepare x => exact stage_rep rep x
  | commit q cmd =>
    cases ok : cas s q cmd with
    | none => simpa [step,abstractOp,ok,move] using rep
    | some t =>
      obtain ⟨page,seen,good,_⟩ := primitive_refines rep ok
      simpa [step,abstractOp,ok,seen] using good
  | deliver conn =>
    cases ok : drain s conn with
    | none => simpa [step,ok,abstractOp,move] using rep
    | some pair =>
      obtain ⟨t,raw⟩ := pair
      simpa [step,ok,abstractOp,move] using drain_rep rep ok
  | wait => exact rep

structure Execution where
  image : Image
  first : Gate.Page
  observed : load image = some first
  empty : first.history.entries = []
  accepted : Chain.check first.history = true
  events : Nat → Event
  attempts : Attempts

def media (r : Execution) : Nat → Media
  | 0 => initial r.image
  | n+1 => step (media r n) (r.events n)

def trace (r : Execution) : Trace :=
  executeDisk r.first.history r.accepted r.empty r.attempts (fun i => abstractOp (media r i) (r.events i))

theorem refinement (r : Execution) (n) : Rep (media r n) ((trace r).disk n) := by
  induction n with
  | zero => exact init r.observed r.accepted r.empty
  | succ n ih =>
    rw [media,follows]
    exact simulates ih _

def visible (r : Execution) (n : Nat) := objects (current (media r n))

theorem view_eq (r : Execution) (n : Nat) : visible r n = selected ((trace r).disk n) := by
  have rep := refinement r n
  unfold visible current selected
  rw [rep.number,rep.contents]

/-- A successful selector cannot substitute a different initial policy,
toolchain, dependency set or test list. Equality here is structural.
The accepted test list is not identified merely by its length or digest. -/
theorem genesis_scope {r : Execution} {i q cmd t}
    (commit : cas (media r i) q cmd = some t) :
    q.prior = ((trace r).disk i).control.head ∧
    q.prior.scope = r.first.history.scope ∧
    (Trial.casesOf r.first.history.scope.suite).toOption = some q.suite := by
  obtain ⟨prior,_,_,_,ok,_⟩ := cas_only commit
  obtain ⟨base,decoded,history⟩ := (refinement r i).selected
  have observed := prior.2.2.2.2.1
  rw [decoded,Option.map_some,history] at observed
  have eq := (Option.some.inj observed).symm
  have fixed : q.prior.scope = r.first.history.scope := by
    rw [eq]
    exact (extends_to (toRun (trace r)) (Nat.zero_le i)).1
  have within := (Gate.authority ok).2.2.2.2.2
  unfold Gate.within at within
  obtain ⟨_,_,_,_,_,_,_,_,_,_,_,_,cases⟩ := within
  exact ⟨eq,fixed,by rw [← fixed]; exact cases⟩

theorem selected_test {r : Execution} {i q cmd t packet}
    (commit : cas (media r i) q cmd = some t)
    (received : Mount.packet q.wire = some packet) (test : packet.action = .test) :
    ∃ page data,
      (Gate.parsePage q.bytes).toOption = some page ∧ page.evidence = some data ∧
      (Trial.casesOf r.first.history.scope.suite).toOption = some q.suite ∧
      data.ticket = Chain.ticket r.first.history.scope (visible r i)
        (Trial.result q.prior q.runId) ∧
      Trial.fresh q.prior q.runId = true ∧
      ∀ k c, q.suite[k]? = some c → ∃ v, data.values[k]? = some v ∧
        Trial.point (visible r i) q.runId k c v := by
  obtain ⟨prior,scope,suite⟩ := genesis_scope commit
  obtain ⟨_,page,_,got,ok,_⟩ := cas_only commit
  obtain ⟨data,seen,good,_⟩ := Gate.authentic_test ok received test
  obtain ⟨fresh,_,_,_,ticket,_,all⟩ := Trial.exact_result good
  have same : visible r i = q.prior.objects := by
    rw [view_eq, (aligned (trace r) i).2,prior]
  exact ⟨page,data,got,seen,suite,by rw [same,← scope,ticket],fresh,by simpa [same] using all⟩

theorem actual_ingress {r : Execution} {i p wire o test}
    (event : (trace r).action i = .flip p wire o test) :
    ∃ q cmd t, r.events i = .commit q cmd ∧ cas (media r i) q cmd = some t ∧
      q.wire = wire ∧ q.port = p ∧ (media r i).live = some (q.connection,p) := by
  change abstractOp (media r i) (r.events i) = _ at event
  cases ev : r.events i with
  | commit q cmd =>
    rw [ev,abstractOp] at event
    split at event
    · rename_i t page got _
      cases event
      exact ⟨q,cmd,t,rfl,got,rfl,rfl,(cas_only got).1.1⟩
    · contradiction
  | _ => simp [ev,abstractOp] at event

theorem same_peer {r : Execution} {i} (noOpen : (trace r).action i ≠ .openPort)
    (noClose : (trace r).action i ≠ .crash) :
    (media r (i+1)).live = (media r i).live := by
  change abstractOp (media r i) (r.events i) ≠ _ at noOpen noClose
  rw [media]
  cases ev : r.events i with
  | openPeer => simp [ev,abstractOp] at noOpen
  | close => simp [ev,abstractOp] at noClose
  | commit q cmd =>
    cases ok : cas (media r i) q cmd with
    | none => simp [step,ok]
    | some t =>
      obtain ⟨_,_,_,_,_,_,rfl,_⟩ := cas_only ok
      simp [step,ok,advanced]
  | deliver conn =>
    cases ok : drain (media r i) conn with
    | none => simp [step,ok]
    | some pair =>
      obtain ⟨t,raw⟩ := pair
      simp [step,ok]
      simp only [drain,bind,Option.bind_eq_some_iff] at ok
      obtain ⟨⟨a,b⟩,_,h⟩ := ok
      dsimp only at h
      split at h
      · cases h; rfl
      · contradiction
  | _ => rfl

theorem live_interval {r : Execution} {j i : Nat} (le : j ≤ i)
    (connected : ∀ k, j ≤ k → k < i → (trace r).action k ≠ .openPort ∧
      (trace r).action k ≠ .crash) :
    (media r i).live = (media r j).live := by
  induction le with
  | refl => rfl
  | @step n le ih =>
    obtain ⟨a,b⟩ := connected n le (Nat.lt_succ_self _)
    exact (same_peer a b).trans (ih (fun k lo hi => connected k lo (by omega)))

/-- A changed slot in an actual selected byte page has a prior original
read of that exact object, on the same live physical connection. -/
theorem no_bypass {r : Execution} {i : Nat} {old new : Object}
    (before : old ∈ visible r i) (after : new ∈ visible r (i+1))
    (key : new.key = old.key) (diff : new ≠ old) :
    Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
    ((trace r).disk (i+1)).control.head.spent ≤ 100 ∧
    ∃ j q cmd earlier proof packet,
      j < i ∧ r.events i = .commit q cmd ∧ r.events j = .commit earlier proof ∧
      q.connection = earlier.connection ∧ earlier.port = q.port ∧
      Mount.packet earlier.wire = some packet ∧ packet.action = .read old.key ∧
      old ∈ visible r j ∧
      (∀ k, j ≤ k → k < i → (trace r).action k ≠ .openPort ∧ (trace r).action k ≠ .crash) ∧
      (∀ k, j ≤ k → k ≤ i → (media r k).live = some (q.connection,q.port)) ∧
      cas (media r i) q cmd = some (media r (i+1)) ∧
      cas (media r j) earlier proof = some (media r (j+1)) := by
  rw [view_eq] at before after
  have delta : Delta (trace r) i old new := ⟨before,after,key,diff⟩
  obtain ⟨limit,safe,version,_⟩ := every_visible (Nat.lt_succ_self _) delta
  obtain ⟨p,wire,o,test,j,raw,c,receipt,packet,write,_,lt,read,_,got,action,prior,_,_,between⟩ :=
    earlier_ingress delta
  obtain ⟨q,cmd,t,atI,ok,_,port,live⟩ := actual_ingress write
  obtain ⟨earlier,proof,u,atJ,previous,original,ep,thenLive⟩ := actual_ingress read
  have whole : ∀ k, j ≤ k → k < i → (trace r).action k ≠ .openPort ∧ (trace r).action k ≠ .crash := by
    intro k lo hi
    rcases Nat.eq_or_lt_of_le lo with rfl|lower
    · simp [read]
    · exact (between k lower hi).2
  have connection := live_interval (Nat.le_of_lt lt) whole
  rw [live,thenLive] at connection
  have equal := (Prod.mk.inj (Option.some.inj connection)).1
  refine ⟨safe,version,limit,j,q,cmd,earlier,proof,packet,lt,atI,atJ,equal,ep.trans port.symm,
    by rw [original]; exact got,action,by rw [view_eq]; exact prior,whole,?_,?_,?_⟩
  · intro k lo hi
    rw [live_interval lo (fun n a b => whole n a (by omega)),thenLive,equal,port]
  · simp [media,atI,step,ok]
  · simp [media,atJ,step,previous]

end AgentGuard.L1.Runtime.Owner.Machine
