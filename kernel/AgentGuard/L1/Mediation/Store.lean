import AgentGuard.L1.Mediation.Authority

/-!
A closed storage service. Names here are canonical, stable object identities,
not OS paths. All objects exist. Store contents, the monitor, read snapshots
and transferable authority are separate state components. The program can
attempt a raw write, and the raw-write transition deliberately calls no guard.
-/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor

abbrev Key := String

structure Cell where
  version : Nat
  data : String
  deriving DecidableEq, Repr

abbrev Disk := Key → Cell

def put (d : Disk) (o : Key) (x : String) : Disk :=
  fun k => if k = o then ⟨(d o).version + 1,x⟩ else d k

theorem put_changes (d : Disk) (o : Key) (x : String) : put d o x o ≠ d o := by
  intro same
  have v := congrArg Cell.version same
  simp [put] at v

inductive Job where
  | read
  | write (ver : Nat) (data : String)
  deriving DecidableEq, Repr

structure Task where
  client : Subject
  object : Key
  job : Job
  deriving DecidableEq, Repr

/-- All decision-relevant fields and the entire write body are immutable
components of the ticket. No hash collision assumption is used in this model. -/
def request (q : Task) (ts : Nat) : Request :=
  let pre : Fields := [("path",.str q.object),("file_exists",.bool true),("actor",.num q.client)]
  match q.job with
  | .read => ⟨"agent:" ++ toString q.client,"sdk","read",⟨"Read",pre,ts⟩⟩
  | .write ver data =>
    ⟨"agent:" ++ toString q.client,"sdk","write/" ++ data,
      ⟨"Edit",pre ++ [("version",.num ver),("data",.str data)],ts⟩⟩

def ticket (q : Task) (n ts : Nat) : Ticket := ⟨n,request q ts⟩

theorem bound {a b : Task} {n m ts us : Nat} (eq : ticket a n ts = ticket b m us) :
    a = b ∧ n = m ∧ ts = us := by
  rcases a with ⟨p,o,k⟩
  rcases b with ⟨p',o',k'⟩
  cases k <;> cases k' <;> simp [ticket,request] at eq ⊢
  · rcases eq with ⟨nm,_,⟨obj,who⟩,clock⟩
    exact ⟨⟨Int.ofNat.inj who,obj⟩,nm,clock⟩
  · rcases eq with ⟨nm,_,val,⟨obj,who,ver,_⟩,clock⟩
    exact ⟨⟨Int.ofNat.inj who,obj,Int.ofNat.inj ver,val⟩,nm,clock⟩

theorem refreshed (q : Task) (n ts now : Nat) :
    (ticket q n ts).fresh now = ticket q n now := by
  rcases q with ⟨_,_,_|⟨_,_⟩⟩ <;> rfl

structure World where
  keys : List Subject
  guardState : State
  disk : Disk
  seen : Subject → Key → Option Cell

def boot (g : Layout) (base : Disk) : World :=
  ⟨g.roots, initial Project.workspace,base,fun _ _ => none⟩

def ready (w : World) (q : Task) : Bool :=
  match q.job with
  | .read => true
  | .write ver _ =>
    decide (w.seen q.client q.object = some (w.disk q.object) ∧ (w.disk q.object).version = ver)

/-- The only mediated primitive. The host gives the client a read snapshot,
or writes the same object and invalidates every cached read of that object. -/
def execute (w : World) (q : Task) (s : State) : World :=
  match q.job with
  | .read =>
    { w with guardState := s
             seen := fun p k => if p = q.client ∧ k = q.object then some (w.disk k) else w.seen p k }
  | .write _ data =>
    { w with guardState := s, disk := put w.disk q.object data
             seen := fun p k => if k = q.object then none else w.seen p k }

inductive Control where
  | reserve (q : Task) (ts : Nat)
  | cancel (t : Ticket)
  | lost (t : Ticket)
  | receipt (t : Ticket) (ts : Nat)
  | reconcile (t : Ticket) (ts : Nat)
  | test (ts : Nat)
  | rebuild
  | stop (ts : Nat)
  deriving DecidableEq, Repr

def Control.op : Control → Op
  | .reserve q ts => .reserve (request q ts)
  | .cancel t => .release t
  | .lost t => .ambiguous t
  | .receipt t ts => .receipt t ⟨true,[],ts⟩
  | .reconcile t ts => .reconcile t ⟨true,[],ts⟩
  | .test ts => .fact ⟨⟨"$host:test_pass",[],ts⟩,true,[],ts⟩
  | .rebuild => .rebuild
  | .stop ts => .stop ts

/-- Only this concrete property can be attested in the example. No caller
can choose a boolean to substitute for the predicate. -/
def validData (d : Disk) : Prop := (d "work.txt").data = "checked"

def Control.enabled (w : World) : Control → Bool
  | .test _ => decide ((w.disk "work.txt").data = "checked")
  | _ => true

inductive Action where
  | silent
  | copy (fromId toId : Subject)
  | drop (id : Subject)
  | direct (id : Subject) (object : Key) (data : String)
  | manage (op : Control)
  | fire (q : Task) (n ts now : Nat)
  deriving DecidableEq, Repr

/-- Every input may be attempted, regardless of earlier refusals. Eligible
transfers include any inherited handles and indirect write paths in g. -/
def step (g : Layout) (w : World) : Action → Option World
  | .silent => some w
  | .copy a b =>
    if a ∈ w.keys ∧ (a,b) ∈ g.transfers then some {w with keys := b::w.keys} else none
  | .drop a => some {w with keys := w.keys.filter (· != a)}
  | .direct a o x =>
    if a ∉ g.trusted ∧ a ∈ w.keys then some {w with disk := put w.disk o x} else none
  | .manage c =>
    if c.enabled w then
      (advance Project.workspace w.guardState c.op).map fun s => {w with guardState := s}
    else none
  | .fire q n ts now =>
    if ready w q then
      (advance Project.workspace w.guardState (.dispatch (ticket q n ts) now)).map (execute w q)
    else none

/-- This is an external observer, not the public audit log. Even a direct
effect is classified as a real write, regardless of what the monitor saw. -/
def output (w : World) : Action → Option Request
  | .direct p o x => some (request ⟨p,o,.write (w.disk o).version x⟩ 0)
  | .fire q n ts now => some ((ticket q n ts).fresh now).req
  | _ => none

structure Frame where
  before : World
  action : Action

/-- History is a specification witness, newest first. It is not available
to the policy engine or to the checker under evaluation. -/
inductive Run (g : Layout) (base : Disk) : List Frame → World → Prop where
  | start : Run g base [] (boot g base)
  | next {h w w' a} : Run g base h w → step g w a = some w' → Run g base (⟨w,a⟩::h) w'

end Mediation
