import AgentGuard.L1.Runtime.Names

/-!
The deployment protocol. The interpreter is total over any stream of
supervisor messages. A grant spends the slot before the backend operates.
An unconfirmed grant remains spent. Validation of the returned snapshot is
a second, distinct obligation. No second grant can use the same revision.
-/
namespace AgentGuard.L1.Runtime
open Mediation Mediation.Gateway Mediation.Gateway.Isolated

inductive Power where
  | files | network | git | control | inherited | process | anchor
  deriving DecidableEq, Repr

/-- Each row denotes failure to exclude a raw authority path. The probe
and the coverage of this finite inventory are deployment assumptions. -/
structure Isolation where
  files : Bool
  network : Bool
  git : Bool
  control : Bool
  inherited : Bool
  process : Bool
  anchor : Bool
  deriving DecidableEq, Repr

def Isolation.closed (r : Isolation) : Power → Bool
  | .files => r.files
  | .network => r.network
  | .git => r.git
  | .control => r.control
  | .inherited => r.inherited
  | .process => r.process
  | .anchor => r.anchor

def Isolation.layout (r : Isolation) (k : Power) : Layout :=
  ⟨[0], if r.closed k then [] else [(0,1)], [0]⟩

def Isolation.valid (r : Isolation) : Bool :=
  [Power.files,.network,.git,.control,.inherited,.process,.anchor].all
    fun k => check (r.layout k)

structure Object where
  key : String
  version : Nat
  text : String
  deriving DecidableEq, Repr

structure Setup where
  epoch : String
  files : List Object
  checks : List Check
  artifact : String
  branches : List String
  hosts : List String
  deriving DecidableEq, Repr

def Setup.keys (b : Setup) := b.files.map Object.key

def Setup.valid (b : Setup) : Bool :=
  !b.epoch.isEmpty && decide b.keys.Nodup && (b.keys.contains b.artifact) &&
  (b.files.all fun o => !o.key.isEmpty && o.version == 0) &&
  !b.checks.isEmpty && (b.checks.all fun c => b.keys.contains c.key) &&
  (b.checks.any fun c => c.key == b.artifact) &&
  (b.hosts.all fun h => h == "api.github.com" || h == "docs.rs") &&
  Names.accepted b.keys b.branches

theorem Setup.accepted {b : Setup} (ok : b.valid = true) :
    Names.accepted b.keys b.branches = true := (Bool.and_eq_true_iff.mp ok).2

def Setup.volume (b : Setup) : Volume :=
  ⟨fun k => match b.files.find? (fun o => o.key == k) with
    | none => ⟨0,""⟩
    | some o => ⟨o.version,o.text⟩,
   b.checks,b.artifact⟩

/-- There is no client constructor for a host fact, a supplied test
outcome, an arbitrary URL or a caller-selected shell program. -/
inductive Action where
  | read (key : String)
  | edit (key : String) (version : Nat) (text : String)
  | fetch (host : String)
  | push (branch : String) (force : Bool)
  | test
  | stop
  deriving DecidableEq, Repr

inductive Source where
  | guest (action : Action)
  | approval (branch : String)
  deriving DecidableEq, Repr

structure Frame where
  epoch : String
  base : Nat
  port : Nat
  source : Source
  deriving DecidableEq, Repr

def Action.input (p : Nat) : Action → Input
  | .read k => .client p (.read k)
  | .edit k v x => .client p (.edit k v x)
  | .fetch host => .client p (.send host "GET /")
  | .push br f => .client p (.push br f)
  | .test => .test
  | .stop => .stop

def Frame.input (f : Frame) : Input :=
  match f.source with
  | .guest a => a.input (f.port+1)
  | .approval br => .operator br

def Frame.inlet (f : Frame) : Inlet :=
  match f.source with
  | .guest a => .port f.port (.request (a.input 0)) (f.base+1)
  | .approval br => .console br (f.base+1)

structure Live where
  gate : Box
  serial : Nat
  port : Nat
  consent : Option (String × Cell)

def origin (b : Setup) : Live := ⟨start b.volume,0,0,none⟩

def objectAt (v : Volume) (k : String) : Object := ⟨k,(v k).version,(v k).data⟩

def snapshot (b : Setup) (s : Live) := b.keys.map (objectAt s.gate.items.files)

def artifact (s : Live) : Cell := s.gate.items.files s.gate.items.files.artifact

def inScope (b : Setup) (s : Live) : Source → Bool
  | .guest (.read k) => b.keys.contains k
  | .guest (.edit k ..) => b.keys.contains k && !Names.reserved k
  | .guest (.fetch h) => b.hosts.contains h
  | .guest (.push br force) => b.branches.contains br &&
      (!force || decide (s.consent = some (br,artifact s)))
  | .approval br => b.branches.contains br
  | .guest .test | .guest .stop => true

def consentAfter (s : Live) : Source → Option (String × Cell)
  | .approval br => some (br,artifact s)
  | .guest (.edit ..) | .guest (.push ..) => none
  | _ => s.consent

def fresh (b : Setup) (s : Live) (f : Frame) : Prop :=
  f.epoch = b.epoch ∧ f.base = s.serial ∧ (f.port = s.port ∨ f.port = s.serial) ∧
  inScope b s f.source = true

instance (b s f) : Decidable (fresh b s f) := by
  unfold fresh
  infer_instance

def grant (b : Setup) (s : Live) (f : Frame) : Option Live :=
  if fresh b s f then
    (commit s.gate f.input (f.base+1)).map fun t =>
      ⟨t,s.serial+1,f.port,consentAfter s f.source⟩
  else none

inductive Lock where
  | ready
  | pending (f : Frame)
  | frozen
  deriving DecidableEq, Repr

structure Runner where
  live : Live
  lock : Lock

def initial (b : Setup) : Runner := ⟨origin b,.ready⟩

def startup (b : Setup) (report : Isolation) (seen : List Object) : Option Runner :=
  if report.valid && b.valid && decide (seen = snapshot b (origin b)) then some (initial b)
  else none

inductive Request where
  | prepare (frame : Frame) (before : List Object)
  | confirm (frame : Frame) (after : List Object)
  | inspect (now : List Object)
  | invalid
  deriving DecidableEq, Repr

inductive Status where
  | issued | confirmed | checked | denied | fault
  deriving DecidableEq, Repr

def freeze (s : Runner) : Runner × Status := (⟨s.live,.frozen⟩,.fault)

def tick (b : Setup) (s : Runner) (r : Request) : Runner × Status :=
  match s.lock,r with
  | .ready,.prepare f before =>
    if before = snapshot b s.live then
      match grant b s.live f with
      | none => (s,.denied)
      | some t => (⟨t,.pending f⟩,.issued)
    else freeze s
  | .pending f,.confirm ack after =>
    if ack = f ∧ after = snapshot b s.live then (⟨s.live,.ready⟩,.confirmed)
    else freeze s
  | .ready,.inspect now =>
    if now = snapshot b s.live then (s,.checked) else freeze s
  | _,_ => freeze s

end AgentGuard.L1.Runtime
