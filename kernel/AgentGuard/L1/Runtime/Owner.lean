import AgentGuard.L1.Runtime.Serial

/-!
L1.17–19. Abstract authority and page selection. The trusted primitives
are enumerated separately from the invariants derived from them.
Raw authority, not a request to the policy checker, is what a handoff moves.
A boundary input is typed only *after* authenticating its ingress. Offers
and the worker's proposed frames and objects are completely untrusted.
-/
namespace AgentGuard.L1.Runtime.Owner
open Mediation Mediation.Gateway Host

inductive Actor where
  | boot | store | publish | guest (port : Nat)
  deriving DecidableEq, Repr

def role : Actor → Nat
  | .boot => 0
  | .store => 1
  | .publish => 2
  | .guest _ => 16

-- Static upper bound, audited independently of the dynamic request stream.
def layout : Topology.Plan
  | .files | .control | .anchor => ⟨[0],[(0,1)],[0,1]⟩
  | .git => ⟨[0],[(0,2)],[0,2]⟩
  | .process | .network | .inherited => ⟨[0],[],[0]⟩

structure Grant where
  k : Power
  src : Actor
  dst : Actor
  deriving DecidableEq, Repr

def allowed : Grant → Bool
  | ⟨.files,.boot,.store⟩ | ⟨.control,.boot,.store⟩ | ⟨.anchor,.boot,.store⟩ => true
  | ⟨.git,.boot,.publish⟩ => true
  | _ => false

-- Even if every possible grant is attempted at every time, the only
-- grants that take effect are those the capability primitive accepts.
abbrev Attempts := Nat → Grant → Prop

def world (ask : Attempts) : Topology.Dynamics Actor where
  root _ _ a := a = .boot
  edge k n a b := a = b ∨ (ask n ⟨k,a,b⟩ ∧ allowed ⟨k,a,b⟩ = true)
  client _ a := ∃ i, a = .guest i

def coverage (ask : Attempts) : Topology.Covers (world ask) layout where
  role _ := role
  initial := by
    intro k n a root
    change a = .boot at root
    subst a
    cases k <;> decide
  step := by
    intro k n a b edge
    rcases edge with rfl | ⟨_,ok⟩
    · exact .inl rfl
    · right
      cases k <;> cases a <;> cases b <;> simp [allowed,layout,role] at ok ⊢
  exclude := by
    rintro k n a ⟨i,rfl⟩
    cases k <;> simp [role,layout]

theorem closed : (Topology.report layout).valid = true := by decide +kernel

theorem no_raw (ask : Attempts) (k n p) :
    ¬Topology.Holds (world ask) k n (.guest p) :=
  Topology.arbitrary_clients (coverage ask) closed k n _ ⟨p,rfl⟩

/-- Only inert data. No authority-bearing path, owner, test outcome, install pin, branch,
clock or executable can be chosen by the worker through this interface. -/
structure Offer where
  epoch : String
  parent : Nat
  raw : String
  suffix : List Frame
  objects : List Object
  spent : Nat
  stopped : Bool
  deriving DecidableEq, Repr

structure State where
  head : Chain.History
  channel : Option Nat
  deriving DecidableEq, Repr

/-- The gate supplies the connection, derives the lower request bound and
uses its own test channel. A reported stop must carry the stored pass. -/
def entry (h : Chain.History) (p : Nat) (o : Offer) (test : Option Chain.Report) : Chain.Entry :=
  let minimum := match Chain.run h.scope h.entries with
    | none => 0
    | some s => if p = s.port then s.minimum else 1
  let receipt := match (Mount.packet o.raw).map (·.action) with
    | some .test => test
    | some .stop => h.passed
    | _ => none
  ⟨p,minimum,o.raw,receipt⟩

def candidate (h : Chain.History) (p : Nat) (o : Offer) (test : Option Chain.Report) :
    Chain.History :=
  let e := entry h p o test
  let pass := if h.objects = o.objects then e.receipt.or h.passed else none
  ⟨h.scope, h.entries ++ [e], h.tape ++ o.suffix, o.objects, pass, o.spent, o.stopped⟩

/-- Authenticated current peer and trusted runner input are distinct from
the worker message. The statement proved below does not assume the worker
or the test comparison is correct. The *truth* of a test still needs the
runner's own argument. Epoch plus head index presumes one nonresetting
linearizable register. Forking the register is explicitly out of model. -/
def allow (s : State) (p : Nat) (o : Offer) (test : Option Chain.Report) : Bool :=
  decide (s.channel = some p ∧ s.head.scope.setup.epoch = o.epoch ∧
          s.head.entries.length = o.parent) &&
  Chain.check (candidate s.head p o test)

def accept (s : State) (p : Nat) (o : Offer) (test : Option Chain.Report) : State :=
  if allow s p o test then {s with head := candidate s.head p o test} else s

inductive Input where
  | connect
  | disconnect
  | idle
  | submit (p : Nat) (o : Offer) (test : Option Chain.Report)
  deriving DecidableEq, Repr

def issuer : Input → Option Actor
  | .submit p _ _ => some (.guest p)
  | _ => none

def tick (s : State) : Input → State
  | .connect => {s with channel := some s.head.tape.length}
  | .disconnect => {s with channel := none}
  | .idle => s
  | .submit p o test => accept s p o test

/-- Include an arbitrary, potentially transient unjournalled replacement
when a guest has obtained any raw power. This case is excluded by proof.
A private staging action with no public effect may be represented by idle. -/
inductive Step (ask : Attempts) (n : Nat) (s : State) (u : Input) : State → Prop where
  | normal : Step ask n s u (tick s u)
  | raw {t k p} : Topology.Holds (world ask) k n (.guest p) → Step ask n s u t

theorem deterministic {ask n s u t} (step : Step ask n s u t) : t = tick s u := by
  cases step with
  | normal => rfl
  | raw held => exact (no_raw _ _ _ _ held).elim

-- Initial admission and a complete machine trace, allowing idle padding.
-- No global check, coverage proof, routing assumption or clock is a field.
structure Run where
  ask : Attempts
  input : Nat → Input
  state : Nat → State
  start : Chain.check (state 0).head = true
  empty : (state 0).head.entries = []
  disconnected : (state 0).channel = none
  step : ∀ i, Step ask i (state i) (input i) (state (i+1))

theorem same_or_append {ask i s u t} (step : Step ask i s u t) :
    t.head = s.head ∨
    (Chain.check t.head = true ∧ t.head.scope = s.head.scope ∧
     ∃ e, t.head.entries = s.head.entries ++ [e] ∧
       issuer u = some (.guest e.port) ∧ s.channel = some e.port) := by
  rw [deterministic step]
  cases u with
  | connect | disconnect | idle => exact .inl rfl
  | submit p o test =>
    simp only [tick,accept]
    split
    · rename_i yes
      obtain ⟨peer,ok⟩ := Bool.and_eq_true_iff.mp yes
      exact .inr ⟨ok,rfl,entry _ _ _ _,rfl,rfl,(of_decide_eq_true peer).1⟩
    · exact .inl rfl

theorem checked (r : Run) (n : Nat) : Chain.check (r.state n).head = true := by
  induction n with
  | zero => exact r.start
  | succ n ih =>
    rcases same_or_append (r.step n) with same | ⟨ok,_⟩
    · rwa [same]
    · exact ok

theorem extends_to (r : Run) {i j : Nat} (le : i ≤ j) :
    (r.state j).head.scope = (r.state i).head.scope ∧
    (r.state i).head.entries <+: (r.state j).head.entries := by
  induction le with
  | refl => exact ⟨rfl,[],by simp⟩
  | step h ih =>
    rename_i j
    rcases same_or_append (r.step j) with same | ⟨_,scope,e,app,_⟩
    · rwa [same]
    · obtain ⟨xs,eq⟩ := ih.2
      exact ⟨scope.trans ih.1, xs ++ [e], by rw [app,← eq,List.append_assoc]⟩

def clock (r : Run) : Serial.Clock Actor where
  position n := (r.state n).head.entries.length
  ordered := by
    intro i j le
    obtain ⟨xs,eq⟩ := (extends_to r le).2
    rw [← eq, List.length_append]
    omega
  owner := .guest

theorem consumed {s p o test} (ok : allow s p o test = true) :
    (accept s p o test).head.entries.length = o.parent + 1 := by
  have eq := (of_decide_eq_true (Bool.and_eq_true_iff.mp ok).1).2.2
  simp [accept,ok,candidate,eq]

theorem no_retry {r : Run} {i j p q o test old} (later : i < j)
    (request : r.input i = .submit p o test) (ok : allow (r.state i) p o test = true) :
    allow (r.state j) q o old = false := by
  have bound := (clock r).ordered (i+1) j later
  change (r.state (i+1)).head.entries.length ≤ (r.state j).head.entries.length at bound
  rw [deterministic (r.step i),request,tick,consumed ok] at bound
  have ne : (r.state j).head.entries.length ≠ o.parent := by omega
  simp [allow,ne]

/-- Changed is solely an observation of consecutive public registers.
Vacant slots are ordinary versioned objects in this API. -/
structure Changed (r : Run) (i : Nat) (old new : Object) : Prop where
  before : old ∈ (r.state i).head.objects
  after : new ∈ (r.state (i+1)).head.objects
  key : new.key = old.key
  delta : new ≠ old

theorem seen (r : Run) (i : Nat) {o}
    (mem : o ∈ (r.state i).head.objects) :
    Lineage.observed (r.state i).head.scope (r.state i).head.entries o := by
  obtain ⟨s,_,path,_,_,_,_,_,files,_⟩ := Chain.checked (checked r i)
  exact ⟨s,path,by rw [files]; exact mem⟩

theorem routed {r : Run} {i last : Nat} {old new} (le : i < last)
    (diff : Changed r i old new) :
    ∃ p, issuer (r.input i) = some (.guest p) ∧ (r.state i).channel = some p ∧
      Serial.Routed (world r.ask) (r.state last).head (clock r) i (.guest p) old new := by
  rcases same_or_append (r.step i) with same | ⟨_,scope,e,app,issued,peer⟩
  · obtain ⟨_,u,_,_,_,_,_,_,_,_,files,_⟩ := Chain.checked (checked r i)
    have mem := diff.after
    rw [same] at mem
    exact (diff.delta (Serial.same_record files mem diff.before diff.key.symm)).elim
  · have fromOld := seen r i diff.before
    have toNew := seen r (i+1) diff.after
    obtain ⟨same,tail,all⟩ := extends_to r le
    rw [app] at toNew all
    rw [← scope,← same] at fromOld
    rw [← same] at toNew
    refine ⟨e.port,issued,peer,.inr ⟨(r.state i).head.entries,e,rfl,?_,rfl,
      ⟨⟨tail,?_⟩,fromOld,toNew,diff.key,diff.delta⟩⟩⟩
    · simp [clock,app]
    · simpa only [List.append_assoc,List.singleton_append] using all.symm

/-- All client-attributed changes, with owner, earlier read, exact bytes,
one responsible entry across the final history and all nine conditions.
The statement uses the real policy from the pinned project checkout. -/
theorem every_change {r : Run} {i last : Nat} {old new} (le : i < last)
    (diff : Changed r i old new) :
    let h := (r.state last).head
    h.spent ≤ 100 ∧ Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
      ∃ xs e s ans f, Serial.ChangeAt h xs e old new ∧
        issuer (r.input i) = some (.guest e.port) ∧ (r.state i).channel = some e.port ∧
        xs.length = (r.state i).head.entries.length ∧
        (∀ zs g first final, Serial.ChangeAt h zs g first final → first.key = old.key →
          first.version = old.version → xs = zs ∧ e = g) ∧
        Lineage.ReadBefore h xs e.port old ∧
        Chain.run h.scope xs = some s ∧ Mount.compute (Chain.context h.scope s e) = some ans ∧
        (ans.frames.filterMap Workspace.target).count old.key = 1 ∧ f ∈ ans.frames ∧
        f.port = e.port ∧ f.source = .guest (.edit old.key old.version new.text) ∧
        ∃ l q u, ans.frames = l ++ f :: q ∧ replay h.scope.setup (s.tape ++ l) = some u ∧
          Project.Intent.Permitted (history u.gate.monitor) (describe (f.base+1) f.input) := by
  let h := (r.state last).head
  obtain ⟨p,which,active,route⟩ := routed le diff
  rcases route with ⟨k,held⟩ | ⟨xs,e,pos,_,owns,change⟩
  · exact (no_raw _ _ _ _ held).elim
  have ok := checked r last
  obtain ⟨_,log,_,rolled,_,_,_,_,_,_,_,spent,_⟩ := Chain.checked ok
  have lim : h.spent ≤ 100 := by
    change (r.state last).head.spent ≤ 100
    rw [spent]
    exact budget (replay_exact rolled).1
  obtain ⟨ys,seq⟩ := change.cut
  obtain ⟨safe,ver,read,s,ans,f,_,path,go,once,there,port,edit,_,_,legal⟩ :=
    Lineage.explained ok seq change.before change.after change.key change.delta
  have id : e.port = p := Actor.guest.inj owns
  refine ⟨lim,safe,ver,xs,e,s,ans,f,change,by rw [id]; exact which,
    by rw [id]; exact active,pos.symm,?_,read,path,go,once,there,port,edit,legal⟩
  exact fun _ _ _ _ other same eq => Serial.unique_change ok change other same eq

/-- No double attribution at two distinct physical ticks in this machine.
No assumption of authentic deployment measurements is needed to derive
the protocol theorem. Those measurements belong to a real refinement. -/
theorem one_tick {r : Run} {i j : Nat} {old new first final}
    (a : Changed r i old new) (b : Changed r j first final)
    (key : first.key = old.key) (ver : first.version = old.version) :
    i = j ∧ old = first ∧ new = final := by
  let n := max i j + 1
  have li : i < n := by unfold n; omega
  have lj : j < n := by unfold n; omega
  obtain ⟨p,_,_,ab⟩ := routed li a
  obtain ⟨q,_,_,cd⟩ := routed lj b
  rcases ab with ⟨_,held⟩ | ⟨xs,e,x,y,_,left⟩
  · exact (no_raw _ _ _ _ held).elim
  rcases cd with ⟨_,held⟩ | ⟨zs,f,z,w,_,right⟩
  · exact (no_raw _ _ _ _ held).elim
  obtain ⟨rfl,rfl⟩ := Serial.unique_change (checked r n) left right key ver
  exact ⟨Serial.time_once x y z w,Serial.same_change left right key⟩

/-- Once denied, an arbitrary candidate has no effect on the register. -/
theorem refusal {s p o test} (no : allow s p o test = false) :
    tick s (.submit p o test) = s := by simp [tick,accept,no]

theorem stale_or_wrong {s p o test}
    (bad : s.channel ≠ some p ∨ s.head.scope.setup.epoch ≠ o.epoch ∨
      s.head.entries.length ≠ o.parent) : allow s p o test = false := by
  rcases bad with bad | bad | bad <;> simp [allow,bad]

/-- A boot record accepted by the very same checker and an arbitrary
sequence of inputs produce a run. In particular runs need not be provided
with proofs of correctness for individual inputs. -/
def states (start : Chain.History) (inputs : Nat → Input) : Nat → State
  | 0 => ⟨start,none⟩
  | n+1 => tick (states start inputs n) (inputs n)

def execute (start : Chain.History) (ok : Chain.check start = true) (empty : start.entries = [])
    (ask : Attempts) (inputs : Nat → Input) : Run where
  ask := ask
  input := inputs
  state := states start inputs
  start := ok
  empty := empty
  disconnected := rfl
  step _ := .normal


/-! Refinement from a separate model of immutable storage slots. The
private writer can supply any bytes, even incomplete or corrupt contents,
at the next location only. The actual ingress bytes are a separate input.
A flip checks those bytes, the actual slot contents and the proposal.
One atomic owner register holds the selector and the journal head.
The abstract store is not an assertion about fsync, rename or macOS. -/
namespace Slot

structure Disk where
  control : State
  current : Nat
  page : Nat → List Object

inductive Op where
  | openPort
  | crash
  | pause
  | stage (value : List Object)
  | flip (peer : Nat) (wire : String) (worker : Offer) (test : Option Chain.Report)

def selected (d : Disk) := d.page d.current

def bound (d : Disk) (wire : String) (o : Offer) : Bool :=
  decide (wire = o.raw ∧ d.page (d.current + 1) = o.objects ∧ d.current = o.parent)

def project (d : Disk) : Op → Input
  | .openPort => .connect
  | .crash => .disconnect
  | .pause | .stage _ => .idle
  | .flip p wire o test => if bound d wire o then .submit p o test else .idle

def move (d : Disk) : Op → Disk
  | .openPort => {d with control.channel := some d.control.head.tape.length}
  | .crash => {d with control.channel := none}
  | .pause => d
  | .stage value =>
    {d with page := fun index => if index = d.current + 1 then value else d.page index}
  | .flip p wire o test =>
    if bound d wire o && allow d.control p o test then
      {d with current := d.current + 1, control.head := candidate d.control.head p o test}
    else d

def Coherent (d : Disk) : Prop :=
  d.current = d.control.head.entries.length ∧ selected d = d.control.head.objects

theorem simulates (d : Disk) (op : Op) :
    (move d op).control = tick d.control (project d op) := by
  cases op with
  | flip p wire o test =>
    cases a : bound d wire o <;> cases b : allow d.control p o test <;>
      simp [project,move,accept,tick,a,b]
  | _ => rfl

theorem preserves {d : Disk} (good : Coherent d) (op : Op) : Coherent (move d op) := by
  cases op with
  | openPort | crash | pause => exact good
  | stage value => simpa [Coherent,selected,move] using good
  | flip p wire o test =>
    simp only [move]
    split
    · rename_i yes
      have slot := (of_decide_eq_true (Bool.and_eq_true_iff.mp yes).1).2.1
      exact ⟨by simp [candidate,good.1],slot⟩
    · exact good

theorem private_only (d : Disk) (value : List Object) :
    selected (move d (.stage value)) = selected d := by simp [selected,move]

theorem reject_relabel {d p wire o test}
    (wrong : wire ≠ o.raw ∨ d.page (d.current+1) ≠ o.objects ∨ d.current ≠ o.parent) :
    move d (.flip p wire o test) = d := by
  rcases wrong with no | no | no <;> simp [move,bound,no]

theorem immutable (d : Disk) (op : Op) (n) (le : n ≤ d.current) :
    d.current ≤ (move d op).current ∧ (move d op).page n = d.page n := by
  cases op with
  | openPort | crash | pause => exact ⟨Nat.le_refl _,rfl⟩
  | stage value =>
    have diff : n ≠ d.current + 1 := by omega
    simp [move,diff]
  | flip p wire o test => simp only [move]; split <;> simp

/-- External assumption of complete operation coverage. As with Step, an
unmediated raw action can replace the entire device in one physical tick. -/
inductive IOEdge (a : Attempts) (i : Nat) (d : Disk) (op : Op) : Disk → Prop where
  | run : IOEdge a i d op (move d op)
  | raw {after k p} : Topology.Holds (world a) k i (.guest p) → IOEdge a i d op after

structure Trace where
  attempts : Attempts
  disk : Nat → Disk
  action : Nat → Op
  genesis : Coherent (disk 0)
  accepted : Chain.check (disk 0).control.head = true
  empty : (disk 0).control.head.entries = []
  locked : (disk 0).control.channel = none
  transition : ∀ i, IOEdge attempts i (disk i) (action i) (disk (i+1))

theorem next_unique {a i d op e} (step : IOEdge a i d op e) : e = move d op := by
  cases step with
  | run => rfl
  | raw h => exact (no_raw _ _ _ _ h).elim

theorem follows (t : Trace) (i) : t.disk (i+1) = move (t.disk i) (t.action i) :=
  next_unique (t.transition i)

def toRun (t : Trace) : Run where
  ask := t.attempts
  input i := project (t.disk i) (t.action i)
  state i := (t.disk i).control
  start := t.accepted
  empty := t.empty
  disconnected := t.locked
  step i := by
    simp only [follows t i,simulates]
    exact .normal

theorem aligned (t : Trace) (n : Nat) : Coherent (t.disk n) := by
  induction n with
  | zero => exact t.genesis
  | succ n ih => rw [follows t n]; exact preserves ih _

theorem pinned (t : Trace) {i j : Nat} (le : i ≤ j) :
    (t.disk i).current ≤ (t.disk j).current ∧
    (t.disk j).page (t.disk i).current = selected (t.disk i) := by
  induction le with
  | refl => exact ⟨Nat.le_refl _,rfl⟩
  | step h ih =>
    rename_i j
    rw [follows t j]
    obtain ⟨inc,eq⟩ := immutable (t.disk j) (t.action j) _ ih.1
    exact ⟨Nat.le_trans ih.1 inc,eq.trans ih.2⟩

structure Delta (t : Trace) (i : Nat) (old new : Object) : Prop where
  before : old ∈ selected (t.disk i)
  after : new ∈ selected (t.disk (i+1))
  key : new.key = old.key
  delta : new ≠ old

theorem lift_delta {t i old new} (diff : Delta t i old new) :
    Changed (toRun t) i old new := by
  have b := diff.before
  have a := diff.after
  rw [(aligned t i).2] at b
  rw [(aligned t (i+1)).2] at a
  exact ⟨b,a,diff.key,diff.delta⟩

theorem physical_source {t i old new} (change : Delta t i old new) :
    ∃ p wire o test, t.action i = .flip p wire o test ∧ wire = o.raw ∧
      (t.disk i).control.channel = some p ∧ (t.disk i).page ((t.disk i).current+1) = o.objects ∧
      (t.disk i).current = o.parent ∧ (t.disk (i+1)).current = o.parent + 1 ∧
      (t.disk (i+1)).control.head.entries =
        (t.disk i).control.head.entries ++ [entry (t.disk i).control.head p o test] ∧
      (entry (t.disk i).control.head p o test).raw = wire := by
  have ne : selected (t.disk (i+1)) ≠ selected (t.disk i) := by
    intro same
    have mem := change.after
    rw [same,(aligned t i).2] at mem
    obtain ⟨_,u,_,_,_,_,_,_,_,_,eq,_⟩ := Chain.checked (checked (toRun t) i)
    exact change.delta (Serial.same_record eq mem (lift_delta change).before change.key.symm)
  rw [follows t i] at ne ⊢
  cases op : t.action i with
  | openPort | crash | pause => rw [op] at ne; exact (ne rfl).elim
  | stage value => rw [op] at ne; exact (ne (private_only ..)).elim
  | flip p wire o test =>
    rw [op] at ne
    simp only [move] at ne ⊢
    split at ne
    · rename_i yes
      obtain ⟨pre,ok⟩ := Bool.and_eq_true_iff.mp yes
      have peer := (of_decide_eq_true (Bool.and_eq_true_iff.mp ok).1).1
      obtain ⟨raw,slot,parent⟩ := of_decide_eq_true pre
      rw [ite_eq_left yes]
      exact ⟨p,wire,o,test,rfl,raw,peer,slot,parent,congrArg (· + 1) parent,rfl,raw.symm⟩
    · exact (ne rfl).elim


/-- Start with two selected pages, not an alleged policy transition.
The authenticated byte string itself is the entry authorized by the
original Lean kernel, even if the worker has different private data. -/
theorem every_visible {t : Trace} {i last : Nat} {old new} (le : i < last)
    (diff : Delta t i old new) :
    let h := (t.disk last).control.head
    h.spent ≤ 100 ∧ Names.reserved old.key = false ∧ new.version = old.version + 1 ∧
    ∃ p wire o test xs e s ans f, t.action i = .flip p wire o test ∧
      e.port = p ∧ (t.disk i).control.channel = some p ∧ e.raw = wire ∧
      Serial.ChangeAt h xs e old new ∧ Lineage.ReadBefore h xs p old ∧
      (∀ zs g first final, Serial.ChangeAt h zs g first final → first.key = old.key →
        first.version = old.version → xs = zs ∧ e = g) ∧
      Chain.run h.scope xs = some s ∧ Mount.compute (Chain.context h.scope s e) = some ans ∧
      (ans.frames.filterMap Workspace.target).count old.key = 1 ∧ f ∈ ans.frames ∧
      f.port = p ∧ f.source = .guest (.edit old.key old.version new.text) ∧
      ∃ l q u, ans.frames = l ++ f :: q ∧ replay h.scope.setup (s.tape ++ l) = some u ∧
        Project.Intent.Permitted (history u.gate.monitor) (describe (f.base+1) f.input) := by
  obtain ⟨p,wire,o,test,op,_,peer,_,_,_,next,actual⟩ := physical_source diff
  obtain ⟨lim,safe,ver,xs,e,s,ans,f,change,_,_,len,unique,read,rest⟩ :=
    every_change le (lift_delta diff)
  obtain ⟨ys,seq⟩ := change.cut
  obtain ⟨tail,all⟩ := (extends_to (toRun t) le).2
  change (t.disk (i+1)).control.head.entries ++ tail = (t.disk last).control.head.entries at all
  rw [next,List.append_assoc,List.singleton_append] at all
  have both := seq.symm.trans all.symm
  have eq := (List.cons.inj (List.append_inj_right both len)).1
  subst e
  exact ⟨lim,safe,ver,p,wire,o,test,xs,_,s,ans,f,op,rfl,peer,actual,change,read,unique,rest⟩

theorem once {t : Trace} {i j : Nat} {old new first final}
    (a : Delta t i old new) (b : Delta t j first final)
    (key : first.key = old.key) (ver : first.version = old.version) :
    i = j ∧ old = first ∧ new = final :=
  one_tick (lift_delta a) (lift_delta b) key ver

/-- All primitive inputs, including arbitrary staging data, generate a
trace from a checked empty origin. Post-crash execution is modeled by
disconnecting and preserving the single durable selector. -/
def start (h : Chain.History) : Disk :=
  ⟨⟨h,none⟩,0,fun _ => h.objects⟩

def drive (h : Chain.History) (ops : Nat → Op) : Nat → Disk
  | 0 => start h
  | n+1 => move (drive h ops n) (ops n)

def executeDisk (h : Chain.History) (ok : Chain.check h = true) (empty : h.entries = [])
    (ask : Attempts) (ops : Nat → Op) : Trace where
  attempts := ask
  disk := drive h ops
  action := ops
  genesis := ⟨by simp [drive,start,empty],rfl⟩
  accepted := ok
  empty := empty
  locked := rfl
  transition _ := .run

end Slot

namespace Limits

/-- If two worlds have the same trusted observation but disagree on a
property, no function of that observation alone can distinguish them.
This rules out a precise, accepting-and-rejecting decision. It does not
rule out conservative refusal. -/
theorem same_view {W V : Type} (observe : W → V) (good : W → Prop)
    (a b : W) (eq : observe a = observe b) (yes : good a) (no : ¬good b) :
    ¬∃ test : V → Bool, ∀ w, test (observe w) = true ↔ good w := by
  rintro ⟨test,exactTest⟩
  apply no
  apply (exactTest b).mp
  rw [← eq]
  exact (exactTest a).mpr yes

-- Two visible endpoints are insufficient to establish the property
-- "no intermediate modification", even if the log is also compared.
structure Sample where
  first : Nat
  middle : Nat
  last : Nat
  journal : List Nat

def ends (s : Sample) := (s.first,s.last,s.journal)

theorem endpoints_miss_transient :
    ¬∃ test : Nat × Nat × List Nat → Bool, ∀ w : Sample,
      test (ends w) = true ↔ w.middle = w.first :=
  same_view ends (fun w => w.middle = w.first)
    ⟨1,1,1,[]⟩ ⟨1,2,1,[]⟩ rfl rfl (by decide)

structure Restore where
  image : List Nat
  committed : Nat

/-- A bit-for-bit restoration of all local state cannot prove freshness.
A fresh fact outside that rollback domain is needed. -/
theorem rollback_indistinguishable :
    ¬∃ test : List Nat → Bool, ∀ w : Restore,
      test w.image = true ↔ w.image.length = w.committed :=
  same_view Restore.image (fun w => w.image.length = w.committed)
    ⟨[7],1⟩ ⟨[7],2⟩ rfl rfl (by decide)

/-- A receipt can bind a value and still not attest to the occurrence of
the external computation if there is no trustworthy reporting channel. -/
theorem report_alone (r : Chain.Report) :
    ¬∃ test : Chain.Report → Bool, ∀ w : Chain.Report × Bool,
      test w.1 = true ↔ w.2 = true :=
  same_view Prod.fst (fun w => w.2 = true)
    (r,true) (r,false) rfl rfl (by simp)

end Limits
theorem rejected_packet {s : State} {p o test before}
    (path : Chain.run s.head.scope s.head.entries = some before)
    (no : Chain.step s.head.scope before (entry s.head p o test) = none) :
    allow s p o test = false := by
  cases h : allow s p o test with
  | false => rfl
  | true =>
    have ok := (Bool.and_eq_true_iff.mp h).2
    obtain ⟨_,_,accepted,_⟩ := Chain.checked ok
    change Chain.run s.head.scope (s.head.entries ++ entry s.head p o test :: []) = _ at accepted
    obtain ⟨_,_,start,go,_⟩ := Chain.cut accepted
    obtain rfl := Option.some.inj (path.symm.trans start)
    rw [no] at go
    contradiction

end AgentGuard.L1.Runtime.Owner
