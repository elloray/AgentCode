import AgentGuard.L1.Runtime.Backend

/-!
The effect boundary is separate from the authorization boundary. The
backend is deliberately allowed to operate on an unguarded frame. A
transition in the protected supervisor determines when it is reachable.
A rejected operation, an in-flight operation and an observed effect are
distinct even if the process dies between any two persistence operations.
-/
namespace AgentGuard.L1.Runtime.Host
open Mediation Mediation.Gateway Mediation.Gateway.Isolated

inductive Stage where
  | ready
  | issued (f : Frame) (post : Live)
  | pending (f : Frame) (post : Live)
  | applied (f : Frame)
  | checked (f : Frame)
  | recorded (f : Frame)
  | confirmed (f : Frame)
  | frozen

structure World where
  current : Live
  device : Assets
  volume : List Object
  trace : List Frame
  stage : Stage

def begin (b : Setup) : World :=
  ⟨origin b,empty b.volume,snapshot b (origin b),[],.ready⟩

/-- Resource semantics without a policy test. Read means sealing the
specified bytes for delivery to this port, even if its pipe later closes.
Publication is a local ref update. A packet denotes one dispatch attempt. -/
def physical (a : Assets) (f : Frame) : Assets :=
  match f.source with
  | .guest (.read k) =>
    {a with disclosed := ⟨f.port+1,k,a.files k⟩ :: a.disclosed
            seen := fun p z => if p = f.port+1 ∧ z = k then some (a.files z) else a.seen p z}
  | .guest (.edit k _ x) =>
    {a with files := updateVolume a.files k x, edits := a.edits+1
            seen := fun p z => if z = k then none else a.seen p z}
  | .guest (.push br force) =>
    {a with pushes := ⟨br,force,a.files a.files.artifact⟩ :: a.pushes}
  | .guest (.fetch h) => {a with packets := ⟨h,"GET /"⟩ :: a.packets}
  | .approval br => {a with approvals := br :: a.approvals}
  | .guest .test | .guest .stop => a

def operate (s : World) (f : Frame) (post : Live) : World :=
  ⟨post,physical s.device f,backend s.volume f.source,s.trace ++ [f],.applied f⟩

def crash : Stage → Stage
  | .ready | .issued .. => .ready
  | .confirmed f => .confirmed f
  | _ => .frozen

inductive Event where
  | prepare (f : Frame) (observed : List Object)
  | persist
  | apply (f : Frame)
  | acknowledge (f : Frame) (observed : List Object)
  | record
  | confirm
  | finish
  | disconnect
  | idle
  | direct (power : Power)

/-- A direct capability admits *any* replacement, including an unlogged
transient change and a rollback. A successful mediated apply does not
contain a permission or a history premise. -/
inductive Step (b : Setup) (r : Isolation) : World → Event → World → Prop where
  | prepare {s f observed t} : s.stage = .ready →
      tick b ⟨s.current,.ready⟩ (.prepare f observed) = (t,.issued) →
      Step b r s (.prepare f observed) {s with stage := .issued f t.live}
  | persist {s f t} : s.stage = .issued f t →
      Step b r s .persist {s with stage := .pending f t}
  | apply {s f t} : s.stage = .pending f t →
      Step b r s (.apply f) (operate s f t)
  | acknowledge {s f ack observed t} : s.stage = .applied f →
      tick b ⟨s.current,.pending f⟩ (.confirm ack observed) = (t,.confirmed) →
      Step b r s (.acknowledge ack observed) {s with stage := .checked f}
  | record {s f} : s.stage = .checked f →
      Step b r s .record {s with stage := .recorded f}
  | confirm {s f} : s.stage = .recorded f →
      Step b r s .confirm {s with stage := .confirmed f}
  | finish {s f} : s.stage = .confirmed f →
      Step b r s .finish {s with stage := .ready}
  | disconnect {s} : Step b r s .disconnect {s with stage := crash s.stage}
  | idle {s} : Step b r s .idle s
  | direct {s t k} : CanHold (r.layout k) 1 → Step b r s (.direct k) t

def source : Event → Inlet
  | .apply f => f.inlet
  | _ => .idle

def machine (b : Setup) (r : Isolation) : Physical.System World Event where
  initial s := s = begin b
  step := Step b r
  source _ := source
  data s := s.device
  phase s := s.current.gate.monitor.phase

def replay (b : Setup) (xs : List Frame) : Option Live :=
  xs.foldlM (grant b) (origin b)

def bound (b : Setup) (s : World) : Prop :=
  match s.stage with
  | .issued f t | .pending f t => grant b s.current f = some t
  | _ => True

structure Consistent (b : Setup) (s : World) : Prop where
  media : s.device = s.current.gate.items
  files : s.volume = snapshot b s.current
  history : replay b s.trace = some s.current
  serial : s.trace.length = s.current.serial
  outstanding : bound b s

theorem physical_refines (a f) : physical a f = applyIO a f.input := by
  rcases f with ⟨e,b,p,i⟩
  cases i with
  | guest k => cases k <;> rfl
  | approval => rfl

theorem no_direct {r : Isolation} (ok : r.valid = true) (k) :
    ¬CanHold (r.layout k) 1 := by
  intro held
  have bad := (isolated ok k).1 _ held
  simp [Isolation.layout] at bad

theorem ready_binding {b s f t} (ok : Consistent b s) (h : s.stage = .pending f t) :
    grant b s.current f = some t := by
  have x := ok.outstanding
  simpa [bound,h] using x

theorem appended {b xs s f t} (h : replay b xs = some s)
    (step : grant b s f = some t) : replay b (xs ++ [f]) = some t := by
  unfold replay at *
  rw [List.foldlM_append,h]
  simp [step]

theorem consistent {b r h s} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) : Consistent b s := by
  induction path with
  | boot init =>
    rw [show _ = begin b from init]
    exact ⟨rfl,rfl,rfl,rfl,True.intro⟩
  | @next _ s e t path step ih =>
    change Step b r s e t at step
    cases step with
    | prepare _ sent =>
      obtain ⟨_,_,eq,g,_⟩ := release sent
      obtain ⟨rfl,_⟩ := Request.prepare.inj eq
      exact ⟨ih.media,ih.files,ih.history,ih.serial,g⟩
    | persist issued =>
      have g := ih.outstanding
      rw [bound,issued] at g
      exact ⟨ih.media,ih.files,ih.history,ih.serial,g⟩
    | @apply f post pending =>
      have g := ready_binding ih pending
      have c := (granted g).2.1
      refine ⟨?_,?_,appended ih.history g,?_,True.intro⟩
      · change physical s.device f = post.gate.items
        rw [physical_refines,ih.media,(committed c).2.2]
      · change backend s.volume f.source = snapshot b post
        rw [ih.files,finite_refines g]
      · simp [operate,ih.serial,(granted g).2.2.1]
    | disconnect =>
      refine ⟨ih.media,ih.files,ih.history,ih.serial,?_⟩
      cases s.stage <;> simp [bound,crash]
    | idle => exact ih
    | direct held => exact False.elim (no_direct ok _ held)
    | _ => exact ⟨ih.media,ih.files,ih.history,ih.serial,True.intro⟩

end AgentGuard.L1.Runtime.Host
