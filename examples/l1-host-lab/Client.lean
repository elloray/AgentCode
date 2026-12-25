import AgentGuard.L1.Runtime.Supervisor

/-!
Experimental capability for a connected client. Only the operator can
supply the port and candidate wire command. The packet is a separate
untrusted string. A check compares both parses before the normal router.
-/
namespace AgentGuard.L1.Runtime.Client
open Mediation Mediation.Gateway Mediation.Gateway.Isolated Host Supervisor

def localAction : Action → Bool
  | .read _ | .edit .. | .test | .stop => true
  | .push .. | .fetch _ => false

def parse (raw : String) : Option (Nat × Action) := do
  let j ← (Text.parse raw).toOption
  let xs ← j.getObj?.toOption
  guard (xs.length == 2)
  let v ← ((j.getObjVal? "revision").bind Json.getNat?).toOption
  let a ← ((j.getObjVal? "action").bind Wire.action).toOption
  return (v,a)

structure Envelope where
  port : Nat
  raw : String
  wire : String

def unpack (msg : String) : Option Envelope := do
  let j ← (Text.parse msg).toOption
  let xs ← j.getArr?.toOption
  match xs.toList with
  | [p, .str raw, .str wire] => return ⟨← p.getNat?.toOption,raw,wire⟩
  | _ => none

def check (x : Envelope) : Bool :=
  match parse x.raw, Wire.decode x.wire with
  | some (v,a), .prepare f _ =>
    localAction a && decide (f.port = x.port ∧ f.base = v ∧ f.source = .guest a)
  | _, _ => false

def transmit (b : Setup) (s : Runner) (msg : String) : Option (Runner × String) := do
  let x ← unpack msg
  guard (check x)
  Wire.transmit b s x.wire

def Limited (f : Frame) : Prop := ∃ a, f.source = .guest a ∧ localAction a = true

theorem binding {x} (valid : check x = true) :
    ∃ a f seen, parse x.raw = some (f.base,a) ∧ Wire.decode x.wire = .prepare f seen ∧
      f.port = x.port ∧ f.source = .guest a ∧ localAction a = true := by
  unfold check at valid
  split at valid
  · rename_i v a f seen packet prepared
    obtain ⟨localOk,port,rfl,src⟩ := (Bool.and_eq_true_iff.mp valid).imp_right (decide_eq_true_eq.mp ·)
    exact ⟨a,f,seen,packet,prepared,port,src,localOk⟩
  · contradiction

/-- Binds the original client bytes, the host-owned channel, the command
parsed by the kernel, and the actual serialized grant. -/
theorem issued {b h s msg t text serial spent halted files pending}
    (path : Physical.Runs (system b) h s) (sent : transmit b s msg = some (t,text))
    (seen : Wire.readLine text = some (.full .issued serial spent halted files pending)) :
    ∃ x a f, unpack msg = some x ∧ parse x.raw = some (s.live.serial,a) ∧
      pending = some f ∧ f.port = x.port ∧ f.source = .guest a ∧ localAction a = true ∧
      Dispatch b s t (Wire.decode x.wire) f ∧ serial = s.live.serial + 1 ∧ spent ≤ 100 ∧
      files = backend (snapshot b s.live) (.guest a) := by
  unfold transmit at sent
  obtain ⟨x,unpacked,rest⟩ := Option.bind_eq_some_iff.mp sent
  by_cases ok : check x = true
  · have tx : Wire.transmit b s x.wire = some (t,text) := by simpa [ok,guard] using rest
    obtain ⟨f,pend,d,seq,_,cap,_,after⟩ := Wire.serialized_dispatch path tx seen
    obtain ⟨a,g,obs,packet,prep,port,src,bounded⟩ := binding ok
    obtain ⟨rfl,rfl⟩ := Request.prepare.inj (prep.symm.trans d.before)
    rw [d.binding.2.1] at packet seq
    rw [src] at after
    exact ⟨_,_,_,unpacked,packet,pend,port,src,bounded,d,seq,cap,after⟩
  · simp [ok,guard] at rest; contradiction

inductive Input where
  | request (msg : String)
  | persist | apply | receipt (msg : String) | record | confirm | finish | lost

def signal : Input → Signal
  | .request msg =>
    match unpack msg with
    | some x => if check x then .offer .guest x.wire else .lost
    | none => .lost
  | .persist => .persist
  | .apply => .apply
  | .receipt msg => .receipt msg
  | .record => .record
  | .confirm => .confirm
  | .finish => .finish
  | .lost => .lost

theorem origin {b s x f obs} (eq : (advance b s (signal x)).1 = .prepare f obs) :
    Limited f := by
  cases x with
  | request msg =>
    rw [signal] at eq
    split at eq
    · split at eq
      · rename_i valid
        obtain ⟨a,g,seen,_,cmd,_,src,ok⟩ := binding valid
        rw [advance,offer] at eq
        split at eq
        · rw [cmd] at eq
          simp [src,matchesSource] at eq
          split at eq
          · obtain ⟨rfl,rfl⟩ := Host.Event.prepare.inj eq
            exact ⟨_,src,ok⟩
          · contradiction
        · contradiction
      · contradiction
    · contradiction
  | receipt =>
    rw [signal,advance,receive] at eq
    repeat first | contradiction | split at eq
  | lost => contradiction
  | _ => rw [signal,advance] at eq; split at eq <;> contradiction

def Restricted : Stage → Prop
  | .issued f _ | .pending f _ => Limited f
  | _ => True

def Private (d : Assets) : Prop := d.packets = [] ∧ d.pushes = [] ∧ d.approvals = []

theorem retained {s f} (prior : Private s) (limit : Limited f) :
    Private (physical s f) := by
  obtain ⟨a,src,ok⟩ := limit
  cases a <;> simp [localAction] at ok <;> simpa [Private,physical,src] using prior

theorem preserve {b r s e t} (ok : r.valid = true)
    (step : Step b r s e t) (x : Input) (eq : (advance b s (signal x)).1 = e)
    (before : Restricted s.stage ∧ Private s.device) : Restricted t.stage ∧ Private t.device := by
  obtain ⟨stage,prev⟩ := before
  cases step with
  | prepare => exact ⟨origin eq,prev⟩
  | persist waiting => rw [waiting] at stage; exact ⟨stage,prev⟩
  | apply waiting => rw [waiting] at stage; exact ⟨trivial,retained prev stage⟩
  | direct held => exact False.elim (no_direct ok _ held)
  | idle => exact ⟨stage,prev⟩
  | disconnect =>
    refine ⟨?_,prev⟩
    cases s.stage <;> simp [crash,Restricted]
  | _ => exact ⟨trivial,prev⟩

/-- All schedules, even with fabricated receipt strings, retries and crashes.
This statement concerns the three modeled effect lists on this route. -/
theorem prefix_closed (b : Setup) (r : Isolation) (ok : r.valid = true) (xs : List Input) :
    let s := Supervisor.execute b (xs.map signal)
    Restricted s.stage ∧ Private s.device := by
  induction xs using Host.reverseInduction with
  | nil => exact ⟨trivial,rfl,rfl,rfl⟩
  | append_singleton xs x ih =>
    have step := preserve ok (refines b r (Supervisor.execute b (xs.map signal)) (signal x)) x rfl ih
    simpa [Supervisor.execute] using step

theorem all_clients {boot b init} (accepted : Wire.boot boot = some (b,init)) (xs : List Input) :
    let s := Supervisor.execute b (xs.map signal)
    Private s.device ∧ count s.device ≤ 100 ∧ (s.trace.map Frame.base).Nodup ∧
      (∀ k, Names.reserved k = true → s.device.files k = b.volume k) ∧
      (∀ now, s.current.gate.monitor.phase = .stopped now → s.device.files ≠ b.volume →
        passed s.device.files) := by
  obtain ⟨r,_,_,_,_,_,ok,_,_,all⟩ := all_signals accepted
  obtain ⟨unique,_,bound,reserved,_,tested,_⟩ := all (xs.map signal)
  exact ⟨(prefix_closed b r ok xs).2,bound,unique,reserved,tested⟩

end AgentGuard.L1.Runtime.Client
