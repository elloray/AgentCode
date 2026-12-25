import AgentGuard.L1.Runtime.Supervisor

/-!
Production client capability and connection lifecycle (L1.11).
Only the trusted supervisor supplies the connection port, monotonic
minimum request identifier, attempt counter, and candidate kernel wire
command. The raw client packet is decoded independently and cross-checked
against every host-owned binding before entering `Wire.transmit`.
-/
namespace AgentGuard.L1.Runtime.Client
open Mediation Mediation.Gateway Mediation.Gateway.Isolated Host Supervisor

def maxAttempts : Nat := 256

def localAction : Action → Bool
  | .read _ | .edit .. | .test | .stop => true
  | .push .. | .fetch _ => false

/-- Strict untrusted client packet: exactly `id`, `revision`, and `action`.
No slot exists for port, epoch, head, peer identity, role, or approval. -/
def parse (raw : String) : Option (Nat × Nat × Action) := do
  let j ← (Text.parse raw).toOption
  let xs ← j.getObj?.toOption
  guard (xs.length == 3)
  let reqId ← ((j.getObjVal? "id").bind Json.getNat?).toOption
  guard (reqId < 18446744073709551615)
  let rev ← ((j.getObjVal? "revision").bind Json.getNat?).toOption
  let a ← ((j.getObjVal? "action").bind Wire.action).toOption
  return (reqId,rev,a)

structure Envelope where
  port : Nat
  minId : Nat
  attempts : Nat
  raw : String
  wire : String
  deriving DecidableEq, Repr

def unpack (msg : String) : Option Envelope := do
  let j ← (Text.parse msg).toOption
  let xs ← j.getArr?.toOption
  match xs.toList with
  | [p, m, k, .str raw, .str wire] =>
    return ⟨← p.getNat?.toOption,← m.getNat?.toOption,← k.getNat?.toOption,raw,wire⟩
  | _ => none

def check (x : Envelope) : Bool :=
  match parse x.raw, Wire.decode x.wire with
  | some (reqId,v,a), .prepare f _ =>
    localAction a &&
    decide (f.port = x.port ∧ f.base = v ∧ f.source = .guest a ∧
      x.minId ≤ reqId ∧ x.attempts < maxAttempts)
  | _, _ => false

def transmit (b : Setup) (s : Runner) (msg : String) : Option (Runner × String) := do
  let x ← unpack msg
  guard (check x)
  Wire.transmit b s x.wire

def Limited (f : Frame) : Prop := ∃ a, f.source = .guest a ∧ localAction a = true

theorem parse_distinct_fields {raw reqId rev a} (ok : parse raw = some (reqId,rev,a)) :
    ∃ j xs, Text.parse raw = .ok j ∧ j = .obj xs ∧ (xs.map Prod.fst).Nodup ∧ xs.length = 3 := by
  unfold parse at ok
  obtain ⟨j,hj,rest1⟩ := Option.bind_eq_some_iff.mp ok
  cases hp : Text.parse raw with
  | error e => simp [hp,Except.toOption] at hj
  | ok j' =>
    rw [hp] at hj
    obtain rfl := Option.some.inj hj
    obtain ⟨xs,hxs,rest2⟩ := Option.bind_eq_some_iff.mp rest1
    cases j' with
    | obj kvs =>
      simp only [Json.getObj?,Except.toOption,Option.some.injEq] at hxs
      subst hxs
      obtain ⟨_,hguard,_⟩ := Option.bind_eq_some_iff.mp rest2
      have hlen : kvs.length = 3 := by
        by_cases h : kvs.length = 3
        · exact h
        · simp [guard,h] at hguard
      exact ⟨.obj kvs,kvs,rfl,rfl,(Text.distinct_fields hp .here).1,hlen⟩
    | _ => simp [Json.getObj?,Except.toOption] at hxs

theorem binding {x} (valid : check x = true) :
    ∃ reqId a f seen, parse x.raw = some (reqId,f.base,a) ∧ Wire.decode x.wire = .prepare f seen ∧
      f.port = x.port ∧ f.source = .guest a ∧ localAction a = true ∧
      x.minId ≤ reqId ∧ x.attempts < maxAttempts := by
  unfold check at valid
  split at valid
  · rename_i reqId v a f seen packet prepared
    obtain ⟨localOk,port,rfl,src,freshId,underCap⟩ :=
      (Bool.and_eq_true_iff.mp valid).imp_right (decide_eq_true_eq.mp ·)
    exact ⟨reqId,a,f,seen,packet,prepared,port,src,localOk,freshId,underCap⟩
  · contradiction

theorem reject_replay_id {x reqId rev a}
    (parsed : parse x.raw = some (reqId,rev,a)) (stale : reqId < x.minId) :
    check x = false := by
  cases h : check x with
  | false => rfl
  | true =>
    obtain ⟨id',_,_,_,p,_,_,_,_,ge,_⟩ := binding h
    rw [parsed] at p
    have eqId : reqId = id' := congrArg Prod.fst (Option.some.inj p)
    omega

theorem reject_over_limit {x} (over : maxAttempts ≤ x.attempts) :
    check x = false := by
  cases h : check x with
  | false => rfl
  | true =>
    obtain ⟨_,_,_,_,_,_,_,_,_,_,lt⟩ := binding h
    omega

theorem reject_nonlocal {x reqId rev a}
    (parsed : parse x.raw = some (reqId,rev,a)) (denied : localAction a = false) :
    check x = false := by
  cases h : check x with
  | false => rfl
  | true =>
    obtain ⟨_,a',_,_,p,_,_,_,ok,_,_⟩ := binding h
    rw [parsed] at p
    have eqA : a = a' := congrArg (fun t => t.2.2) (Option.some.inj p)
    rw [eqA,ok] at denied
    contradiction

/-- Binds the original client bytes, monotonic request identifier, attempt limit,
host-owned channel port, kernel-decoded command, and serialized grant. -/
theorem issued {b h s msg t text serial spent halted files pending}
    (path : Physical.Runs (system b) h s) (sent : transmit b s msg = some (t,text))
    (seen : Wire.readLine text = some (.full .issued serial spent halted files pending)) :
    ∃ x reqId a f, unpack msg = some x ∧ parse x.raw = some (reqId,s.live.serial,a) ∧
      pending = some f ∧ f.port = x.port ∧ f.source = .guest a ∧ localAction a = true ∧
      x.minId ≤ reqId ∧ x.attempts < maxAttempts ∧
      Dispatch b s t (Wire.decode x.wire) f ∧ serial = s.live.serial + 1 ∧ spent ≤ 100 ∧
      files = backend (snapshot b s.live) (.guest a) := by
  unfold transmit at sent
  obtain ⟨x,unpacked,rest⟩ := Option.bind_eq_some_iff.mp sent
  by_cases ok : check x = true
  · have tx : Wire.transmit b s x.wire = some (t,text) := by simpa [ok,guard] using rest
    obtain ⟨f,pend,d,seq,_,cap,_,after⟩ := Wire.serialized_dispatch path tx seen
    obtain ⟨reqId,a,g,obs,packet,prep,port,src,bounded,freshId,underCap⟩ := binding ok
    obtain ⟨rfl,rfl⟩ := Request.prepare.inj (prep.symm.trans d.before)
    rw [d.binding.2.1] at packet seq
    rw [src] at after
    exact ⟨_,_,_,_,unpacked,packet,pend,port,src,bounded,freshId,underCap,d,seq,cap,after⟩
  · simp [ok,guard] at rest; contradiction

/-! ## Connection Lifecycle State Machine (L1.11)

Models handshake (`connect`), active peer generation, per-connection monotonic
request IDs, attempt cap, single-writer lock exclusivity, disconnect/timeout
closure or freeze, and cross-connection budget/safety invariants. -/

structure Conn where
  gen : Nat
  port : Nat
  nextId : Nat
  attempts : Nat
  deriving DecidableEq, Repr

structure ServiceState where
  world : Host.World
  nextGen : Nat
  active : Option Conn
  closed : List Nat

def initService (b : Setup) : ServiceState :=
  ⟨begin b,0,none,[]⟩

inductive Input where
  | connect
  | request (gen : Nat) (raw : String) (wire : String)
  | persist
  | apply
  | receipt (msg : String)
  | record
  | confirm
  | finish
  | disconnect
  | timeout

def isReady : Stage → Bool
  | .ready => true
  | _ => false

def isStopped (w : Host.World) : Bool :=
  match w.current.gate.monitor.phase with
  | .stopped _ => true
  | _ => false

def stepSignal (s : ServiceState) : Input → Option Signal
  | .request gen raw wire =>
    match s.active with
    | some c =>
      if c.gen == gen then
        let env : Envelope := ⟨c.port,c.nextId,c.attempts,raw,wire⟩
        if check env then some (.offer .guest wire) else none
      else none
    | none => none
  | .persist => if s.active.isSome then some .persist else none
  | .apply => if s.active.isSome then some .apply else none
  | .receipt msg => if s.active.isSome then some (.receipt msg) else none
  | .record => if s.active.isSome then some .record else none
  | .confirm => if s.active.isSome then some .confirm else none
  | .finish => if s.active.isSome then some .finish else none
  | .disconnect | .timeout => if s.active.isSome then some .lost else none
  | .connect => none

def nextWorld (b : Setup) (s : ServiceState) (x : Input) : Host.World :=
  match stepSignal s x with
  | some sig => (advance b s.world sig).2
  | none => s.world

/-- The transport serializes each transaction. Denials do not consume
an ID, while every frame counts toward the independent attempt budget. -/
def issuedFromReady : Stage → Stage → Bool
  | .ready, .issued .. => true
  | _, _ => false

def step (b : Setup) (s : ServiceState) (x : Input) : ServiceState :=
  let w := nextWorld b s x
  match x with
  | .connect =>
    match s.active with
    | none =>
      if isReady s.world.stage && !isStopped s.world then
        ⟨w,s.nextGen+1,some ⟨s.nextGen,s.world.current.serial,1,0⟩,s.closed⟩
      else s
    | some _ => s
  | .request gen raw wire =>
    match s.active with
    | some c =>
      if c.gen == gen then
        let env : Envelope := ⟨c.port,c.nextId,c.attempts,raw,wire⟩
        let nextAttempts := min (c.attempts + 1) maxAttempts
        let updatedId :=
          if check env && issuedFromReady s.world.stage w.stage then
            match parse raw with
            | some (reqId,_,_) => reqId + 1
            | none => c.nextId
          else c.nextId
        -- On the last frame the supervisor must still finish or freeze any
        -- issued effect. No more offers are accepted before disconnect.
        ⟨w,s.nextGen,some {c with nextId := updatedId, attempts := nextAttempts},s.closed⟩
      else s
    | none => s
  | .disconnect | .timeout =>
    match s.active with
    | some c => ⟨w,s.nextGen,none,c.gen :: s.closed⟩
    | none => s
  | _ => {s with world := w}

def run (b : Setup) (xs : List Input) : ServiceState :=
  xs.foldl (step b) (initService b)

def Restricted : Stage → Prop
  | .issued f _ | .pending f _ => Limited f
  | _ => True

def Private (d : Assets) : Prop := d.packets = [] ∧ d.pushes = [] ∧ d.approvals = []

structure HandleInv (s : ServiceState) : Prop where
  activeFresh : ∀ c, s.active = some c → c.gen < s.nextGen ∧ c.gen ∉ s.closed ∧ c.attempts ≤ maxAttempts
  closedOld : ∀ g ∈ s.closed, g < s.nextGen
  closedNodup : s.closed.Nodup

theorem signal_limited {b s x sig f obs}
    (hs : stepSignal s x = some sig) (eq : (advance b s.world sig).1 = .prepare f obs) :
    Limited f := by
  cases x with
  | connect => simp [stepSignal] at hs
  | request gen raw wire =>
    simp only [stepSignal] at hs
    cases hact : s.active with
    | none => simp [hact] at hs
    | some c =>
      simp only [hact] at hs
      by_cases hg : (c.gen == gen) = true
      · simp only [hg,ite_true] at hs
        by_cases hc : check ⟨c.port,c.nextId,c.attempts,raw,wire⟩ = true
        · simp only [hc,ite_true,Option.some.injEq] at hs
          subst hs
          obtain ⟨_,a,g,seen,_,cmd,_,src,ok,_,_⟩ := binding hc
          rw [advance,offer] at eq
          split at eq
          · rw [cmd] at eq
            simp [src,matchesSource] at eq
            split at eq
            · obtain ⟨rfl,rfl⟩ := Host.Event.prepare.inj eq
              exact ⟨a,src,ok⟩
            · contradiction
          · contradiction
        · simp [hc] at hs
      · simp [hg] at hs
  | receipt msg =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      rw [advance,receive] at eq
      repeat first | contradiction | split at eq
    · contradiction
  | disconnect =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      contradiction
    · contradiction
  | timeout =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      contradiction
    · contradiction
  | persist =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      rw [advance] at eq; split at eq <;> contradiction
    · contradiction
  | apply =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      rw [advance] at eq; split at eq <;> contradiction
    · contradiction
  | record =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      rw [advance] at eq; split at eq <;> contradiction
    · contradiction
  | confirm =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      rw [advance] at eq; split at eq <;> contradiction
    · contradiction
  | finish =>
    simp only [stepSignal] at hs
    split at hs
    · obtain rfl := Option.some.inj hs
      rw [advance] at eq; split at eq <;> contradiction
    · contradiction

theorem retained {d f} (prior : Private d) (limit : Limited f) :
    Private (physical d f) := by
  obtain ⟨a,src,ok⟩ := limit
  cases a <;> simp [localAction] at ok <;> simpa [Private,physical,src] using prior

theorem preserve_world {b r s e t} (ok : r.valid = true)
    (mv : Step b r s.world e t) (x : Input) (sig : Signal)
    (hs : stepSignal s x = some sig) (eq : (advance b s.world sig).1 = e)
    (before : Restricted s.world.stage ∧ Private s.world.device) :
    Restricted t.stage ∧ Private t.device := by
  obtain ⟨stage,prev⟩ := before
  cases mv with
  | prepare => exact ⟨signal_limited hs eq,prev⟩
  | persist waiting => rw [waiting] at stage; exact ⟨stage,prev⟩
  | apply waiting => rw [waiting] at stage; exact ⟨trivial,retained prev stage⟩
  | direct held => exact False.elim (no_direct ok _ held)
  | idle => exact ⟨stage,prev⟩
  | disconnect =>
    refine ⟨?_,prev⟩
    cases s.world.stage <;> simp [crash,Restricted]
  | _ => exact ⟨trivial,prev⟩

theorem handle_step {b s x} (inv : HandleInv s) : HandleInv (step b s x) := by
  cases x with
  | connect =>
    unfold step
    cases hact : s.active with
    | some c => simpa [hact] using inv
    | none =>
      simp only
      split
      · refine ⟨?_,?_,inv.closedNodup⟩
        · intro c hc
          obtain rfl := Option.some.inj hc
          refine ⟨Nat.lt_succ_self _,?_,show (0 : Nat) ≤ maxAttempts by decide⟩
          intro mem
          exact Nat.lt_irrefl _ (inv.closedOld _ mem)
        · intro g hg
          exact Nat.lt_succ_of_lt (inv.closedOld g hg)
      · exact inv
  | request gen raw wire =>
    unfold step
    cases hact : s.active with
    | none => simpa [hact] using inv
    | some c =>
      simp only
      by_cases hg : (c.gen == gen) = true
      · simp only [hg,ite_true]
        obtain ⟨lt,notClosed,_⟩ := inv.activeFresh c hact
        exact ⟨fun c' hc' => by
          obtain rfl := Option.some.inj hc'
          exact ⟨lt,notClosed,Nat.min_le_right _ _⟩, inv.closedOld, inv.closedNodup⟩
      · simp only [hg]; exact inv
  | disconnect =>
    unfold step
    cases hact : s.active with
    | none => simpa [hact] using inv
    | some c =>
      obtain ⟨lt,notClosed,_⟩ := inv.activeFresh c hact
      simp only
      refine ⟨fun _ hc' => by contradiction, ?_, List.nodup_cons.mpr ⟨notClosed,inv.closedNodup⟩⟩
      intro g hg'
      rcases List.mem_cons.mp hg' with rfl | old
      · exact lt
      · exact inv.closedOld g old
  | timeout =>
    unfold step
    cases hact : s.active with
    | none => simpa [hact] using inv
    | some c =>
      obtain ⟨lt,notClosed,_⟩ := inv.activeFresh c hact
      simp only
      refine ⟨fun _ hc' => by contradiction, ?_, List.nodup_cons.mpr ⟨notClosed,inv.closedNodup⟩⟩
      intro g hg'
      rcases List.mem_cons.mp hg' with rfl | old
      · exact lt
      · exact inv.closedOld g old
  | persist | apply | receipt _ | record | confirm | finish =>
    exact ⟨inv.activeFresh,inv.closedOld,inv.closedNodup⟩

theorem step_world_eq (b s x) : (step b s x).world = nextWorld b s x := by
  cases x with
  | connect =>
    unfold step nextWorld stepSignal
    cases hact : s.active with
    | none => simp only; split <;> rfl
    | some c => simp
  | request gen raw wire =>
    unfold step
    cases hact : s.active with
    | none => simp [hact,nextWorld,stepSignal]
    | some c =>
      simp only
      by_cases hg : (c.gen == gen) = true
      · simp only [hg,ite_true]
      · simp [hg,hact,nextWorld,stepSignal]
  | disconnect =>
    unfold step
    cases hact : s.active with
    | none => simp [hact,nextWorld,stepSignal]
    | some c => simp
  | timeout =>
    unfold step
    cases hact : s.active with
    | none => simp [hact,nextWorld,stepSignal]
    | some c => simp
  | persist | apply | receipt _ | record | confirm | finish => rfl

theorem exhausted_no_offer {s c raw wire} (active : s.active = some c)
    (over : c.attempts = maxAttempts) :
    stepSignal s (.request c.gen raw wire) = none := by
  have blocked := reject_over_limit (x := ⟨c.port,c.nextId,c.attempts,raw,wire⟩)
    (Nat.le_of_eq over.symm)
  simp [stepSignal,active,blocked]

theorem request_progress {b s c raw wire} (active : s.active = some c) :
    ∃ d, (step b s (.request c.gen raw wire)).active = some d ∧
      d.gen = c.gen ∧ d.nextId ≥ c.nextId ∧
      d.attempts = min (c.attempts + 1) maxAttempts := by
  simp only [step,active,beq_self_eq_true,ite_true]
  refine ⟨_,rfl,rfl,?_,rfl⟩
  simp only [ge_iff_le]
  split
  · rename_i h
    obtain ⟨id,_,_,_,pkt,_,_,_,_,le,_⟩ := binding (Bool.and_eq_true_iff.mp h).1
    rw [pkt]
    exact Nat.le_succ_of_le le
  · exact Nat.le_refl _

theorem denial_preserves_id {b s c raw wire} (active : s.active = some c)
    (denied : issuedFromReady s.world.stage
      (nextWorld b s (.request c.gen raw wire)).stage = false) :
    ((step b s (.request c.gen raw wire)).active.map Conn.nextId) = some c.nextId := by
  simp [step,active,denied]

theorem last_attempt_can_finish {b s c raw wire} (active : s.active = some c)
    (last : c.attempts + 1 = maxAttempts) :
    let t := step b s (.request c.gen raw wire)
    stepSignal t .persist = some .persist ∧
      ∀ p q, stepSignal t (.request c.gen p q) = none := by
  obtain ⟨d,h,g,_,n⟩ := request_progress (b := b) (raw := raw) (wire := wire) active
  refine ⟨by simp [stepSignal,h],fun p q => ?_⟩
  have no := exhausted_no_offer (raw := p) (wire := q) h (by rw [n,last,Nat.min_self])
  rw [g] at no
  exact no

/-- Any closed handle is permanently dead: submitting a request under a closed
generation cannot modify the supervisor world or re-open the connection. -/
theorem stale_handle_inert {b s g raw wire} (inv : HandleInv s) (dead : g ∈ s.closed) :
    step b s (.request g raw wire) = s := by
  unfold step
  cases hact : s.active with
  | none => rfl
  | some c =>
    have ne : c.gen ≠ g := fun eq => (inv.activeFresh c hact).2.1 (eq ▸ dead)
    have hbeq : (c.gen == g) = false := beq_false_of_ne ne
    simp [hbeq]

/-- While a client holds the session lock, a second connect attempt is rejected
without altering the world or displacing the active connection. -/
theorem concurrent_connect_rejected {b s c} (busy : s.active = some c) :
    step b s .connect = s := by
  simp [step,busy]

/-- A lock timeout or disconnect always closes the client channel and can only
leave the supervisor ready, already-confirmed, or frozen (never active or
clearing an in-flight pending effect). -/
theorem timeout_closes_or_freezes {b s} :
    let t := step b s .timeout
    t.active = none ∧
    (s.active.isSome →
      t.world.stage = .ready ∨ t.world.stage = .frozen ∨ ∃ f, t.world.stage = .confirmed f) := by
  cases hact : s.active with
  | none => simp [step,hact]
  | some c =>
    refine ⟨by simp [step,hact], fun _ => ?_⟩
    have hw : (step b s .timeout).world = (advance b s.world .lost).2 := by
      simp [step,hact,nextWorld,stepSignal]
    rw [hw]
    cases hs : s.world.stage <;> simp [advance,lose,crash,hs]

/-- If a timeout occurs after `pending` was persisted, the session permanently freezes. -/
theorem timeout_pending_freezes {b s c f post}
    (busy : s.active = some c) (pend : s.world.stage = .pending f post) :
    (step b s .timeout).active = none ∧ (step b s .timeout).world.stage = .frozen := by
  simp [step,busy,nextWorld,stepSignal,advance,lose,pend,crash]

/-- Every execution of the client lifecycle state machine corresponds to a
valid trace of `Supervisor.Signal`s. -/
theorem refines_supervisor (b : Setup) (r : Isolation) (ok : r.valid = true) (xs : List Input) :
    let s := run b xs
    ∃ sigs : List Signal,
      s.world = Supervisor.execute b sigs ∧
      Restricted s.world.stage ∧ Private s.world.device ∧ HandleInv s := by
  induction xs using Host.reverseInduction with
  | nil =>
    refine ⟨[],rfl,trivial,⟨rfl,rfl,rfl⟩,⟨fun _ h => by contradiction,fun _ h => by contradiction,.nil⟩⟩
  | append_singleton xs x ih =>
    obtain ⟨sigs,weq,rest,priv,hinv⟩ := ih
    have stepEq : run b (xs ++ [x]) = step b (run b xs) x := by
      simp [run,List.foldl_append]
    rw [stepEq]
    have hinv' := handle_step (b := b) (x := x) hinv
    cases hsig : stepSignal (run b xs) x with
    | none =>
      refine ⟨sigs,?_,?_,?_,hinv'⟩
      · rw [step_world_eq,nextWorld,hsig,weq]
      · rw [step_world_eq,nextWorld,hsig]; exact rest
      · rw [step_world_eq,nextWorld,hsig]; exact priv
    | some sig =>
      refine ⟨sigs ++ [sig],?_,?_,?_,hinv'⟩
      · simp [step_world_eq,nextWorld,hsig,Supervisor.execute,weq]
      · rw [step_world_eq,nextWorld,hsig]
        exact (preserve_world ok (Supervisor.refines b r (run b xs).world sig) x sig hsig rfl
          ⟨rest,priv⟩).1
      · rw [step_world_eq,nextWorld,hsig]
        exact (preserve_world ok (Supervisor.refines b r (run b xs).world sig) x sig hsig rfl
          ⟨rest,priv⟩).2

/-- Crown L1.11 theorem: starting from verified bootstrap bytes, for ANY finite
sequence of client connections, requests, retries, replays, rate-limit exhaustions,
disconnects, handoffs, and timeouts:
- No pushes, fetch packets, or forged approvals occur on the client route
- Total metered budget across all client replacements stays <= 100
- Revision numbers never repeat (no double effects)
- Protected files remain immutable
- Stopping after edits requires passing tests
- Closed handles never revive and active handles are always fresh -/
theorem all_client_sessions {boot b init} (accepted : Wire.boot boot = some (b,init))
    (xs : List Input) :
    let s := run b xs
    Private s.world.device ∧ count s.world.device ≤ 100 ∧
      (s.world.trace.map Frame.base).Nodup ∧
      (∀ k, Names.reserved k = true → s.world.device.files k = b.volume k) ∧
      (∀ now, s.world.current.gate.monitor.phase = .stopped now → s.world.device.files ≠ b.volume →
        passed s.world.device.files) ∧
      HandleInv s := by
  obtain ⟨r,_,_,_,_,_,ok,_,_,all⟩ := all_signals accepted
  obtain ⟨sigs,weq,_,priv,hinv⟩ := refines_supervisor b r ok xs
  obtain ⟨unique,_,bound,reserved,_,tested,_⟩ := all sigs
  rw [← weq] at unique bound reserved tested
  exact ⟨priv,bound,unique,reserved,tested,hinv⟩

/-- Immediately after accepting a fresh connection on a verified prefix, an edit
on that connection is refused until the new peer performs its own read. -/
theorem handoff_needs_read {b : Setup} {r : Isolation} (ok : r.valid = true) {xs f k v text}
    (portEq : f.port = (run b xs).world.current.serial)
    (write : f.source = .guest (.edit k v text)) :
    grant b (run b xs).world.current f = none := by
  obtain ⟨sigs,weq,_,_,_⟩ := refines_supervisor b r ok xs
  obtain ⟨_,path⟩ := Supervisor.reached b r sigs
  have hist := (Host.consistent ok path).history
  rw [← weq] at hist
  exact Host.reconnect_needs_read hist portEq write

end AgentGuard.L1.Runtime.Client
