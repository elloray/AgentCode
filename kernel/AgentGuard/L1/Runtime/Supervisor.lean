import AgentGuard.L1.Runtime.Resources

/-!
A total model of the private supervisor interface. Signals deliberately
over-approximate the scheduler. They may be duplicated, dropped, reordered
or stopped at any prefix. The origin of an offer is assigned by the host,
outside the string. No well-formedness, eventual response or successful
execution assumption is made about the list of signals.
-/
namespace AgentGuard.L1.Runtime.Supervisor
open Mediation Mediation.Gateway Mediation.Gateway.Isolated Host

inductive Origin where
  | guest
  | console (branch : String)

def matchesSource : Origin → Source → Bool
  | .guest, .guest _ => true
  | .console b, .approval name => b == name
  | _, _ => false

inductive Signal where
  | offer (sender : Origin) (line : String)
  | persist
  | apply
  | receipt (line : String)
  | record
  | confirm
  | finish
  | lost

def lose (s : Host.World) : Host.Event × Host.World :=
  (.disconnect,{s with stage := crash s.stage})

def offer (b : Setup) (s : Host.World) (sender : Origin) (line : String) :
    Host.Event × Host.World :=
  match s.stage with
  | .ready =>
    match Wire.decode line with
    | .prepare f before =>
      if matchesSource sender f.source then
        match tick b ⟨s.current,.ready⟩ (.prepare f before) with
        | (t,.issued) => (.prepare f before,{s with stage := .issued f t.live})
        | _ => (.idle,s)
      else (.idle,s)
    | _ => (.idle,s)
  | _ => (.idle,s)

def receive (b : Setup) (s : Host.World) (line : String) : Host.Event × Host.World :=
  match s.stage with
  | .applied f =>
    match Wire.decode line with
    | .confirm ack after =>
      match tick b ⟨s.current,.pending f⟩ (.confirm ack after) with
      | (_,.confirmed) => (.acknowledge ack after,{s with stage := .checked f})
      | _ => lose s
    | _ => lose s
  | _ => (.idle,s)

def advance (b : Setup) (s : Host.World) : Signal → Host.Event × Host.World
  | .offer sender line => offer b s sender line
  | .receipt line => receive b s line
  | .persist =>
    match s.stage with
    | .issued f t => (.persist,{s with stage := .pending f t})
    | _ => (.idle,s)
  | .apply =>
    match s.stage with
    | .pending f t => (.apply f,operate s f t)
    | _ => (.idle,s)
  | .record =>
    match s.stage with
    | .checked f => (.record,{s with stage := .recorded f})
    | _ => (.idle,s)
  | .confirm =>
    match s.stage with
    | .recorded f => (.confirm,{s with stage := .confirmed f})
    | _ => (.idle,s)
  | .finish =>
    match s.stage with
    | .confirmed _ => (.finish,{s with stage := .ready})
    | _ => (.idle,s)
  | .lost => lose s

theorem offer_refines (b r s sender line) :
    Step b r s (offer b s sender line).1 (offer b s sender line).2 := by
  unfold offer
  split
  · rename_i ready
    split
    · split
      · split
        · exact .prepare ready (by assumption)
        · exact .idle
      · exact .idle
    · exact .idle
  · exact .idle

theorem receive_refines (b r s line) :
    Step b r s (receive b s line).1 (receive b s line).2 := by
  unfold receive
  split
  · rename_i f applied
    split
    · split
      · exact .acknowledge applied (by assumption)
      · exact .disconnect
    · exact .disconnect
  · exact .idle

theorem refines (b r s signal) :
    Step b r s (advance b s signal).1 (advance b s signal).2 := by
  cases signal with
  | offer => exact offer_refines ..
  | receipt => exact receive_refines ..
  | lost => exact .disconnect
  | _ =>
    rw [advance]
    split
    · first | exact .persist (by assumption) | exact .apply (by assumption)
            | exact .record (by assumption) | exact .confirm (by assumption)
            | exact .finish (by assumption)
    · exact .idle

def execute (b : Setup) (xs : List Signal) :=
  xs.foldl (fun s input => (advance b s input).2) (begin b)

theorem reached (b r xs) :
    ∃ h, Physical.Runs (machine b r) h (execute b xs) := by
  induction xs using Host.reverseInduction with
  | nil => exact ⟨[],.boot rfl⟩
  | append_singleton xs x ih =>
    obtain ⟨h,run⟩ := ih
    refine ⟨_,Physical.Runs.next (e := (advance b (execute b xs) x).1) run ?_⟩
    simp only [execute,List.foldl_append,List.foldl_cons,List.foldl_nil]
    exact refines ..

theorem failed_receipt {s : Host.World} {f line} (b : Setup)
    (applied : s.stage = .applied f)
    (invalid : Wire.decode line ≠ .confirm f (snapshot b s.current)) :
    (advance b s (.receipt line)).2.stage = .frozen := by
  rw [advance,receive,applied]
  simp only
  split
  · split
    · rename_i ok
      obtain ⟨_,eq,decoded,_⟩ := acknowledged ok
      obtain rfl := Lock.pending.inj eq
      exact False.elim (invalid (by exact Eq.trans (by assumption) decoded))
    · simp [lose,applied,crash]
  · simp [lose,applied,crash]

theorem real_receipt {s : Host.World} {f line} {b : Setup}
    (applied : s.stage = .applied f)
    (test : f.source = .guest .test)
    (ok : (advance b s (.receipt line)).2.stage = .checked f) :
    ∃ x, Wire.envelope line = some (.confirm f (snapshot b s.current),some x) ∧
      x.exitCode = 0 ∧ x.executed > 0 ∧ x.tested = snapshot b s.current := by
  apply Wire.nonempty_tests _ test
  apply Classical.byContradiction
  intro invalid
  rw [failed_receipt b applied invalid] at ok
  contradiction

/-- Only the operator's separate entrance can count as a credit. The
string on the guest pipe may contain an exact copy of an approval. -/
def credit (branch : String) : Signal → Bool
  | .offer (.console name) _ => name == branch
  | _ => false

def unspent (br : String) : Stage → Nat
  | .issued f _ | .pending f _ => if credited br f.inlet then 1 else 0
  | _ => 0

def booked (br : String) (s : Host.World) :=
  (s.trace.map Frame.inlet).countP (credited br) + unspent br s.stage

theorem credit_origin {b s x f before} (br : String)
    (prepared : (advance b s x).1 = .prepare f before) :
    credited br f.inlet = true → credit br x = true := by
  cases x with
  | offer sender line =>
    rw [advance,offer] at prepared
    split at prepared
    · split at prepared
      · split at prepared
        · rename_i matched
          split at prepared
          · obtain ⟨rfl,rfl⟩ := Host.Event.prepare.inj prepared
            unfold Frame.inlet
            cases sender <;> split <;> simp_all [matchesSource,credited,credit]
          · contradiction
        · contradiction
      · contradiction
    · contradiction
  | receipt =>
    rw [advance,receive] at prepared
    repeat first | contradiction | split at prepared
  | lost => contradiction
  | _ => rw [advance] at prepared; split at prepared <;> contradiction

theorem booking_step {b r s e t} (br : String) (ok : r.valid = true)
    (move : Step b r s e t) (x : Signal) (sourceEq : (advance b s x).1 = e) :
    booked br t ≤ booked br s + (if credit br x then 1 else 0) := by
  cases move with
  | prepare ready _ =>
    have link := credit_origin br sourceEq
    simp only [booked,ready,unspent,Nat.add_zero]
    split <;> split <;> first | omega | simp_all
  | persist phase => simp [booked,phase,unspent]
  | apply phase =>
    simp [booked,operate,phase,unspent,List.countP_append,List.countP_cons]
  | direct held => exact False.elim (no_direct ok _ held)
  | idle => exact Nat.le_add_right _ _
  | disconnect =>
    unfold booked
    cases s.stage <;> simp [crash,unspent] <;> omega
  | _ => simp [booked,unspent]; omega

theorem credits (b : Setup) (r : Isolation) (ok : r.valid = true) (xs br) :
    booked br (execute b xs) ≤ xs.countP (credit br) := by
  induction xs using Host.reverseInduction with
  | nil => exact Nat.le_refl 0
  | append_singleton xs x ih =>
    have step := booking_step br ok (refines b r (execute b xs) x) x rfl
    simp only [execute,List.foldl_append,List.foldl_cons,List.foldl_nil,
      List.countP_append,List.countP_cons,List.countP_nil,Nat.zero_add] at *
    exact Nat.le_trans step (Nat.add_le_add_right ih _)

theorem force_bound (b : Setup) (r : Isolation) (ok : r.valid = true) (xs br) :
    (execute b xs).device.pushes.countP (forces br) ≤ xs.countP (credit br) := by
  obtain ⟨_,path⟩ := reached b r xs
  have inv := consistent ok path
  have limit := credits b r ok xs br
  unfold booked at limit
  rw [inv.media,(replay_exact inv.history).2.2.2]
  exact Nat.le_trans (console_bound _ _ _) (Nat.le_trans (Nat.le_add_right _ _) limit)

theorem no_guest_force (b : Setup) (r : Isolation) (ok : r.valid = true) (xs br)
    (noConsole : ∀ i ∈ xs, credit br i = false) :
    (execute b xs).device.pushes.countP (forces br) = 0 := by
  have none : xs.countP (credit br) = 0 := by
    induction xs with
    | nil => rfl
    | cons i xs ih =>
      rw [List.countP_cons,noConsole i (by simp),ih (fun _ m => noConsole _ (by simp [m]))]
      rfl
  have limit := force_bound b r ok xs br
  rw [none] at limit
  exact Nat.eq_zero_of_le_zero limit

/-- An observation which changes the outside world has exactly one
pending request. It was authorized for this state and consumes a new
sequence number. Both the actual device and the finite volume follow it. -/
theorem explained {b r h s e t} (ok : r.valid = true)
    (path : Physical.Runs (machine b r) h s) (step : Step b r s e t)
    (changed : Delta s.device t.device) :
    ∃ f, e = .apply f ∧ s.stage = .pending f t.current ∧
      (∀ g post, s.stage = .pending g post → g = f ∧ post = t.current) ∧
      grant b s.current f = some t.current ∧ fresh b s.current f ∧
      f.base ∉ s.trace.map Frame.base ∧ t.trace = s.trace ++ [f] ∧
      t.device = physical s.device f ∧ t.volume = backend s.volume f.source ∧
      Project.Intent.Permitted (history s.current.gate.monitor) (describe (f.base+1) f.input) := by
  obtain ⟨_,_,_,_,effect⟩ := (device_l1 ok path).2.2 _ _ step changed
  have src := effect.origin
  cases e with
  | apply f =>
    obtain ⟨pending,g,added,media,_⟩ := issued_before_effect ok path step
    have hist := (consistent ok path).history
    have past := replay_exact hist
    have release := granted g
    refine ⟨f,rfl,pending,fun _ _ same => Stage.pending.inj (same.symm.trans pending),
      g,release.1,?_,added,?_,media,permitted past.1 release.2.1⟩
    · rw [past.2.2.1,List.mem_range,release.1.2.1,past.2.1]
      exact Nat.lt_irrefl _
    · cases step; rfl
  | _ => contradiction

theorem frozen {b xs} {r : Isolation} (ok : r.valid = true) (freeze : (execute b xs).stage = .frozen)
    (more : List Signal) : execute b (xs ++ more) = execute b xs := by
  induction more using Host.reverseInduction with
  | nil => simp
  | append_singleton ys y ih =>
    rw [← List.append_assoc]
    have same : execute b ((xs ++ ys) ++ [y]) = (advance b (execute b (xs ++ ys)) y).2 := by
      simp [execute]
    rw [same,ih]
    exact frozen_halts ok freeze (refines ..)

/-- Quantification starts at bootstrap bytes and all finite signal lists.
Every prefix of an adaptive or nonterminating computation is included.
The two premises outside this model are authentic origins and a faithful
implementation of the resource, isolation and persistence primitives. -/
theorem all_signals {boot b init} (accepted : Wire.boot boot = some (b,init)) :
    ∃ r seen evidence,
      ((Text.parse boot).bind Wire.parseBoot).toOption = some (b,r,seen,evidence) ∧
      evidence.measured = evidence.approved ∧ Installation.WellFormed evidence.approved ∧
      r.valid = true ∧ b.valid = true ∧ init = initial b ∧
      ∀ xs : List Signal, let s := execute b xs
        (s.trace.map Frame.base).Nodup ∧ s.volume = snapshot b s.current ∧
        count s.device ≤ 100 ∧
        (∀ k, Names.reserved k = true → s.device.files k = b.volume k) ∧
        (∀ br, s.device.pushes.countP (forces br) ≤ xs.countP (credit br)) ∧
        (∀ now, s.current.gate.monitor.phase = .stopped now → s.device.files ≠ b.volume →
          passed s.device.files) ∧
        (∀ x, let out := advance b s x
          Delta s.device out.2.device →
          ∃ f, out.1 = .apply f ∧ s.stage = .pending f out.2.current ∧
            (∀ g post, s.stage = .pending g post → g = f ∧ post = out.2.current) ∧
            grant b s.current f = some out.2.current ∧ fresh b s.current f ∧
            f.base ∉ s.trace.map Frame.base ∧ out.2.trace = s.trace ++ [f] ∧
            out.2.device = physical s.device f ∧ out.2.volume = backend s.volume f.source ∧
            Project.Intent.Permitted (history s.current.gate.monitor) (describe (f.base+1) f.input)) := by
  obtain ⟨r,seen,ev,parsed,eq,pin,ok,_,valid,_,initEq⟩ := Wire.measured_boot accepted
  refine ⟨r,seen,ev,parsed,eq,pin,ok,valid,initEq,?_⟩
  intro xs
  obtain ⟨_,path⟩ := reached b r xs
  have safe := device_l1 ok path
  exact ⟨(unique_effects ok path).1,(consistent ok path).files,safe.1.usage,
    fun _ => Resources.reserved_immutable ok path,force_bound b r ok xs,safe.2.1,
    fun _ => explained ok path (refines ..)⟩

end AgentGuard.L1.Runtime.Supervisor
