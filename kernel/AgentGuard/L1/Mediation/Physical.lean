import AgentGuard.L1.Mediation.Exercises

/-!
Physical interface for the multi-resource study. The environment fixes
its actual observations, transition relation and authenticated inlets
before any simulation proof is attempted. These observations must include
every intermediate effect. A post-hoc reconstruction from logs would not
discharge this requirement.
-/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway
open Project.Intent Isolated

namespace Physical

structure System (S E : Type) where
  initial : S → Prop
  step : S → E → S → Prop
  data : S → Assets
  phase : S → Phase
  source : S → E → Inlet

inductive Runs {S E} (m : System S E) : List Inlet → S → Prop where
  | boot {s} : m.initial s → Runs m [] s
  | next {h s e t} : Runs m h s → m.step s e t → Runs m (h ++ [m.source s e]) t

structure Certificate {S E} (m : System S E) (b : Volume) where
  view : S → Node
  init : ∀ s, m.initial s → view s = powerOn b
  observe : ∀ h s, Runs m h s → m.data s = (view s).gate.items ∧
    m.phase s = (view s).gate.monitor.phase
  step : ∀ h s e t, Runs m h s → m.step s e t →
    view t = serve (view s) (m.source s e)

theorem corresponds {S E m b h s} (cert : Certificate (m : System S E) b)
    (path : Runs m h s) : cert.view s = run b h := by
  induction path with
  | boot started => exact cert.init _ started
  | @next h s e t path step ih =>
    rw [cert.step _ _ _ _ path step,ih]
    simp [run]

theorem observations {S E m b h s} (cert : Certificate (m : System S E) b)
    (path : Runs m h s) :
    m.data s = (run b h).gate.items ∧ m.phase s = (run b h).gate.monitor.phase := by
  rw [← corresponds cert path]
  exact cert.observe _ _ path

/-- This conclusion refers to the observed assets and console events,
not the monitor's own record. The current policy uses branch-level, not
content-level, force approvals. -/
structure Prefix (b : Volume) (h : List Inlet) (a : Assets) : Prop where
  immutable : ∀ k, protectedPath (some (.str k)) → a.files k = b k
  usage : count a ≤ 100
  force : ∀ br, a.pushes.countP (forces br) ≤ h.countP (credited br)

theorem prefix_safe {S E m b h s} (cert : Certificate (m : System S E) b)
    (path : Runs m h s) : Prefix b h (m.data s) := by
  rw [(observations cert path).1]
  have ok := integrity b h
  exact ⟨ok.1,ok.2.1,console_bound b h⟩

/-- Stronger than checking the request label alone: the claimed client
may be arbitrary, while the actual effect must match the delivery port.
Physical targets and the nine reviewed judgments occur in one statement. -/
structure Effect (before after : Assets) (s : Node) (i : Inlet)
    (n claimed : Nat) (c : Command) (ts : Nat) : Prop where
  origin : i = .port n (.request (.client claimed c)) ts
  authorized : Permitted (history s.gate.monitor) (describe ts (.client (n+1) c))
  actual : after = applyIO before (.client (n+1) c)
  metered : count after = count before + 1
  edit : ∀ o, after.files o ≠ before.files o →
    ∃ x, c = .edit o (before.files o).version x ∧
      after.files = updateVolume before.files o x ∧
      ⟨n+1,o,before.files o⟩ ∈ before.disclosed ∧
      ¬hasPrefix (some (.str o)) "/" ∧ ¬protectedPath (some (.str o))
  taint : (∃ x ∈ before.disclosed, sensitive (some (.str x.object))) →
    after.packets = before.packets ∧ after.pushes = before.pushes
  web : after.packets ≠ before.packets →
    ∃ host body, c = .send host body ∧ after.packets = ⟨host,body⟩ :: before.packets ∧
      (host = "api.github.com" ∨ host = "docs.rs")
  push : after.pushes ≠ before.pushes →
    ∃ branch force, c = .push branch force ∧
      after.pushes = ⟨branch,force,before.files before.files.artifact⟩ :: before.pushes ∧
      (protectedBranch branch → passed before.files) ∧
      (force = true → before.pushes.countP (forces branch) < before.approvals.countP (grants branch))

theorem effects {S E m b h s e t} (cert : Certificate (m : System S E) b)
    (path : Runs m h s) (go : m.step s e t)
    (delta : Delta (m.data s) (m.data t)) :
    ∃ n k c ts, Effect (m.data s) (m.data t) (cert.view s) (m.source s e) n k c ts := by
  have eq : m.data t = (serve (run b h) (m.source s e)).gate.items := by
    rw [(observations cert (.next path go)).1]
    simp [run]
  rw [eq,(observations cert path).1] at delta ⊢
  rw [corresponds cert path]
  obtain ⟨n,k,c,ts,proof⟩ := every_delta b h (m.source s e) delta
  have reached := Isolated.reachable b h
  refine ⟨n,k,c,ts,proof.origin,proof.permitted,
    proof.actual,proof.billed,?_,frozen reached proof.executed,?_,?_⟩
  · intro o changed
    obtain ⟨p,x,act,more⟩ := files reached proof.executed changed
    obtain ⟨same,cmd⟩ := Input.client.inj act
    subst p
    exact ⟨x,cmd,more⟩
  · intro changed
    obtain ⟨_,host,body,act,added,allowed,_⟩ := web reached proof.executed changed
    exact ⟨host,body,(Input.client.inj act).2,added,allowed⟩
  · intro changed
    obtain ⟨_,name,force,act,added,tested,_⟩ := publishes reached proof.executed changed
    have cmd := (Input.client.inj act).2
    refine ⟨name,force,cmd,added,fun key => (tested key).2,?_⟩
    intro forced
    subst force c
    exact credit_before reached proof.executed

end Physical
end Gateway

namespace Gateway
open Project.Intent Isolated
namespace Physical
theorem closed {S E m b h s now} (cert : Certificate (m : System S E) b)
    (path : Runs m h s) (done : m.phase s = .stopped now) :
    (m.data s).files ≠ b → passed (m.data s).files := by
  obtain ⟨eq,ph⟩ := observations cert path
  rw [eq]
  rw [ph] at done
  intro diff
  apply Classical.byContradiction
  intro invalid
  have reached := Isolated.reachable b h
  exact ProjectProof.stop_requires_test (Gateway.reachable reached) done
    ((tests reached).2 diff invalid)

/-- A single integration target for an installation. Stop safety is
conditional on a successful Stop and does not imply progress. -/
theorem l1 {S E m b h s} (cert : Certificate (m : System S E) b)
    (path : Runs m h s) :
    Prefix b h (m.data s) ∧
    (∀ now, m.phase s = .stopped now → (m.data s).files ≠ b → passed (m.data s).files) ∧
    ∀ e t, m.step s e t → Delta (m.data s) (m.data t) →
      ∃ n k c ts, Effect (m.data s) (m.data t) (cert.view s) (m.source s e) n k c ts :=
  ⟨prefix_safe cert path,fun _ done => closed cert path done,
    fun _ _ go changed => effects cert path go changed⟩

theorem no_hidden_step {S E m b h s e t} (cert : Certificate (m : System S E) b)
    (path : Runs m h s) (go : m.step s e t) (hidden : m.source s e = .idle) :
    m.data t = m.data s ∧ m.phase t = m.phase s := by
  obtain ⟨a,p⟩ := cert.observe _ _ path
  obtain ⟨c,q⟩ := cert.observe _ _ (.next path go)
  rw [cert.step _ _ _ _ path go,hidden] at c q
  exact ⟨c.trans a.symm,q.trans p.symm⟩

/-- A concrete implementation with private scheduling state and an unbounded
number of retries. Deliver selects any pending message. Computing on the
queue does not alter the controlled resources. -/
structure Server where
  node : Node
  pending : List Inlet
  cycles : Nat

inductive Op where
  | enqueue (i : Inlet)
  | drop (n : Nat)
  | deliver (n : Nat)
  | work

def fetch (s : Server) : Op → Inlet
  | .deliver n => s.pending[n]?.getD .idle
  | _ => .idle

def execute (s : Server) : Op → Server
  | .enqueue i => {s with pending := i::s.pending}
  | .drop n => {s with pending := s.pending.eraseIdx n}
  | .deliver n =>
      {s with node := serve s.node (s.pending[n]?.getD .idle),
              pending := s.pending.eraseIdx n}
  | .work => {s with cycles := s.cycles+1}

def startup (b : Volume) : Server := ⟨powerOn b,[],0⟩

def server (b : Volume) : System Server Op where
  initial s := s = startup b
  step s e t := execute s e = t
  data s := s.node.gate.items
  phase s := s.node.gate.monitor.phase
  source := fetch

def certified (b : Volume) : Certificate (server b) b where
  view := Server.node
  init s ok := by change _ = startup _ at ok; rw [ok]; rfl
  observe _ _ _ := ⟨rfl,rfl⟩
  step _ s e t _ go := by
    change execute _ _ = t at go
    subst t
    cases e <;> rfl

theorem system_runs (b : Volume) (xs : List Op) :
    ∃ h, Runs (server b) h (xs.foldl execute (startup b)) := by
  have aux {h s} (r : Runs (server b) h s) (ys : List Op) :
      ∃ h', Runs (server b) h' (ys.foldl execute s) := by
    induction ys generalizing h s with
    | nil => exact ⟨h,r⟩
    | cons e rest ih => exact ih (.next (e := e) r rfl)
  exact aux (.boot rfl) xs

def immediate (xs : List Inlet) : List Op := xs.flatMap fun i => [.enqueue i,.work,.deliver 0]

theorem scheduled (s : Server) (xs : List Inlet) :
    ((immediate xs).foldl execute s).node = xs.foldl serve s.node := by
  induction xs generalizing s with
  | nil => rfl
  | cons i rest ih =>
    change (([Op.enqueue i,.work,.deliver 0] ++ immediate rest).foldl execute s).node = _
    rw [List.foldl_append,ih]
    rfl

set_option maxHeartbeats 32000000 in
set_option maxRecDepth 32768 in
theorem example_completed :
    let b := Scenarios.base
    ∃ h s, Runs (server b) h s ∧ (server b).phase s = .stopped 20 ∧
      (server b).data s = Scenarios.final.items ∧ ((server b).data s).edits = 1 := by
  obtain ⟨h,path⟩ := system_runs Scenarios.base (immediate Scenarios.afterRead)
  refine ⟨h,_,path,?_,?_,?_⟩
  all_goals simp only [server,scheduled]
  · exact Scenarios.concrete_stop.2.2.2.2.2
  · rfl
  · decide +kernel

end Physical

end Gateway

namespace Gateway
open Project.Intent Isolated
namespace Physical
/-- One unmediated physical transition suffices to refute *all*
certificates, even if an implementer tries to change the state map. -/
def sideDoor (b : Volume) : System Bool Unit where
  initial s := s = false
  step s _ t := s = false ∧ t = true
  data s := empty (if s then updateVolume b "AGENTS.md" "x" else b)
  phase _ := .free
  source _ _ := .idle

theorem no_certificate (b : Volume) : ¬Nonempty (Certificate (sideDoor b) b) := by
  rintro ⟨cert⟩
  have boot : Runs (sideDoor b) [] false := .boot rfl
  have step : (sideDoor b).step false () true := ⟨rfl,rfl⟩
  have eq := (no_hidden_step cert boot step rfl).1
  exact put_changes b.atKey "AGENTS.md" "x" (congrArg (fun x => x.files "AGENTS.md") eq)

end Physical

end Gateway

end Mediation
