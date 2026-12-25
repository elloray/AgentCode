import AgentGuard.L1.Runtime.Supervisor

/-!
A finite conservative summary of time-varying authorities. Nodes are
roles. Edges include deputies, not just descriptor transfer. One graph
per target power must include every route that can cause that effect,
even if it traverses a different kind of handle. The coverage relation
is an explicit premise about a concrete host, never inferred from probes.
-/
namespace AgentGuard.L1.Runtime.Topology
open Mediation Mediation.Gateway Mediation.Gateway.Isolated Host

abbrev Plan := Power → Layout

def report (p : Plan) : Isolation :=
  ⟨check (p .files),check (p .network),check (p .git),check (p .control),
   check (p .inherited),check (p .process),check (p .anchor)⟩

theorem projection (p : Plan) (k) : (report p).closed k = check (p k) := by
  cases k <;> rfl

theorem exact (p : Plan) : (report p).valid = true ↔ ∀ k, Confined (p k) := by
  constructor
  · intro ok k
    rw [← check_iff,← projection]
    exact (isolated ok k).2
  · intro safe
    refine List.all_eq_true.mpr (fun k _ => (check_iff _).mpr ?_)
    have closed := (projection p k).trans ((check_iff _).mpr (safe k))
    intro a held
    cases held with
    | root h => exact h
    | copy _ e => simp [Isolation.layout,closed] at e

theorem certificate (b : Setup) (p : Plan) :
    Nonempty (Physical.Certificate (machine b (report p)) b.volume) ↔
      ∀ k, Confined (p k) := (certificate_iff ..).trans (exact p)

structure Dynamics (α : Type) where
  root : Power → Nat → α → Prop
  edge : Power → Nat → α → α → Prop
  client : Nat → α → Prop

/-- The same process may change roles. Any retained authority must be
represented by an edge, including the case a = b. -/
inductive Holds {α : Type} (m : Dynamics α) (k : Power) : Nat → α → Prop where
  | start {n a} : m.root k n a → Holds m k n a
  | next {n a b} : Holds m k n a → m.edge k n a b → Holds m k (n+1) b

structure Covers {α : Type} (m : Dynamics α) (p : Plan) where
  role : Nat → α → Subject
  initial : ∀ k n a, m.root k n a → role n a ∈ (p k).roots
  step : ∀ k n a b, m.edge k n a b →
    role n a = role (n+1) b ∨ (role n a,role (n+1) b) ∈ (p k).transfers
  exclude : ∀ k n a, m.client n a → role n a ∉ (p k).trusted

theorem projected {α : Type} {m : Dynamics α} {p k n a}
    (c : Covers m p) (h : Holds m k n a) : CanHold (p k) (c.role n a) := by
  induction h with
  | start root => exact .root (c.initial _ _ _ root)
  | next _ e ih =>
    rcases c.step _ _ _ _ e with eq | copy
    · rw [← eq]; exact ih
    · exact .copy ih copy

theorem arbitrary_clients {α : Type} {m : Dynamics α} {p}
    (c : Covers m p) (ok : (report p).valid = true) :
    ∀ k n a, m.client n a → ¬Holds m k n a := by
  intro k n a guest held
  exact c.exclude k n a guest ((exact p).mp ok k _ (projected c held))

theorem deployment {α : Type} {m : Dynamics α} {p boot b init seen ev}
    (c : Covers m p)
    (agree : ((Text.parse boot).bind Wire.parseBoot).toOption = some (b,report p,seen,ev))
    (accepted : Wire.boot boot = some (b,init)) :
    Nonempty (Physical.Certificate (machine b (report p)) b.volume) ∧
      (∀ k n a, m.client n a → ¬Holds m k n a) := by
  obtain ⟨r,_,_,found,_,_,ok,_⟩ := Supervisor.all_signals accepted
  rw [agree] at found
  have same : report p = r := congrArg (fun x => x.2.1) (Option.some.inj found)
  subst r
  exact ⟨(certificate_iff ..).mpr ok,arbitrary_clients c ok⟩

/-- Time 0: a supervisor gives authority to an intermediary.
Time 1: the intermediary grants it to a client. -/
def exampleHost : Dynamics Nat where
  root _ n a := n = 0 ∧ a = 0
  edge _ n a b := (n = 0 ∧ a = 0 ∧ b = 1) ∨ (n = 1 ∧ a = 1 ∧ b = 2)
  client _ a := a = 2

def graph (xs : List (Nat × Nat)) : Layout := ⟨[0],xs,[0,1]⟩

theorem snapshots_are_insufficient :
    check (graph [(0,1)]) = true ∧ check (graph [(1,2)]) = true ∧
    check (graph [(0,1),(1,2)]) = false ∧ exampleHost.client 2 2 ∧
    Holds exampleHost .files 2 2 := by
  refine ⟨by decide,by decide,by decide,rfl,?_⟩
  exact .next (a := 1) (.next (a := 0) (.start ⟨rfl,rfl⟩) (.inl ⟨rfl,rfl,rfl⟩)) (.inr ⟨rfl,rfl,rfl⟩)

theorem example_coverage : Nonempty (Covers exampleHost (fun _ => graph [(0,1),(1,2)])) := by
  refine ⟨⟨fun _ a => a,?_,?_,?_⟩⟩
  · intro k n a root
    simp [graph,root.2]
  · intro k n a b edge
    rcases edge with ⟨_,rfl,rfl⟩ | ⟨_,rfl,rfl⟩ <;> simp [graph]
  · intro k n a guest
    change a = 2 at guest
    simp [graph,guest]

end AgentGuard.L1.Runtime.Topology
