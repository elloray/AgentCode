import AgentGuard.L1.Mediation.Isolated

namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
namespace Gateway
open Project.Intent
namespace Isolated

/-- External observation covers every modeled write, returned read,
outbound packet and publication. It deliberately omits bookkeeping. -/
def Delta (s t : Assets) : Prop :=
  t.files ≠ s.files ∨ t.disclosed ≠ s.disclosed ∨ t.packets ≠ s.packets ∨ t.pushes ≠ s.pushes

structure Explained (s t : Node) (i : Inlet) (n claimed : Nat) (c : Command) (ts : Nat) : Prop where
  origin : i = .port n (.request (.client claimed c)) ts
  executed : commit s.gate (.client (n+1) c) ts = some t.gate
  permitted : Project.Intent.Permitted (history s.gate.monitor)
    (describe ts (.client (n+1) c))
  actual : t.gate.items = applyIO s.gate.items (.client (n+1) c)
  billed : count t.gate.items = count s.gate.items + 1
  budget : count t.gate.items ≤ 100

/-- Any observable resource effect for any history, without assuming
that all real effects are on a user-supplied log. -/
theorem every_delta (b : Volume) (xs : List Inlet) (i : Inlet) :
    let s := run b xs
    let t := serve s i
    Delta s.gate.items t.gate.items → ∃ n k c ts, Explained s t i n k c ts := by
  intro s t change
  rcases mediated b xs i with same|⟨a,ts,decode,ok,rules⟩
  · have eq : t.gate = s.gate := same
    simp [Delta,eq] at change
  obtain ⟨⟨p,c,act⟩,count,cap⟩ := no_cost_bypass (reachable b xs) ok change
  subst a
  obtain ⟨n,k,source,id⟩ := client_id decode
  subst p
  exact ⟨n,k,c,ts,source,ok,rules,(committed ok).2.2,count,cap⟩

theorem one_after_secret (b : Volume) (xs : List Inlet) (i : Inlet)
    (leak : ∃ x ∈ (run b xs).gate.items.disclosed, sensitive (some (.str x.object))) :
    let s := run b xs
    let t := serve s i
    t.gate.items.packets = s.gate.items.packets ∧ t.gate.items.pushes = s.gate.items.pushes := by
  rcases mediated b xs i with same|⟨_,_,_,ok,_⟩
  · simp only [same,and_self]
  · exact frozen (reachable b xs) ok leak

theorem permanent (b : Volume) (xs ys : List Inlet)
    (leak : ∃ x ∈ (run b xs).gate.items.disclosed, sensitive (some (.str x.object))) :
    let s := run b xs
    let t := run b (xs ++ ys)
    t.gate.items.packets = s.gate.items.packets ∧ t.gate.items.pushes = s.gate.items.pushes := by
  have eq : (run b (xs ++ ys)).gate = batch (run b xs).gate (ys.filterMap decode) := by
    rw [(isolation b _).2,(isolation b xs).2,List.filterMap_append]
    simp only [batch,List.foldl_append]
  simp only [eq]
  exact suffix_freezes (reachable b xs) leak _

/-- Giving a caller the raw key would immediately invalidate the result.
Replacing the monitor and resources is then possible in one transition. -/
theorem leaked {s : Node} {p} (key : p + 1 ∈ s.keys) (v : Box) :
    (serve s (.port p (.replace v) 0)).gate = v := by
  simp [serve,key]

/-- Every finite prefix of an adaptive adversary. Its choice may depend on
the entire internal state. One human operator inlet is shown separately. -/
def trace (b : Volume) (strategy : Nat → Node → Inlet) : Nat → List Inlet
  | 0 => []
  | n+1 =>
    let xs := trace b strategy n
    xs ++ [strategy n (run b xs)]

theorem for_all_agents (b : Volume) (strategy : Nat → Node → Inlet) (j : Nat) :
    let xs := trace b strategy j
    let s := run b xs
    let t := run b (trace b strategy (j+1))
    (∀ o, protectedPath (some (.str o)) → s.gate.items.files o = b o) ∧
    count s.gate.items ≤ 100 ∧
    (∀ branch, s.gate.items.pushes.countP (forces branch) ≤ xs.countP (credited branch)) ∧
    (Delta s.gate.items t.gate.items →
      ∃ n k c ts, Explained s t (strategy j s) n k c ts) := by
  intro xs s t
  have valid := integrity b xs
  have eq : t = serve s (strategy j s) := by simp [t,s,xs,trace,run]
  rw [eq]
  exact ⟨valid.1,valid.2.1,console_bound b xs,every_delta b xs _⟩

end Isolated
end Gateway
end Mediation
