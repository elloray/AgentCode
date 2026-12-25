import AgentGuard.L1.Driver
import AgentGuard.L1.Keys
import AgentGuard.L1.Workspace.Equivalence
import AgentGuard.L1.Examples.Contract

/-!
Translation validation. A policy owner approves a typed program of ordered
preset blocks and individual rules. The production loader checks both its
normal expansion and the proposed wire representation against this program.
No theorem assumes a correct Markdown parser. A separately reviewed reference
is required to extend the conclusion back across the parsing boundary.
-/
namespace AgentGuard.L1.Policy
open AgentGuard.Protocol Monitor

structure Program where
  presets : List (List Rule)
  individual : List Rule
  deriving DecidableEq

def compile (p : Program) := p.presets.flatten ++ p.individual

def Means (p : Program) (h : List Event) (c : Call) : Prop :=
  (∀ group ∈ p.presets, ∀ r ∈ group, Spec.Meaning r.kind h c) ∧
  (∀ r ∈ p.individual, Spec.Meaning r.kind h c)

theorem compile_iff (p : Program) (h : List Event) (c : Call) :
    Spec.Permitted (compile p) h c ↔ Means p h c := by
  constructor
  · intro yes
    exact ⟨fun g hg r hr => yes r (List.mem_append_left _ (List.mem_flatten.mpr ⟨g,hg,hr⟩)),
      fun r hr => yes r (List.mem_append_right _ hr)⟩
  · rintro ⟨blocks,individual⟩ r hr
    rcases List.mem_append.mp hr with mem|mem
    · obtain ⟨g,hg,h⟩ := List.mem_flatten.mp mem
      exact blocks g hg r h
    · exact individual r mem

inductive Reference where
  | typed
  | workspace
  | review
  deriving DecidableEq, Repr

def expected (p : Program) : Reference → List Rule
  | .typed => compile p
  | .workspace => Project.workspace
  | .review => Contracts.contract

def install (p : Program) (ref : Reference) (loaded wire : List Rule) : Option (List Rule) :=
  if loaded ≠ [] ∧ loaded = compile p ∧ wire = loaded ∧ loaded = expected p ref ∧
      loaded.all (fun r => Keys.aligned r.kind)
  then some wire else none

theorem installation {p ref loaded wire rs} (ok : install p ref loaded wire = some rs) :
    rs ≠ [] ∧ rs = compile p ∧ wire = rs ∧ loaded = rs ∧ rs = expected p ref := by
  unfold install at ok
  split at ok
  · simp only [Option.some.injEq] at ok
    grind
  · contradiction

theorem aligned_keys {p ref loaded wire rs} (ok : install p ref loaded wire = some rs)
    (r : Rule) (member : r ∈ rs) : Keys.aligned r.kind = true := by
  unfold install at ok
  split at ok
  · rename_i checks
    obtain rfl := Option.some.inj ok
    exact List.all_eq_true.mp checks.2.2.2.2 r (checks.2.2.1 ▸ member)
  · contradiction

theorem validated_iff {p ref loaded wire rs} (ok : install p ref loaded wire = some rs)
    (h : List Event) (c : Call) :
    checkFast rs (replayFast rs h) c = true ↔ Means p h c := by
  rw [Spec.fast_iff_meaning,(installation ok).2.1,compile_iff]

/-- End-to-end safety at the typed dispatch boundary. Includes sends with no reply. -/
theorem policy_dispatch {p ref loaded wire rs j op next req}
    (policy : install p ref loaded wire = some rs)
    (sent : Driver.submit rs j op = some (next, some req)) :
    ∃ prior, Driver.recover rs j = some prior ∧ Means p (events prior.journal) req.call := by
  obtain ⟨s,_,_,ready,_,_,_,yes⟩ := Driver.submitted_dispatch sent
  exact ⟨s,ready,(compile_iff ..).mp (by rwa [← (installation policy).2.1])⟩

theorem workspace_dispatch {p loaded wire rs j op next req}
    (policy : install p .workspace loaded wire = some rs)
    (sent : Driver.submit rs j op = some (next, some req)) :
    ∃ prior, Driver.recover rs j = some prior ∧ Project.Intent.Permitted (events prior.journal) req.call := by
  obtain ⟨s,_,_,ready,_,_,_,yes⟩ := Driver.submitted_dispatch sent
  have eq : rs = Project.workspace := (installation policy).2.2.2.2
  exact ⟨s,ready,(Project.workspace_iff ..).mp ((Spec.allowed_iff_meaning ..).mpr (eq ▸ yes))⟩

end AgentGuard.L1.Policy
