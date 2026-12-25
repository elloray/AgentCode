import AgentGuard.L1.Refinement
import AgentGuard.L1.Workspace.Receipts

namespace AgentGuard.L1

open AgentGuard.Protocol Monitor Project Project.Intent
namespace ProjectProof

/-- No external host's correctness is assumed about the pure reference monitor. -/
theorem nine_at_dispatch {s s' t now} (reached : Reach workspace s)
    (send : advance workspace s (.dispatch t now) = some s') :
    Permitted (events s.journal) (t.fresh now).req.call :=
  (workspace_iff _ _).mp (dispatch_evidence reached send).2.2.2.2.1

theorem nine_at_every_commit {s} (reached : Reach workspace s) (newer : List Record)
    (t : Ticket) (r : Receipt) (older : List Record)
    (cut : s.journal = newer ++ .result t r :: older) :
    Permitted (events older) t.req.call :=
  (workspace_iff _ _).mp ((invariant reached).auth newer t r older cut)

theorem nine_at_host_effect {W : Type} {h : Host W} {w w' a}
    (m : Refines h workspace) (path : h.Possible w) (effect : h.step w (some a) w') :
    Permitted (h.observe w) a.call :=
  (workspace_iff _ _).mp (observed_effect m path effect).2

theorem no_blind_dispatch {s s' t now} (reached : Reach workspace s)
    (send : advance workspace s (.dispatch t now) = some s')
    (edit : t.req.call.tool ∈ editing)
    (existing : t.req.call.args.lookup "file_exists" ≠ some (.bool false)) :
    ∃ p, t.req.call.args.lookup "path" = some p ∧
      Since (readAt p) (fileChanged p) (events s.journal) :=
  (nine_at_dispatch reached send).2.1 edit existing

theorem test_before_dispatch {s s' t now} (reached : Reach workspace s)
    (send : advance workspace s (.dispatch t now) = some s')
    (push : t.req.call.tool = "git_push")
    (onMain : t.req.call.args.lookup "branch" = some (.str "main")) :
    Since tested changed (events s.journal) :=
  (nine_at_dispatch reached send).2.2.2.2.1 push
    (Or.inr ⟨.str "main",onMain,by simp⟩)

theorem stop_requires_test {s now} (reached : Reach workspace s) (done : s.phase = .stopped now) :
    ¬ Since changed tested (events s.journal) :=
  ((workspace_iff _ _).mp (stopped_allowed reached done)).2.2.1 rfl

private theorem outside {t : String} (hostName : t.startsWith "$host:" = true)
    (names : List String) (safe : names.all (fun n => !n.startsWith "$host:") = true) :
    t ∉ names := by
  intro inside
  have contra := List.all_eq_true.mp safe t inside
  simp [hostName] at contra

theorem host_permitted (h : List Event) (c : Call) (hostName : c.tool.startsWith "$host:" = true) :
    Permitted h c := by
  have git : c.tool ≠ "git_push" := by
    simpa using outside hostName ["git_push"] (by decide +kernel)
  have stop : c.tool ≠ "$lifecycle:stop" := by
    simpa using outside hostName ["$lifecycle:stop"] (by decide +kernel)
  exact ⟨fun hit => False.elim (outside hostName sandboxed (by decide +kernel) hit),
    fun hit => False.elim (outside hostName editing (by decide +kernel) hit),
    fun hit => False.elim (stop hit),
    fun hit => False.elim (outside hostName mutations (by decide +kernel) hit),
    fun hit => False.elim (git hit),fun hit => False.elim (git hit),
    fun hit => False.elim (outside hostName outbound (by decide +kernel) hit),
    fun hit => False.elim (outside hostName network (by decide +kernel) hit),
    fun hit => False.elim (outside hostName metered (by decide +kernel) hit)⟩

/-- Derive the old Run hypothesis from the new driver. This includes host
signals, failures and reconciled results, not just successful actions. -/
theorem committed_run {s} (reach : Reach workspace s) : Run workspace (events s.journal) := by
  induction reach with
  | start => exact .nil
  | @tick a b op run step ih =>
    have live := (invariant run).live
    cases ph : a.phase <;> rw [ph] at live <;> cases op <;>
      simp only [advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at step
    all_goals try contradiction
    all_goals try subst b; exact ih
    all_goals obtain ⟨pass,rfl⟩ := step
    all_goals try exact ih
    case free.fact e =>
      exact .step e ih ((workspace_iff ..).mpr (host_permitted _ _ pass.1))
    case sent.receipt | unknown.reconcile =>
      rcases pass with ⟨rfl,_⟩
      exact .step _ ih live.2.2

theorem committed_budget {s} (reach : Reach workspace s) :
    (events s.journal).countP charged ≤ 100 :=
  trace_budget (committed_run reach)

end ProjectProof

end AgentGuard.L1
