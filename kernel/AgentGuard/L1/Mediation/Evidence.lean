import AgentGuard.L1.Mediation.Complete

/-! A concrete, decidable predicate can be established by the trusted
primitive itself. Here it is deliberately tiny. No claim concerns arbitrary
external test suites or the meaning of a business approval. -/
namespace Mediation
open AgentGuard.Protocol AgentGuard.L1 AgentGuard.L1.Monitor
open Project.Intent

def due (s : State) : Prop :=
  Project.Since Project.Intent.changed tested (events s.journal) ∨
    match s.phase with
    | .sent t | .unknown t => t.req.call.tool = "Edit"
    | _ => False

theorem report_preserves {s : State} {t : Ticket} {ts : Nat}
    (live : userCall t.req.call = true)
    (prior : Project.Since Project.Intent.changed tested (events s.journal) ∨
      t.req.call.tool = "Edit") :
    due (Monitor.append Project.workspace s (.result t ⟨true,[],ts⟩)) := by
  apply Or.inl
  change Project.Since _ _ ((Record.result t ⟨true,[],ts⟩).event :: events s.journal)
  apply (Project.since_cons ..).mpr
  constructor
  · intro test
    have name : t.req.call.tool = "$host:test_pass" := test.2
    have no : userCall t.req.call = false := by rw [userCall,name]; decide +kernel
    rw [no] at live
    cases live
  · rcases prior with old | edit
    · exact .inr old
    · exact .inl ⟨rfl,edit ▸ List.Mem.head _⟩

theorem control_preserves {w c s} (run : Reach Project.workspace w.guardState)
    (old : due w.guardState) (invalid : ¬ validData w.disk)
    (en : Control.enabled w c = true)
    (go : advance Project.workspace w.guardState c.op = some s) : due s := by
  have live := (invariant run).live
  cases c <;> cases ph : w.guardState.phase <;>
    simp only [Control.op,advance,ph,Option.ite_none_right_eq_some,Option.some.injEq] at go
  all_goals try contradiction
  all_goals try
    simp [Control.enabled] at en
    exact False.elim (invalid en)
  all_goals first | subst s | obtain ⟨cond,rfl⟩ := go
  all_goals simp only [due,ph,or_false] at old ⊢
  all_goals try exact old
  all_goals rcases cond with ⟨rfl,_⟩
  all_goals try exact old
  all_goals
    rw [ph] at live
    exact report_preserves live.2.1 old

theorem actual_evidence {g b h w} (cut : Confined g) (path : Mediation.Run g b h w) :
    w.disk ≠ b → ¬ validData w.disk → due w.guardState := by
  induction path with
  | start => exact fun diff => False.elim (diff rfl)
  | @next h u v a run go ih =>
    intro modified invalid
    cases explain go with
    | direct _ _ bad key => exact False.elim (bad (cut _ (holders run _ key)))
    | manage en ok =>
      exact control_preserves (reachable cut run) (ih modified invalid) invalid en ok
    | @fire q n ts now s fresh ok =>
      rw [(execution_state ..).1]
      obtain ⟨held,_,_,_,_,res⟩ := dispatch_evidence (reachable cut run) ok
      rw [res,refreshed]
      rcases q with ⟨p,o,job⟩
      cases job with
      | read =>
        have prev := ih modified invalid
        simp only [due,held,or_false] at prev
        exact .inl prev
      | write => exact .inr rfl
    | _ => exact ih modified invalid

/-- After an actual change a successful Stop implies the *physical store*
satisfies the checked predicate. No report of a successful test is a premise. -/
theorem stop_checks_data {g b h w now} (valid : check g = true)
    (path : Mediation.Run g b h w) (modified : w.disk ≠ b)
    (closed : w.guardState.phase = .stopped now) : validData w.disk := by
  have cut := (check_iff g).mp valid
  apply Classical.byContradiction
  intro invalid
  have pending := actual_evidence cut path modified invalid
  simp only [due,closed,or_false] at pending
  exact ProjectProof.stop_requires_test (reachable cut path) closed pending

end Mediation
