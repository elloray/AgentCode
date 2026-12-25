import AgentGuard.L1.Workspace.Equivalence

namespace AgentGuard.L1

/-! 带预占的单步判定。只在证明中引入模拟扣费事件，不提交记录，也不生成授权。
    这描述了预检当下的语义，不把多次预检和现实中的并发执行等同于串行提交。 -/
open AgentGuard.Protocol
namespace Project.Holds
open Intent Bridge
set_option maxHeartbeats 6000000
set_option maxRecDepth 8192

def item (i : Fin 9) : Rule := workspace[i.val]'(show i.val < 9 from i.isLt)
def applying (i : Fin 9) (h : List Event) (ps : List Call) (c : Call) : Bool :=
  checkRuleWithPending (item i) (replayRuleState (item i) h) ps c

/-- 只扣减当前待决的强制推送凭据，不提前计入任何审批。 -/
def debit (p : Call) : Event := {p.asEvent with ok := p.tool == "git_push"}
def extend (f : Call → Event) (h : List Event) (ps : List Call) : List Event :=
  ps.foldl (fun h p => f p :: h) h

theorem pending_shape (h : List Event) (ps : List Call) (c : Call) :
    checkFastWithPending workspace (replayFast workspace h) ps c =
      (if !ps.isEmpty && c.tool == "$lifecycle:stop" then false else
        applying 0 h ps c && (applying 1 h ps c && (applying 2 h ps c && (applying 3 h ps c &&
        (applying 4 h ps c && (applying 5 h ps c && (applying 6 h ps c && (applying 7 h ps c &&
        (applying 8 h ps c && true))))))))) := by
  have eq : replayFast workspace h = workspace.map (fun r => replayRuleState r h) := by
    induction h with
    | nil => rfl
    | cons hd tl ih => rw [replayFast,ih]; rfl
  rw [eq]
  rfl

theorem unaffected (i : Fin 9) (h : List Event) (ps : List Call) (c : Call)
    (neutral : ∀ st p, reserveRuleState (item i) st p = st) :
    applying i h ps c = check (item i) h c := by
  have ident (st : RuleState) : applyPending (item i) st ps = st := by
    induction ps generalizing st with
    | nil => rfl
    | cons p rest ih =>
      change applyPending (item i) (reserveRuleState (item i) st p) rest = st
      rw [neutral,ih]
  unfold applying checkRuleWithPending
  rw [ident,replay_checkRuleFast_eq_check]

theorem projected (i : Fin 9) (f : Call → Event) (h : List Event) (ps : List Call) (c : Call)
    (step : ∀ st p, reserveRuleState (item i) st p = stepRuleState (item i) st (f p)) :
    applying i h ps c = check (item i) (extend f h ps) c := by
  have eq : applyPending (item i) (replayRuleState (item i) h) ps =
      replayRuleState (item i) (extend f h ps) := by
    induction ps generalizing h with
    | nil => rfl
    | cons p rest ih =>
      change applyPending (item i) (reserveRuleState (item i) (replayRuleState (item i) h) p) rest =
        replayRuleState (item i) (extend f (f p :: h) rest)
      rw [step]
      exact ih (f p :: h)
  unfold applying checkRuleWithPending
  rw [eq,replay_checkRuleFast_eq_check]

theorem no_grant (p : Call) : matchesEvent grant (debit p) = false := by
  apply Bool.eq_false_iff.mpr
  intro received
  simp only [matchesEvent,grant,tools,Bool.not_true,Bool.false_or,evalPred,Bool.and_true,
    Bool.and_eq_true,debit,Call.asEvent,beq_iff_eq,single "$host:approve" (by decide +kernel)] at received
  obtain ⟨eq,eq'⟩ := received
  rw [eq] at eq'
  contradiction

theorem debit_match (p : Call) : matchesEvent forced (debit p) = matchesCall forced p := by
  apply Bool.eq_iff_iff.mpr
  simp only [matchesEvent,matchesCall,forced,args,Bool.not_true,Bool.false_or,
    Bool.and_eq_true,notFalse,debit,Call.asEvent,beq_iff_eq,single "git_push" (by decide +kernel),and_self]

theorem force_step (st : RuleState) (p : Call) :
    reserveRuleState (item 5) st p = stepRuleState (item 5) st (debit p) := by
  let r : Rule := ⟨"",k5,none⟩
  change reserveRuleState r st p = stepRuleState r st (debit p)
  simp only [r,k5,reserveRuleState,stepRuleState,no_grant,debit_match,Bool.false_eq_true,↓reduceIte]
  cases matchesCall forced p <;> cases h : branchBinding.getTarget p <;>
    simp [show (debit p).call = p from rfl, h]

theorem budget_step (st : RuleState) (p : Call) :
    reserveRuleState (item 8) st p = stepRuleState (item 8) st p.asEvent := by
  let r : Rule := ⟨"",k8,none⟩
  change reserveRuleState r st p = stepRuleState r st p.asEvent
  have agree : matchesEvent (tools metered) p.asEvent = matchesCall (tools metered) p := by rfl
  simp only [r,k8,reserveRuleState,stepRuleState,isUnboundInvalid,agree,Bool.false_eq_true,↓reduceIte]
  cases matchesCall (tools metered) p <;> simp
end Project.Holds

end AgentGuard.L1
