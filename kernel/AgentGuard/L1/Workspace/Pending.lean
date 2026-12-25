import AgentGuard.L1.Workspace.Holds

namespace AgentGuard.L1

/-! 带任意待处理调用的单步判定，独立条件只依赖实际历史、待处理调用和下一动作。 -/
open AgentGuard.Protocol
namespace Project
open Intent Bridge Holds
set_option maxHeartbeats 6000000
set_option maxRecDepth 8192

def reserved (b : Val) (p : Call) : Bool :=
  p.tool == "git_push" && !(p.args.lookup "force" == some (.bool false)) &&
    p.args.lookup "branch" == some b

def ApprovedAfterHolds (h : List Event) (ps : List Call) (c : Call) : Prop :=
  c.tool = "git_push" → c.args.lookup "force" ≠ some (.bool false) →
    ∃ b, c.args.lookup "branch" = some b ∧
      Surplus (approval b) (used b) (ps.countP (reserved b)) h

def BudgetAfterHolds (h : List Event) (ps : List Call) (c : Call) : Prop :=
  c.tool ∈ metered → h.countP charged + ps.countP (fun p => metered.contains p.tool) < 100

def PermittedWithHolds (h : List Event) (ps : List Call) (c : Call) : Prop :=
  (c.tool = "$lifecycle:stop" → ps = []) ∧ localOnly c ∧ priorRead h c ∧ stopClean h c ∧
  immutable c ∧ protectedPush h c ∧ ApprovedAfterHolds h ps c ∧ notTainted h c ∧
  hostListed c ∧ BudgetAfterHolds h ps c

theorem budget_holds (h : List Event) (ps : List Call) :
    (extend Call.asEvent h ps).countP charged =
      h.countP charged + ps.countP (fun p => metered.contains p.tool) := by
  induction ps generalizing h with
  | nil => simp [extend]
  | cons p rest ih =>
    change (extend Call.asEvent (p.asEvent :: h) rest).countP charged = _
    rw [ih,List.countP_cons,List.countP_cons]
    have eq : charged p.asEvent = metered.contains p.tool := rfl
    rw [eq]
    omega

theorem approval_holds (h : List Event) (ps : List Call) (b : Val) :
    specSinceBoundCount forced grant branchBinding none b (extend debit h ps) =
      specSinceBoundCount forced grant branchBinding none b h - ps.countP (reserved b) := by
  induction ps generalizing h with
  | nil => simp [extend]
  | cons p rest ih =>
    change specSinceBoundCount forced grant branchBinding none b (extend debit (debit p :: h) rest) = _
    rw [ih,List.countP_cons,specSinceBoundCount]
    have no : isBoundWitness grant branchBinding b (debit p) = false := by
      simp only [isBoundWitness,no_grant,Bool.false_and]
    have usedOne : isBoundConsume forced branchBinding b (debit p) = reserved b p := by
      rw [isBoundConsume,debit_match]
      apply Bool.eq_iff_iff.mpr
      simp only [forced,args,matchesCall,single "git_push" (by decide +kernel),notFalse,
        Bool.and_eq_true,Call.asEvent,branchBinding,Binding.getTarget,debit,reserved,negative,
        beq_iff_eq,ne_eq]
    cases held : reserved b p <;> simp [isBoundInvalid,no,usedOne,held] <;> omega

theorem held_approval_iff (h : List Event) (ps : List Call) (c : Call) :
    approved (extend debit h ps) c ↔ ApprovedAfterHolds h ps c := by
  have eq (b : Val) :
      Surplus (approval b) (used b) 0 (extend debit h ps) ↔
      Surplus (approval b) (used b) (ps.countP (reserved b)) h := by
    rw [← approval_spec,← approval_spec_n,approval_holds]
    omega
  simp only [approved,ApprovedAfterHolds,eq]

theorem held_budget_iff (h : List Event) (ps : List Call) (c : Call) :
    underBudget (extend Call.asEvent h ps) c ↔ BudgetAfterHolds h ps c := by
  unfold underBudget BudgetAfterHolds
  rw [budget_holds]

theorem canProceed (ps : List Call) (c : Call) (x : Bool) :
    (if !ps.isEmpty && c.tool == "$lifecycle:stop" then false else x) = true ↔
    (c.tool = "$lifecycle:stop" → ps = []) ∧ x = true := by
  cases ps <;> by_cases isStop : c.tool = "$lifecycle:stop" <;> simp [isStop]

theorem pending_iff_intent (h : List Event) (ps : List Call) (c : Call) :
    checkFastWithPending workspace (replayFast workspace h) ps c = true ↔
      PermittedWithHolds h ps c := by
  rw [pending_shape, canProceed, unaffected 0 h ps c (by intros; rfl),
    unaffected 1 h ps c (by intros; rfl), unaffected 2 h ps c (by intros; rfl),
    unaffected 3 h ps c (by intros; rfl), unaffected 4 h ps c (by intros; rfl),
    projected 5 debit h ps c force_step, unaffected 6 h ps c (by intros; rfl),
    unaffected 7 h ps c (by intros; rfl), projected 8 Call.asEvent h ps c budget_step]
  change ((c.tool = "$lifecycle:stop" → ps = []) ∧
    (pass k0 h c && (pass k1 h c && (pass k2 h c && (pass k3 h c && (pass k4 h c &&
    (pass k5 (extend debit h ps) c && (pass k6 h c && (pass k7 h c &&
    (pass k8 (extend Call.asEvent h ps) c && true))))))))) = true) ↔ _
  simp only [Bool.and_eq_true,k0_iff,k1_iff,k2_iff,k3_iff,k4_iff,k5_iff,
    held_approval_iff,k6_iff,k7_iff,k8_iff,held_budget_iff,and_true,PermittedWithHolds]

end Project

end AgentGuard.L1
