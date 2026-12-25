import AgentGuard.L1.Workspace.Interleavings

namespace AgentGuard.L1

/-! 在明确的抽象 Session 内证明分支审批的收支，包括乱序提交与释放。 -/
open AgentGuard.Protocol
namespace Project
open Intent Bridge
set_option maxHeartbeats 3000000
set_option maxRecDepth 8192

def balance (b : Val) (h : List Event) := specSinceBoundCount forced grant branchBinding none b h

theorem credit_step (b : Val) (e : Event) (h : List Event) :
    balance b (e :: h) =
      balance b h + (if approval b e then 1 else 0) - (if used b e then 1 else 0) := by
  have good : isBoundWitness grant branchBinding b e = approval b e := by
    apply Bool.eq_iff_iff.mpr
    simp only [isBoundWitness,grant,tools,branchBinding,matchesEvent,Bool.not_true,Bool.false_or,
      evalPred,Bool.and_true,Bool.and_eq_true,single "$host:approve" (by decide +kernel),
      beq_iff_eq,Event.get,approval]
  have consumes : isBoundConsume forced branchBinding b e = used b e := by
    apply Bool.eq_iff_iff.mpr
    simp only [isBoundConsume,forced,args,branchBinding,matchesEvent,Bool.not_true,Bool.false_or,
      Bool.and_eq_true,single "git_push" (by decide +kernel),notFalse,Binding.getTarget,
      used,negative,beq_iff_eq,ne_eq]
  unfold balance
  rw [specSinceBoundCount,good,consumes]
  cases approval b e <;> cases used b e <;> simp [isBoundInvalid]

theorem has_space (b : Val) (p : Call) (h : List Event) (ps : List Call)
    (allowedNow : checkFastWithPending workspace (replayFast workspace h) ps p = true)
    (hit : reserved b p = true) : ps.countP (reserved b) < balance b h := by
  have signed : ApprovedAfterHolds h ps p :=
    ((pending_iff_intent h ps p).mp allowedNow).2.2.2.2.2.2.1
  simp only [reserved,Bool.and_eq_true,negative,beq_iff_eq] at hit
  obtain ⟨v,hv,more⟩ := signed hit.1.1 hit.1.2
  have same := Option.some.inj (hv.symm.trans hit.2)
  subst v
  exact (approval_spec_n b h _).mpr more

theorem used_is_reserved (b : Val) (e : Event) (hit : used b e = true) :
    reserved b e.call = true := by
  simp only [used,Bool.and_eq_true] at hit
  simp only [reserved,Bool.and_eq_true]
  exact ⟨⟨hit.1.1.2,hit.1.2⟩,hit.2⟩

theorem ledger {h : List Event} {ps : List Call} (run : Session h ps) (b : Val) :
    ps.countP (reserved b) ≤ balance b h ∧
    balance b h + h.countP (used b) = h.countP (approval b) := by
  induction run with
  | start => exact ⟨Nat.le_refl _,rfl⟩
  | @reserve h ps p _ admitted ih =>
    rw [List.countP_append,List.countP_cons,List.countP_nil]
    cases hit : reserved b p with
    | false => simpa using ih
    | true =>
      have enough := has_space b p h ps admitted hit
      simp only [↓reduceIte]
      omega
  | @commit h left right e _ ih =>
    have le : (if used b e then 1 else 0) ≤ (if reserved b e.call then 1 else 0) := by
      cases hu : used b e with
      | false => simp
      | true => simp [used_is_reserved b e hu]
    simp only [List.countP_append,List.countP_cons,credit_step] at ih ⊢
    omega
  | @release h left right p _ ih =>
    simp only [List.countP_append,List.countP_cons] at ih ⊢
    omega
  | @signal h ps e _ free ih =>
    have ne : e.call.tool ≠ "git_push" := by
      intro push
      apply free
      rw [push]
      decide +kernel
    have zero : used b e = false := by simp [used, ne]
    simp only [List.countP_cons,credit_step,zero,Bool.false_eq_true,↓reduceIte]
    omega

/-- 同一分支已成功消费的授权加所有在途扣减，总数不超过已记入的成功授权。
    这不判断签发者是否有现实权限，也不保证每次外部副作用只有一次。 -/
theorem session_approvals {h : List Event} {ps : List Call} (run : Session h ps) (b : Val) :
    h.countP (used b) + ps.countP (reserved b) ≤ h.countP (approval b) := by
  have enough := ledger run b
  omega
end Project

end AgentGuard.L1
