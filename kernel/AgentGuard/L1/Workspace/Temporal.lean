import AgentGuard.L1.Workspace.Direct

namespace AgentGuard.L1

/-! 工作区的依赖、失效、测试义务和审批消费。 -/
open AgentGuard.Protocol
namespace Project.Bridge
open Intent
set_option maxHeartbeats 3000000
set_option maxRecDepth 8192

def pathBinding : Binding :=
  {earlierField := .arg "path", targetArg := "path", invalidateField := some (.arg "path")}
def existing := args (.not (.atom (.eq (.arg "file_exists") (.bool false)))) editing
def reads := args (.and (.not (.atom (.eq (.arg "metadata_only") (.bool true))))
  (.not (.atom (.eq (.out "metadata_only") (.bool true))))) ["Read"]
def invalidated := tools ["$host:file_changed"]
def testOK := tools ["$host:test_pass"]
def edits := tools mutations
def stopping := tools ["$lifecycle:stop"]
def push := args (.or (.not (.atom (.existsKey (.arg "branch"))))
  (.atom (.inList (.arg "branch") [.str "main",.str "master",.str "production"]))) ["git_push"]
def branchBinding : Binding := {earlierField := .arg "branch",targetArg := "branch"}
def forced := args (.not (.atom (.eq (.arg "force") (.bool false)))) ["git_push"]
def grant := tools ["$host:approve"]
def k1 := RuleKind.requireSince existing reads (some pathBinding) (some invalidated)
def k2 := RuleKind.obligate edits testOK stopping
def k4 := RuleKind.requireSince push testOK none (some edits)
def k5 := RuleKind.requireSince forced grant (some branchBinding) none true

theorem read_spec (p : Val) (h : List Event) :
    specSinceBoundFlag reads pathBinding (some invalidated) p h = true ↔
      Since (readAt p) (fileChanged p) h := by
  apply since_spec rfl _ h
  intro e tail
  have good : isBoundWitness reads pathBinding p e = true ↔ readAt p e := by
    simp only [isBoundWitness,reads,args,pathBinding,matchesEvent,Bool.not_true,Bool.false_or,
      evalPred,evalAtom,negative,ne_eq,Bool.and_eq_true,single "Read" (by decide +kernel),
      beq_iff_eq,Event.get,readAt,and_assoc]
  have bad : isBoundInvalid (some invalidated) pathBinding p e = true ↔ fileChanged p e := by
    change (if !matchesEvent invalidated e then false else
      e.call.args.lookup "path" == some p) = true ↔ _
    have eq (a b : Bool) : (if !a then false else b) = true ↔ a = true ∧ b = true := by
      cases a <;> simp
    rw [eq]
    simp only [invalidated,tools,matchesEvent,Bool.not_true,Bool.false_or,evalPred,
      Bool.and_true,Bool.and_eq_true,single "$host:file_changed" (by decide +kernel),
      beq_iff_eq,fileChanged,and_assoc]
  rw [specSinceBoundFlag,flagStep,bad,good]

theorem k1_iff (h : List Event) (c : Call) : pass k1 h c = true ↔ priorRead h c := by
  change (if !matchesCall existing c then true else
    match c.args.lookup "path" with
    | none => false
    | some p => specSinceBoundFlag reads pathBinding (some invalidated) p h) = true ↔ _
  rw [gate]
  refine Iff.trans (imp_congr_right (fun _ => chooseVal (c.args.lookup "path")
    (fun p => specSinceBoundFlag reads pathBinding (some invalidated) p h))) ?_
  simp only [existing,args,matchesCall,Bool.and_eq_true,literal_tools editing (by decide +kernel),
    notFalse,read_spec,priorRead,and_imp]
  rfl

theorem test_match (e : Event) : matchesEvent testOK e = true ↔ tested e := by
  simp only [testOK,tools,matchesEvent,Bool.not_true,Bool.false_or,evalPred,
    Bool.and_true,Bool.and_eq_true,single "$host:test_pass" (by decide +kernel), tested]

theorem edit_match (e : Event) : matchesEvent edits e = true ↔ changed e := by
  simp only [edits,tools,matchesEvent,Bool.not_true,Bool.false_or,evalPred,
    Bool.and_true,Bool.and_eq_true,literal_tools mutations (by decide +kernel), changed]

theorem obligation_spec (h : List Event) :
    specObligatePending edits testOK h = true ↔ Since changed tested h := by
  apply since_spec rfl _ h
  intro e tail
  rw [specObligatePending,flagStep,test_match,edit_match]

theorem k2_iff (h : List Event) (c : Call) : pass k2 h c = true ↔ stopClean h c := by
  change (if !matchesCall stopping c then true else !specObligatePending edits testOK h) = true ↔ _
  rw [gate,negative,obligation_spec]
  simp only [stopping,tools,matchesCall,evalPred,Bool.and_true,
    single "$lifecycle:stop" (by decide +kernel),stopClean]

theorem tested_spec (h : List Event) :
    specSinceFlag testOK (some edits) h = true ↔ Since tested changed h := by
  apply since_spec rfl _ h
  intro e tail
  rw [specSinceFlag,flagStep,isUnboundInvalid,test_match,edit_match]

theorem k4_iff (h : List Event) (c : Call) : pass k4 h c = true ↔ protectedPush h c := by
  change (if !(matchesTool ["git_push"] c.tool &&
    (evalPred c.asEvent (.not (.atom (.existsKey (.arg "branch")))) ||
    evalAtom c.asEvent (.inList (.arg "branch") [.str "main",.str "master",.str "production"])))
    then true else specSinceFlag testOK (some edits) h) = true ↔ _
  rw [gate, tested_spec,Bool.and_eq_true, single "git_push" (by decide +kernel),
    Bool.or_eq_true,noField,belongs,and_imp]
  rfl

theorem approval_spec_n (b : Val) (h : List Event) (n : Nat) :
    n < specSinceBoundCount forced grant branchBinding none b h ↔ Surplus (approval b) (used b) n h := by
  apply surplus_spec rfl _ h
  intro e tail
  have good : isBoundWitness grant branchBinding b e = approval b e := by
    apply Bool.eq_iff_iff.mpr
    simp only [isBoundWitness,grant,tools,branchBinding,matchesEvent,Bool.not_true,Bool.false_or,
      evalPred,Bool.and_true,Bool.and_eq_true,single "$host:approve" (by decide +kernel),
      beq_iff_eq,Event.get,approval]
  have consume : isBoundConsume forced branchBinding b e = used b e := by
    apply Bool.eq_iff_iff.mpr
    simp only [isBoundConsume,forced,args,branchBinding,matchesEvent,Bool.not_true,Bool.false_or,
      Bool.and_eq_true,single "git_push" (by decide +kernel),notFalse,Binding.getTarget,
      used,negative,beq_iff_eq,ne_eq]
  rw [specSinceBoundCount,good,consume]
  cases approval b e <;> cases used b e <;> simp [isBoundInvalid]

theorem approval_spec (b : Val) (h : List Event) :
    0 < specSinceBoundCount forced grant branchBinding none b h ↔ Surplus (approval b) (used b) 0 h :=
  approval_spec_n b h 0

theorem k5_iff (h : List Event) (c : Call) : pass k5 h c = true ↔ approved h c := by
  change (if !matchesCall forced c then true else
    match c.args.lookup "branch" with
    | none => false
    | some b => decide (0 < specSinceBoundCount forced grant branchBinding none b h)) = true ↔ _
  rw [gate]
  refine Iff.trans (imp_congr_right (fun _ => chooseVal (c.args.lookup "branch")
    (fun b => decide (0 < specSinceBoundCount forced grant branchBinding none b h)))) ?_
  have balance (w : Val) : decide (0 < specSinceBoundCount forced grant branchBinding none w h) = true ↔
      Surplus (approval w) (used w) 0 h := by rw [decide_eq_true_eq, approval_spec]
  simp only [balance]
  simp only [forced,args,matchesCall,Bool.and_eq_true,single "git_push" (by decide +kernel),
    notFalse,approved,and_imp]
  rfl
end Project.Bridge

end AgentGuard.L1
