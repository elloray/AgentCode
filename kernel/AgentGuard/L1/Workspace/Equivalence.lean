import AgentGuard.L1.Workspace.Temporal

namespace AgentGuard.L1

/-! 工作区实际 9 条规则的合取，逐步判定与整段串行轨迹。
未把任意 FastState 等同于真实历史，也未把宿主签发事件当作必然。 -/
open AgentGuard.Protocol
namespace Project
open Bridge Intent
set_option maxHeartbeats 6000000
set_option maxRecDepth 8192

/-- Reviewed separately from the Markdown compiler. L1 installation checks the live expansion. -/
def workspace : List Rule :=
  [⟨"coding:workspace-sandbox", k0, some "File writes and deletes are strictly confined to the project workspace (paths outside workspace or unresolvable paths are blocked)."⟩,
   ⟨"coding:read-before-edit", k1, some "Read existing files before editing or overwriting them (brand-new files do not require a prior Read; re-read if modified externally)."⟩,
   ⟨"coding:test-before-stop", k2, some "Code was modified \u2014 run verified tests before ending your turn."⟩,
   ⟨"immutable", k3, none⟩,
   ⟨"protected-push", k4, none⟩,
   ⟨"force-push", k5, none⟩,
   ⟨"secret-egress", k6, none⟩,
   ⟨"allowed-hosts", k7, none⟩,
   ⟨"session-budget", k8, none⟩]

/-- 通过内核归约核对九个规则体及顺序。消息和 id 不参与 check。 -/
theorem nine_bodies (h : List Event) (c : Call) :
    allowed workspace h c =
      (pass k0 h c && (pass k1 h c && (pass k2 h c && (pass k3 h c &&
      (pass k4 h c && (pass k5 h c && (pass k6 h c && (pass k7 h c &&
      (pass k8 h c && true))))))))) := by
  rfl

theorem workspace_iff (h : List Event) (c : Call) :
    allowed workspace h c = true ↔ Permitted h c := by
  simp only [nine_bodies,Bool.and_eq_true,k0_iff,k1_iff,k2_iff,k3_iff,k4_iff,
    k5_iff,k6_iff,k7_iff,k8_iff, and_true,Permitted]

/-- 对所有有限历史与下一次结构化调用成立。不要求输入历史已经获准。 -/
theorem fast_iff_intent (h : List Event) (c : Call) :
    checkFastWithPending workspace (replayFast workspace h) [] c = true ↔ Permitted h c := by
  rw [checkFastWithPending_nil, checkFast_eq_allowed, workspace_iff]

/-- 任意有限日志的每个切分点皆合法，当且仅当每一步都满足手写的九项要求。 -/
theorem serial_iff_intent (log : List Event) :
    SerialAccepts workspace log ↔ Conforms log := by
  simp only [SerialAccepts,Conforms,fast_iff_intent]

theorem run_iff_intent (log : List Event) : Run workspace log ↔ Conforms log := by
  rw [← serial_iff_run,serial_iff_intent]

theorem trace_read_witness {log : List Event} (legal : Run workspace log)
    (recent : List Event) (step : Event) (older : List Event) (cut : log = recent ++ step :: older)
    (edit : step.call.tool ∈ editing) (existingFile : step.call.args.lookup "file_exists" ≠ some (.bool false)) :
    ∃ p, step.call.args.lookup "path" = some p ∧ Since (readAt p) (fileChanged p) older :=
  ((run_iff_intent log).mp legal recent step older cut).2.1 edit existingFile

theorem trace_push_witness {log : List Event} (legal : Run workspace log)
    (recent : List Event) (step : Event) (older : List Event) (cut : log = recent ++ step :: older)
    (pushCall : step.call.tool = "git_push")
    (protectedBranch : step.call.args.lookup "branch" = none ∨
      among (step.call.args.lookup "branch") [.str "main",.str "master",.str "production"]) :
    Since tested changed older :=
  ((run_iff_intent log).mp legal recent step older cut).2.2.2.2.1 pushCall protectedBranch

theorem trace_budget {log : List Event} (legal : Run workspace log) :
    log.countP charged ≤ 100 := by
  induction legal with
  | nil => simp
  | @step hist e _ allow ih =>
    rw [List.countP_cons]
    split
    · rename_i yes
      have meter : e.call.tool ∈ metered := List.contains_iff_mem.mp (Bool.and_eq_true_iff.mp yes).2
      have : hist.countP charged < 100 := ((workspace_iff hist e.call).mp allow).2.2.2.2.2.2.2.2 meter
      omega
    · omega

def finish : Call := {tool := "$lifecycle:stop", args := []}
def passReceipt : Event :=
  {call := {tool := "$host:test_pass", args := []}, ok := true, out := []}

/-- 具体 Stop 的完整逻辑条件，包含预占。 -/
theorem stop_iff (h : List Event) (pending : List Call) :
    checkFastWithPending workspace (replayFast workspace h) pending finish = true ↔
      pending = [] ∧ ¬ Since changed tested h := by
  cases pending with
  | cons p ps => simp [pending_blocks_stop workspace _ p ps finish rfl]
  | nil =>
    rw [checkFastWithPending_nil, checkFast_eq_allowed]
    change (!specObligatePending edits testOK h && true) = true ↔ _
    rw [Bool.and_true,negative,obligation_spec]
    simp

/-- 只有收到真实的、可正常提交的成功测试事件，这个构造才有现实含义。
    模型中该见证可解除所有待测义务，未声称能让真实测试通过。 -/
theorem can_stop_after_pass {h : List Event} (legal : Run workspace h) :
    Run workspace (passReceipt :: h) ∧
    checkFastWithPending workspace (replayFast workspace (passReceipt :: h)) [] finish = true := by
  refine ⟨.step _ legal (by rfl), ?_⟩
  rw [stop_iff, since_cons]
  have ok : tested passReceipt := ⟨rfl,rfl⟩
  exact ⟨rfl, fun missing => missing.1 ok⟩

/-- 结束不要求已经完成有意义的工作。 -/
theorem empty_stop_permitted :
    checkFastWithPending workspace (replayFast workspace []) [] finish = true := by
  rw [stop_iff]
  exact ⟨rfl,since_nil _ _⟩

end Project

end AgentGuard.L1
