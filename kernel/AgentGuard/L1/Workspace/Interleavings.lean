import AgentGuard.L1.Workspace.Pending

namespace AgentGuard.L1

/-!
抽象的预占、提交、释放与宿主事件。提交可从预占队列中任取一项，必须对应原调用。
这里不证明 Rust 实现了该关系，也不把“匹配调用”解释成业务成功。
-/
open AgentGuard.Protocol
namespace Project
open Intent Bridge
set_option maxHeartbeats 3000000
set_option maxRecDepth 8192

/-- 固定策略、准确快照、预占不丢失。宿主可添加不计步且不消费审批的信号。 -/
inductive Session : List Event → List Call → Prop where
  | start : Session [] []
  | reserve {h ps} (p : Call) : Session h ps →
      checkFastWithPending workspace (replayFast workspace h) ps p = true →
      Session h (ps ++ [p])
  | commit {h left right} (e : Event) : Session h (left ++ e.call :: right) →
      Session (e :: h) (left ++ right)
  | release {h left right} (p : Call) : Session h (left ++ p :: right) →
      Session h (left ++ right)
  | signal {h ps} (e : Event) : Session h ps → e.call.tool ∉ metered →
      Session (e :: h) ps

def bill (p : Call) := metered.contains p.tool

theorem session_budget {h : List Event} {ps : List Call} (run : Session h ps) :
    h.countP charged + ps.countP bill ≤ 100 := by
  induction run with
  | start => simp
  | @reserve h ps p _ admitted ih =>
    rw [List.countP_append,List.countP_cons,List.countP_nil]
    cases hit : bill p with
    | false => simpa using ih
    | true =>
      have meter : p.tool ∈ metered := List.contains_iff_mem.mp hit
      have enough : h.countP charged + ps.countP bill < 100 :=
        ((pending_iff_intent h ps p).mp admitted).2.2.2.2.2.2.2.2.2 meter
      simp only [↓reduceIte]
      omega
  | @commit h left right e _ ih =>
    simp only [List.countP_append,List.countP_cons] at ih ⊢
    have le : (if charged e then 1 else 0) ≤ (if bill e.call then 1 else 0) := by
      unfold charged bill
      cases e.ok <;> cases metered.contains e.call.tool <;> decide
    omega
  | @release h left right p _ ih =>
    simp only [List.countP_append,List.countP_cons] at ih ⊢
    omega
  | @signal h ps e _ free ih =>
    have zero : charged e = false := by simp [charged,free]
    simpa [List.countP_cons,zero] using ih

/-! 未决的互斥选择。在同一已提交前缀上预检两次，不足以保证存在串行次序。 -/
namespace Choice

def pick (n : String) : Event := {call := {tool := n, args := []},ok := true,out := []}
def a := pick "choice_a"
def b := pick "choice_b"
def exclusive : List Rule := [
  {id := "left", kind := .forbidAfter {tools := ["choice_a"]} {tools := ["choice_b"]}},
  {id := "right", kind := .forbidAfter {tools := ["choice_b"]} {tools := ["choice_a"]}}]

theorem two_checks_but_no_serial_order :
    auditRules exclusive = [] ∧
    checkFastWithPending exclusive (replayFast exclusive []) [] a.call = true ∧
    checkFastWithPending exclusive (replayFast exclusive []) [a.call] b.call = true ∧
    ¬ Run exclusive [b,a] ∧ ¬ Run exclusive [a,b] := by
  refine ⟨by decide +kernel,by decide +kernel,by decide +kernel,?_,?_⟩
  · intro run
    have no : allowed exclusive [a] b.call = false := by decide +kernel
    cases run with
    | step _ _ ha => rw [no] at ha; contradiction
  · intro run
    have no : allowed exclusive [b] a.call = false := by decide +kernel
    cases run with
    | step _ _ ha => rw [no] at ha; contradiction

end Choice
end Project

end AgentGuard.L1
