import AgentGuard.Protocol

namespace AgentGuard.L1

/-!
在同一份可观察输入上做判断的边界，以及串行合法轨迹的双向刻画。
历史列表的首项是最近发生的事件。结论不假定 Rust 和宿主已实现这些前提。
-/
open AgentGuard.Protocol
namespace Project

/-- 只根据观察结果判断所有真实情形的充要条件。同一观察必须对应同一要求。
逆向用经典逻辑构造存在性，不承诺能有效求出这个判定器。 -/
theorem observation_iff {World Obs : Type} (observe : World → Obs) (required : World → Bool) :
    (∃ judge : Obs → Bool, ∀ w, judge (observe w) = required w) ↔
      (∀ a b, observe a = observe b → required a = required b) := by
  constructor
  · rintro ⟨judge, correct⟩ a b same
    exact (correct a).symm.trans ((congrArg judge same).trans (correct b))
  · classical
    intro same
    refine ⟨fun o => decide (∃ w, observe w = o ∧ required w = true), ?_⟩
    intro w
    apply Bool.eq_iff_iff.mpr
    simp only [decide_eq_true_eq]
    constructor
    · rintro ⟨v, eq, ok⟩
      exact (same v w eq).symm.trans ok
    · exact fun ok => ⟨w, rfl, ok⟩

/-- 每个切分点用无预占且由真实前缀重算的快速检查器放行。 -/
def SerialAccepts (rs : List Rule) (log : List Event) : Prop :=
  ∀ newer e older, log = newer ++ e :: older →
    checkFastWithPending rs (replayFast rs older) [] e.call = true

theorem serial_iff_run (rs : List Rule) (log : List Event) :
    SerialAccepts rs log ↔ Run rs log := by
  constructor
  · induction log with
    | nil => exact fun _ => .nil
    | cons hd tl ih =>
      intro all
      have tail : SerialAccepts rs tl := by
        intro pre e post hs
        exact all (hd :: pre) e post (by rw [hs]; rfl)
      apply Run.step hd (ih tail)
      simpa only [checkFastWithPending_nil, checkFast_eq_allowed] using all [] hd tl rfl
  · intro run pre e post hs
    rw [checkFastWithPending_nil, checkFast_eq_allowed, allowed_iff]
    exact run_sound run pre e post hs

/-- 工作流见证中检查过的每一步形成合法串行轨迹。反之未必，见证还要求成功等。 -/
theorem executable_implies_run (rs : List Rule) (tools : List ToolDeclaration) (h : List Event)
    (good : executableHistory rs tools h = true) : Run rs h := by
  induction h with
  | nil => exact .nil
  | cons e tail ih =>
    simp only [executableHistory, Bool.and_eq_true] at good
    exact .step e (ih good.1.1.1.1.1.1.1) good.2

end Project

end AgentGuard.L1
